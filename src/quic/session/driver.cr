module QUIC
  class Session
    # How long to stay around after the end at most, to answer late packets.
    private MAX_LINGER = 5.seconds
    # How long to sleep at most. Peers can announce timeouts of centuries.
    private MAX_SLEEP = 1.hour

    # Received packets that are being processed. Exchanged with those of the
    # inbox.
    @packets = [] of Inbox::Packet
    @path_changed = false
    @heard_of_peer = false
    @prefer_datagrams = false
    @verifier : (Certificate -> Bool)?
    # What `#write_close` wrote, to be sent again when packets keep coming.
    @close_packet : Bytes?
    @linger = Time::Span.zero
    @dropped_packets = Atomic(UInt64).new(0)
    @in_ngtcp2 = false
    @budget_wake_pending = false
    @closed_cancel = Channel(Nil).new

    # How many received packets were dropped because the session's packet queue
    # (`Config#packet_queue`) was full.
    def dropped_packets : UInt64
      @dropped_packets.get
    end

    # Starts the fiber that drives the session. It alone reads packets, handles
    # timers and writes packets; everyone else changes the state and wakes it.
    protected def start : Nil
      spawn(name: "QUIC::Session") { drive }
    end

    # :nodoc:
    #
    # Takes a received packet. Called on the fiber that reads the socket.
    def deliver(data : Bytes, link : Link, remote : Socket::IPAddress, local : Socket::IPAddress = link.local_address, *, buffer : Bytes? = nil) : Nil
      unless @inbox.push(Inbox::Packet.new(data, link, remote, local, buffer))
        @dropped_packets.add(1)
        @endpoint.packet_pool.try(&.release(buffer)) if buffer
      end
      wake
    end

    private def drive : Nil
      until synchronize { @terminated }
        step
      end
      synchronize { part }
      linger if @endpoint.linger?(self)
    rescue ex
      Log.error(exception: ex) { "Session failed" }
      synchronize { fail(ex) }
    ensure
      synchronize { terminate; part }
      report_events
      @endpoint.session_finished(self)
    end

    # Whoever waits in `#close` can go on.
    private def part : Nil
      @parted = true
      @changes.wake
    end

    # Does everything there is to do, and waits for more.
    private def step : Nil
      timeout = nil
      busy = false
      terminated = false

      @endpoint.batches.use do |batch|
        verifying = false
        synchronize do
          attempt { |connection| receive(connection) }
          if @verifying
            verifying = true
          else
            attempt { |connection| busy = send(connection, batch) }
            if @close_reason
              attempt_close(batch)
            else
              timeout = @connection.try { |connection| time_left(connection) }
            end
            terminated = @terminated
          end
        end

        if verifying
          verify_peer
          synchronize do
            attempt { |connection| busy = send(connection, batch) }
            if @close_reason
              attempt_close(batch)
            else
              timeout = @connection.try { |connection| time_left(connection) }
            end
            terminated = @terminated
          end
        end

        # Before the packets, because they may contain new connection IDs.
        report_events
        @endpoint.transmit(batch)
      end

      return if terminated
      # Other fibers get their turn, no matter how fast packets come and go.
      busy || !@inbox.empty? ? Fiber.yield : @wakeup.wait(timeout)
    end

    # Called after an attempt to send, which had begun when *epoch* was current
    # and *before* bytes were in flight.
    private def track_control(connection, epoch, before, more) : Nil
      return if @acked_control_epoch == @control_epoch
      stats = connection.stats
      now = Ngtcp2.timestamp
      # Something was lost: maybe a control frame, that is sent again.
      if @flushed_control_epoch > @acked_control_epoch && stats.packets_lost != @control_losses
        @flushed_control_epoch = @acked_control_epoch
        @control_losses = stats.packets_lost
      end
      @sent_after_control += stats.bytes_in_flight - before if stats.bytes_in_flight > before
      if @flushed_control_epoch < epoch && !more && control_flushed?(connection, stats, before, now)
        @flushed_control_epoch = epoch
        @control_losses = stats.packets_lost
        @control_sent_at = now
        @sent_after_control = 0_u64
      end
      return unless @flushed_control_epoch > @acked_control_epoch
      return unless stats.bytes_in_flight == 0 || outlived_loss?(connection, stats, now)
      @acked_control_epoch = @flushed_control_epoch
      @pending_controls.clear if @acked_control_epoch == @control_epoch
    end

    # Whether something sent later was acknowledged, so long after the control frames
    # that they would count as lost by now if they had not been.
    private def outlived_loss?(connection, stats, now) : Bool
      stats.bytes_in_flight < @sent_after_control &&
        now >= @control_sent_at + (connection.pto * 3).total_nanoseconds.to_u64
    end

    private def control_flushed?(connection, stats, before, now) : Bool
      wrote = stats.bytes_in_flight > before && stats.bytes_in_flight < stats.congestion_window
      wrote || (stats.bytes_in_flight == 0 && now >= settled_at(connection))
    end

    # Runs the block unless the session is over, and ends it if the block fails.
    private def attempt(& : Ngtcp2::Connection ->) : Nil
      return if @close_reason
      yield @connection ||= @create.call(callbacks)
    rescue error
      fail(error)
    end

    private def fail(error : Exception) : Nil
      end_session(reason_for(error), Ngtcp2::CloseInfo.for(error))
      Log.debug { "#{inspect}: #{@close_reason}" }
    end

    private def reason_for(error : Exception) : CloseReason
      case error
      when Ngtcp2::DrainingError
        return CloseReason.new(:stateless_reset) if @connection.try(&.stateless_reset?)
        CloseReason.new(:remote, @connection.try(&.remote_close))
      when Ngtcp2::IdleTimeoutError        then CloseReason.new(:idle_timeout)
      when Ngtcp2::HandshakeTimeoutError   then CloseReason.new(:handshake_timeout)
      when Ngtcp2::VersionNegotiationError then CloseReason.new(:version_negotiation)
      else
        CloseReason.new(:error, Ngtcp2::CloseInfo.for(error), cause: error)
      end
    end

    private def receive(connection) : Nil
      @packets = @inbox.swap(@packets)
      @quiet = false unless @packets.empty?
      @in_ngtcp2 = true
      begin
        @packets.each do |packet|
          path = @path
          local = packet.local_address
          unless path.remote == packet.remote && path.local == local
            path = Ngtcp2::Path.new(local, packet.remote)
            @path_changed = true
          end
          connection.read_packet(path, packet.data)
          @heard_of_peer = true
        end
        note_life(connection) unless @packets.empty?
        if (expiry = connection.expiry) && expiry <= (now = Ngtcp2.timestamp)
          @quiet = false
          connection.handle_expiry(now)
        end
      ensure
        @in_ngtcp2 = false
      end
      if @path_changed
        @path = connection.path
        @path_changed = false
      end
    ensure
      if pool = @endpoint.packet_pool
        @packets.each do |packet|
          if buf = packet.buffer
            pool.release(buf)
          end
        end
      end
      @packets.clear
    end

    # Anybody can send packets that say nothing, like a server that took the place of the
    # peer. Only those that could be decrypted count.
    private def note_life(connection) : Nil
      received = connection.stats.packets_received
      return if received == @packets_heard
      @packets_heard = received
      @heard_at = Time.instant
    end

    # Lets the application decide about the certificate of the peer. Nothing was
    # sent since it arrived, and nobody can see what came with it.
    private def verify_peer : Nil
      verifier, certificate = @verifier, @peer_certificate
      accepted = false
      timed_out = false
      cancelled = false
      if verifier && certificate
        done = Channel(Bool).new(1)
        spawn(name: "QUIC certificate verifier") do
          result = begin
            verifier.call(certificate)
          rescue ex
            Log.error(exception: ex) { "Certificate verifier failed" }
            false
          end
          done.send(result)
        end
        select
        when result = done.receive
          accepted = result
        when @closed_cancel.receive?
          cancelled = true
        when timeout(@config.handshake_timeout)
          timed_out = true
        end
      end
      return if cancelled
      synchronize do
        next if @close_reason
        if accepted
          @verifying = false
          establish
          @acceptors.wake
          @datagram_receivers.wake
          @arrival_waiters.wake
        elsif timed_out
          info = Ngtcp2::CloseInfo.transport(Ngtcp2::TransportErrorCode::InternalError, "handshake timed out")
          end_session(CloseReason.new(:handshake_timeout, info), info)
        else
          # From here on, the same as if OpenSSL did not accept it.
          alert = 42_u8 # bad_certificate
          fail(Ngtcp2::CertificateError.new(alert, "rejected by verifier"))
        end
      end
    end

    # Writes packets until there is nothing left to send, or nothing may be sent
    # for now. Returns whether there is more to do right away.
    private def send(connection, batch) : Bool
      epoch = @control_epoch
      before = connection.stats.bytes_in_flight
      extend_window(connection)
      feed_writers
      now = Ngtcp2.timestamp
      quantum = Math.min(connection.send_quantum, PacketBatch::QUANTUM)
      size = 0
      more = true
      @in_ngtcp2 = true
      begin
        while more && size < quantum && !batch.full?
          @prefer_datagrams = !@prefer_datagrams
          result = write_packet(connection, batch.buffer, now)
          if more = result.packet?
            batch.add(result.size, connection.send_path)
            size += result.size
          end
        end
      ensure
        @in_ngtcp2 = false
      end
      # For pacing: this was one burst.
      connection.update_packet_tx_time(now)
      @sent_at = now if size > 0
      @quiet = !more
      track_control(connection, epoch, before, more)
      more
    ensure
      @changes.wake if @draining > 0 && delivered?
    end

    # Fills one packet with whatever is most urgent.
    private def write_packet(connection, buffer, now) : Ngtcp2::WriteResult
      loop do
        # Datagrams and streams take turns in filling a packet first.
        result =
          if @prefer_datagrams
            write_datagram(connection, buffer, now) || write_stream(connection, buffer, now)
          else
            write_stream(connection, buffer, now) || write_datagram(connection, buffer, now)
          end
        return connection.write_packet(buffer, now) unless result
        return result if result.status.packet? || result.status.idle?
      end
    end

    # Returns nil if there is no datagram.
    private def write_datagram(connection, buffer, now) : Ngtcp2::WriteResult?
      limit = connection.max_datagram_size || -1
      while (datagram = @queued_datagrams.first?) && datagram.size > limit
        remove_datagram
      end
      return unless datagram
      result = connection.write_datagram(buffer, datagram, now, more: true)
      remove_datagram if result.datagram_accepted?
      result
    end

    private def remove_datagram : Nil
      @queued_datagrams.shift
      @datagram_senders.wake
    end

    # Returns nil if there is no stream with something to send.
    private def write_stream(connection, buffer, now) : Ngtcp2::WriteResult?
      loop do
        return unless stream = @scheduler.next?(data: data_allowed?(connection))
        next unless data_fin = stream.next_send_data
        data, fin = data_fin
        result = connection.write_stream(buffer, stream.id, data, now, fin: fin, more: true)
        case result.status
        when .stream_data_blocked?
          stream.blocked = true
        when .stream_shut_write?, .stream_not_found?
          # The callback that tells why has not come yet, or never will.
          unschedule(stream)
        else
          if size = result.stream_bytes
            stream.sent(size, result.fin?, connection.lost_stream_packets(stream.id))
            @scheduler.sent(stream)
          end
        end
        return result
      end
    end

    private def time_left(connection) : Time::Span?
      expiry = connection.expiry
      expiry = Math.min(expiry || UInt64::MAX, settled_at(connection)) if @unsettled && @draining > 0
      return unless expiry
      now = Ngtcp2.timestamp
      return Time::Span.zero unless expiry > now
      Math.min(expiry - now, MAX_SLEEP.total_nanoseconds.to_u64).nanoseconds
    end

    # Writes the packet that ends the connection.
    private def attempt_close(batch) : Nil
      if (info = @close_info) && (connection = @connection)
        begin
          batch.clear
          size = connection.write_close(batch.buffer, info)
          if size > 0
            @close_packet = batch.buffer[0, size].dup
            @path = connection.send_path
            batch.add(size, @path)
          end
        rescue error : Ngtcp2::Error
          Log.debug(exception: error) { "Cannot tell the peer that the connection is closed" }
        end
      end
      if (connection = @connection) && (@close_packet || connection.draining?)
        @linger = Math.min(connection.pto * 3, MAX_LINGER)
      end
      terminate
    end

    # Frees the connection. Must be the last thing the driver does with it.
    private def terminate : Nil
      return if @terminated
      end_session(CloseReason.new(:error))
      if connection = @connection
        @stats = connection.stats
        connection.destroy
        @connection = nil
      end
      @terminated = true
      @changes.wake
    end

    # Answers late packets with the packet that ended the connection, less and
    # less often (RFC 9000 section 10.2). If the peer ended it, stays silent. The
    # routes of a server have to exist until then, because it would answer with
    # stateless resets otherwise.
    private def linger : Nil
      deadline = Time.instant + @linger
      count, answer_at = 0, 1
      until synchronize { @abandoned } || (left = deadline - Time.instant) <= Time::Span.zero
        @wakeup.wait(left)
        @packets = @inbox.swap(@packets)
        count += @packets.size
        @packets.clear
        if (packet = @close_packet) && count >= answer_at
          @endpoint.transmit(packet, @path)
          answer_at = count * 2
        end
      end
    end
  end
end
