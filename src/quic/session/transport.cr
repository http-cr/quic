module QUIC
  class Session
    # :nodoc:
    # Queues an encoded QUIC datagram *payload* for outbound transmission.
    #
    # Outgoing datagrams are drained and sent over the UDP socket by
    # `TransportLoop` or `Server` via `#dequeue_datagrams`.
    #
    # ```
    # session.queue_datagram(packet_bytes)
    # ```
    def queue_datagram(payload : Bytes)
      @pending_datagrams << payload.dup
    end

    # :nodoc:
    # Dequeues and returns all pending outbound datagrams, clearing the queue.
    #
    # Used by `TransportLoop` and `Server` to flush queued QUIC packets to UDP.
    #
    # ```
    # session.dequeue_datagrams.each do |payload|
    #   endpoint.send_datagram(payload, session.remote_address)
    # end
    # ```
    def dequeue_datagrams : Array(Bytes)
      queued = @pending_datagrams.dup
      @pending_datagrams.clear
      queued
    end

    # Processes an incoming UDP datagram *payload* received from *remote*.
    #
    # Feeds the packet into the ngtcp2 connection state machine, queuing any
    # response packets and invoking stream, handshake, or datagram callbacks.
    #
    # ```
    # if dgram = endpoint.receive_datagram
    #   session.receive_datagram(dgram.payload, dgram.remote)
    # end
    # ```
    def receive_datagram(payload : Bytes, remote : Socket::IPAddress)
      handle_datagram_internal(payload, remote)
    end

    # :nodoc:
    # Schedules a connection timeout at *deadline* (nanoseconds from `QUIC.now_ns`).
    #
    # ```
    # session.schedule_timeout(QUIC.now_ns + 1_000_000_000_u64)
    # ```
    def schedule_timeout(deadline : UInt64)
      @timer.set(deadline)
    end

    # :nodoc:
    # Clears any currently scheduled connection timeout.
    #
    # ```
    # session.clear_timeout
    # ```
    def clear_timeout
      @timer.clear
    end

    # Returns the next scheduled timeout deadline in nanoseconds, or `nil` if none.
    #
    # ```
    # if deadline = session.next_timeout
    #   puts "Next timeout at #{deadline} ns"
    # end
    # ```
    def next_timeout : UInt64?
      @timer.deadline?
    end

    # :nodoc:
    # Processes connection timeouts if the scheduled deadline has expired by *now*.
    #
    # Triggers retransmissions or idle closure via ngtcp2 as needed.
    # Called on each `TransportLoop#tick`.
    #
    # ```
    # session.handle_timeout(QUIC.now_ns)
    # ```
    def handle_timeout(now : UInt64)
      return unless @timer.expired?(now)

      @timer.clear
      on_timeout_internal(now)
    end

    # Blocks the current fiber until the QUIC/TLS handshake completes.
    #
    # Returns immediately if `#handshake_completed?` is already `true`.
    #
    # ```
    # session.wait_for_handshake
    # stream = session.open_stream
    # ```
    def wait_for_handshake : Nil
      return if @handshake_completed
      @handshake_channel.receive
    end

    # :nodoc:
    # Callback invoked by ngtcp2 when the QUIC/TLS handshake completes.
    #
    # Updates 0-RTT acceptance state, extracts a `SessionTicket` for client
    # sessions, and wakes any fibers waiting in `#wait_for_handshake`.
    #
    # ```
    # session.on_handshake_completed
    # session.handshake_completed? # => true
    # ```
    def on_handshake_completed
      @handshake_completed = true

      # Check if 0-RTT was accepted (only if we attempted it)
      if @early_data_attempted
        @early_data_accepted = check_early_data_accepted
        if @early_data_accepted
          Log.info { "QUIC handshake completed - 0-RTT accepted" }
        else
          Log.info { "QUIC handshake completed - 0-RTT rejected, fell back to 1-RTT" }
        end
      else
        Log.info { "QUIC handshake completed" }
      end

      # Extract session ticket for 0-RTT (client mode only)
      if @role == Role::Client
        extract_session_ticket
      end

      # Signal waiting fibers that handshake is complete (non-blocking)
      select
      when @handshake_channel.send(true)
        # Successfully signaled waiting fiber
      else
        # No one waiting, that's ok
      end
    end

    # Internal transport loop that runs in a background fiber
    private def run_transport_loop
      loop_inst = TransportLoop.new(@endpoint, self)
      loop do
        break if @closing

        now = QUIC.now_ns
        loop_inst.tick(now, max_receive: 10)

        # Yield to other fibers
        Fiber.yield
        # Small sleep to avoid busy-waiting
        sleep 1.millisecond
      end
    rescue ex
      Log.error(exception: ex) { "Transport loop error" }
      @closing = true
    end

    private def initial_datagrams_internal : Array(Bytes)
      # Server doesn't generate initial packets until after processing client initial
      # Only client drains initial packets immediately after connection creation
      if @role == Role::Server
        Log.debug &.emit("Server connection created, waiting for client initial")
        return [] of Bytes
      end

      Log.debug &.emit("Draining initial packets")
      packets = drain_packets
      Log.debug &.emit("Drained initial packets", packet_count: packets.size)
      packets
    end

    private def handle_datagram_internal(payload : Bytes, remote : Socket::IPAddress) : Nil
      connection = @connection
      result = @connection_result
      return unless connection && result

      Log.trace &.emit("Calling conn_read_pkt", payload_size: payload.size)
      read_result = connection.read_packet(result.path_storage, payload, timestamp)
      Log.trace &.emit("conn_read_pkt returned", result: read_result.to_i)

      if read_result == 0
        drain_packets.each { |datagram| queue_datagram(datagram) }
      elsif read_result < 0 && read_result != -232 && read_result != -233 && read_result != -234
        # Send QUIC CONNECTION_CLOSE for transport/TLS errors (RFC 9000 §10.2)
        # Note: ngtcp2_conn_write_connection_close_versioned works even on Initial errors before negotiated_version is set.
        ccerr = connection.connection_close_error
        if ccerr.error_code == 0
          Ngtcp2::LibNgtcp2.ngtcp2_ccerr_set_liberr(pointerof(ccerr), read_result, Pointer(UInt8).null, 0_u64)
        end
        buf = tx_packet_buffer
        path = result.path_storage.to_unsafe.value.path
        written = Ngtcp2::LibNgtcp2.ngtcp2_conn_write_connection_close_versioned(
          connection.to_unsafe,
          pointerof(path),
          Ngtcp2::LibNgtcp2::NGTCP2_PKT_INFO_VERSION,
          Pointer(Ngtcp2::LibNgtcp2::PktInfo).null,
          buf.to_unsafe,
          buf.size.to_u64,
          pointerof(ccerr),
          timestamp
        )
        queue_datagram(buf[0, written.to_i].dup) if written > 0
        @closing = true
      end
    end

    private def on_timeout_internal(now : UInt64) : Nil
      return if @closing
      if conn = @connection
        return if @role == Role::Server && conn.negotiated_version == 0
        expiry = conn.expiry
        if expiry != UInt64::MAX && now >= expiry
          res = Ngtcp2::LibNgtcp2.ngtcp2_conn_handle_expiry(conn.to_unsafe, now)
          if res == -238 || res == -232 # NGTCP2_ERR_IDLE_CLOSE / NGTCP2_ERR_DROP_CONN
            Log.debug { "Connection expired (code=#{res})" }
            @closing = true
            return
          end
        end
      end
      drain_packets(now).each { |datagram| queue_datagram(datagram) }
    end

    private def tx_packet_buffer : Bytes
      needed = packet_buffer_size
      if @tx_buffer.size < needed
        @tx_buffer = Bytes.new(needed)
      end
      @tx_buffer[0, needed]
    end

    private def drain_packets(now : UInt64? = nil) : Array(Bytes)
      connection = @connection
      result = @connection_result
      return [] of Bytes unless connection && result
      return [] of Bytes if @closing || (@role == Role::Server && connection.negotiated_version == 0)

      buffer = tx_packet_buffer
      packets = [] of Bytes

      loop do
        written = connection.write_packet(result.path_storage, buffer, timestamp(now))

        if written < 0
          Log.warn &.emit("conn_write_pkt returned error", error_code: written)
        end

        break if written <= 0

        packets << buffer[0, written].dup
      end

      packets
    end

    private def packet_buffer_size : Int32
      @settings.max_tx_udp_payload_size
    end

    private def timestamp(now : UInt64? = nil)
      ts = now || @clock.call
      # Ensure timestamps are monotonically increasing
      ts = @last_timestamp if ts < @last_timestamp
      @last_timestamp = ts
      ts
    end
  end
end
