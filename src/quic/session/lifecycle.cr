module QUIC
  class Session
    # Set once, when the connection is over for the application. The driver may
    # still have to tell the peer.
    @close_reason : CloseReason?
    # What to tell the peer.
    @close_info : Ngtcp2::CloseInfo?
    # Whether the driver has freed the connection, and written what to tell the
    # peer.
    @terminated = false
    # Whether the peer was told, if it is to be.
    @parted = false
    # Whether the peer is not worth waiting for after the end.
    @abandoned = false

    @established = false
    # Whether the certificate of the peer has yet to be accepted.
    @verifying = false
    @early_data_status = Ngtcp2::EarlyDataStatus::NotOffered
    @session_ticket : SessionTicket?

    # Closes the connection at once, in both directions. Data that is on its way
    # is lost, unless *drain* is given: then it waits up to that long, like
    # `#drain`, before.
    #
    # The peer gets *code*, whose meaning depends on the application protocol, and
    # *reason*, an explanation for humans. It has to fit in a packet, so only the
    # first 1024 bytes are sent, or 256 before the handshake is confirmed. Returns when they are sent. Does
    # nothing if the connection is over; the first reason counts.
    def close(code : Int = 0, reason : String = "", *, drain : Time::Span? = nil) : Nil
      info = Ngtcp2::CloseInfo.application(Session.check_code(code), reason)
      drain(drain) if drain
      request_close(info)
      wait_parted
    end

    # Waits until the peer has acknowledged everything that was written to the
    # streams so far, including their ends if they are closed, until pending
    # RESET_STREAM and STOP_SENDING frames have been acknowledged, and until
    # queued datagrams are sent. Returns false if it has not after *timeout*, or
    # if the connection is over. `Stream#wait_closed` does this for a single
    # stream.
    #
    # That the peer has the data does not mean that its application has read it.
    # If that matters, wait for an answer, or for the peer to close the connection.
    def drain(timeout : Time::Span) : Bool
      deadline = deadline(timeout)
      synchronize do
        @draining += 1
        begin
          until delivered?
            # The driver has to look again at a certain time.
            wake if @unsettled
            return false if @close_reason || !wait(@changes, deadline)
          end
          @close_reason.nil?
        ensure
          @draining -= 1
        end
      end
    end

    # How many fibers wait in `#drain`.
    @draining = 0
    # Whether the last attempt to write a packet found nothing to send, or was not
    # allowed to, and nothing has happened since.
    @quiet = false
    # When the last packet was written.
    @sent_at = 0_u64
    # Whether `#delivered?` was false only because it is too early to tell.
    @unsettled = false
    # Incremented when a RESET_STREAM or STOP_SENDING frame is queued in ngtcp2;
    # `@flushed_control_epoch` catches up once the driver transmits the packet,
    # and `@acked_control_epoch` once it is acknowledged (or all tracked streams
    # finish).
    @control_epoch = 0_u64
    @flushed_control_epoch = 0_u64
    @acked_control_epoch = 0_u64
    @control_losses = 0_u64
    @control_sent_at = 0_u64
    # Bytes in flight that were sent after the control frames.
    @sent_after_control = 0_u64
    @pending_controls = {} of Int64 => UInt8

    # :nodoc:
    def note_reset(id : Int64) : Nil
      note_control_bit(id, 1_u8)
    end

    # :nodoc:
    def note_stop(id : Int64) : Nil
      note_control_bit(id, 2_u8)
    end

    # :nodoc:
    def clear_stop(id : Int64) : Nil
      return unless bits = @pending_controls[id]?
      remaining = bits & ~2_u8
      if remaining == 0
        @pending_controls.delete(id)
        finish_controls_if_empty
      else
        @pending_controls[id] = remaining
      end
    end

    # :nodoc:
    def clear_controls(id : Int64) : Nil
      return unless @pending_controls.delete(id)
      finish_controls_if_empty
    end

    private def note_control_bit(id : Int64, bit : UInt8) : Nil
      @pending_controls[id] = (@pending_controls[id]? || 0_u8) | bit
      @control_epoch += 1
      @quiet = false
    end

    private def finish_controls_if_empty : Nil
      return unless @pending_controls.empty?
      @flushed_control_epoch = @acked_control_epoch = @control_epoch
      @changes.wake if @draining > 0 && delivered?
    end

    private def delivered? : Bool
      @unsettled = false
      return false unless @queued_datagrams.empty?
      return true unless connection = connection?
      if @acked_control_epoch < @control_epoch
        # Otherwise an acknowledgement, a loss or a probe wakes the driver.
        @unsettled = connection.stats.bytes_in_flight == 0
        return false
      end
      @streams.each_value do |stream|
        return false if stream.undelivered? { |losses| end_delivered?(connection, stream, losses) }
      end
      true
    end

    # Whether the peer has the end of *stream*, given that it has all data, that the
    # end was sent after it on its own, when *losses* packets of the stream had been
    # lost, and that it was not acknowledged on its own.
    private def end_delivered?(connection, stream, losses) : Bool
      # On its way.
      return false if connection.lost_stream_packets(stream.id) <= losses
      # It was lost. If data before it was lost as well, both were sent again in one
      # packet, and the acknowledgement of the data was also that of the end. If not,
      # the end is sent again on its own, as soon as pacing allows.
      return false unless @quiet && connection.stats.bytes_in_flight == 0
      return true if Ngtcp2.timestamp >= settled_at(connection)
      @unsettled = true
      false
    end

    # When nothing that was lost waits for being sent again, if nothing is sent
    # before. Pacing spreads a full congestion window over a round trip, and does not
    # hold back a packet for longer.
    private def settled_at(connection) : UInt64
      Math.max(@sent_at, @control_sent_at) + (connection.pto * 3).total_nanoseconds.to_u64
    end

    # Whether the connection is over.
    def closed? : Bool
      synchronize { !@close_reason.nil? }
    end

    # Why the connection is over. Nil if it is not.
    def close_reason : CloseReason?
      synchronize { @close_reason }
    end

    # Waits until the connection is over, and returns why. Raises
    # `IO::TimeoutError` if it is not within *timeout*.
    def wait_closed(timeout : Time::Span? = nil) : CloseReason
      deadline = deadline(timeout)
      synchronize do
        loop do
          reason = @close_reason
          return reason if reason
          wait(@changes, deadline) || raise IO::TimeoutError.new("The connection is not closed")
        end
      end
    end

    # :nodoc:
    #
    # Creates the connection of a client right away, and raises if this does not
    # work. Streams can be opened if there is a *ticket* for early data.
    #
    # Early data is sent before the server shows its certificate. So this returns
    # false, and the session cannot be used, if the verifier does not accept
    # that of the ticket any more.
    def prepare(ticket : SessionTicket?) : Bool
      connection = @connection = @create.call(callbacks)
      @server_name = connection.server_name
      @early_data_status = connection.early_data_status
      return true unless ticket && @early_data_status.pending?
      @alpn = ticket.alpn
      return true unless verifier = @verifier
      certificate = connection.peer_certificate
      return true if certificate && verifier.call(certificate)
      connection.destroy
      false
    end

    # Whether the handshake is complete, and the peer's certificate was accepted.
    # Always true unless early data is used.
    def established? : Bool
      synchronize { @established }
    end

    # Waits until the handshake is complete. Only necessary with early data.
    # Raises `ConnectionError` if it fails, and `IO::TimeoutError` if it takes
    # longer than *timeout*.
    def wait_established(timeout : Time::Span? = nil) : Nil
      deadline = deadline(timeout)
      synchronize do
        until @established
          check_open
          wait(@changes, deadline) || raise IO::TimeoutError.new("The handshake is not complete")
        end
      end
    end

    # What became of the early data. Pending until `#wait_established` returns.
    def early_data_status : Ngtcp2::EarlyDataStatus
      synchronize { @early_data_status }
    end

    # For clients: the last ticket that the server sent to resume this session.
    # Nil if there is none, or not yet: it arrives after the handshake. A `Client`
    # keeps tickets by itself; this is for storing them elsewhere.
    #
    # A ticket contains keys, and should be used once.
    def session_ticket : SessionTicket?
      synchronize { @session_ticket }
    end

    # Waits for a `#session_ticket`. Raises `IO::TimeoutError` if none arrives
    # within *timeout*, and `ConnectionError` if the connection is over before.
    def wait_session_ticket(timeout : Time::Span? = nil) : SessionTicket
      deadline = deadline(timeout)
      synchronize do
        loop do
          ticket = @session_ticket
          return ticket if ticket
          check_open
          wait(@changes, deadline) || raise IO::TimeoutError.new("The server sent no session ticket")
        end
      end
    end

    # :nodoc:
    #
    # Ends the session, and makes the driver tell the peer. Does not wait.
    def request_close(info : Ngtcp2::CloseInfo) : Nil
      synchronize { end_session(CloseReason.new(:local, info), info) }
      wake
    end

    # :nodoc:
    #
    # Waits until the peer was told.
    def wait_parted : Nil
      synchronize do
        until @parted
          wait(@changes)
        end
      end
    end

    # :nodoc:
    #
    # Lets the driver end without waiting for late packets.
    def abandon : Nil
      synchronize { @abandoned = true }
      wake
    end

    # :nodoc:
    #
    # Nobody listens at the address of the server. Attackers could make this up,
    # so it counts only until the server was heard of.
    def unreachable(error : IO::Error) : Nil
      synchronize do
        next if @established || @heard_of_peer
        end_session(CloseReason.new(:unreachable, cause: error))
      end
      wake
    end

    # The rest is called with the lock held.

    # :nodoc:
    def check_open : Nil
      if reason = @close_reason
        raise ConnectionError.for(reason)
      end
    end

    # Makes the application see that the connection is over. Only the first call
    # has an effect.
    private def end_session(reason : CloseReason, info : Ngtcp2::CloseInfo? = nil) : Nil
      return if @close_reason
      @close_reason = reason
      @close_info = info
      @closed_cancel.close
      @scheduler.clear
      @streams.each_value(&.disconnect)
      @streams.clear
      close_account
      @queued_datagrams.clear
      {@changes, @acceptors, @openers, @datagram_receivers, @datagram_senders, @arrival_waiters}.each(&.wake)
    end
  end
end
