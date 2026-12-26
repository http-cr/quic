module QUIC
  class Session
    # What happened inside of ngtcp2 and has to be passed on by the driver, after
    # it unlocked the session.
    @added_ids = [] of Ngtcp2::ConnectionID
    @removed_ids = [] of Ngtcp2::ConnectionID
    @ready = false
    @ready_reported = false
    @established_reported = false
    @closed_reported = false
    @new_ticket : SessionTicket?
    @new_token : Bytes?

    # :nodoc:
    #
    # What the server speaks, if it does not speak the version of the client. Not
    # authenticated.
    getter offered_versions = [] of UInt32

    # The callbacks of the connection. They run with the lock held, on the fiber
    # that called into ngtcp2, and must not wait for anything.
    private def callbacks : Ngtcp2::Callbacks
      callbacks = Ngtcp2::Callbacks.new
      callbacks.on_handshake_completed { |connection| handshake_completed(connection) }
      callbacks.on_handshake_confirmed do |_|
        @confirmed = true
        @changes.wake
      end
      callbacks.on_stream_open { |connection, id| stream_opened(connection, id) }
      callbacks.on_stream_data do |_, id, data, fin, _, early|
        stream = @streams[id]?
        arrived(data.size, kept: stream.try(&.receive(data, fin, early)) || false)
      end
      callbacks.on_stream_reset { |_, id, final_size, code| @streams[id]?.try(&.receive_reset(code, final_size)) }
      callbacks.on_stop_sending { |_, id, code| @streams[id]?.try(&.receive_stop(code)) }
      callbacks.on_stream_close { |connection, id| @streams.delete(id).try(&.detach(received: connection.received_stream_bytes(id))) }
      callbacks.on_stream_data_acked { |_, id, offset, size| @streams[id]?.try(&.acknowledge(offset + size, size)) }
      callbacks.on_extend_max_stream_data { |_, id| @streams[id]?.try(&.blocked=(false)) }
      callbacks.on_extend_max_local_streams_bidi { |_, _| @openers.wake }
      callbacks.on_extend_max_local_streams_uni { |_, _| @openers.wake }
      callbacks.on_datagram do |connection, data, early|
        application_ready(connection) if !early || @config.early_datagrams?
        store_datagram(data, early)
      end
      callbacks.on_path_validation { |_, path, result| path_validated(path, result) }
      if server?
        callbacks.on_new_connection_id do |_, size|
          id = Ngtcp2::ConnectionID.random(size)
          @added_ids << id
          {id, @config.secret.stateless_reset_token(id)}
        end
        callbacks.on_connection_id_removed { |_, id| @removed_ids << id }
      else
        callbacks.on_early_data_rejected { early_data_rejected }
        callbacks.on_session_ticket { |_, ticket| ticket_received(ticket) }
        callbacks.on_new_token { |_, token| @new_token = token }
        callbacks.on_version_negotiation { |_, versions| @offered_versions = versions }
      end
      callbacks
    end

    private def handshake_completed(connection) : Nil
      @peer_certificate = connection.peer_certificate
      @peer_transport_params = connection.remote_transport_params
      @version = connection.version
      @resumed = connection.session_resumed?
      @early_data_status = connection.early_data_status
      connection.keep_alive_timeout = @config.keep_alive_interval
      connection.submit_new_token(@config.secret.address_token(connection.path.remote)) if server?
      application_ready(connection)
      if @verifier
        @verifying = true
      else
        establish
      end
    end

    private def establish : Nil
      @established = true
      @openers.wake
      @changes.wake
    end

    # The application can use the session from now on. That is before the
    # handshake is complete if there is early data.
    private def application_ready(connection) : Nil
      return if @ready
      @ready = true
      @alpn = connection.alpn
      @server_name = connection.server_name.try(&.downcase)
      @peer_certificate ||= connection.peer_certificate
    end

    private def stream_opened(connection, id) : Nil
      application_ready(connection)
      stream = Stream.new(self, id)
      @streams[id] = stream
      @accepted.push(stream)
      @acceptors.wake
      @arrival_waiters.wake
    end

    private def early_data_rejected : Nil
      @streams.each_value(&.detach(rejected: true))
      @streams.clear
      @queued_datagrams.clear
      @datagram_senders.wake
    end

    private def ticket_received(ticket) : Nil
      @session_ticket = @new_ticket = ticket
      @changes.wake
    end

    # Passes on what happened. Called by the driver without the lock.
    private def report_events : Nil
      ready, established, closed, wake_budget, added, removed, ticket, token = take_pending_events
      @endpoint.budget.wake_waiters if wake_budget
      @endpoint.update_routes(self, added, removed) unless added.empty? && removed.empty?
      @endpoint.session_established(self) if established
      @endpoint.session_ready(self) if ready
      @endpoint.remember(self, ticket, token) if ticket || token
      @endpoint.session_closed(self) if closed
    end

    private def take_pending_events
      synchronize do
        ready = @ready && !@ready_reported
        established = @established && !@established_reported
        closed = !@close_reason.nil? && !@closed_reported
        wake_budget = @budget_wake_pending
        @budget_wake_pending = false
        @closed_reported ||= closed
        @ready_reported ||= ready
        @established_reported ||= established
        added, removed = @added_ids, @removed_ids
        @added_ids = [] of Ngtcp2::ConnectionID unless @added_ids.empty?
        @removed_ids = [] of Ngtcp2::ConnectionID unless @removed_ids.empty?
        ticket, token = @new_ticket, @new_token
        @new_ticket = @new_token = nil
        {ready, established, closed, wake_budget, added, removed, ticket, token}
      end
    end
  end
end
