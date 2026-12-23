module QUIC
  class Session
    # :nodoc:
    # Extracts the session ticket for future 0-RTT resumption, or `nil` if unavailable.
    #
    # Call this after `#wait_for_handshake` and store the ticket in memory or
    # serialize it with `SessionTicket#to_bytes` for persistent storage.
    #
    # ```
    # session.wait_for_handshake
    # if ticket = session.extract_session_ticket_public
    #   File.write("ticket.bin", ticket.to_bytes)
    # end
    # ```
    def extract_session_ticket_public : SessionTicket?
      @session_ticket
    end

    # Returns `true` if 0-RTT early data was accepted by the server.
    #
    # Only meaningful after the handshake completes and when 0-RTT was attempted.
    #
    # ```
    # session.wait_for_handshake
    # puts "0-RTT accepted: #{session.early_data_accepted?}"
    # ```
    def early_data_accepted? : Bool
      @handshake_completed && @early_data_accepted
    end

    # Returns `true` if 0-RTT early data can currently be sent.
    #
    # True when 0-RTT resumption was configured and the handshake has not yet completed.
    #
    # ```
    # if session.can_send_early_data?
    #   stream = session.open_stream
    #   stream.write("GET / HTTP/3\r\n".to_slice)
    # end
    # ```
    def can_send_early_data? : Bool
      @early_data_attempted && !@handshake_completed
    end

    # :nodoc:
    # Callback invoked by ngtcp2 when the server rejects 0-RTT early data.
    #
    # Marks early data as rejected; ngtcp2 automatically retransmits any
    # early stream data over 1-RTT.
    #
    # ```
    # session.on_tls_early_data_rejected
    # session.early_data_accepted? # => false
    # ```
    def on_tls_early_data_rejected
      Log.info { "0-RTT early data rejected by server" }
      # Early data will be automatically retransmitted on 1-RTT by ngtcp2
      @early_data_accepted = false
    end

    # Returns the current network path (`PathInfo`) for this session.
    #
    # Includes both the local endpoint address and the remote peer address.
    #
    # ```
    # path = session.path
    # puts "#{path.local} -> #{path.remote}"
    # ```
    def path : PathInfo
      PathInfo.new(@endpoint.bound_address, @remote_address)
    end

    # Returns all active Source Connection IDs (SCIDs) for this session.
    #
    # Connection IDs are used by QUIC for connection migration and packet routing.
    #
    # ```
    # session.scids.each do |cid|
    #   puts "SCID: #{cid.hexstring}"
    # end
    # ```
    def scids : Array(Bytes)
      conn = @connection
      return [] of Bytes unless conn

      # Get SCIDs from connection
      scid_array = conn.scid
      result = [] of Bytes

      # Convert each CID to Bytes
      scid_array.each do |cid|
        cid_bytes = Bytes.new(cid.size)
        cid.size.times do |i|
          cid_bytes[i] = cid.data[i]
        end
        result << cid_bytes
      end

      result
    end

    # Initiates connection migration to *new_local*.
    #
    # Connection migration allows a QUIC connection to survive network changes
    # (e.g., switching from Wi-Fi to cellular). Migration is automatic by default;
    # this method provides manual control for advanced use cases.
    #
    # - *new_local*: The new local IP address to migrate to
    #
    # ```
    # new_addr = Socket::IPAddress.new("192.168.1.100", 0)
    # session.migrate_to(new_addr)
    # ```
    def migrate_to(new_local : Socket::IPAddress)
      return unless @config.migration_enabled?
      return unless conn = @connection

      path_storage = Ngtcp2::PathStorage.new(new_local, @remote_address)
      path = path_storage.to_unsafe.value.path
      timestamp = @clock.call
      result = Ngtcp2::LibNgtcp2.ngtcp2_conn_initiate_migration(
        conn.to_unsafe,
        pointerof(path),
        timestamp
      )

      if result == 0
        Log.info { "Initiated connection migration to #{new_local}" }
      else
        Log.warn { "Failed to initiate migration: error #{result}" }
      end
    end

    # :nodoc:
    # Callback invoked by ngtcp2 when path validation begins for a new network path.
    #
    # Subclasses can override this hook to observe path validation attempts.
    #
    # ```
    # class MigrationSession < QUIC::Session
    #   def on_begin_path_validation(path, old_path)
    #     super
    #     puts "Validating new path..."
    #   end
    # end
    # ```
    def on_begin_path_validation(path : Pointer(Ngtcp2::LibNgtcp2::Path), old_path : Pointer(Ngtcp2::LibNgtcp2::Path))
      Log.debug { "Path validation starting" }
      # User applications can override this to handle path validation events
      # This is called when the connection begins validating a new network path
    end

    # :nodoc:
    # Callback invoked by ngtcp2 when path validation finishes.
    #
    # When *result* is `0` (success), invokes `#on_path_change` with the old and
    # new `PathInfo` values.
    #
    # ```
    # session.on_path_change = ->(old_path : QUIC::PathInfo, new_path : QUIC::PathInfo) do
    #   puts "Validated migration: #{old_path} -> #{new_path}"
    # end
    # ```
    def on_path_validation(flags : UInt32, path : Pointer(Ngtcp2::LibNgtcp2::Path), old_path : Pointer(Ngtcp2::LibNgtcp2::Path), result : Int32)
      # Path validation result: 0 = success, non-zero = failure
      if result == 0
        Log.info { "Path validation succeeded" }

        # Notify power users if they have a callback
        if callback = @on_path_change
          new_path_info = extract_path_info(path)
          old_path_info = extract_path_info(old_path)
          callback.call(old_path_info, new_path_info)
        end
      else
        Log.warn { "Path validation failed with result #{result}" }
      end
    end

    # :nodoc:
    # Callback invoked by ngtcp2 to generate a new Connection ID of length *cidlen*.
    #
    # Populates *cid* with cryptographically random bytes and notifies
    # `#on_new_connection_id` so `Server` can update its CID routing table.
    #
    # ```
    # session.on_new_connection_id = ->(cid_bytes : Bytes) do
    #   puts "Tracking new CID: #{cid_bytes.hexstring}"
    # end
    # ```
    def on_get_new_connection_id(cid : Ngtcp2::ConnectionID, token : Bytes, cidlen : LibC::SizeT)
      # ngtcp2 is requesting us to generate a new Connection ID
      # For now, just generate random bytes and notify the Server if it needs to track this
      cid_bytes = Random::Secure.random_bytes(cidlen.to_i)

      # Copy generated CID into the provided structure
      cid_bytes.size.times do |i|
        cid.data[i] = cid_bytes[i]
      end
      cid.datalen = cid_bytes.size.to_u64

      Log.debug { "Generated new CID: #{cid_bytes.hexstring}" }

      # Notify Server to track this CID
      @on_new_connection_id.try(&.call(cid_bytes))
    end

    # :nodoc:
    # Callback invoked by ngtcp2 when a local Connection ID *cid* is retired.
    #
    # Notifies `#on_remove_connection_id` so `Server` can remove the CID from
    # its packet routing table.
    #
    # ```
    # session.on_remove_connection_id = ->(cid_bytes : Bytes) do
    #   puts "Retired CID: #{cid_bytes.hexstring}"
    # end
    # ```
    def on_remove_connection_id(cid : Ngtcp2::ConnectionID)
      # ngtcp2 is retiring this Connection ID
      cid_bytes = cid.data[0, cid.size].clone

      Log.debug { "Removing CID: #{cid_bytes.hexstring}" }

      # Notify Server to stop tracking this CID
      @on_remove_connection_id.try(&.call(cid_bytes))
    end

    # Extract PathInfo from ngtcp2 Path structure
    private def extract_path_info(path_ptr : Pointer(Ngtcp2::LibNgtcp2::Path)) : PathInfo
      path = path_ptr.value

      local = path.local
      local_addr = Socket::IPAddress.from(local.addr, local.addrlen)

      remote = path.remote
      remote_addr = Socket::IPAddress.from(remote.addr, remote.addrlen)

      PathInfo.new(local_addr, remote_addr)
    end

    # Check if early data (0-RTT) was accepted
    private def check_early_data_accepted : Bool
      return false unless conn_result = @connection_result
      crypto_ctx = conn_result.crypto_context
      return false unless crypto_ctx

      ssl = crypto_ctx.ssl
      ssl.early_data_status.accepted?
    end

    # Setup 0-RTT resumption using a session ticket
    private def setup_0rtt_resumption(ticket : SessionTicket)
      return unless conn_result = @connection_result
      crypto_ctx = conn_result.crypto_context
      return unless crypto_ctx
      return unless conn = @connection

      # Check if ticket is expired
      if ticket.expired?
        Log.debug { "Session ticket expired, not attempting 0-RTT" }
        return
      end

      # Restore SSL session for 0-RTT
      ssl = crypto_ctx.ssl
      unless ssl.session = ticket.tls_session
        Log.warn { "Failed to restore SSL session for 0-RTT" }
        return
      end

      # Decode and set 0-RTT transport parameters
      if conn.decode_and_set_0rtt_transport_params(ticket.transport_params)
        @early_data_attempted = true
        Log.info { "0-RTT resumption configured for #{ticket.hostname}" }
      else
        Log.warn { "Failed to set 0-RTT transport parameters" }
      end
    rescue ex
      Log.warn(exception: ex) { "Failed to setup 0-RTT resumption" }
    end

    # Extract session ticket from TLS for future 0-RTT reconnection
    private def extract_session_ticket
      return unless conn_result = @connection_result
      crypto_ctx = conn_result.crypto_context
      return unless crypto_ctx
      return unless conn = @connection

      # Get the SSL session from the SSL object
      ssl = crypto_ctx.ssl
      tls_session = ssl.session
      return unless tls_session

      # Encode transport parameters for 0-RTT
      transport_params = conn.encode_0rtt_transport_params
      return unless transport_params

      hostname = @remote_address.address
      @session_ticket = SessionTicket.new(tls_session, transport_params, hostname)
      Log.debug { "Extracted session ticket for 0-RTT (hostname: #{hostname})" }
    rescue ex
      Log.warn(exception: ex) { "Failed to extract session ticket for 0-RTT" }
    end
  end
end
