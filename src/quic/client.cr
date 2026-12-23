module QUIC
  # High-level QUIC client with automatic reconnection and 0-RTT support.
  #
  # `Client` provides a simple API for creating QUIC connections with automatic
  # TLS configuration, handshake completion, and transparent reconnection with 0-RTT.
  #
  # ```
  # client = QUIC::Client.connect("example.com", 4433) do |c|
  #   c.verify_mode = OpenSSL::SSL::VerifyMode::NONE # Development only
  # end
  #
  # # Create streams and communicate
  # # If the connection drops, the client automatically reconnects with 0-RTT
  # stream = client.new_stream
  # stream.puts "Hello, server!"
  # stream.flush
  # response = stream.gets
  # puts "Server said: #{response}"
  #
  # client.close
  # ```
  class Client
    # :nodoc:
    # Logger for client connection and reconnection events.
    Log = ::Log.for(self)

    # The underlying UDP `Endpoint` used by this client.
    #
    # ```
    # local_addr = client.endpoint.bound_address
    # ```
    getter endpoint : Endpoint

    # Internal state for connection management
    @session : Session?
    @host : String
    @port : Int32
    @client_config : ClientConfig
    @config : Config

    # Connection lifecycle state
    @closed : Bool = false
    @reconnecting : Bool = false
    @reconnect_channel : Channel(Nil)?

    # Callback invoked after an automatic reconnection completes.
    #
    # Receives a `Bool` indicating whether 0-RTT early data was accepted.
    #
    # ```
    # client.on_reconnect = ->(used_0rtt : Bool) do
    #   puts "Reconnected (0-RTT: #{used_0rtt})"
    # end
    # ```
    property on_reconnect : Proc(Bool, Nil)?

    # Callback invoked when the connection migrates to a new network path.
    #
    # Receives the previous `PathInfo` and the new `PathInfo`.
    #
    # ```
    # client.on_path_change = ->(old_path : QUIC::PathInfo, new_path : QUIC::PathInfo) do
    #   puts "Migrated from #{old_path} to #{new_path}"
    # end
    # ```
    property on_path_change : Proc(PathInfo, PathInfo, Nil)?

    # Private constructor - use Client.connect instead
    private def initialize(
      @session : Session,
      @endpoint : Endpoint,
      @host : String,
      @port : Int32,
      @client_config : ClientConfig,
    )
      @config = Config.new(role: Session::Role::Client)
      @on_path_change = @client_config.on_path_change
    end

    # Connects to a QUIC server using a configuration block.
    #
    # Yields a `ClientConfig` to customize ALPN protocols, TLS verification,
    # handshake timeout, 0-RTT session tickets, and migration callbacks.
    # Blocks until the QUIC handshake completes (unless 0-RTT is enabled).
    #
    # ```
    # client = QUIC::Client.connect("example.com", 443) do |c|
    #   c.zero_rtt = true
    #   c.session_ticket = saved_ticket
    #   c.alpn = ["h3"]
    #   c.on_path_change { |old, new| puts "Migrated from #{old} to #{new}" }
    # end
    # ```
    def self.connect(
      host : String,
      port : Int32,
      & : ClientConfig ->
    ) : Client
      config = ClientConfig.new
      yield config
      connect_with_config(host, port, config)
    end

    # Connects to a QUIC server with default `ClientConfig` settings.
    #
    # Blocks until the QUIC handshake completes.
    #
    # ```
    # client = QUIC::Client.connect("example.com", 443)
    # ```
    def self.connect(host : String, port : Int32) : Client
      connect_with_config(host, port, ClientConfig.new)
    end

    # Internal: Connect with a ClientConfig
    private def self.connect_with_config(host : String, port : Int32, client_config : ClientConfig) : Client
      # Create client endpoint (use random port)
      endpoint = Endpoint.new(host: "0.0.0.0", port: 0)
      endpoint.start

      # Create QUIC config with 0-RTT enabled if requested
      config = Config.new(
        role: Session::Role::Client,
        zero_rtt_enabled: client_config.zero_rtt?
      )

      # Create initial session
      session = connect_session(
        host, port,
        client_config.alpn,
        client_config.verify_mode,
        client_config.timeout,
        endpoint, config,
        client_config.session_ticket
      )

      # Create client wrapper
      client = new(session, endpoint, host, port, client_config)

      # Wire up path change callback forwarding
      if path_change_callback = client_config.on_path_change
        weak_client = WeakRef.new(client)
        session.on_path_change = ->(old_path : PathInfo, new_path : PathInfo) {
          if weak_client.value
            path_change_callback.call(old_path, new_path)
          end
        }
      end

      client
    end

    # Internal: Create and connect a new session
    protected def self.connect_session(
      host : String,
      port : Int32,
      alpn : Array(String),
      verify_mode : OpenSSL::SSL::VerifyMode,
      timeout : Time::Span,
      endpoint : Endpoint,
      config : Config,
      session_ticket : SessionTicket? = nil,
    ) : Session
      # Create TLS context
      ssl_context = OpenSSL::SSL::Context::Client.new
      ssl_context.verify_mode = verify_mode
      ssl_context.alpn_protocols = alpn

      # Create remote address
      remote_address = Socket::IPAddress.new(host, port)

      # Pass session ticket directly for 0-RTT if provided
      resume_ticket = session_ticket

      # Create session - this blocks until handshake completes
      # If we have a resume_ticket, it will be used for 0-RTT
      Session.new(
        endpoint: endpoint,
        remote_address: remote_address,
        config: config,
        ssl_context: ssl_context,
        timeout: timeout,
        resume_ticket: resume_ticket
      )
    end

    # Ensure connection is active, reconnecting if necessary
    private def ensure_connected : Session
      # If we have an active session, return it
      if session = @session
        return session if session.connected?
      end

      # Can't reconnect if explicitly closed
      raise ConnectionClosed.new if @closed

      # If already reconnecting, wait for it to complete
      if @reconnecting
        @reconnect_channel.try(&.receive)
        session = @session
        raise "Session not established after reconnect" unless session
        return session
      end

      # Start reconnection
      @reconnecting = true
      @reconnect_channel = Channel(Nil).new

      begin
        reconnect
      ensure
        @reconnecting = false
        @reconnect_channel.try(&.close) # Wake all waiting fibers
      end

      session = @session
      raise "Session not established after reconnect" unless session
      session
    end

    # Reconnect to the server, attempting 0-RTT if we have a session ticket
    private def reconnect
      Log.info { "Reconnecting to #{@host}:#{@port}..." }

      # Get session ticket from previous session if available
      old_ticket = @session.try(&.extract_session_ticket_public)

      # Create NEW config with new random SCID for this connection
      # Each connection must have a unique SCID to be distinguishable
      new_config = Config.new(role: Session::Role::Client)

      # Create new session, passing session_ticket for 0-RTT if available
      @session = self.class.connect_session(
        @host, @port,
        @client_config.alpn,
        @client_config.verify_mode,
        @client_config.timeout,
        @endpoint, new_config,
        old_ticket # Use old session ticket for 0-RTT
      )

      # Wire up path change callback forwarding for new session
      session = @session
      raise "Session not established" unless session
      weak_self = WeakRef.new(self)
      session.on_path_change = ->(old_path : PathInfo, new_path : PathInfo) {
        if client = weak_self.value
          client.on_path_change.try(&.call(old_path, new_path))
        end
      }

      # Check if 0-RTT was actually used
      used_0rtt = session.early_data_accepted?

      # Notify power users of reconnection
      @on_reconnect.try(&.call(used_0rtt))
      Log.info { "Reconnected successfully" }
    end

    # Returns `true` if 0-RTT early data can currently be sent.
    #
    # Returns `true` when 0-RTT resumption is configured and the handshake has
    # not completed yet. Only send idempotent requests (`GET`, `HEAD`) as early data.
    #
    # ```
    # if client.early_data_available?
    #   stream = client.new_stream
    #   stream.write("GET / HTTP/3\r\n".to_slice)
    #   stream.flush
    # end
    # ```
    def early_data_available? : Bool
      session = @session
      return false unless session
      session.can_send_early_data?
    end

    # Blocks the current fiber until the QUIC handshake completes.
    #
    # Call this before sending non-idempotent operations (`POST`, `PUT`, `DELETE`)
    # when 0-RTT is enabled.
    #
    # ```
    # client.wait_for_handshake
    # puts "0-RTT accepted: #{client.early_data_accepted?}"
    # ```
    def wait_for_handshake : Nil
      @session.try(&.wait_for_handshake)
    end

    # Returns `true` if 0-RTT early data was accepted by the server.
    #
    # Only meaningful after the handshake completes (`#wait_for_handshake`).
    #
    # ```
    # client.wait_for_handshake
    # if client.early_data_accepted?
    #   puts "0-RTT succeeded!"
    # end
    # ```
    def early_data_accepted? : Bool
      session = @session
      return false unless session
      session.early_data_accepted?
    end

    # Extracts a `SessionTicket` for future 0-RTT resumption, or `nil` if unavailable.
    #
    # Call this after `#wait_for_handshake` and store the ticket in memory or
    # serialize it via `SessionTicket#to_bytes` for future connections.
    #
    # ```
    # client.wait_for_handshake
    # if ticket = client.session_ticket
    #   File.write("ticket.bin", ticket.to_bytes)
    # end
    # ```
    def session_ticket : SessionTicket?
      @session.try(&.extract_session_ticket_public)
    end

    # Opens a new stream on the active session.
    #
    # Defaults to `:bidirectional`. Pass `:unidirectional` or
    # `Stream::Kind::Unidirectional` for a one-way stream. If the connection has
    # dropped, the client automatically reconnects before opening the stream.
    #
    # Raises `ConnectionClosed` if `#close` has been called.
    #
    # ```
    # stream = client.new_stream
    # stream.write("Hello!".to_slice)
    # stream.flush
    #
    # uni = client.new_stream(:unidirectional)
    # uni.write("One-way message".to_slice)
    # uni.close
    # ```
    def new_stream(kind : Stream::Kind | Symbol = :bidirectional) : Stream
      ensure_connected.open_stream(kind)
    end

    # Returns a hash of active streams keyed by stream ID.
    #
    # ```
    # puts "Active streams: #{client.streams.size}"
    # ```
    def streams : Hash(UInt64, Stream)
      ensure_connected.streams
    end

    # Sends an unreliable QUIC `DATAGRAM` frame (RFC 9221).
    #
    # Returns `true` if the datagram was accepted and queued for transmission.
    #
    # ```
    # sent = client.send_datagram("telemetry-packet".to_slice)
    # ```
    def send_datagram(data : Bytes) : Bool
      ensure_connected.send_datagram(data)
    end

    # Registers a callback invoked whenever a QUIC `DATAGRAM` frame (RFC 9221) arrives.
    #
    # ```
    # client.on_datagram do |payload|
    #   puts "Received datagram: #{String.new(payload)}"
    # end
    # ```
    def on_datagram(&block : Bytes ->) : Nil
      ensure_connected.on_datagram = block
    end

    # Returns `true` if the underlying session is currently connected.
    #
    # ```
    # puts "Connected!" if client.connected?
    # ```
    def connected? : Bool
      @session.try(&.connected?) || false
    end

    # Returns the current network path (`PathInfo`) for this connection.
    #
    # ```
    # path = client.path
    # puts "Local: #{path.local}, Remote: #{path.remote}"
    # ```
    def path : PathInfo
      ensure_connected.path
    end

    # Initiates connection migration to *new_local*.
    #
    # Provided for manual migration control; connection migration is otherwise
    # handled automatically when network interfaces change.
    #
    # ```
    # new_local = Socket::IPAddress.new("192.168.1.50", 0)
    # client.migrate_to(new_local)
    # ```
    def migrate_to(new_local : Socket::IPAddress)
      ensure_connected.migrate_to(new_local)
    end

    # Closes the client connection and its underlying UDP endpoint.
    #
    # After calling `#close`, the client will not automatically reconnect;
    # subsequent operations raise `ConnectionClosed`.
    #
    # - *error_code*: Optional application error code sent in `CONNECTION_CLOSE` (default: `0_u64`)
    #
    # ```
    # client.close
    # ```
    def close(error_code : UInt64 = 0_u64) : Nil
      @closed = true
      @session.try(&.close(error_code))
      @endpoint.close
    end
  end
end
