module QUIC
  # High-level QUIC client with automatic reconnection and 0-RTT support
  #
  # Client provides a simple API for creating QUIC connections with automatic
  # TLS configuration, handshake completion, and transparent reconnection with 0-RTT.
  #
  # Example:
  # ```
  # client = QUIC::Client.connect(
  #   host: "example.com",
  #   port: 4433,
  #   verify_mode: OpenSSL::SSL::VerifyMode::NONE
  # )
  #
  # # Create streams and communicate
  # # If connection drops, the client will automatically reconnect with 0-RTT
  # stream = client.new_stream
  # stream.puts "Hello, server!"
  # response = stream.gets
  # puts "Server said: #{response}"
  #
  # client.close
  # ```
  class Client
    Log = ::Log.for(self)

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

    # Callbacks for power users
    property on_reconnect : Proc(Bool, Nil)?                 # Called with: used_0rtt
    property on_path_change : Proc(PathInfo, PathInfo, Nil)? # Called with: old_path, new_path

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

    # Connect to a QUIC server
    #
    # Simple usage (no block):
    # ```
    # client = QUIC::Client.connect("example.com", 443)
    # ```
    #
    # Advanced usage with configuration block:
    # ```
    # client = QUIC::Client.connect("example.com", 443) do |c|
    #   c.zero_rtt = true
    #   c.session_ticket = saved_ticket
    #   c.alpn = ["h3"]
    #   c.on_path_change { |old, new| puts "Migrated" }
    # end
    # ```
    #
    # This method blocks until the QUIC handshake completes (unless 0-RTT is enabled).
    # With 0-RTT, you can send early data before handshake completes.
    def self.connect(
      host : String,
      port : Int32,
      & : ClientConfig ->
    ) : Client
      config = ClientConfig.new
      yield config
      connect_with_config(host, port, config)
    end

    # Connect without configuration block (uses defaults)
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

    # Check if early data (0-RTT) can be sent
    # Returns true when 0-RTT is enabled and handshake hasn't completed yet
    #
    # Only send idempotent requests (GET, HEAD) as early data!
    def early_data_available? : Bool
      session = @session
      return false unless session
      session.can_send_early_data?
    end

    # Wait for QUIC handshake to complete
    # Blocks the current fiber until handshake is done
    #
    # Call this before sending non-idempotent operations (POST, PUT, DELETE)
    def wait_for_handshake : Nil
      @session.try(&.wait_for_handshake)
    end

    # Check if 0-RTT early data was accepted by the server
    # Only meaningful after handshake completes
    def early_data_accepted? : Bool
      session = @session
      return false unless session
      session.early_data_accepted?
    end

    # Extract session ticket for future 0-RTT resumption
    # Returns nil if handshake not complete or no ticket available
    #
    # Applications should call this after wait_for_handshake and store
    # the ticket for future connections.
    def session_ticket : SessionTicket?
      @session.try(&.extract_session_ticket_public)
    end

    # Create a new stream
    #
    # By default creates a bidirectional stream. Pass :unidirectional
    # to create a unidirectional stream.
    #
    # If the connection has dropped, this will automatically reconnect.
    def new_stream(kind : Stream::Kind | Symbol = :bidirectional) : Stream
      ensure_connected.open_stream(kind)
    end

    # Returns the active streams for this client
    def streams : Hash(UInt64, Stream)
      ensure_connected.streams
    end

    # Send an unreliable QUIC DATAGRAM frame (RFC 9221)
    def send_datagram(data : Bytes) : Bool
      ensure_connected.send_datagram(data)
    end

    # Register callback for incoming QUIC DATAGRAM frames (RFC 9221)
    def on_datagram(&block : Bytes ->) : Nil
      ensure_connected.on_datagram = block
    end

    # Check if the connection is currently active
    def connected? : Bool
      @session.try(&.connected?) || false
    end

    # Get current path information
    def path : PathInfo
      ensure_connected.path
    end

    # Initiate connection migration to a new local address
    # This is for manual control - migration happens automatically by default
    def migrate_to(new_local : Socket::IPAddress)
      ensure_connected.migrate_to(new_local)
    end

    # Close the client connection
    #
    # After calling this, the client will not automatically reconnect.
    def close(error_code : UInt64 = 0_u64) : Nil
      @closed = true
      @session.try(&.close(error_code))
      @endpoint.close
    end
  end
end
