require "socket"

module QUIC
  # Represents an active QUIC connection between a local and remote endpoint.
  #
  # `Session` manages the complete lifecycle of a QUIC connection, including:
  # - TLS handshake and cryptographic setup
  # - Connection state management via ngtcp2
  # - Stream creation and management
  # - Flow control and congestion control
  # - Connection migration and path validation
  # - Graceful shutdown
  #
  # ## Session Roles
  #
  # A session operates in one of two roles:
  # - **Client**: Initiates the connection to a server
  # - **Server**: Accepts connections from clients
  #
  # The role determines stream ID allocation, handshake behavior, and other
  # protocol-level details.
  #
  # ## Usage
  #
  # Sessions are typically created through `Client#connect` or `Server#listen`.
  # Direct session construction is supported for advanced use cases:
  #
  # ```
  # # Client session (typically via Client#connect)
  # endpoint = QUIC::Endpoint.new("0.0.0.0", 0)
  # endpoint.start
  # ssl_context = OpenSSL::SSL::Context::Client.new
  # config = QUIC::Config.new(role: :client)
  # remote = Socket::IPAddress.new("example.com", 443)
  #
  # session = QUIC::Session.new(
  #   endpoint: endpoint,
  #   remote_address: remote,
  #   config: config,
  #   ssl_context: ssl_context
  # )
  #
  # # Open a stream and send data
  # stream = session.open_stream
  # stream.write("Hello, QUIC!".to_slice)
  # stream.finish
  #
  # # Read response
  # data = Bytes.new(1024)
  # bytes_read = stream.read(data)
  # puts String.new(data[0, bytes_read])
  #
  # session.close
  # ```
  #
  # See `Client` and `Server` for higher-level interfaces.
  class Session
    # Logger for session lifecycle, handshake, and transport events.
    Log = ::Log.for(self)

    # Configuration for this session's QUIC connection.
    #
    # ```
    # puts session.config.max_idle_timeout
    # ```
    getter config : Config

    # SSL/TLS context for this session (`nil` for testing without TLS).
    #
    # ```
    # ssl_ctx = session.ssl_context
    # ```
    getter ssl_context : OpenSSL::SSL::Context?

    # The role of this session in the QUIC connection.
    #
    # Determines whether this session acts as a client (initiates connections)
    # or server (accepts connections). This affects stream ID allocation,
    # handshake behavior, and connection ID management.
    #
    # ```
    # config = QUIC::Config.new(role: QUIC::Session::Role::Client)
    # config.role.client? # => true
    # ```
    enum Role
      # Session initiated a connection to a remote server.
      Client
      # Session accepted a connection from a remote client.
      Server
    end

    # The UDP endpoint used for sending and receiving datagrams.
    #
    # ```
    # local_addr = session.endpoint.bound_address
    # ```
    getter endpoint : Endpoint

    # The remote peer's IP address and port.
    #
    # ```
    # puts "Connected to #{session.remote_address}"
    # ```
    getter remote_address : Socket::IPAddress

    # The role of this session (`Role::Client` or `Role::Server`).
    #
    # ```
    # puts "Acting as server" if session.role.server?
    # ```
    getter role : Role

    # The timer managing connection timeouts and retransmissions.
    #
    # ```
    # deadline = session.timer.deadline?
    # ```
    getter timer : Timer

    # Returns `true` if the TLS handshake has completed successfully.
    #
    # ```
    # puts "Ready" if session.handshake_completed?
    # ```
    getter? handshake_completed : Bool = false

    # Callback invoked when connection migration validates a new network path.
    #
    # Receives the previous `PathInfo` and the new `PathInfo`.
    #
    # ```
    # session.on_path_change = ->(old_path : QUIC::PathInfo, new_path : QUIC::PathInfo) do
    #   puts "Migrated from #{old_path} to #{new_path}"
    # end
    # ```
    property on_path_change : Proc(PathInfo, PathInfo, Nil)?

    # Callback invoked when ngtcp2 generates a new local Connection ID.
    #
    # Used by `Server` to register new CIDs in its packet routing table.
    #
    # ```
    # session.on_new_connection_id = ->(cid : Bytes) do
    #   puts "New CID: #{cid.hexstring}"
    # end
    # ```
    property on_new_connection_id : Proc(Bytes, Nil)?

    # Callback invoked when ngtcp2 retires a local Connection ID.
    #
    # Used by `Server` to remove retired CIDs from its packet routing table.
    #
    # ```
    # session.on_remove_connection_id = ->(cid : Bytes) do
    #   puts "Removed CID: #{cid.hexstring}"
    # end
    # ```
    property on_remove_connection_id : Proc(Bytes, Nil)?

    # Callback invoked synchronously when a new remote-initiated stream is created.
    #
    # ```
    # session.on_stream_opened = ->(stream : QUIC::Stream) do
    #   puts "Remote opened stream #{stream.id}"
    # end
    # ```
    property on_stream_opened : Proc(Stream, Nil)?

    # Handler for processing streams (set by Server)
    @handler : SessionHandler?
    @streams : Hash(UInt64, Stream) = {} of UInt64 => Stream

    # Returns all active streams for this session, keyed by stream ID.
    #
    # In production code, streams are typically handled via `SessionHandler` callbacks
    # rather than accessed directly. This getter is primarily for testing and advanced
    # use cases where manual stream management is needed.
    #
    # ```
    # session.streams.each do |id, stream|
    #   puts "Stream #{id}: closed=#{stream.closed?}"
    # end
    # ```
    getter streams : Hash(UInt64, Stream)

    @session_ticket : SessionTicket? = nil
    @resume_ticket : SessionTicket? = nil

    # Internal FFI wrappers
    @settings : Ngtcp2::Settings
    @transport_params : Ngtcp2::TransportParams
    @connection_factory : ConnectionFactory?
    @connection_result : ConnectionFactory::ConnectionResult?

    # Monotonic nanosecond clock proc used for ngtcp2 timestamps.
    #
    # Defaults to `-> { QUIC.now_ns }` and can be overridden in `Session.new`
    # for deterministic timeout testing.
    #
    # ```
    # fake_time = 1_000_000_u64
    # clock : QUIC::Session::Clock = -> { fake_time }
    # session = QUIC::Session.new(endpoint: endpoint, remote_address: remote, clock: clock)
    # ```
    alias Clock = Proc(UInt64)

    # Default transmit packet buffer size in bytes (1452 bytes).
    DEFAULT_PACKET_BUFFER = 1_452

    @connection : Ngtcp2::Connection?
    @clock : Clock
    @last_timestamp : UInt64
    @transport_fiber : Fiber?
    @handshake_channel : Channel(Bool) = Channel(Bool).new
    @closing : Bool = false

    # Graceful shutdown state
    @shutting_down : Bool = false
    @shutdown_deadline : Time::Instant? = nil

    # Callback invoked when an unreliable QUIC `DATAGRAM` frame (RFC 9221) is received.
    #
    # ```
    # session.on_datagram = ->(payload : Bytes) do
    #   puts "Received datagram (#{payload.size} bytes)"
    # end
    # ```
    property on_datagram : Proc(Bytes, Nil)?
    @next_dgram_id : UInt64 = 0_u64
    @tx_buffer : Bytes = Bytes.new(DEFAULT_PACKET_BUFFER)

    # 0-RTT tracking
    @early_data_attempted : Bool = false
    @early_data_accepted : Bool = false

    # Creates a new QUIC session.
    #
    # When *ssl_context* is provided and *auto_start_transport* is `true` (and
    # *defer_start* is `false`), this constructor starts the background transport
    # loop and blocks until the TLS handshake completes or *timeout* elapses.
    #
    # - *endpoint*: Bound UDP `Endpoint` for packet I/O
    # - *remote_address*: Peer IP address and port
    # - *config*: Low-level `Config` (defaults to client role)
    # - *ssl_context*: OpenSSL client or server context (`nil` for unit tests without TLS)
    # - *timeout*: Handshake timeout when *auto_start_transport* is `true`
    # - *auto_start_transport*: Spawn a background `TransportLoop` fiber automatically
    # - *defer_start*: Skip starting the backend until `#start_backend` is called
    # - *clock*: Custom monotonic `Clock` for deterministic testing
    # - *resume_ticket*: Optional `SessionTicket` for 0-RTT resumption
    #
    # Raises `HandshakeTimeout` if the handshake does not complete within *timeout*.
    #
    # ```
    # session = QUIC::Session.new(
    #   endpoint: endpoint,
    #   remote_address: Socket::IPAddress.new("127.0.0.1", 4433),
    #   config: QUIC::Config.new(role: QUIC::Session::Role::Client),
    #   ssl_context: ssl_context
    # )
    # ```
    def initialize(*, endpoint : Endpoint, remote_address : Socket::IPAddress, config : Config = Config.new, ssl_context : OpenSSL::SSL::Context? = nil, timeout : Time::Span = 30.seconds, auto_start_transport : Bool = true, defer_start : Bool = false, clock : Clock? = nil, resume_ticket : SessionTicket? = nil)
      @endpoint = endpoint
      @remote_address = remote_address
      @config = config
      @role = config.role
      @ssl_context = ssl_context
      @resume_ticket = resume_ticket

      # Initialize FFI connection state (merged from backend)
      @connection = nil
      @clock = clock || Proc(UInt64).new { QUIC.now_ns }
      @last_timestamp = 0_u64

      # Initialize FFI wrappers
      @settings = Ngtcp2::Settings.new
      @transport_params = Ngtcp2::TransportParams.new
      config.apply!(settings: @settings, transport_params: @transport_params)
      @pending_datagrams = [] of Bytes
      @next_local_bidi = 0_u64
      @next_local_uni = 0_u64
      @timer = Timer.new
      @started = false

      # Start backend unless deferred (for server sessions that need transport_params configured first)
      unless defer_start
        start_backend(ssl_context, auto_start_transport, timeout)
      end
    end

    # Initializes the underlying ngtcp2 connection and optionally blocks for the handshake.
    #
    # Called automatically from `#initialize` unless `defer_start: true` was passed.
    # Idempotent if the backend has already been started.
    #
    # ```
    # session = QUIC::Session.new(endpoint: endpoint, remote_address: remote, defer_start: true)
    # session.start_backend(ssl_context, auto_start_transport: false)
    # ```
    def start_backend(ssl_context : OpenSSL::SSL::Context? = @ssl_context, auto_start_transport : Bool = true, timeout : Time::Span = 30.seconds)
      return if @started

      # Start backend only if we have SSL context (required for ngtcp2)
      if ssl_context
        # Create connection factory and connection
        @connection_factory = ConnectionFactory.new(@settings, @transport_params, ssl_context)

        # Create callbacks with proc/block-based API
        # Connection will box these callbacks in its user_data - no need to store separately
        callbacks = create_callbacks
        local_addr = @endpoint.bound_address

        factory = @connection_factory
        raise "Connection factory not initialized" unless factory

        @connection_result = create_ngtcp2_connection(factory, local_addr, callbacks)

        # If we have a session ticket and 0-RTT is enabled, attempt 0-RTT resumption
        if @role == Role::Client && @config.zero_rtt_enabled? && (ticket = @resume_ticket)
          setup_0rtt_resumption(ticket)
        end

        result = @connection_result
        raise "Connection result not initialized" unless result
        @connection = result.connection

        # Only generate and queue initial packets for client
        # Server generates response packets after receiving client initial
        if @role == Role::Client
          initial_datagrams = initial_datagrams_internal
          Log.debug &.emit("Backend generated initial datagrams", datagram_count: initial_datagrams.size)
          initial_datagrams.each do |datagram|
            Log.trace &.emit("Queuing datagram", size: datagram.size)
            queue_datagram(datagram)
          end
        else
          Log.debug &.emit("Server connection created, waiting for client initial")
        end

        @started = true

        # Spawn transport loop fiber and block until handshake if TLS and auto_start enabled
        if ssl_context && auto_start_transport
          @transport_fiber = spawn { run_transport_loop }

          # Block until handshake completes or timeout
          select
          when @handshake_channel.receive
            # Handshake complete, ready to use
          when timeout(timeout)
            @closing = true
            raise HandshakeTimeout.new("Handshake did not complete within #{timeout}")
          end
        end
      end
    end

    # Attaches a `SessionHandler` to this session and invokes `SessionHandler#on_session`.
    #
    # Called by `Server` after creating a session to wire up stream dispatch.
    #
    # ```
    # session.handler = QUIC::SessionHandler.new([QUIC::LogHandler.new])
    # ```
    def handler=(handler : SessionHandler)
      @handler = handler
      handler.on_session(self)
    end

    # Returns `true` if the session is connected and ready for use.
    #
    # A session is considered connected when the TLS handshake has completed
    # and the connection is not closing.
    #
    # ```
    # puts "Connected!" if session.connected?
    # ```
    def connected? : Bool
      @handshake_completed && !@closing
    end

    # Returns `true` if the session is in the process of closing or already closed.
    #
    # ```
    # break if session.closing?
    # ```
    def closing? : Bool
      @closing
    end

    # Returns `true` if the underlying ngtcp2 backend has been started.
    #
    # ```
    # puts "Backend running" if session.started?
    # ```
    def started?
      @started
    end

    # Returns `true` if the session is still accepting new streams.
    #
    # Returns `false` once `#shutdown_gracefully` or `#close` has been initiated.
    #
    # ```
    # if session.accepting_streams?
    #   stream = session.open_stream
    # end
    # ```
    def accepting_streams? : Bool
      !@shutting_down && !@closing
    end

    # Initiates graceful shutdown with an optional drain timeout.
    #
    # 1. Stops accepting new streams (`#accepting_streams?` becomes `false`)
    # 2. Yields so the application can send protocol shutdown frames (e.g., HTTP/3 `GOAWAY`)
    # 3. Waits for active streams to complete or until *drain_timeout* elapses
    # 4. Closes the session with error code `0`
    #
    # ```
    # session.shutdown_gracefully(drain_timeout: 5.seconds) do
    #   control_stream.write(goaway_frame)
    #   control_stream.flush
    # end
    # ```
    def shutdown_gracefully(drain_timeout : Time::Span = 5.seconds, &) : Nil
      @shutting_down = true
      deadline = Time.instant + drain_timeout
      @shutdown_deadline = deadline

      # Allow application to send shutdown frames (e.g., GOAWAY)
      yield

      # Wait for streams to finish or timeout
      while !@streams.empty? && Time.instant < deadline
        Fiber.yield
        sleep 100.milliseconds
      end

      # Final close with no error
      close(error_code: 0)
    end

    # Initiates graceful shutdown without sending custom shutdown frames.
    #
    # Stops accepting new streams, waits up to *drain_timeout* for active streams
    # to finish, and then closes the session with error code `0`.
    #
    # ```
    # session.shutdown_gracefully(drain_timeout: 5.seconds)
    # ```
    def shutdown_gracefully(drain_timeout : Time::Span = 5.seconds) : Nil
      @shutting_down = true
      deadline = Time.instant + drain_timeout
      @shutdown_deadline = deadline

      # Wait for streams to finish or timeout
      while !@streams.empty? && Time.instant < deadline
        Fiber.yield
        sleep 100.milliseconds
      end

      # Final close with no error
      close(error_code: 0)
    end

    # Closes the session and releases all resources.
    #
    # Terminates the QUIC connection, closes all active streams, and stops the
    # transport loop. If a graceful shutdown is needed, use `#shutdown_gracefully`
    # instead.
    #
    # - *error_code*: Application error code to send to the peer (default: 0 = no error)
    #
    # This method is idempotent - calling it multiple times has no additional effect.
    #
    # ```
    # # Normal close
    # session.close
    #
    # # Close with error code
    # session.close(error_code: 0x100)
    # ```
    def close(error_code : UInt64 = 0_u64)
      return if @closing

      # Signal transport loop to stop
      @closing = true

      # Close the handshake channel to unblock any waiting fibers
      @handshake_channel.close unless @handshake_channel.closed?

      wait_for_transport_fiber
      send_connection_close(error_code)

      # Notify handler of session close
      @handler.try &.on_session_close(self)

      # Close all streams
      @streams.each_value(&.close)
      @streams.clear

      # Close ngtcp2 connection
      if (factory = @connection_factory) && (result = @connection_result)
        # Destroy connection and crypto context in correct order
        factory.destroy(result.connection, result.crypto_context)
      end
      @connection = nil
      @connection_result = nil

      @started = false
      Log.info { "Session closed with error code 0x#{error_code.to_s(16)}" }
    end

    private def wait_for_transport_fiber : Nil
      fiber = @transport_fiber
      return unless fiber

      timeout_at = Time.instant + 1.second
      while Time.instant < timeout_at && !fiber.dead?
        Fiber.yield
        sleep 1.millisecond
      end
    end

    # Send CONNECTION_CLOSE packet to peer (RFC 9000 Section 10.2)
    private def send_connection_close(error_code : UInt64) : Nil
      conn = @connection
      result = @connection_result
      return unless conn && result

      buf = tx_packet_buffer
      ccerr = Ngtcp2::LibNgtcp2::CcErr.new(
        type: Ngtcp2::LibNgtcp2::CcErrType::Application,
        error_code: error_code,
        frame_type: 0_u64,
        reason: Pointer(UInt8).null,
        reasonlen: 0_u64
      )
      path = result.path_storage.to_unsafe.value.path
      written = Ngtcp2::LibNgtcp2.ngtcp2_conn_write_connection_close_versioned(
        conn.to_unsafe,
        pointerof(path),
        Ngtcp2::LibNgtcp2::NGTCP2_PKT_INFO_VERSION,
        Pointer(Ngtcp2::LibNgtcp2::PktInfo).null,
        buf.to_unsafe,
        buf.size.to_u64,
        pointerof(ccerr),
        timestamp
      )
      if written > 0 && @endpoint.started?
        @endpoint.send_datagram(buf[0, written.to_i], @remote_address)
      end
    rescue ex
      Log.debug(exception: ex) { "Failed to send CONNECTION_CLOSE packet" }
    end

    # Create ngtcp2 connection (client or server)
    private def create_ngtcp2_connection(factory : ConnectionFactory, local_addr : Socket::IPAddress, callbacks : Ngtcp2::Callbacks)
      case @role
      when Role::Client
        factory.create_client(local_addr, @remote_address, callbacks)
      when Role::Server
        dcid = create_server_dcid
        scid = create_server_scid
        client_version = @config.client_chosen_version || QUIC::PROTO_VER_V1
        factory.create_server(local_addr, @remote_address, callbacks, dcid, scid, client_version)
      else
        raise "Unknown role: #{@role}"
      end
    end

    # Create server destination CID from config or generate
    private def create_server_dcid : Ngtcp2::ConnectionID
      if server_dcid_bytes = @config.server_dcid
        Ngtcp2::ConnectionID.new(server_dcid_bytes)
      else
        Ngtcp2::ConnectionID.generate(0x01_u8)
      end
    end

    # Create server source CID from config or generate
    private def create_server_scid : Ngtcp2::ConnectionID
      if server_scid_bytes = @config.server_scid
        Ngtcp2::ConnectionID.new(server_scid_bytes)
      else
        Ngtcp2::ConnectionID.generate(0x0A_u8)
      end
    end
  end
end

require "./session/transport"
require "./session/streams"
require "./session/datagrams"
require "./session/migration"
require "./session/callbacks"
