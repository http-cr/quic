module QUIC
  # High-level QUIC server
  #
  # Server provides a simple API for creating QUIC servers following the
  # Crystal HTTP::Server pattern with handler middleware support.
  #
  # Example with block (simple stream handling):
  # ```
  # server = QUIC::Server.new do |stream, context|
  #   # Echo server
  #   stream.each_line { |line| stream.puts line }
  # end
  #
  # server.bind("0.0.0.0", 4433, ssl_context)
  # server.listen # Blocking
  # ```
  #
  # Example with handler classes:
  # ```
  # server = QUIC::Server.new([
  #   QUIC::LogHandler.new,
  #   EchoHandler.new,
  # ])
  # server.bind("0.0.0.0", 4433, ssl_context)
  # server.listen
  # ```
  class Server
    # Logger for server binding, routing, and session events.
    Log = ::Log.for(self)

    @endpoints : Array(BoundEndpoint)
    @session_handler : SessionHandler
    @sessions_by_address : Hash(String, Session)
    @sessions_by_dcid : Hash(String, Session)
    @closed : Bool
    @listening : Bool

    # Returns `true` if the server has been closed via `#close`.
    #
    # ```
    # server.close
    # server.closed? # => true
    # ```
    getter? closed : Bool

    # Returns `true` if the server is currently listening for incoming packets.
    #
    # ```
    # puts "Server is running" if server.listening?
    # ```
    getter? listening : Bool

    # Create a new QUIC server with a stream handler block
    #
    # The handler block is called for each new stream from any session,
    # automatically spawned in a separate fiber for concurrent processing.
    #
    # ```
    # server = QUIC::Server.new do |stream, context|
    #   puts "New stream #{stream.id} from #{context.session.remote_address}"
    #   stream.each_line { |line| stream.puts line }
    # end
    # ```
    def self.new(&block : Stream, Context ->) : Server
      proc = ->(ctx : Context) { block.call(ctx.stream, ctx) }
      new(SessionHandler.new(proc))
    end

    # Create a new QUIC server with a single handler
    #
    # ```
    # server = QUIC::Server.new(EchoHandler.new)
    # ```
    def self.new(handler : Handler) : Server
      new(SessionHandler.new([handler]))
    end

    # Create a new QUIC server with a handler chain
    #
    # Handlers are called in order, with each handler able to call
    # `call_next(context)` to pass control to the next handler.
    #
    # ```
    # server = QUIC::Server.new([
    #   QUIC::LogHandler.new,
    #   CompressionHandler.new,
    #   EchoHandler.new,
    # ])
    # ```
    def self.new(handlers : Array(Handler)) : Server
      new(SessionHandler.new(handlers))
    end

    # Create a new QUIC server with a SessionHandler
    #
    # Use this when you need full control over session lifecycle events.
    #
    # ```
    # class MyApp < QUIC::SessionHandler
    #   def on_session(session)
    #     puts "Connected: #{session.remote_address}"
    #   end
    # end
    #
    # server = QUIC::Server.new(MyApp.new([EchoHandler.new]))
    # ```
    def initialize(@session_handler : SessionHandler)
      @endpoints = [] of BoundEndpoint
      @sessions_by_address = {} of String => Session
      @sessions_by_dcid = {} of String => Session
      @closed = false
      @listening = false
    end

    # Bind to a host and port with TLS context
    #
    # Creates a new endpoint listening on the specified address and returns
    # the actual bound address (useful when port is 0 for random ports).
    #
    # Raises if server is already listening or closed.
    #
    # ```
    # ssl_ctx = OpenSSL::SSL::Context::Server.new
    # ssl_ctx.certificate_chain = "cert.pem"
    # ssl_ctx.private_key = "key.pem"
    #
    # addr = server.bind("127.0.0.1", 4433, ssl_ctx)
    # puts "Bound to #{addr}"
    # ```
    def bind(
      host : String,
      port : Int32,
      ssl_context : OpenSSL::SSL::Context::Server,
    ) : Socket::IPAddress
      raise "Can't bind to running server" if listening?
      raise "Can't bind to closed server" if closed?

      # Create and start endpoint
      endpoint = Endpoint.new(host: host, port: port)
      endpoint.start

      bound_endpoint = BoundEndpoint.new(endpoint, ssl_context)
      @endpoints << bound_endpoint

      Log.info { "Bound to #{endpoint.bound_address}" }
      endpoint.bound_address
    end

    # Bind to a socket address with TLS context
    #
    # Creates a new endpoint listening on the specified address and returns
    # the actual bound address.
    #
    # Raises if server is already listening or closed.
    #
    # ```
    # ssl_ctx = OpenSSL::SSL::Context::Server.new
    # ssl_ctx.certificate_chain = "cert.pem"
    # ssl_ctx.private_key = "key.pem"
    #
    # addr = Socket::IPAddress.new("127.0.0.1", 4433)
    # server.bind(addr, ssl_ctx)
    # ```
    def bind(
      address : Socket::IPAddress,
      ssl_context : OpenSSL::SSL::Context::Server,
    ) : Socket::IPAddress
      bind(address.address, address.port, ssl_context)
    end

    # Start listening on all bound endpoints (blocking)
    #
    # Spawns a packet processor fiber for each bound endpoint and blocks
    # until the server is closed. Each endpoint processes packets independently.
    #
    # Raises if server is already listening, closed, or has no endpoints.
    #
    # ```
    # server.bind("127.0.0.1", 4433, ssl_ctx)
    # server.listen # Blocks here
    # ```
    def listen : Nil
      raise "Can't re-start closed server" if closed?
      raise "Can't start server with no endpoints, use #bind first" if @endpoints.empty?
      raise "Can't start running server" if listening?

      @listening = true
      done = Channel(Nil).new

      # Start a packet processor for each endpoint
      @endpoints.each do |bound_endpoint|
        spawn process_endpoint(bound_endpoint, done)
      end

      # Block until all endpoints finish (server closed)
      @endpoints.size.times { done.receive }
    end

    # Convenience method: bind and listen in one call
    #
    # Equivalent to calling `bind` followed by `listen`.
    #
    # ```
    # ssl_ctx = OpenSSL::SSL::Context::Server.new
    # ssl_ctx.certificate_chain = "cert.pem"
    # ssl_ctx.private_key = "key.pem"
    #
    # server.listen("127.0.0.1", 4433, ssl_ctx)
    # ```
    def listen(
      host : String,
      port : Int32,
      ssl_context : OpenSSL::SSL::Context::Server,
    ) : Nil
      bind(host, port, ssl_context)
      listen
    end

    # Convenience method: bind and listen in one call
    #
    # Equivalent to calling `bind` followed by `listen`.
    #
    # ```
    # ssl_ctx = OpenSSL::SSL::Context::Server.new
    # ssl_ctx.certificate_chain = "cert.pem"
    # ssl_ctx.private_key = "key.pem"
    #
    # addr = Socket::IPAddress.new("127.0.0.1", 4433)
    # server.listen(addr, ssl_ctx)
    # ```
    def listen(
      address : Socket::IPAddress,
      ssl_context : OpenSSL::SSL::Context::Server,
    ) : Nil
      bind(address, ssl_context)
      listen
    end

    # Close the server and all endpoints
    #
    # Stops packet processing on all endpoints and closes all sockets.
    # Safe to call multiple times (idempotent).
    #
    # ```
    # server.close
    # ```
    def close : Nil
      return if closed?
      @closed = true
      @listening = false

      # Give processors time to see closed flag
      Fiber.yield

      @endpoints.each(&.close)
    end

    # Enumerate all bound addresses
    #
    # ```
    # server.each_address do |addr|
    #   puts "Listening on #{addr}"
    # end
    # ```
    def each_address(& : Socket::IPAddress ->)
      @endpoints.each { |endpoint| yield endpoint.bound_address }
    end

    # Get array of all bound addresses
    #
    # ```
    # addrs = server.addresses
    # puts "Listening on #{addrs.size} addresses"
    # ```
    def addresses : Array(Socket::IPAddress)
      @endpoints.map(&.bound_address)
    end

    # Convert CID bytes to hex string for hash key
    private def cid_to_key(ptr : UInt8*, len : LibC::SizeT) : String
      Slice.new(ptr, len.to_i).hexstring
    end

    # Process packets for a single endpoint
    private def process_endpoint(bound_endpoint : BoundEndpoint, done : Channel(Nil))
      loop do
        break if closed?

        if datagram = bound_endpoint.receive_datagram
          route_datagram(bound_endpoint, datagram)
        end
      rescue ex
        Log.error(exception: ex) { "Error processing packet" }
      end
    ensure
      done.send(nil)
    end

    # Route a received datagram to the appropriate session
    private def route_datagram(bound_endpoint : BoundEndpoint, datagram : Endpoint::Datagram) : Nil
      # Parse packet to extract CIDs (server SCIDs are 16 bytes for short headers)
      version_cid = Ngtcp2::LibNgtcp2::VersionCID.new
      result = Ngtcp2::LibNgtcp2.ngtcp2_pkt_decode_version_cid(
        pointerof(version_cid),
        datagram.payload.to_unsafe,
        datagram.payload.size.to_u64,
        16_u64
      )

      # Try to find existing session via DCID or address
      session = find_session_by_dcid(result, version_cid)
      session ||= find_session_by_address(datagram.remote, result, version_cid)

      if session
        process_existing_session(session, datagram, bound_endpoint)
      else
        is_long_header = !datagram.payload.empty? && (datagram.payload[0] & 0x80) != 0
        return unless is_long_header
        create_session_from_initial(bound_endpoint, datagram, result, version_cid)
      end
    end

    # Look up session by DCID (destination connection ID)
    private def find_session_by_dcid(parse_result : Int32, version_cid : Ngtcp2::LibNgtcp2::VersionCID) : Session?
      return nil unless parse_result == 0 && version_cid.dcidlen > 0

      dcid_key = cid_to_key(version_cid.dcid, version_cid.dcidlen)
      found_session = @sessions_by_dcid[dcid_key]?
      Log.debug { "DCID lookup: #{dcid_key} -> #{found_session ? "found" : "not found"}" }

      if found_session && !found_session.closing?
        Log.debug { "Routed to session via DCID" }
        found_session
      else
        Log.debug { "Found session via DCID but it's closing" } if found_session
        nil
      end
    end

    # Look up session by remote address (fallback for Initial packets)
    private def find_session_by_address(remote : Socket::IPAddress, parse_result : Int32, version_cid : Ngtcp2::LibNgtcp2::VersionCID) : Session?
      remote_key = remote.to_s
      found_session = @sessions_by_address[remote_key]?
      Log.debug { "Address lookup: #{remote_key} -> #{found_session ? "found" : "not found"}" }
      return nil unless found_session

      # Check if this is a reconnection (different SCID)
      if reconnection?(parse_result, version_cid, found_session)
        Log.debug { "Detected reconnection from #{remote_key}, will create new session" }
        return nil
      end

      if found_session.closing?
        Log.debug { "Found session via address but it's closing" }
        return nil
      end

      Log.debug { "Routed to session via address" }
      found_session
    end

    # Check if packet indicates a reconnection attempt
    private def reconnection?(parse_result : Int32, version_cid : Ngtcp2::LibNgtcp2::VersionCID, session : Session) : Bool
      return false unless parse_result == 0 && version_cid.scidlen > 0

      packet_scid = Bytes.new(version_cid.scidlen.to_i) { |i| version_cid.scid[i] }
      session_dcid = session.config.server_dcid
      return false unless session_dcid

      Log.debug { "Comparing packet SCID (#{packet_scid.hexstring}) vs session DCID (#{session_dcid.hexstring})" }
      if packet_scid != session_dcid
        true
      else
        Log.debug { "Same SCID - retransmission, not reconnection" }
        false
      end
    end

    # Process packet for existing session
    private def process_existing_session(session : Session, datagram : Endpoint::Datagram, bound_endpoint : BoundEndpoint) : Nil
      session.receive_datagram(datagram.payload, datagram.remote)
      session.send_stream_data

      # Send response packets
      session.dequeue_datagrams.each do |response|
        bound_endpoint.send_datagram(response, datagram.remote)
      end

      # Handle timeouts and send any timeout-generated packets
      now = QUIC.now_ns
      session.handle_timeout(now)
      session.dequeue_datagrams.each do |response|
        bound_endpoint.send_datagram(response, datagram.remote)
      end
    end

    # Create a new session from an initial packet
    private def create_session_from_initial(
      bound_endpoint : BoundEndpoint,
      datagram : Endpoint::Datagram,
      parse_result : Int32,
      version_cid : Ngtcp2::LibNgtcp2::VersionCID,
    ) : Nil
      if parse_result != 0
        Log.warn { "Failed to parse initial packet from #{datagram.remote}: error #{parse_result}" }
        return
      end

      Log.debug { "New connection from #{datagram.remote}" }

      # For server: client's SCID becomes our DCID, client's DCID becomes our SCID
      server_dcid_bytes = Bytes.new(version_cid.scidlen.to_i) { |i| version_cid.scid[i] }
      server_scid_bytes = Bytes.new(version_cid.dcidlen.to_i) { |i| version_cid.dcid[i] }

      # Create config with swapped CIDs
      config = Config.new(
        role: Session::Role::Server,
        original_dcid: server_scid_bytes, # Server's original DCID
        server_dcid: server_dcid_bytes,
        server_scid: server_scid_bytes
      )
      config.client_chosen_version = version_cid.version

      # Create session WITHOUT automatic transport
      # The server's packet processor will drive the transport
      session = Session.new(
        endpoint: bound_endpoint.endpoint,
        remote_address: datagram.remote,
        config: config,
        ssl_context: bound_endpoint.ssl_context,
        auto_start_transport: false
      )

      # Track session by remote address
      # If there's already a session for this address, it's a reconnection
      # We must remove the old one first
      remote_key = datagram.remote.to_s
      if old_session = @sessions_by_address[remote_key]?
        Log.debug { "Client reconnecting from #{remote_key}, removing old session" }
        @sessions_by_address.delete(remote_key)
        # Clean up old session's CIDs from routing table
        old_session.scids.each do |cid|
          @sessions_by_dcid.delete(cid.hexstring)
        end
      end
      @sessions_by_address[remote_key] = session

      # Register callback to track session SCIDs in our routing table
      session.on_new_connection_id = ->(cid_bytes : Bytes) {
        cid_key = cid_bytes.hexstring
        @sessions_by_dcid[cid_key] = session
      }

      session.on_remove_connection_id = ->(cid_bytes : Bytes) {
        cid_key = cid_bytes.hexstring
        @sessions_by_dcid.delete(cid_key)
      }

      # Dispatch to handler (spawned automatically)
      dispatch_session(session)

      # Process the initial packet
      session.receive_datagram(datagram.payload, datagram.remote)

      # Send handshake response
      session.dequeue_datagrams.each do |response|
        bound_endpoint.send_datagram(response, datagram.remote)
      end

      Log.info { "Created session for #{datagram.remote}" }
    end

    # Dispatch a session to the handler
    # Sets the handler on the session, which triggers on_session callback
    # and sets up stream dispatching
    private def dispatch_session(session : Session)
      session.handler = @session_handler
    end
  end
end
