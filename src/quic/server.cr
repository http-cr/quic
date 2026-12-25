module QUIC
  # Accepts QUIC connections.
  #
  # ```
  # context = OpenSSL::SSL::Context::Server.new
  # context.certificate_chain = "server.crt"
  # context.private_key = "server.key"
  #
  # server = QUIC::Server.new(context)
  # server.handle("echo") do |session|
  #   while stream = session.accept_stream
  #     spawn do
  #       IO.copy(stream, stream)
  #     ensure
  #       stream.close
  #     end
  #   end
  # end
  #
  # server.bind("localhost", 4433)
  # server.listen
  # ```
  #
  # Every session has a handler of its own, chosen by application protocol
  # (ALPN), in a fiber of its own. A handler that is slow, or raises, does not
  # affect others. When it returns, the session is closed as soon as written data
  # has arrived, and if it raises, immediately.
  class Server
    getter config : Config

    @contexts = {} of String => OpenSSL::SSL::Context::Server
    # Keeps the TLS configuration of additional hosts alive.
    @tls = [] of Ngtcp2::ServerTLS
    @handlers = {} of String => Session ->
    @links = [] of Link
    @endpoint : ServerEndpoint?
    @mutex = Sync::Mutex.new
    @closed = false
    @done = Channel(Nil).new

    # *context* has the certificate for clients that do not ask for one of the
    # names given to `#add_host`. It is changed for QUIC and the protocols of this
    # server, so use it for nothing else, such as HTTPS over TCP or another server.
    def initialize(@context : OpenSSL::SSL::Context::Server, config : Config = Config.new)
      @config = config.dup
    end

    # Runs the block with every session that uses the application protocol *alpn*.
    # The protocols that were added first are preferred. Clients that offer none
    # of them are turned away.
    #
    # Raises `Error` if the server is listening already.
    def handle(alpn : String, &handler : Session ->) : self
      configure do
        raise ArgumentError.new("Invalid application protocol: #{alpn.inspect}") unless 1 <= alpn.bytesize <= 255
        @handlers[alpn] = handler
      end
      self
    end

    # Uses the certificate of *context* for clients that ask for *name*, which can
    # be a wildcard like `"*.example.com"`. Sessions of all hosts have the same
    # handlers, which can look at `Session#server_name`.
    #
    # Raises `Error` if the server is listening already.
    def add_host(name : String, context : OpenSSL::SSL::Context::Server) : self
      configure { @contexts[name.downcase.rchop('.')] = context }
      self
    end

    private def configure(&) : Nil
      @mutex.synchronize do
        raise Error.new("The server is listening already") if @endpoint
        raise Error.new("The server is closed") if @closed
        yield
      end
    end

    # Receives connections at *host*, an address or a name, and *port*, or any
    # port if it is 0. Returns the address. Can be called several times, for
    # different addresses, also while listening.
    #
    # `"0.0.0.0"` stands for all IPv4 addresses, and `"::"` for all IPv6 addresses
    # only. On machines with several addresses, better give each of them: replies
    # come from the address that the system prefers, which may not be the one that
    # the client used.
    def bind(host : String, port : Int32) : Socket::IPAddress
      error = nil
      Socket::Addrinfo.udp(host, port) do |info|
        return bind(info.ip_address)
      rescue ex : Socket::Error
        error = ex
      end
      raise error || Socket::Error.new("No address for #{host}")
    end

    # :ditto:
    def bind(address : Socket::IPAddress) : Socket::IPAddress
      link = Link.bind(address, config.socket_buffer_size)
      @mutex.synchronize do
        if @closed
          link.close
          raise Error.new("The server is closed")
        end
        @links << link
        @endpoint.try { |endpoint| start(link, endpoint) }
      end
      link.local_address
    end

    # The addresses the server is bound to.
    def addresses : Array(Socket::IPAddress)
      @mutex.synchronize { @links.map(&.local_address) }
    end

    # Accepts connections until `#close` is called. Clients that connect between
    # `#bind` and this have to wait, but are not lost.
    def listen : Nil
      @mutex.synchronize do
        raise Error.new("The server is closed") if @closed
        raise Error.new("The server is listening already") if @endpoint
        raise Error.new("The server is not bound to an address") if @links.empty?
        raise Error.new("The server has no handlers") if @handlers.empty?
        endpoint = @endpoint = create_endpoint
        @links.each { |link| start(link, endpoint) }
      end
      @done.receive?
    end

    # Whether `#listen` was called, and `#close` was not.
    def listening? : Bool
      @mutex.synchronize { !@endpoint.nil? && !@closed }
    end

    def closed? : Bool
      @mutex.synchronize { @closed }
    end

    private def start(link, endpoint) : Nil
      endpoint.add(link)
      spawn(name: "QUIC::Server #{link.local_address}") { link.read(endpoint, config.receive_size) }
    end

    private def create_endpoint : ServerEndpoint
      alpn = @handlers.keys
      tls = Ngtcp2::ServerTLS.new(@context, alpn: alpn, early_data: config.early_data?)
      unless @contexts.empty?
        @contexts.each_value { |context| @tls << Ngtcp2::ServerTLS.new(context, alpn: alpn, early_data: config.early_data?) }
        Server.choose_context(@context, @contexts)
      end
      handlers = @handlers
      ServerEndpoint.new(config, tls) { |session| handlers[session.alpn].call(session) }
    end

    # :nodoc:
    #
    # Makes *context* give way to that of the requested host. In a method of its
    # own because the block must not refer to anything that refers to *context*,
    # like a handler, or it would never be finalized.
    def self.choose_context(context, hosts : Hash(String, OpenSSL::SSL::Context::Server)) : Nil
      context.on_server_name do |name|
        name = name.downcase
        hosts[name]? || name.index('.').try { |dot| hosts["*#{name[dot..]}"]? }
      end
    end

    # The sessions that are not over.
    def sessions : Array(Session)
      @endpoint.try(&.sessions) || [] of Session
    end

    # Refuses new connections from now on, and waits until all sessions are over,
    # but no longer than *timeout*. Returns whether they are. The server is not
    # closed yet.
    #
    # Only the application protocol can ask clients to finish, so do that before,
    # for each of `#sessions`, or after `#stop_accepting`.
    def drain(timeout : Time::Span) : Bool
      stop_accepting
      @endpoint.try(&.wait_idle(timeout)) != false
    end

    # Refuses new connections from now on. Existing ones go on.
    def stop_accepting : Nil
      @endpoint.try(&.stop_accepting)
    end

    # Closes all sessions with *code* and *reason*, and the sockets. `#listen`
    # returns. Use `#drain` before to let sessions finish.
    def close(code : Int = 0, reason : String = "") : Nil
      info = Ngtcp2::CloseInfo.application(Session.check_code(code), reason)
      @mutex.synchronize do
        return if @closed
        @closed = true
      end
      if endpoint = @endpoint
        endpoint.stop_accepting
        sessions = endpoint.router.sessions
        sessions.each(&.request_close(info))
        sessions.each(&.wait_parted)
        sessions.each(&.abandon)
      end
      @links.each(&.close)
      @done.close
    end
  end
end
