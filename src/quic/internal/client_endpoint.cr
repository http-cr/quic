module QUIC
  # :nodoc:
  #
  # The sockets of a client session: one, or two while it migrates.
  class ClientEndpoint
    include Endpoint
    include Receiver

    getter batches : BatchPool
    getter budget : MemoryBudget
    getter session : Session?

    @mutex = Sync::Mutex.new
    @links : Array(Link)
    @finished = false

    def initialize(@client : Client, @batches, @budget, link : Link, @key : String, @config : Config)
      @links = [link]
    end

    def start(@session : Session) : Nil
      read(@links[0])
      session.start
    end

    private def read(link) : Nil
      spawn(name: "QUIC::Client #{link.local_address}") { link.read(self, @config.receive_size) }
    end

    # Opens another socket for *session*.
    def open_link(remote : Socket::IPAddress, local : Socket::IPAddress?) : Link
      link = Link.connect(remote, @config.socket_buffer_size, local)
      @mutex.synchronize do
        @finished ? link.close : (@links += [link])
      end
      read(link)
      link
    end

    # Closes all sockets but that of *link*.
    def use(link : Link) : Nil
      others = @mutex.synchronize do
        replaced = @links.reject(&.same?(link))
        @links -= replaced
        replaced
      end
      others.each(&.close)
    end

    # Closes the socket of *link*.
    def discard(link : Link) : Nil
      @mutex.synchronize { @links -= [link] }
      link.close
    end

    # `Receiver`

    def receive(link : Link, data : Bytes, remote : Socket::IPAddress) : Nil
      @session.try(&.deliver(data.dup, link, remote))
    end

    def receive_error(link : Link, error : IO::Error) : Nil
      @session.try(&.unreachable(error))
    end

    # `Endpoint`

    def transmit(data : Bytes, path : Ngtcp2::Path) : Nil
      links = @links
      link = links.size == 1 ? links[0] : links.find { |candidate| candidate.local_address == path.local }
      return unless link
      error = link.transmit(data, path)
      case error
      when .none?, .emsgsize?, .enobufs?
        # Sent, or lost.
      else
        @session.try(&.unreachable(IO::Error.from_os_error("Sending to #{path.remote} failed", error)))
      end
    end

    def update_routes(session : Session, added : Array(Ngtcp2::ConnectionID), removed : Array(Ngtcp2::ConnectionID)) : Nil
    end

    def session_ready(session : Session) : Nil
    end

    def session_established(session : Session) : Nil
    end

    def session_closed(session : Session) : Nil
    end

    def linger?(session : Session) : Bool
      true
    end

    def session_finished(session : Session) : Nil
      links = @mutex.synchronize do
        @finished = true
        @links
      end
      links.each(&.close)
    end

    def remember(session : Session, ticket : SessionTicket?, token : Bytes?) : Nil
      @client.cache.store(@key, session.remote_address, ticket, token)
    end
  end
end
