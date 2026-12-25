module QUIC
  # :nodoc:
  #
  # What a client remembers about servers: tickets and tokens, which should be
  # used once, and the address that worked.
  class ResumptionCache
    MAX_SERVERS = 1000
    MAX_TICKETS =    4

    # What is needed for the next connection.
    record Entry, address : Socket::IPAddress, ticket : SessionTicket?, token : Bytes?

    private class Server
      property address : Socket::IPAddress
      getter tickets = Deque(SessionTicket).new
      property token : Bytes?

      def initialize(@address)
      end
    end

    @mutex = Sync::Mutex.new
    # The least recently used one is first.
    @servers = {} of String => Server

    def store(key : String, address : Socket::IPAddress, ticket : SessionTicket?, token : Bytes?) : Nil
      @mutex.synchronize do
        server = @servers.delete(key) || Server.new(address)
        server.address = address
        if ticket
          server.tickets.push(ticket)
          server.tickets.shift if server.tickets.size > MAX_TICKETS
        end
        server.token = token if token
        @servers[key] = server
        @servers.shift if @servers.size > MAX_SERVERS
      end
    end

    # Removes and returns the newest ticket and the token.
    def take(key : String) : Entry?
      @mutex.synchronize do
        return unless server = @servers[key]?
        entry = Entry.new(server.address, server.tickets.pop?, server.token)
        server.token = nil
        entry
      end
    end
  end
end
