module QUIC
  # :nodoc:
  #
  # A socket, and the fiber that reads from it.
  class Link
    # Let other fibers run after so many packets, or they would have to wait for
    # as long as packets keep coming, and packets would be dropped.
    BURST = 64

    # After so many errors in a row, slow down.
    MAX_ERRORS = 100

    getter local_address : Socket::IPAddress

    def initialize(@socket : UDPSocket)
      @local_address = @socket.local_address
    end

    def self.bind(address : Socket::IPAddress, buffer_size : Int32) : self
      open(address.family, buffer_size, &.bind(address))
    end

    def self.connect(remote : Socket::IPAddress, buffer_size : Int32, local : Socket::IPAddress? = nil) : self
      open(remote.family, buffer_size) do |socket|
        socket.bind(local) if local
        socket.connect(remote)
      end
    end

    private def self.open(family, buffer_size, & : UDPSocket ->) : self
      socket = UDPSocket.new(family, buffer_size)
      begin
        yield socket
        new(socket)
      rescue ex
        socket.close
        raise ex
      end
    end

    # Reads until the socket is closed, and passes everything to *receiver*. Packets
    # of more than *max_size* bytes are cut off, and so will be dropped.
    def read(receiver : Receiver, max_size : Int32) : Nil
      buffer = Bytes.new(max_size)
      count = errors = 0
      until @socket.closed?
        begin
          size, remote = @socket.receive(buffer)
          errors = 0
          receiver.receive(self, buffer[0, size], remote)
        rescue error : IO::Error
          return if @socket.closed?
          # Reports about earlier packets, like ECONNREFUSED.
          receiver.receive_error(self, error)
          # Unless they do not stop.
          sleep 10.milliseconds if (errors += 1) > MAX_ERRORS
        end
        Fiber.yield if (count += 1) % BURST == 0
      end
    end

    # Sends a packet. Errors count as packet loss, which QUIC recovers from.
    def transmit(data : Bytes, path : Ngtcp2::Path) : Errno
      @socket.transmit(data, path)
    end

    def close : Nil
      @socket.close
    end
  end
end
