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

    # What `#read` waits for: *socket*, or another file descriptor of it.
    @reader : UDPSocket
    # For replacing the reader, and closing.
    @mutex = Sync::Mutex.new
    @wildcard : Bool
    @closed = Atomic(Bool).new(false)

    def initialize(@socket : UDPSocket)
      @reader = @socket
      @local_address = @socket.local_address
      @wildcard = @socket.pktinfo?
    end

    def matches?(local : Socket::IPAddress) : Bool
      @local_address == local || (@wildcard && @local_address.family == local.family && @local_address.port == local.port)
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
      {% if flag?(:linux) %}
        read_batched(receiver, max_size)
      {% else %}
        read_single(receiver, max_size)
      {% end %}
    end

    private def read_single(receiver : Receiver, max_size : Int32) : Nil
      buffer = Bytes.new(max_size)
      port = @local_address.port
      count = errors = 0
      until closed?
        begin
          if packet = @reader.receive?(buffer, port)
            size, remote, local = packet
            errors = 0
            receiver.receive(self, buffer[0, size], remote, local || @local_address)
          else
            renew_reader
          end
        rescue error : IO::Error
          return if closed?
          # Reports about earlier packets, like ECONNREFUSED.
          receiver.receive_error(self, error)
          # Unless they do not stop.
          sleep 10.milliseconds if (errors += 1) > MAX_ERRORS
        end
        Fiber.yield if (count += 1) % BURST == 0
      end
    end

    {% if flag?(:linux) %}
      private BATCH_MEMORY_LIMIT = 65_536

      private def read_batched(receiver : Receiver, max_size : Int32) : Nil
        # Cap total receive buffer memory per Link to 64 KB in a single allocation
        # so programs with many client links stay lean even with large max_udp_payload_size.
        batch = Math.min(BURST, Math.max(1, BATCH_MEMORY_LIMIT // max_size))
        slab = Bytes.new(batch * max_size)
        buffers = Array.new(batch) { |idx| slab[idx * max_size, max_size] }
        port = @local_address.port
        errors = 0
        until closed?
          begin
            ok = @reader.receive_batch(buffers, port) do |data, remote, local|
              errors = 0
              receiver.receive(self, data, remote, local || @local_address)
            end
            renew_reader unless ok
          rescue error : IO::Error
            return if closed?
            receiver.receive_error(self, error)
            sleep 10.milliseconds if (errors += 1) > MAX_ERRORS
          end
          Fiber.yield
        end
      end
    {% end %}

    # Lets the event loop forget that there was an error.
    private def renew_reader : Nil
      @mutex.synchronize do
        return if closed?
        previous = @reader
        @reader = @socket.duplicate
        previous.close unless previous.same?(@socket)
      end
    end

    # Sends a packet. Errors count as packet loss, which QUIC recovers from.
    def transmit(data : Bytes, path : Ngtcp2::Path) : Errno
      @socket.transmit(data, path)
    end

    # Sends a batch of packets.
    def transmit_batch(packets : Array({Bytes, Ngtcp2::Path})) : Errno
      @socket.transmit_batch(packets)
    end

    def closed? : Bool
      @closed.get
    end

    def close : Nil
      @closed.set(true)
      @mutex.synchronize do
        @reader.interrupt
        @socket.close
        @reader.close
      end
    end
  end
end
