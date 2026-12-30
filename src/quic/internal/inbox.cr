module QUIC
  # :nodoc:
  #
  # Received packets on their way from the fiber that reads a socket to the one
  # that drives the session.
  class Inbox
    record Packet, data : Bytes, link : Link, remote : Socket::IPAddress, local : Socket::IPAddress? = nil, buffer : Bytes? = nil do
      def local_address : Socket::IPAddress
        @local || @link.local_address
      end
    end

    @mutex = Sync::Mutex.new
    @packets = [] of Packet

    def initialize(@limit : Int32)
    end

    # Returns false if the packet was dropped.
    def push(packet : Packet) : Bool
      @mutex.synchronize do
        return false if @packets.size >= @limit
        @packets << packet
      end
      true
    end

    def empty? : Bool
      @mutex.synchronize { @packets.empty? }
    end

    # Exchanges the packets for *empty*.
    def swap(empty : Array(Packet)) : Array(Packet)
      @mutex.synchronize do
        packets, @packets = @packets, empty
        packets
      end
    end
  end
end
