module QUIC
  # :nodoc:
  #
  # Packets that were written while a session was locked, to be sent after it was
  # unlocked.
  class PacketBatch
    # What ngtcp2 sends at most in one go.
    QUANTUM = 65_536

    @memory : Bytes
    @used = 0
    getter packets = [] of {Bytes, Ngtcp2::Path}

    def initialize(@packet_size : Int32)
      @memory = Bytes.new(QUANTUM + @packet_size)
    end

    def empty? : Bool
      @packets.empty?
    end

    def full? : Bool
      @used >= QUANTUM
    end

    # Where to write the next packet.
    def buffer : Bytes
      @memory[@used, @packet_size]
    end

    # Adds the packet of *size* bytes that was written to `#buffer`.
    def add(size : Int32, path : Ngtcp2::Path) : Nil
      @packets << {@memory[@used, size], path}
      @used += size
    end

    def each(& : Bytes, Ngtcp2::Path ->) : Nil
      @packets.each { |packet, path| yield packet, path }
    end

    def clear : Nil
      @packets.clear
      @used = 0
    end
  end
end
