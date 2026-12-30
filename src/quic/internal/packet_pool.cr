module QUIC
  # :nodoc:
  #
  # Reuses UDP receive packet buffers between socket readers and session drivers
  # so steady-state packet delivery avoids per-packet heap allocations.
  class PacketPool
    MAX_IDLE = 512

    @idle = [] of Bytes
    @mutex = Sync::Mutex.new

    def initialize(@default_size : Int32)
    end

    def take(min_size : Int32) : Bytes
      if min_size <= @default_size
        if buf = @mutex.synchronize { @idle.pop? }
          return buf
        end
        return Bytes.new(@default_size)
      end
      Bytes.new(min_size)
    end

    def release(buffer : Bytes) : Nil
      return unless buffer.size == @default_size
      @mutex.synchronize do
        @idle << buffer if @idle.size < MAX_IDLE
      end
    end
  end
end
