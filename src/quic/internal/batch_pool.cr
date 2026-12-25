module QUIC
  # :nodoc:
  #
  # Shares the big buffers of `PacketBatch` between sessions, which need one only
  # for moments.
  class BatchPool
    MAX_IDLE = 16

    @idle = [] of PacketBatch
    @mutex = Sync::Mutex.new

    def initialize(@packet_size : Int32)
    end

    def use(& : PacketBatch ->) : Nil
      batch = @mutex.synchronize { @idle.pop? } || PacketBatch.new(@packet_size)
      begin
        yield batch
      ensure
        batch.clear
        @mutex.synchronize { @idle << batch if @idle.size < MAX_IDLE }
      end
    end
  end
end
