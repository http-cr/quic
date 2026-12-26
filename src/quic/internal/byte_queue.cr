module QUIC
  # :nodoc:
  #
  # A queue of bytes in chunks. Bytes never move or change once they are in the
  # queue, not even after they were removed. So a chunk can be given to ngtcp2,
  # which wants to refer to it until it is acknowledged, or to the application.
  #
  # Small pieces are put together, so that the memory used is proportional to the
  # number of bytes, however they arrive.
  class ByteQueue
    MIN_CHUNK =    512
    MAX_CHUNK = 16_384

    getter bytesize : Int64 = 0_i64
    @chunks = Deque(Bytes).new
    # Free memory that directly follows the last chunk.
    @spare = Bytes.empty
    @last_capacity = 0

    def empty? : Bool
      @bytesize == 0
    end

    # Copies *data* to the end.
    def push(data : Bytes) : Nil
      @bytesize += data.size
      data = fill(data) unless @spare.empty?
      return if data.empty?

      capacity = Math.max(data.size, (@last_capacity * 2).clamp(MIN_CHUNK, MAX_CHUNK))
      @last_capacity = Math.min(capacity, MAX_CHUNK)
      # Unlike Bytes.new, does not clear the memory.
      memory = GC.malloc_atomic(LibC::SizeT.new(capacity)).as(UInt8*).to_slice(capacity)
      data.copy_to(memory)
      @chunks.push(memory[0, data.size])
      @spare = memory + data.size
    end

    # Uses the free memory, and returns what did not fit.
    private def fill(data : Bytes) : Bytes
      size = Math.min(data.size, @spare.size)
      data[0, size].copy_to(@spare)
      if last = @chunks.pop?
        @chunks.push(last.to_unsafe.to_slice(last.size + size))
      else
        @chunks.push(@spare[0, size])
      end
      @spare += size
      data + size
    end

    # The first bytes, as many as there are in one piece. Empty if there are none.
    def first : Bytes
      @chunks.first? || Bytes.empty
    end

    # Removes *size* bytes.
    def skip(size : Int) : Nil
      @bytesize -= size
      while size > 0
        chunk = @chunks.shift
        if chunk.size > size
          @chunks.unshift(chunk + size)
          break
        end
        size -= chunk.size
      end
    end

    # Forgets all but the first *size* bytes.
    def truncate(size : Int64) : Nil
      return if size >= @bytesize
      excess = @bytesize - size
      @bytesize = size
      while excess > 0
        chunk = @chunks.pop
        if chunk.size > excess
          @chunks.push(chunk[0, chunk.size - excess])
          break
        end
        excess -= chunk.size
      end
      # It does not follow the last chunk any more.
      @spare = Bytes.empty
    end

    # Moves as many bytes as there are and fit into *slice*, and returns their
    # number.
    def read(slice : Bytes) : Int32
      total = 0
      while total < slice.size && !empty?
        chunk = first
        size = Math.min(chunk.size, slice.size - total)
        chunk[0, size].copy_to(slice + total)
        skip(size)
        total += size
      end
      total
    end

    def clear : Nil
      @chunks.clear
      @spare = Bytes.empty
      @last_capacity = 0
      @bytesize = 0
    end
  end
end
