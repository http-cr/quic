module QUIC
  # :nodoc:
  #
  # Decides which stream sends next. Contains exactly the streams that have
  # something to send and are not blocked by their own flow control.
  class Scheduler
    # Where a stream waits.
    enum Queue
      None
      # Has data that its flow control window allows to send.
      Data
      # Has nothing left to send but its end.
      Ending
    end

    # The streams of one urgency.
    private class Level
      # Ordered by ID.
      @sequential = [] of Stream
      @incremental = Deque(Stream).new
      @incremental_turn = false

      def empty? : Bool
        @sequential.empty? && @incremental.empty?
      end

      def add(stream : Stream) : Nil
        if stream.priority.incremental?
          @incremental.push(stream)
        else
          index = @sequential.bsearch_index { |other| other.id > stream.id }
          @sequential.insert(index || @sequential.size, stream)
        end
      end

      def delete(stream : Stream) : Nil
        stream.priority.incremental? ? @incremental.delete(stream) : @sequential.delete(stream)
      end

      def first? : Stream?
        return @incremental.first? if @sequential.empty? || (@incremental_turn && !@incremental.empty?)
        @sequential.first?
      end

      # Called after *stream*, which was the first, sent something.
      def rotate(stream : Stream) : Nil
        @incremental_turn = !stream.priority.incremental?
        @incremental.push(@incremental.shift) if stream.priority.incremental?
      end
    end

    @levels : Array(Level)
    # Streams with nothing left to send but their end. This needs no flow control
    # credit, not even of the connection, and next to no space.
    @ending = Deque(Stream).new

    def initialize
      @levels = Array.new(8) { Level.new }
    end

    def empty? : Bool
      @ending.empty? && @levels.all?(&.empty?)
    end

    # Adds or removes *stream*, depending on what it has to send. Has to be
    # called whenever that changes.
    def update(stream : Stream) : Nil
      queue = stream.wanted_queue
      return if queue == stream.queue
      remove(stream)
      stream.queue = queue
      case queue
      in .none?   then nil
      in .ending? then @ending.push(stream)
      in .data?   then @levels[stream.priority.urgency].add(stream)
      end
    end

    def remove(stream : Stream) : Nil
      case stream.queue
      in .none?   then nil
      in .ending? then @ending.delete(stream)
      in .data?   then @levels[stream.priority.urgency].delete(stream)
      end
      stream.queue = :none
    end

    # The stream to send next. Unless *data*, one that only wants to end.
    def next?(*, data : Bool) : Stream?
      ending = @ending.first?
      return ending if ending || !data
      @levels.each do |level|
        first = level.first?
        return first if first
      end
    end

    # Lets others go first after *stream*, which `#next?` returned, has sent.
    def sent(stream : Stream) : Nil
      @levels[stream.priority.urgency].rotate(stream) if stream.queue.data?
      update(stream)
    end

    def clear : Nil
      while stream = next?(data: true)
        remove(stream)
      end
    end
  end
end
