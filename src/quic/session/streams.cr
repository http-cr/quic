module QUIC
  class Session
    # Peer streams that the application did not take yet. There cannot be more
    # than the peer may have open.
    @accepted = Deque(Stream).new
    @acceptors = Waiters.new
    @openers = Waiters.new
    # Bytes read for which the peer got no credit yet.
    @credit = 0_i64

    # Waits until the peer opens a stream, and returns it. Returns nil when the
    # connection is over, after all streams that the peer had opened were taken.
    #
    # Raises `IO::TimeoutError` if nothing happens within *timeout*.
    #
    # ```
    # server = QUIC::Server.new(OpenSSL::SSL::Context::Server.new)
    # server.handle("echo") do |session|
    #   while stream = session.accept_stream
    #     spawn do
    #       IO.copy(stream, stream)
    #     ensure
    #       stream.close
    #     end
    #   end
    # end
    # ```
    def accept_stream(timeout : Time::Span? = nil) : Stream?
      deadline = deadline(timeout)
      released = false
      stream = synchronize do
        while @verifying || @accepted.empty?
          return if @close_reason
          wait(@acceptors, deadline) || raise IO::TimeoutError.new("Accept timed out")
        end
        @accepted.shift.tap { |accepted| released = accepted.accept }
      end
      wake if released
      stream
    end

    # Opens a stream. The peer notices when something is written or the stream is
    # closed. Waits while the peer does not allow another one.
    #
    # Raises `ConnectionError` if the connection is over, and `IO::TimeoutError` if
    # there is no stream within *timeout*.
    def open_stream(kind : StreamKind = StreamKind::Bidirectional, *, timeout : Time::Span? = nil) : Stream
      deadline = deadline(timeout)
      synchronize do
        loop do
          stream = open(kind)
          return stream if stream
          wait(@openers, deadline) || raise IO::TimeoutError.new("The peer does not allow another stream")
        end
      end
    end

    # Same as `#open_stream`, but returns nil instead of waiting.
    def open_stream?(kind : StreamKind = StreamKind::Bidirectional) : Stream?
      synchronize { open(kind) }
    end

    # Opens a stream like `#open_stream`, passes it to the block, and closes it at
    # the end. If the block raises, the stream is reset, with *error_code*.
    def open_stream(kind : StreamKind = StreamKind::Bidirectional, *, timeout : Time::Span? = nil, error_code : Int = 0, & : Stream -> T) : T forall T
      stream = open_stream(kind, timeout: timeout)
      begin
        yield stream
      rescue ex
        stream.reset(error_code)
        raise ex
      ensure
        stream.close
      end
    end

    # How many streams this side has open, and the peer.
    def stream_count : Int32
      synchronize { @streams.size }
    end

    private def open(kind : StreamKind) : Stream?
      check_open
      return unless connection = @connection
      id = kind.bidirectional? ? connection.open_bidi_stream? : connection.open_uni_stream?
      return unless id
      @streams[id] = Stream.new(self, id)
    end

    # The rest is for `Stream`, which calls it with the lock held.

    # :nodoc:
    getter credit_threshold : Int32

    # :nodoc:
    def schedule(stream : Stream) : Nil
      @scheduler.update(stream)
    end

    # :nodoc:
    def unschedule(stream : Stream) : Nil
      @scheduler.remove(stream)
    end

    # :nodoc:
    #
    # Runs the block, which changes the priority of *stream*.
    def reprioritize(stream : Stream, &) : Nil
      @scheduler.remove(stream)
      yield
      @scheduler.update(stream)
    end

    # :nodoc:
    #
    # Lets the peer send *size* more bytes, sooner or later. Returns whether it
    # is worth a packet.
    def credit(size : Int) : Bool
      @credit += size
      return false if @credit < @credit_threshold
      connection?.try(&.extend_max_offset(@credit))
      @credit = 0
      true
    end

    # :nodoc:
    def extend_stream_window(stream : Stream, size : Int) : Nil
      connection?.try(&.extend_max_stream_offset(stream.id, size))
    end

    # :nodoc:
    #
    # Lets the peer open another stream.
    def allow_stream(kind : StreamKind) : Nil
      return unless connection = connection?
      kind.bidirectional? ? connection.extend_max_streams_bidi(1) : connection.extend_max_streams_uni(1)
    end
  end
end
