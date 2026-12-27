module QUIC
  class Session
    # Peer streams that the application did not take yet. There cannot be more
    # than the peer may have open.
    @accepted = Deque(Stream).new
    @acceptors = Waiters.new
    @openers = Waiters.new
    @credit_blocked_streams = Set(Stream).new

    # Waits until the peer opens a stream, and returns it. Returns nil when the
    # connection is over, after all streams that the peer had opened were taken.
    #
    # Raises `IO::TimeoutError` if nothing happens within *timeout*.
    #
    # To handle all streams, use `#each_stream` or `#handle_streams` instead of a loop: a
    # variable that is assigned in a loop is the same one every time, so if a fiber
    # started there uses it, it may get the stream of a later round.
    #
    # If *hold* is true, the stream is held atomically as it is accepted (see
    # `Stream#hold`), so even a stream that was already reset counts against the
    # peer's limit until `Stream#release` or `Stream#close`.
    def accept_stream(timeout : Time::Span? = nil, *, hold : Bool = false) : Stream?
      deadline = deadline(timeout)
      released = false
      stream = synchronize do
        while @verifying || @accepted.empty?
          return if @close_reason
          wait(@acceptors, deadline) || raise IO::TimeoutError.new("Accept timed out")
        end
        @accepted.shift.tap { |accepted| released = accepted.accept(hold: hold) }
      end
      wake if released
      stream
    end

    # Calls the block with every stream that the peer opens, until the connection is
    # over. The next one has to wait until the block returns.
    #
    # ```
    # server = QUIC::Server.new(OpenSSL::SSL::Context::Server.new)
    # server.handle("log") do |session|
    #   session.each_stream do |stream|
    #     puts stream.gets_to_end
    #     stream.close
    #   end
    # end
    # ```
    def each_stream(*, hold : Bool = false, & : Stream ->) : Nil
      while stream = accept_stream(hold: hold)
        yield stream
      end
    end

    # Calls the block with every stream that the peer opens, each in a fiber of its own,
    # and closes the stream afterwards. Returns when the connection is over and all blocks
    # have returned.
    #
    # If the block raises, the stream is reset, and the peer asked to stop, with
    # *error_code*. That is all that happens after an `IO::Error`, because peers can give
    # up streams at any time; other errors are logged.
    #
    # ```
    # server = QUIC::Server.new(OpenSSL::SSL::Context::Server.new)
    # server.handle("echo") do |session|
    #   session.handle_streams do |stream|
    #     IO.copy(stream, stream)
    #   end
    # end
    # ```
    def handle_streams(*, error_code : Int = 0, &block : Stream ->) : Nil
      code = Session.check_code(error_code)
      WaitGroup.wait do |group|
        each_stream(hold: true) do |stream|
          group.spawn(name: "QUIC stream") { handle(stream, code, block) }
        end
      end
    end

    private def handle(stream, error_code, block) : Nil
      block.call(stream)
    rescue error
      begin
        report(stream, error)
      ensure
        # Even if that fails: the end must not look like a good one.
        stream.reset(error_code) if stream.writable?
        stream.stop_sending(error_code) if stream.readable?
      end
    ensure
      stream.close
    end

    private def report(stream, error) : Nil
      if error.is_a?(IO::Error)
        Log.debug(exception: error) { "Giving up #{stream.inspect}" }
      else
        Log.error(exception: error) { "Unhandled exception in the handler of #{stream.inspect}" }
      end
    end

    # Opens a stream. The peer notices when something is written or the stream is
    # closed. Waits while the peer does not allow another one.
    #
    # Raises `ConnectionError` if the connection is over, `IO::TimeoutError` if there is
    # no stream within *timeout*, and `Cancelled` if there is none before *cancel* is
    # closed.
    def open_stream(kind : StreamKind = StreamKind::Bidirectional, *, timeout : Time::Span? = nil, cancel : Channel(Nil)? = nil) : Stream
      deadline = deadline(timeout)
      synchronize do
        loop do
          stream = open(kind)
          return stream if stream
          wait(@openers, deadline, cancel) || raise IO::TimeoutError.new("The peer does not allow another stream")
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

    # Wakes streams whose sending was paused waiting for upper-layer send credit
    # (`Stream::Meter#claim`). Safe to call from any fiber without the session lock.
    def resume_streams : Nil
      resumed = synchronize do
        next false if @close_reason
        resume_credit_blocked
      end
      wake if resumed
    end

    # :nodoc:
    #
    # Called with the session lock held.
    def track_credit_blocked(stream : Stream, blocked : Bool) : Nil
      blocked ? @credit_blocked_streams.add(stream) : @credit_blocked_streams.delete(stream)
    end

    # :nodoc:
    #
    # Called with the session lock held.
    def resume_credit_blocked : Bool
      return false if @credit_blocked_streams.empty?
      streams = @credit_blocked_streams.to_a
      @credit_blocked_streams.clear
      streams.each(&.credit_blocked=(false))
      true
    end
  end
end
