module QUIC
  class Session
    # Fibers in `#next_arrival`.
    @arrival_waiters = Waiters.new
    @watched = [] of Stream
    @arrival_turn = 0
    @watched_turn = 0

    # Makes `#next_arrival` return *stream* whenever it can be read without waiting.
    def watch(stream : Stream) : Nil
      synchronize do
        @watched << stream unless @watched.includes?(stream)
        # Something may be there already.
        @arrival_waiters.wake
      end
    end

    # The opposite of `#watch`. `Stream#close` does this too.
    def unwatch(stream : Stream) : Nil
      synchronize { forget_watched(stream) }
    end

    # Waits until something arrives, so that a single fiber can take care of everything
    # the peer does. Returns
    #
    # * a new stream, like `#accept_stream` (held atomically if *hold* is true),
    # * a stream given to `#watch` that has data, ended, or was reset. This is so until
    #   the data is read, and for a stream that is over, until `#unwatch` or
    #   `Stream#close` is called.
    # * a datagram, like `#receive_datagram` (note: this returns bare `Bytes`
    #   without the 0-RTT flag even when `Config#early_datagrams?` is true), or
    # * nil when the connection is over, and everything that arrived before was
    #   returned.
    #
    # Rotates fairly between new streams, watched streams, and datagrams so none
    # can starve the others. Raises `IO::TimeoutError` if nothing happens within
    # *timeout*.
    #
    # ```
    # def serve(session : QUIC::Session, control : QUIC::Stream) : Nil
    #   session.watch(control)
    #   buffer = Bytes.new(1024)
    #   while arrival = session.next_arrival
    #     case arrival
    #     when Bytes   then session.send_datagram?(arrival)
    #     when control then control.close if control.read(buffer) == 0
    #     else              arrival.as(QUIC::Stream).close
    #     end
    #   end
    # end
    # ```
    def next_arrival(timeout : Time::Span? = nil, *, hold : Bool = false) : Stream | Bytes | Nil
      deadline = deadline(timeout)
      released = false
      arrival = synchronize do
        loop do
          unless @verifying
            found, released = pick_arrival(hold)
            break found if found
          end
          break if @close_reason
          wait(@arrival_waiters, deadline) || raise IO::TimeoutError.new("Nothing arrived")
        end
      end
      wake if released
      arrival
    end

    private def pick_arrival(hold : Bool) : {Stream | Bytes | Nil, Bool}
      3.times do |offset|
        source = (@arrival_turn + offset) % 3
        case source
        when 0
          if stream = @accepted.shift?
            @arrival_turn = 1
            return {stream, stream.accept(hold: hold)}
          end
        when 1
          if stream = next_watched_stream
            @arrival_turn = 2
            return {stream, false}
          end
        else
          if datagram = @received_datagrams.shift?
            @arrival_turn = 0
            return {datagram.data, false}
          end
        end
      end
      {nil, false}
    end

    private def next_watched_stream : Stream?
      size = @watched.size
      return if size == 0
      start = @watched_turn % size
      size.times do |offset|
        index = (start + offset) % size
        stream = @watched[index]
        if stream.readable_now?
          @watched_turn = (index + 1) % size
          return stream
        end
      end
    end

    # The rest is called with the lock held.

    # :nodoc:
    def forget_watched(stream : Stream) : Nil
      @watched.delete(stream)
    end

    # :nodoc:
    #
    # Something happened to *stream* that its readers should know.
    def readable(stream : Stream) : Nil
      @arrival_waiters.wake if !@arrival_waiters.empty? && @watched.includes?(stream)
    end
  end
end
