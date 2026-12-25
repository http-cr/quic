module QUIC
  class Session
    # Fibers in `#next_arrival`.
    @arrival_waiters = Waiters.new
    @watched = [] of Stream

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
    # * a new stream, like `#accept_stream`,
    # * a stream given to `#watch` that has data, ended, or was reset. This is so until
    #   the data is read, and for a stream that is over, until `#unwatch` or
    #   `Stream#close` is called.
    # * a datagram, like `#receive_datagram`, or
    # * nil when the connection is over, and everything that arrived before was
    #   returned.
    #
    # Raises `IO::TimeoutError` if nothing happens within *timeout*.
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
    def next_arrival(timeout : Time::Span? = nil) : Stream | Bytes | Nil
      deadline = deadline(timeout)
      released = false
      arrival = synchronize do
        loop do
          unless @verifying
            if stream = @accepted.shift?
              released = stream.accept
              break stream
            end
            found = @watched.find(&.readable_now?) || @received_datagrams.shift?
            break found if found
          end
          break if @close_reason
          wait(@arrival_waiters, deadline) || raise IO::TimeoutError.new("Nothing arrived")
        end
      end
      wake if released
      arrival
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
