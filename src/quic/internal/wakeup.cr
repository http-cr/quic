module QUIC
  # :nodoc:
  #
  # Wakes the one fiber that waits for something to do. Never blocks, so that it
  # can be used from anywhere.
  #
  # Change the state first and `#wake` afterwards; the woken fiber looks at the
  # state after `#wait` returned. No wakeup gets lost: a `#wake` that finds the
  # flag set comes before the flag is cleared, and thus before the fiber looks.
  class Wakeup
    @pending = Atomic(Bool).new(false)
    @channel = Channel(Nil).new(1)

    def wake : Nil
      # There is a value in the channel only while the flag is set, so this has
      # room.
      @channel.send(nil) unless @pending.swap(true)
    end

    # Waits for `#wake`, or until *timeout* is over.
    def wait(timeout : Time::Span?) : Nil
      # Fast path: if a wakeup is already pending, consume the token directly
      # without registering/cancelling a `select ... when timeout(...)` timer.
      if @pending.get || timeout.nil?
        @channel.receive
        @pending.set(false)
        return
      end
      select
      when @channel.receive
        @pending.set(false)
      when timeout(timeout)
        # A wakeup that comes now remains for the next time.
      end
    end
  end
end
