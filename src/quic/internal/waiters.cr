module QUIC
  # :nodoc:
  #
  # The fibers waiting for a condition that a mutex guards: a condition variable
  # with timeouts. All methods have to be called with the mutex locked.
  class Waiters
    @waiting = [] of Channel(Nil)
    # Saves allocating a channel per wait.
    @spare : Channel(Nil)?

    def empty? : Bool
      @waiting.empty?
    end

    # Unlocks *mutex*, waits for `#wake`, and locks it again. Returns false if
    # *timeout* was over or *cancel* was closed first. Check the condition again in any
    # case.
    def wait(mutex : Sync::Mutex, timeout : Time::Span? = nil, cancel : Channel(Nil)? = nil) : Bool
      channel = @spare || Channel(Nil).new(1)
      @spare = nil
      @waiting << channel
      mutex.unlock
      begin
        block(channel, timeout, cancel)
      ensure
        mutex.lock
      end
      return woken(channel) unless @waiting.delete(channel)
      # Not woken, so nothing will ever be sent to the channel.
      @spare = channel
      false
    end

    private def block(channel, timeout, cancel) : Nil
      if timeout && cancel
        select
        when channel.receive
        when cancel.receive?
        when timeout(timeout)
        end
      elsif timeout
        select
        when channel.receive
        when timeout(timeout)
        end
      elsif cancel
        select
        when channel.receive
        when cancel.receive?
        end
      else
        channel.receive
      end
    end

    private def woken(channel) : Bool
      # The value is still there if something else came together with the wakeup.
      select
      when channel.receive
      else
      end
      @spare = channel
      true
    end

    # Never blocks: a channel is removed before its only value is sent.
    def wake : Nil
      return if @waiting.empty?
      @waiting.each(&.send(nil))
      @waiting.clear
    end
  end
end
