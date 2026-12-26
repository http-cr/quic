module QUIC
  # :nodoc:
  #
  # The memory that all sessions of a `Server` or `Client` share for data that they
  # hold for others: received but not read, or written but not acknowledged. See
  # `Config#memory_limit`.
  #
  # A session may take more only as long as it does not have more afterwards than is
  # left. So a single one can have half of it, and two that compete for it a third each.
  # But nothing is taken back: each newcomer can have at most half of what is left, so
  # many sessions that keep what they have leave next to nothing. Therefore sessions
  # and streams have a small amount each that is not counted here.
  class MemoryBudget
    getter limit : Int64

    @used = Atomic(Int64).new(0)
    # How much was given back since sessions were woken the last time.
    @released = Atomic(Int64).new(0)
    @waiting = Set(Session).new
    @any_waiting = Atomic(Bool).new(false)
    # May be locked while a session is, but not the other way round.
    @mutex = Sync::Mutex.new

    def initialize(@limit : Int64)
    end

    # How many bytes are taken.
    def used : Int64
      @used.get
    end

    # Takes up to *size* bytes for somebody who has *held* so far, and returns how
    # many.
    def take(held : Int64, size : Int64) : Int64
      used = @used.get
      loop do
        granted = Math.min(size, available(held, used))
        return 0_i64 unless granted > 0
        used, taken = @used.compare_and_set(used, used + granted)
        return granted if taken
      end
    end

    # How many bytes somebody who has *held* so far could take.
    def available(held : Int64, used : Int64 = @used.get) : Int64
      Math.max((@limit - used - held) // 2, 0_i64)
    end

    # Gives back *size* bytes. Wakes the sessions that wait when it is worth it.
    # If *defer_wake* is true, returns whether `#wake_waiters` should be called
    # once out of C callbacks, avoiding taking `@mutex` inside C.
    def give_back(size : Int64, *, defer_wake : Bool = false) : Bool
      forget(size)
      return false unless @any_waiting.get
      return false unless @released.add(size) + size >= @limit // 16
      return true if defer_wake
      wake
      false
    end

    def wake_waiters : Nil
      wake
    end

    # Same as `#give_back`, but locks nothing, so that a finalizer can do it.
    def forget(size : Int64) : Nil
      @used.sub(size)
    end

    # Calls `Session#wake` once, when others have given back a part of the memory
    # that is worth it. Look again afterwards: it may have happened just before.
    def wait(session : Session) : Nil
      @mutex.synchronize do
        @waiting << session
        @any_waiting.set(true)
      end
    end

    def stop_waiting(session : Session) : Nil
      return unless @any_waiting.get
      @mutex.synchronize { @waiting.delete(session) }
    end

    private def wake : Nil
      @mutex.synchronize do
        @released.set(0)
        @any_waiting.set(false)
        @waiting.each(&.wake)
        @waiting.clear
      end
    end
  end
end
