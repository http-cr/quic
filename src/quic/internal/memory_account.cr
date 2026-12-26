module QUIC
  # :nodoc:
  #
  # What a session has of a `MemoryBudget`. Guarded by the lock of the session.
  #
  # Nobody has to read or close the streams of a connection that is over. So what
  # they hold is given back at the latest when the memory is freed. That is why this
  # must not refer to the session: finalizers of objects in cycles do not run.
  class MemoryAccount
    getter held = 0_i64

    def initialize(@budget : MemoryBudget)
    end

    # Takes up to *size* bytes, and returns how many.
    def take(size : Int64) : Int64
      granted = @budget.take(@held, size)
      @held += granted
      granted
    end

    # Whether there is as much as *size* bytes.
    def available?(size : Int64) : Bool
      @budget.available(@held) >= size
    end

    def give_back(size : Int64, *, defer_wake : Bool = false) : Bool
      return false unless size > 0
      @held -= size
      @budget.give_back(size, defer_wake: defer_wake)
    end

    def finalize
      @budget.forget(@held)
    end
  end
end
