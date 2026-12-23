module QUIC
  # Manages QUIC connection timeout deadlines.
  #
  # `Timer` tracks timeout deadlines for QUIC connections, handling connection
  # idle timeouts and retransmission timeouts. All time values are in nanoseconds,
  # matching the time units used by the underlying ngtcp2 library.
  #
  # ## Usage
  #
  # ```
  # timer = QUIC::Timer.new
  # now = QUIC.now_ns
  #
  # # Set a timeout 30 seconds from now
  # timer.set(now + 30_000_000_000_u64)
  #
  # # Check if timer has expired
  # if timer.expired?(QUIC.now_ns)
  #   puts "Timeout!"
  # end
  #
  # # Get remaining time in nanoseconds
  # puts "#{timer.remaining(QUIC.now_ns)} ns remaining"
  #
  # # Clear the timer
  # timer.clear
  # ```
  #
  # Timers are typically managed by `Session` objects and are used to trigger
  # connection timeout events and retransmission logic.
  class Timer
    @deadline : UInt64?

    # Creates a new timer with no deadline set.
    def initialize
      @deadline = nil
    end

    # Sets the timer deadline.
    #
    # - *deadline*: Absolute deadline in nanoseconds since epoch
    def set(deadline : UInt64)
      @deadline = deadline
    end

    # Clears the timer, removing any set deadline.
    def clear
      @deadline = nil
    end

    # Returns the current deadline if set, or nil if no deadline is active.
    #
    # Returns the absolute deadline in nanoseconds since epoch.
    def deadline? : UInt64?
      @deadline
    end

    # Checks if the timer has expired relative to the given time.
    #
    # - *now*: Current time in nanoseconds since epoch
    #
    # Returns true if the deadline has been reached or passed, false otherwise.
    # Always returns false if no deadline is set.
    def expired?(now : UInt64) : Bool
      if deadline = @deadline
        now >= deadline
      else
        false
      end
    end

    # Returns the remaining time until the deadline.
    #
    # - *now*: Current time in nanoseconds since epoch
    #
    # Returns the number of nanoseconds remaining until the deadline,
    # or 0 if the deadline has passed or no deadline is set.
    def remaining(now : UInt64) : UInt64
      if deadline = @deadline
        now >= deadline ? 0_u64 : deadline - now
      else
        0_u64
      end
    end
  end
end
