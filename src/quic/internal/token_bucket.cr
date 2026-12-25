module QUIC
  # :nodoc:
  #
  # Allows something *rate* times per second. Not thread safe.
  class TokenBucket
    @tokens : Float64
    @updated = Time.instant

    def initialize(@rate : Int32)
      @tokens = @rate.to_f
    end

    def take? : Bool
      now = Time.instant
      @tokens = Math.min(@tokens + (now - @updated).total_seconds * @rate, @rate.to_f)
      @updated = now
      return false if @tokens < 1
      @tokens -= 1
      true
    end
  end
end
