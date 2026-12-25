module QUIC
  # How a stream shares the connection with others, in the terms of RFC 9218.
  # See `Stream#priority=`.
  struct Priority
    # From 0, which goes first, to 7. Data of a less urgent stream is sent only
    # if no more urgent stream has any that its flow control window allows.
    getter urgency : Int32

    # Among streams of the same urgency, incremental ones take turns, packet by
    # packet. Others are sent one after the other, in the order of their IDs. If
    # there are both kinds, each gets half.
    getter? incremental : Bool

    # The default of QUIC streams is to share fairly. Beware that HTTP/3 has
    # another one, which is not incremental.
    def initialize(@urgency : Int32 = 3, *, @incremental : Bool = true)
      raise ArgumentError.new("Urgency out of range: #{@urgency}") unless 0 <= @urgency <= 7
    end
  end
end
