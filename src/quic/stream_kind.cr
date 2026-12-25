module QUIC
  # Whether one or both sides can send on a stream.
  enum StreamKind
    Bidirectional
    # Only the side that opened the stream can send.
    Unidirectional
  end
end
