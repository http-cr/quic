module QUIC
  # Base class of the errors of this shard. They are `IO::Error`s, because a
  # `Stream` is an `IO`. Wrong arguments raise `ArgumentError`, and timeouts
  # `IO::TimeoutError`.
  class Error < IO::Error
  end

  # The connection could not be established, or is over.
  class ConnectionError < Error
    # Why it is over.
    getter reason : CloseReason

    def initialize(@reason : CloseReason)
      super(@reason.to_s, cause: @reason.cause)
    end

    # :nodoc:
    def self.for(reason : CloseReason) : ConnectionError
      reason.cause.is_a?(Ngtcp2::CertificateError) ? CertificateError.new(reason) : ConnectionError.new(reason)
    end
  end

  # The peer's certificate was not accepted: it is not trusted, expired, or
  # for another name.
  class CertificateError < ConnectionError
  end

  # The peer gave up sending on the stream (RESET_STREAM).
  class StreamReset < Error
    # The error code, whose meaning depends on the application protocol.
    getter code : UInt64

    def initialize(@code : UInt64)
      super("The peer reset the stream with code #{@code}")
    end
  end

  # The peer does not want to receive any more of the stream (STOP_SENDING).
  class StopSending < Error
    # The error code, whose meaning depends on the application protocol.
    getter code : UInt64

    def initialize(@code : UInt64)
      super("The peer stopped reading the stream with code #{@code}")
    end
  end

  # The server did not accept the early data (0-RTT). Streams opened before the
  # handshake was complete are gone, and whatever they were for has to be done
  # again. See `Client#connect`.
  class EarlyDataRejected < Error
    def initialize(message = "The server rejected the early data")
      super
    end
  end

  # What was waited for is not wanted any more. See the *cancel* argument of
  # `Session#open_stream`, `Session#send_datagram` and `Stream#wait_closed`.
  class Cancelled < Error
    def initialize(message = "Waiting was cancelled")
      super
    end
  end

  # A datagram cannot be sent: it is too large, or the peer does not support
  # them. See `Session#max_datagram_size`.
  class DatagramError < Error
  end

  # The connection could not be moved to another path, and stays on the current
  # one. See `Session#migrate`.
  class MigrationError < Error
  end
end
