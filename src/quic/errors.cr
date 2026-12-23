module QUIC
  # Base exception class for all QUIC errors.
  #
  # Rescue `QUIC::Error` to catch any QUIC-specific failure, or rescue a
  # specific subclass (`HandshakeTimeout`, `StreamLimitExceeded`,
  # `ServerClosed`, `ConnectionClosed`) for fine-grained handling.
  #
  # ```
  # begin
  #   client = QUIC::Client.connect("example.com", 443)
  #   stream = client.new_stream
  # rescue ex : QUIC::Error
  #   puts "QUIC error: #{ex.message}"
  # end
  # ```
  class Error < Exception
  end

  # Raised when a QUIC handshake does not complete within the configured timeout.
  #
  # The handshake timeout defaults to 30 seconds and can be configured via
  # `ClientConfig#timeout` or `Session.new`. Common causes include unreachable
  # peers, UDP packet loss, or firewalls blocking QUIC traffic.
  #
  # ## Raised by
  #
  # - `Session.new` (when `auto_start_transport` is `true`)
  # - `Client.connect`
  #
  # ```
  # begin
  #   client = QUIC::Client.connect("example.com", 443) do |c|
  #     c.timeout = 10.seconds
  #   end
  # rescue ex : QUIC::HandshakeTimeout
  #   puts "Failed to connect: #{ex.message}"
  # end
  # ```
  class HandshakeTimeout < Error
  end

  # Raised when attempting to open a stream but the peer's stream limit has been reached.
  #
  # QUIC connections enforce flow control limits on the number of concurrent
  # streams. When this limit is reached, wait for existing streams to close
  # before opening new ones.
  #
  # ## Raised by
  #
  # - `Session#open_stream`
  # - `Client#new_stream`
  #
  # ```
  # begin
  #   stream = session.open_stream
  # rescue ex : QUIC::StreamLimitExceeded
  #   puts "Cannot open stream: #{ex.message}"
  #   sleep 100.milliseconds
  #   retry
  # end
  # ```
  class StreamLimitExceeded < Error
    # Creates a new `StreamLimitExceeded` exception.
    #
    # - *kind*: The stream type that hit the limit (`"bidirectional"` or `"unidirectional"`)
    # - *limit*: The current stream limit (number of open streams of this type)
    #
    # ```
    # raise QUIC::StreamLimitExceeded.new("bidirectional", 100_u64)
    # ```
    def initialize(kind : String, limit : UInt64)
      super("Cannot open #{kind} stream: limit of #{limit} reached")
    end
  end

  # Raised when attempting to accept a connection from a closed server.
  #
  # ```
  # begin
  #   server.listen
  # rescue QUIC::ServerClosed
  #   puts "Server is no longer accepting connections"
  # end
  # ```
  class ServerClosed < Error
    # Creates a new `ServerClosed` exception.
    #
    # ```
    # raise QUIC::ServerClosed.new
    # ```
    def initialize
      super("Server is closed")
    end
  end

  # Raised when attempting to use a `Client` after it has been explicitly closed.
  #
  # Calling `Client#close` disables automatic reconnection; subsequent calls
  # such as `Client#new_stream` or `Client#send_datagram` raise this error.
  #
  # ```
  # client.close
  # begin
  #   client.new_stream
  # rescue QUIC::ConnectionClosed
  #   puts "Client was already closed"
  # end
  # ```
  class ConnectionClosed < Error
    # Creates a new `ConnectionClosed` exception.
    #
    # ```
    # raise QUIC::ConnectionClosed.new
    # ```
    def initialize
      super("Client connection has been explicitly closed")
    end
  end
end
