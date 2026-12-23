module QUIC
  # QUIC exception hierarchy and error handling.
  #
  # This module defines exceptions raised by QUIC operations. All exceptions
  # inherit from `Exception` and can be rescued using standard Crystal exception
  # handling.
  #
  # ## Error Handling Strategy
  #
  # - **HandshakeTimeout**: Connection failed to establish - retry or abort
  # - **StreamLimitExceeded**: Flow control limit reached - wait or close streams
  # - **ServerClosed**: Server shutdown - stop accepting connections
  #
  # ## Usage Examples
  #
  # ```
  # # Handle handshake timeout
  # begin
  #   client.connect do |session|
  #     # Use session
  #   end
  # rescue QUIC::HandshakeTimeout
  #   puts "Connection timed out"
  # end
  #
  # # Handle stream limit
  # begin
  #   stream = session.open_stream
  # rescue QUIC::StreamLimitExceeded => ex
  #   puts "Stream limit reached: #{ex.message}"
  #   # Wait for existing streams to close or increase limit
  # end
  #
  # # Handle server closed
  # begin
  #   server.listen do |session|
  #     # Handle session
  #   end
  # rescue QUIC::ServerClosed
  #   puts "Server was closed"
  # end
  # ```

  # Raised when a QUIC handshake does not complete within the specified timeout.
  #
  # The handshake timeout is configured when creating a session (default: 30 seconds).
  # This exception indicates the TLS handshake failed to complete, possibly due to:
  # - Network connectivity issues
  # - Server not responding
  # - Firewall blocking QUIC/UDP traffic
  #
  # ## Raised by
  #
  # - `Session.new` (when `auto_start_transport` is true)
  # - `Client#connect`
  #
  # ## Example
  #
  # ```
  # begin
  #   client.connect(timeout: 10.seconds) do |session|
  #     # Use session
  #   end
  # rescue QUIC::HandshakeTimeout => ex
  #   puts "Failed to connect: #{ex.message}"
  #   # Retry with exponential backoff or abort
  # end
  # ```
  class Error < Exception
  end

  class HandshakeTimeout < Error
  end

  # Raised when attempting to open a stream but the peer's stream limit has been reached.
  #
  # QUIC connections have flow control limits on the number of concurrent streams.
  # When this limit is reached, you must wait for existing streams to close before
  # opening new ones, or negotiate a higher limit with the peer.
  #
  # ## Raised by
  #
  # - `Session#open_stream`
  #
  # ## Example
  #
  # ```
  # begin
  #   stream = session.open_stream
  # rescue QUIC::StreamLimitExceeded => ex
  #   puts "Cannot open stream: #{ex.message}"
  #   # Option 1: Wait for streams to close
  #   sleep 100.milliseconds
  #   retry
  #   # Option 2: Close old streams to free up capacity
  # end
  # ```
  class StreamLimitExceeded < Error
    # Creates a new StreamLimitExceeded exception.
    #
    # - *kind*: The stream type that hit the limit ("bidirectional" or "unidirectional")
    # - *limit*: The current stream limit (number of open streams of this type)
    def initialize(kind : String, limit : UInt64)
      super("Cannot open #{kind} stream: limit of #{limit} reached")
    end
  end

  # Raised when attempting to accept a connection from a closed server.
  #
  # This exception indicates that `Server#listen` or `Server#accept` was called
  # after the server has been closed, either explicitly via `Server#close` or
  # due to an error.
  #
  # ## Raised by
  #
  # - `Server#listen`
  # - `Server#accept`
  #
  # ## Example
  #
  # ```
  # server = QUIC::Server.new(ssl_context)
  # server.bind("0.0.0.0", 4433)
  #
  # # Later, server is closed
  # server.close
  #
  # # Attempting to accept will raise
  # begin
  #   server.listen { |session| }
  # rescue QUIC::ServerClosed
  #   puts "Server is no longer accepting connections"
  # end
  # ```
  class ServerClosed < Error
    # Creates a new ServerClosed exception.
    def initialize
      super("Server is closed")
    end
  end

  # Raised when trying to use a closed client connection.
  class ConnectionClosed < Error
    def initialize
      super("Client connection has been explicitly closed")
    end
  end
end
