require "socket"

module QUIC
  # Wraps a UDP socket for QUIC transport operations.
  #
  # `Endpoint` provides a UDP socket abstraction for sending and receiving
  # QUIC datagrams. It handles socket lifecycle management (binding, starting,
  # closing) and provides non-blocking I/O for integration with QUIC's
  # event-driven architecture.
  #
  # ## Usage
  #
  # ```
  # # Create and start an endpoint
  # endpoint = QUIC::Endpoint.new(host: "0.0.0.0", port: 4433)
  # endpoint.start
  #
  # # Send a datagram
  # remote = Socket::IPAddress.new("example.com", 443)
  # endpoint.send_datagram("Hello".to_slice, remote)
  #
  # # Receive datagrams (non-blocking)
  # if datagram = endpoint.receive_datagram
  #   puts "Received #{datagram.payload.size} bytes from #{datagram.remote}"
  # end
  #
  # # Clean up
  # endpoint.close
  # ```
  #
  # Endpoints are typically managed by `Client` and `Server` rather than
  # created directly.
  class Endpoint
    # :nodoc:
    # Logger for endpoint socket operations.
    Log = ::Log.for(self)

    # Represents a received UDP datagram.
    #
    # Contains the payload data and the source address from which it was received.
    #
    # ```
    # if datagram = endpoint.receive_datagram
    #   puts "Received #{datagram.payload.size} bytes from #{datagram.remote}"
    # end
    # ```
    struct Datagram
      # The payload data received.
      #
      # ```
      # bytes = datagram.payload
      # ```
      getter payload : Bytes

      # The source address that sent this datagram.
      #
      # ```
      # sender = datagram.remote
      # ```
      getter remote : Socket::IPAddress

      # Creates a new datagram.
      #
      # - *payload*: The received data
      # - *remote*: The source IP address and port
      #
      # ```
      # addr = Socket::IPAddress.new("127.0.0.1", 4433)
      # datagram = QUIC::Endpoint::Datagram.new("hello".to_slice, addr)
      # ```
      def initialize(@payload : Bytes, @remote : Socket::IPAddress)
      end
    end

    # The host address to bind to (e.g., `"0.0.0.0"`, `"::1"`).
    #
    # ```
    # endpoint = QUIC::Endpoint.new(host: "127.0.0.1", port: 4433)
    # endpoint.host # => "127.0.0.1"
    # ```
    getter host : String

    # The port number to bind to (`0` requests an ephemeral port).
    #
    # ```
    # endpoint = QUIC::Endpoint.new(host: "127.0.0.1", port: 4433)
    # endpoint.port # => 4433
    # ```
    getter port : Int32

    @socket : UDPSocket?
    @recv_buffer : Bytes? = nil

    # Creates a new endpoint.
    #
    # The endpoint is not started automatically — call `#start` to bind and
    # activate the UDP socket.
    #
    # - *host*: The host address to bind to
    # - *port*: The port number to bind to (`0` for an ephemeral port)
    # - *socket*: Optional pre-configured UDP socket (for advanced use cases)
    #
    # ```
    # endpoint = QUIC::Endpoint.new(host: "0.0.0.0", port: 0)
    # endpoint.start
    # ```
    def initialize(*, @host : String, @port : Int32, socket : UDPSocket? = nil)
      @socket = socket
    end

    # Starts the endpoint by binding the UDP socket.
    #
    # Creates and binds a UDP socket to the configured host and port.
    # The socket is configured with:
    # - Address reuse enabled
    # - 1ms read timeout for non-blocking behavior
    #
    # Returns `self` for method chaining.
    #
    # This method is idempotent — calling it multiple times has no additional effect.
    #
    # ```
    # endpoint = QUIC::Endpoint.new(host: "127.0.0.1", port: 0).start
    # puts endpoint.bound_address
    # ```
    def start
      return self if started?

      socket = @socket || UDPSocket.new
      socket.reuse_address = true
      socket.bind(@host, @port)
      socket.read_timeout = 1.millisecond # Non-blocking behavior

      @socket = socket
      Log.debug { "endpoint started on #{bound_address}" }
      self
    end

    # Closes the endpoint and releases the UDP socket.
    #
    # After closing, the endpoint can be restarted by calling `#start` again.
    #
    # ```
    # endpoint.close
    # endpoint.started? # => false
    # ```
    def close
      if socket = @socket
        socket.close
      end
      @socket = nil
    end

    # Returns `true` if the endpoint has been started.
    #
    # ```
    # endpoint = QUIC::Endpoint.new(host: "127.0.0.1", port: 0)
    # endpoint.started? # => false
    # endpoint.start
    # endpoint.started? # => true
    # ```
    def started?
      !@socket.nil?
    end

    # Returns the actual bound address of this endpoint.
    #
    # Useful when binding to port `0` to discover the assigned ephemeral port.
    #
    # Raises an error if the endpoint has not been started.
    #
    # ```
    # endpoint = QUIC::Endpoint.new(host: "127.0.0.1", port: 0).start
    # puts "Assigned port: #{endpoint.bound_address.port}"
    # ```
    def bound_address : Socket::IPAddress
      ensure_started!
      if socket = @socket
        socket.local_address
      else
        raise "Socket not initialized"
      end
    end

    # Sends a datagram to the specified remote address.
    #
    # - *payload*: The data to send
    # - *remote*: The destination IP address and port
    #
    # Returns the number of bytes sent.
    #
    # Raises an error if the endpoint has not been started.
    #
    # ```
    # remote = Socket::IPAddress.new("127.0.0.1", 4433)
    # endpoint.send_datagram("ping".to_slice, remote)
    # ```
    def send_datagram(payload : Bytes, remote : Socket::IPAddress)
      ensure_started!
      if socket = @socket
        result = socket.send(payload, remote)
        Log.debug { "Sent #{payload.size} bytes to #{remote}, result=#{result}" }
        result
      else
        raise "Socket not initialized"
      end
    end

    # Receives a datagram from the socket (non-blocking).
    #
    # - *max_size*: Maximum datagram size to receive (default: `65535` bytes)
    #
    # Returns a `Datagram` containing the payload and source address,
    # or `nil` if no data is available within the read timeout.
    #
    # Raises an error if the endpoint has not been started.
    #
    # ```
    # if datagram = endpoint.receive_datagram
    #   puts "From #{datagram.remote}: #{datagram.payload.size} bytes"
    # end
    # ```
    def receive_datagram(max_size : Int32 = 65_535) : Datagram?
      ensure_started!
      if socket = @socket
        buf = @recv_buffer
        if buf.nil? || buf.size < max_size
          buf = Bytes.new(max_size)
          @recv_buffer = buf
        end
        result, address = socket.receive(buf[0, max_size])
        payload = case result
                  when Int32
                    bytes = Bytes.new(result)
                    bytes.copy_from(buf.to_unsafe, result) if result > 0
                    bytes
                  else
                    result.to_slice.dup
                  end
        Datagram.new(payload, address)
      else
        raise "Socket not initialized"
      end
    rescue IO::TimeoutError
      nil
    end

    # :nodoc:
    # Builds a path storage structure for ngtcp2.
    #
    # Used internally to create path information for QUIC connections.
    #
    # - *remote*: The remote address for the path
    #
    # Returns an `Ngtcp2::PathStorage` containing local and remote addresses.
    #
    # ```
    # remote = Socket::IPAddress.new("127.0.0.1", 4433)
    # path_storage = endpoint.build_path(remote)
    # ```
    def build_path(remote : Socket::IPAddress) : Ngtcp2::PathStorage
      ensure_started!

      local = bound_address

      # Normalize wildcard bind address (0.0.0.0) to loopback (127.0.0.1) when
      # communicating with a loopback peer, since ngtcp2 requires a concrete
      # local IP address for path validation.
      if local.address == "0.0.0.0" && remote.address.starts_with?("127.")
        local = Socket::IPAddress.new("127.0.0.1", local.port)
      end

      Log.trace &.emit("Building path", local_address: local.address, local_port: local.port, local_family: local.family.to_s, remote_address: remote.address, remote_port: remote.port, remote_family: remote.family.to_s)

      Ngtcp2::PathStorage.new(local, remote)
    end

    private def ensure_started!
      raise "endpoint not started" unless started?
    end

    private def to_socklen(size : Int32)
      LibC::SocklenT.new(size)
    end
  end
end
