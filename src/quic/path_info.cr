module QUIC
  # Network path information for a QUIC connection.
  #
  # Represents the local and remote `Socket::IPAddress` pair of a QUIC
  # connection path. Passed to `on_path_change` callbacks when connection
  # migration occurs, and returned by `Client#path` and `Session#path`.
  #
  # ```
  # path = client.path
  # puts "Local: #{path.local}, Remote: #{path.remote}"
  # ```
  struct PathInfo
    # The local endpoint IP address and port.
    #
    # ```
    # local_addr = path.local
    # ```
    getter local : Socket::IPAddress

    # The remote peer IP address and port.
    #
    # ```
    # remote_addr = path.remote
    # ```
    getter remote : Socket::IPAddress

    # Creates a new `PathInfo` from *local* and *remote* addresses.
    #
    # ```
    # local = Socket::IPAddress.new("127.0.0.1", 50000)
    # remote = Socket::IPAddress.new("127.0.0.1", 4433)
    # path = QUIC::PathInfo.new(local, remote)
    # ```
    def initialize(@local : Socket::IPAddress, @remote : Socket::IPAddress)
    end

    # Appends a human-readable representation of this path to *io*.
    #
    # ```
    # puts path.to_s # => "PathInfo(local: 127.0.0.1:50000, remote: 127.0.0.1:4433)"
    # ```
    def to_s(io : IO)
      io << "PathInfo(local: #{@local}, remote: #{@remote})"
    end
  end
end
