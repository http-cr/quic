module QUIC
  # Path information for connection migration
  #
  # Represents the local and remote addresses for a QUIC connection path.
  # Used for optional migration event callbacks.
  struct PathInfo
    getter local : Socket::IPAddress
    getter remote : Socket::IPAddress

    def initialize(@local : Socket::IPAddress, @remote : Socket::IPAddress)
    end

    # String representation for logging
    def to_s(io : IO)
      io << "PathInfo(local: #{@local}, remote: #{@remote})"
    end
  end
end
