module QUIC
  # Why a session is over. See `Session#close_reason` and
  # `ConnectionError#reason`.
  class CloseReason
    enum Kind
      # `Session#close` was called.
      Local
      # The peer closed the connection.
      Remote
      # Nothing was received for `Config#idle_timeout`, or what the peer uses if
      # that is shorter.
      IdleTimeout
      # The handshake was not complete after `Config#handshake_timeout`.
      HandshakeTimeout
      # The peer does not know the connection any more, usually because it was
      # restarted.
      StatelessReset
      # Client and server have no QUIC version in common.
      VersionNegotiation
      # There is nobody at the address.
      Unreachable
      # Something went wrong on this side, or the peer violated the protocol.
      # `CloseReason#cause` tells.
      Error
    end

    getter kind : Kind
    # The error code of the CONNECTION_CLOSE frame that was received or sent. Nil
    # if there was none.
    getter code : UInt64?
    # The explanation that came with `#code`. Peers can send anything.
    getter message : String
    # Whether `#code` belongs to the application protocol, rather than to QUIC.
    getter? application : Bool
    # The error that ended the connection, if it was one of this side.
    getter cause : Exception?
    @description : String?

    # :nodoc:
    def initialize(@kind, info : Ngtcp2::CloseInfo? = nil, @cause = nil, message : String? = nil)
      @code = info.try(&.error_code)
      @application = info.try(&.type.application?) || false
      @message = message || info.try(&.reason_string) || ""
      @description = info.try(&.to_s)
    end

    # Whether the connection ended because either side wanted it to, without an
    # error of QUIC or TLS. Application protocols have their own codes to say
    # that all is well, so look at `#code` too.
    def graceful? : Bool
      (kind.local? || kind.remote?) && (application? || code == 0)
    end

    def to_s(io : IO) : Nil
      case kind
      in .local?               then io << "The connection was closed"
      in .remote?              then io << "The peer closed the connection"
      in .idle_timeout?        then io << "The connection timed out"
      in .handshake_timeout?   then io << "The handshake timed out"
      in .stateless_reset?     then io << "The peer reset the connection"
      in .version_negotiation? then io << "The server supports none of the QUIC versions"
      in .unreachable?         then io << "Nobody answers at the address"
      in .error?               then io << "The connection failed"
      end
      if (error = @cause) && (text = error.message)
        io << ": " << text
      elsif description = @description
        io << ": " << description
      elsif !@message.empty?
        io << ": " << @message
      end
    end
  end
end
