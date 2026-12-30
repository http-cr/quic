module QUIC
  # :nodoc:
  #
  # What a session needs from its surroundings. Everything is called on the fiber
  # that drives the session, without the session being locked.
  module Endpoint
    # Buffers for outgoing packets.
    abstract def batches : BatchPool

    # Pool for incoming packet buffers (optional for test doubles).
    def packet_pool : PacketPool?
      nil
    end

    # Memory for data in streams.
    abstract def budget : MemoryBudget

    # Sends a packet along *path*.
    abstract def transmit(data : Bytes, path : Ngtcp2::Path) : Nil

    # Sends all packets of *batch*.
    def transmit(batch : PacketBatch) : Nil
      batch.each { |packet, path| transmit(packet, path) }
    end

    # The peer may use new connection IDs from now on, or no longer uses some.
    abstract def update_routes(session : Session, added : Array(Ngtcp2::ConnectionID), removed : Array(Ngtcp2::ConnectionID)) : Nil

    # The application may have the session: `Session#alpn` is known.
    abstract def session_ready(session : Session) : Nil

    # The handshake is complete.
    abstract def session_established(session : Session) : Nil

    # The session is over as far as the application can see.
    abstract def session_closed(session : Session) : Nil

    # Whether the session may stay for a while, to answer late packets. Asked once,
    # after `#session_closed`.
    abstract def linger?(session : Session) : Bool

    # The session needs nothing any more: it neither sends nor receives.
    abstract def session_finished(session : Session) : Nil

    # The server sent a ticket or an address validation token.
    abstract def remember(session : Session, ticket : SessionTicket?, token : Bytes?) : Nil
  end
end
