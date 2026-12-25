module QUIC
  # :nodoc:
  #
  # Finds the session that a packet is for by its destination connection ID.
  # Only sessions add and remove their own IDs, so nothing that a packet claims
  # can take the place of a session.
  class Router
    @mutex = Sync::Mutex.new
    @sessions = {} of Ngtcp2::ConnectionID => Session
    @ids = {} of Session => Array(Ngtcp2::ConnectionID)

    def []?(id : Ngtcp2::ConnectionID) : Session?
      @mutex.synchronize { @sessions[id]? }
    end

    # Adds *session* with *ids*, unless the first of them belongs to another
    # session, which is returned then.
    def add?(session : Session, ids : Array(Ngtcp2::ConnectionID)) : Session?
      @mutex.synchronize do
        other = @sessions[ids.first]?
        return other if other
        @ids[session] = ids
        ids.each { |id| @sessions[id] = session }
      end
      nil
    end

    def update(session : Session, added : Array(Ngtcp2::ConnectionID), removed : Array(Ngtcp2::ConnectionID)) : Nil
      @mutex.synchronize do
        return unless ids = @ids[session]?
        ids.concat(added)
        added.each { |id| @sessions[id] = session }
        removed.each { |id| @sessions.delete(id) if ids.delete(id) }
      end
    end

    def remove(session : Session) : Nil
      @mutex.synchronize { @ids.delete(session).try(&.each { |id| @sessions.delete(id) }) }
    end

    # How many connection IDs there are.
    def size : Int32
      @mutex.synchronize { @sessions.size }
    end

    def sessions : Array(Session)
      @mutex.synchronize { @ids.keys }
    end
  end
end
