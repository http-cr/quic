module Fixtures
  # Records what a session asks for.
  class Endpoint
    include QUIC::Endpoint
    getter batches : QUIC::BatchPool = QUIC::BatchPool.new(1452)
    getter budget : QUIC::MemoryBudget = QUIC::MemoryBudget.new(1_000_000)
    getter packets = [] of Bytes

    def transmit(data : Bytes, path : Ngtcp2::Path) : Nil
      packets << data.dup
    end

    def update_routes(session, added, removed) : Nil
    end

    def session_ready(session) : Nil
    end

    def session_established(session) : Nil
    end

    def session_closed(session) : Nil
    end

    def linger?(session) : Bool
      true
    end

    def session_finished(session) : Nil
    end

    def remember(session, ticket, token) : Nil
    end
  end

  # A client session that was not started.
  def self.idle_session(config = QUIC::Config.new) : QUIC::Session
    address = Socket::IPAddress.new("127.0.0.1", 9)
    QUIC::Session.new(false, config, Endpoint.new, Ngtcp2::Path.new(address, address)) { raise "Never created" }
  end
end
