require "../spec_helper"

# Sends *data* to an echo server, and checks what comes back.
private def exchange(session, data) : Nil
  session.open_stream do |stream|
    writer = in_fiber { stream.write(data); stream.close_write }
    stream.read_timeout = LIMIT
    (stream.getb_to_end == data).should be_true
    receive(writer).should be_nil
  end
end

describe "QUIC over a bad network" do
  {0.05, 0.1}.each do |rate|
    it "delivers everything when #{(rate * 100).to_i}% of the packets are lost, duplicated and reordered" do
      with_server(ECHO) do |port|
        Network.open(port) do |network|
          network.loss = network.duplication = network.reordering = rate
          client = Fixtures.client
          client.connect("127.0.0.1", network.port) do |session|
            exchange(session, random_bytes(2_000_000))
            results = Array.new(20) { |index| in_fiber { exchange(session, random_bytes(20_000, index)); true } }
            results.each { |result| receive(result).should eq true }
          end
          network.dropped.should be > 100
        end
      end
    end
  end

  it "completes the handshake whichever packets of it are lost" do
    with_server(ECHO) do |port|
      # The first packets of either side, one at a time and then several.
      { {true, 0..0}, {true, 1..1}, {true, 2..2}, {false, 0..0}, {false, 1..1}, {false, 2..2},
       {true, 0..1}, {false, 0..2} }.each do |side, lost|
        Network.open(port) do |network|
          count = -1
          network.drop = ->(from_client : Bool, _data : Bytes) do
            from_client == side && lost.includes?(count += 1)
          end
          Fixtures.client.connect("127.0.0.1", network.port) { |session| exchange(session, "x".to_slice) }
          network.dropped.should eq lost.size
        end
      end
    end
  end

  it "notices the delivery of data that was lost together with the end of the stream" do
    with_server(ECHO) do |port|
      Network.open(port) do |network|
        session = Fixtures.client.connect("127.0.0.1", network.port)
        stream = session.open_stream
        stream << "x"
        session.drain(LIMIT).should be_true
        sent = -> { stream.@session.synchronize { stream.@outgoing.empty? && (!stream.@write_state.ending? || stream.@end_sent) } }
        network.drop = ->(from_client : Bool, _data : Bytes) { from_client }
        stream << "y"
        eventually { sent.call }
        stream.close_write
        eventually { sent.call && network.dropped >= 2 }
        network.drop = ->(_from_client : Bool, _data : Bytes) { false }
        session.drain(LIMIT).should be_true
        session.close
      end
    end
  end

  it "waits a moment before it believes that nothing is left to send" do
    config = QUIC::Config.new
    config.idle_timeout = 1.hour
    with_server(ECHO, config) do |port|
      Network.open(port) do |network|
        session = Fixtures.client(config: config).connect("127.0.0.1", network.port)
        stream = session.open_stream
        losses = -> { session.synchronize { session.connection?.try(&.lost_stream_packets(stream.id)) || 0_u64 } }
        # Every other packet.
        packets = 0
        network.drop = ->(from_client : Bool, _data : Bytes) { from_client && (packets += 1).odd? }
        until losses.call > 0
          stream << "x"
          sleep 1.millisecond
        end
        network.drop = ->(_from_client : Bool, _data : Bytes) { false }
        session.drain(LIMIT).should be_true
        # Until nothing but the idle timeout could wake the session.
        eventually { session.synchronize { session.connection?.try(&.expiry).try(&.> Ngtcp2.timestamp + 60_000_000_000) } || false }

        # The same stream, but with an end that was sent before the loss, and that
        # nobody has told anything about.
        ended = QUIC::Stream.new(session, stream.id)
        ended << "x"
        ended.close_write
        session.open_stream << "y"
        session.synchronize do
          ended.sent(1, fin: false, losses: 0)
          ended.sent(0, fin: true, losses: 0)
          ended.acknowledge(1, 1)
          session.unschedule(ended)
          session.@streams[stream.id] = ended
        end
        session.drain(LIMIT).should be_true
        session.synchronize do
          session.@quiet.should be_true
          connection = session.connection?.should_not be_nil
          waited = (Ngtcp2.timestamp - session.@sent_at).nanoseconds
          waited.should be >= connection.pto * 3
        end
        session.close
      end
    end
  end

  it "does not take the end of a stream for delivered that was lost" do
    # Each connection is closed right after `#drain`, so an end that is still
    # missing never arrives. It takes several coincidences to lose only the end
    # and have nothing else to wait for.
    lost = Atomic(Int32).new(0)
    complete = Atomic(Int32).new(0)
    handler = ->(session : QUIC::Session) do
      while stream = session.accept_stream
        begin
          stream.skip_to_end
          complete.add(1)
        rescue IO::Error
          lost.add(1)
        end
      end
    end
    config = QUIC::Config.new
    config.handshake_timeout = config.idle_timeout = 1.minute
    with_server(handler, config) do |port|
      workers = Array.new(10) do |seed|
        in_fiber do
          Network.open(port, seed) do |network|
            network.loss = 0.15
            network.reordering = 0.1
            random = Random.new(seed)
            client = Fixtures.client(config: config)
            20.times do
              session = client.connect("127.0.0.1", network.port)
              3.times do
                stream = session.open_stream(:unidirectional)
                stream.write(Bytes.new(random.rand(1..3000)))
                Fiber.yield
                stream.close_write
              end
              session.drain(1.minute).should be_true
              session.close
            end
          end
          true
        end
      end
      workers.each do |worker|
        select
        when result = worker.receive
          result.should eq true
        when timeout(100.seconds)
          fail "Too slow"
        end
      end
      eventually { lost.get + complete.get == 600 }
      lost.get.should eq 0
    end
  end

  it "ends on both sides when the end of the connection is lost" do
    config = QUIC::Config.new
    config.idle_timeout = 200.milliseconds
    with_server(ECHO, config) do |port, server|
      Network.open(port) do |network|
        session = Fixtures.client.connect("127.0.0.1", network.port)
        exchange(session, "x".to_slice)
        network.drop = ->(_from_client : Bool, _data : Bytes) { true }
        session.close
        session.closed?.should be_true
        remote = server.sessions.first
        remote.wait_closed(LIMIT).kind.idle_timeout?.should be_true
      end
    end
  end

  it "tells the peer again when it did not hear that the connection is closed" do
    handler = ->(session : QUIC::Session) do
      session.accept_stream.try(&.read_byte)
      session.close(5)
    end
    with_server(handler) do |port|
      Network.open(port) do |network|
        session = Fixtures.client.connect("127.0.0.1", network.port)
        stream = session.open_stream
        eventually { session.stats.try(&.bytes_in_flight) == 0 }
        session.wait_session_ticket(LIMIT)
        # Everything is lost, until the client asks again.
        asked = 0
        network.drop = ->(from_client : Bool, _data : Bytes) do
          asked += 1 if from_client
          !from_client && asked < 3
        end
        stream << "x"
        # The server answers for a few round trips only, and those are short here. So
        # do not leave it to timers when the client asks.
        until session.closed?
          session.send_datagram?(Bytes[1]) rescue break
          sleep 100.microseconds
        end
        reason = session.wait_closed(LIMIT)
        reason.kind.remote?.should be_true
        reason.code.should eq 5
      end
    end
  end
end
