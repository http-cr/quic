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
        reason = session.wait_closed(LIMIT)
        reason.kind.remote?.should be_true
        reason.code.should eq 5
      end
    end
  end
end
