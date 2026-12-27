require "../spec_helper"

private def small_windows(memory_limit = 536_870_912_i64) : QUIC::Config
  config = QUIC::Config.new
  config.stream_window = config.max_stream_window = 50_000
  config.connection_window = config.max_connection_window = 50_000
  config.memory_limit = memory_limit
  config
end

private def budget(session) : QUIC::MemoryBudget
  session.@endpoint.budget
end

private def unread(session) : Int64
  session.synchronize { session.@unread }
end

# Fills *count* streams that nobody reads, and returns the ends of the receiver.
private def fill_streams(from, to, count, size = 50_000) : Array(QUIC::Stream)
  pairs = Array.new(count) { stream_pair(from, to) }
  pairs.map do |local, remote|
    spawn { local.write(Bytes.new(size)) rescue nil }
    remote
  end
end

describe "QUIC flow control" do
  it "does not let streams that nobody reads hold up the others" do
    with_sessions(server_config: small_windows) do |client, server|
      fill_streams(client, server, 20)
      eventually { unread(server) > 900_000 }
      local, remote = stream_pair(client, server)
      data = random_bytes(300_000)
      spawn { local.write(data); local.close_write }
      remote.getb_to_end.should eq data
      server.buffered_bytes.should be <= 20 * 50_000
    end
  end

  it "makes peers wait for the application when there is no memory left" do
    with_sessions(server_config: small_windows(memory_limit: 200_000)) do |client, server|
      remotes = fill_streams(client, server, 20)
      eventually { server.synchronize { server.@withheld && server.@promised < 50_000 // 4 } }
      # A single session gets half of it, in addition to what it always may have.
      unread(server).should be <= 50_000 + 100_000
      budget(server).used.should be <= 100_000
      # Everything arrives nevertheless, and whoever waits is not forgotten.
      readers = remotes.map { |remote| in_fiber { remote.read_fully(Bytes.new(50_000)) } }
      readers.each { |reader| receive(reader).should eq 50_000 }
      eventually { budget(server).used == 0 }
    end
  end

  it "keeps sending when others hold all the memory" do
    with_sessions(server_config: small_windows(memory_limit: 0)) do |client, server|
      local, remote = stream_pair(server, client)
      data = random_bytes(100_000)
      writer = in_fiber { local.write(data); local.close_write }
      remote.getb_to_end.should eq data
      receive(writer).should be_nil
      budget(server).used.should eq 0
    end
  end

  it "keeps sending next to streams that nobody reads when there is no memory left" do
    with_sessions(client_config: small_windows, server_config: small_windows(memory_limit: 0)) do |client, server|
      fill_streams(server, client, 12, 200_000)
      local, remote = stream_pair(server, client)
      data = random_bytes(100_000)
      writer = in_fiber { local.write(data); local.close_write }
      remote.getb_to_end.should eq data
      receive(writer).should be_nil
    end
  end

  it "gives memory back however streams end" do
    with_sessions(server_config: small_windows) do |client, server|
      remotes = fill_streams(client, server, 8, 40_000)
      eventually { unread(server) == 8 * 40_000 }
      budget(server).used.should be > 200_000
      remotes[0, 4].each(&.close)
      remotes[4, 4].each(&.stop_sending(1))
      unread(server).should eq 0
      budget(server).used.should eq 0
      server.buffered_bytes.should eq 0
    end
  end

  it "keeps memory for data that is read after the end of the connection" do
    with_sessions(server_config: small_windows) do |client, server|
      remotes = fill_streams(client, server, 8, 40_000)
      eventually { unread(server) == 8 * 40_000 }
      client.close
      server.wait_closed(LIMIT)
      eventually { budget(server).used == 8 * 40_000 - 50_000 }
      remotes.each(&.read_fully(Bytes.new(40_000)))
      budget(server).used.should eq 0
    end
  end

  it "lets windows grow when they limit the throughput, up to a maximum" do
    config = QUIC::Config.new
    config.stream_window = 20_000
    config.max_stream_window = 100_000
    config.connection_window = 20_000
    config.max_connection_window = 150_000
    with_sessions(server_config: config) do |client, server|
      pairs = Array.new(3) { stream_pair(client, server) }
      remotes = pairs.map(&.last)
      pairs.each do |local, remote|
        spawn { local.write(ZEROS[0, 3_000_000]); local.close_write }
        spawn { count_bytes(remote) }
      end
      largest = 0_i64
      eventually do
        server.synchronize do
          windows = remotes.map(&.@window)
          windows.max.should be <= 100_000
          # Together they grow by no more than the connection may.
          server.@stream_growth_left.should be >= 0
          server.@window.should be <= 150_000
          largest = Math.max(largest, windows.max)
          server.@stream_growth_left == 150_000 && remotes.all?(&.@end_received)
        end
      end
      largest.should be > 20_000
      server.synchronize { server.@window }.should be > 20_000
    end
  end

  it "limits how much is on its way" do
    config = QUIC::Config.new
    config.send_window = 5_000
    with_server(ECHO) do |port|
      Network.open(port) do |network|
        client = Fixtures.client(config: config).connect("127.0.0.1", network.port)
        stream = client.open_stream
        stream << "x"
        stream.read_char.should eq 'x'
        eventually { client.buffered_bytes == 0 }
        network.drop = ->(_from_client : Bool, _data : Bytes) { true }
        stream.write(Bytes.new(100_000))
        eventually { client.synchronize { client.@in_flight } >= 5_000 }
        client.synchronize { client.@in_flight }.should be < 5_000 + 1500
        # It stays in memory although nobody needs it any more.
        stream.reset(1)
        stream.stop_sending(0)
        client.synchronize { client.@in_flight }.should be >= 5_000
        client.buffered_bytes.should be < 5_000 + 1500
        network.drop = ->(_from_client : Bool, _data : Bytes) { false }
        # And makes room for others when it is acknowledged or lost.
        client.open_stream do |other|
          other.read_timeout = LIMIT
          other.write(Bytes.new(50_000))
          other.close_write
          other.getb_to_end.size.should eq 50_000
        end
        eventually { client.buffered_bytes == 0 }
        client.close
      end
    end
  end

  it "gives everybody a share of the memory for sending" do
    config = QUIC::Config.new
    config.memory_limit = 400_000
    config.drain_timeout = Time::Span.zero
    sessions = Channel(QUIC::Session).new(2)
    handler = ->(session : QUIC::Session) do
      sessions.send(session)
      session.wait_closed
      nil
    end
    with_server(handler, config) do |port, server|
      receiver = small_windows
      receiver.stream_window = receiver.max_stream_window = 1000
      client = Fixtures.client(config: receiver)
      greedy_client = client.connect("127.0.0.1", port)
      greedy = receive(sessions)
      finished = Atomic(Int32).new(0)
      streams = Array.new(20) do
        stream = greedy.open_stream
        spawn { stream.write(Bytes.new(100_000)); finished.add(1) }
        stream
      end
      eventually { greedy.synchronize { greedy.@starved.size } >= 10 }
      greedy.buffered_bytes.should be <= 200_000 + 20 * QUIC::Session::GUARANTEED_SEND_BUFFER

      other_client = client.connect("127.0.0.1", port)
      other = receive(sessions)
      stream = other.open_stream
      # There is enough for others, who need not wait.
      stream.write_timeout = LIMIT
      stream.write(Bytes.new(60_000))
      other.synchronize { other.@starved.empty? }.should be_true

      # Everybody goes on when there is memory again.
      20.times do
        remote = greedy_client.accept_stream(LIMIT).should_not be_nil
        spawn { remote.read_fully(Bytes.new(100_000)) rescue nil }
      end
      eventually { finished.get == 20 }
      streams.each(&.close)
      stream.close
      {greedy_client, other_client}.each(&.close)
      eventually { server.sessions.empty? }
      eventually { budget(greedy).used == 0 }
    end
  end
end
