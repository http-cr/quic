require "../spec_helper"

private CHUNK = random_bytes(1_000_000)

# Writes 100 MB that differ in every chunk, and returns their digest.
private def send_much(stream) : Bytes
  digest = Digest::SHA256.new
  chunk = CHUNK.dup
  100.times do |index|
    chunk[index] ^= 0xff
    digest.update(chunk)
    stream.write(chunk)
  end
  stream.close_write
  digest.final
end

private def receive_much(stream) : Bytes
  digest = Digest::SHA256.new
  buffer = Bytes.new(65_536)
  total = 0
  while (size = stream.read(buffer)) > 0
    digest.update(buffer[0, size])
    total += size
  end
  total.should eq 100_000_000
  digest.final
end

# Runs the block, and all fibers it starts, in a single thread.
private def in_one_thread(&block : -> T) : T forall T
  job = block
  {% if Fiber.has_constant?(:ExecutionContext) && Fiber::ExecutionContext.has_constant?(:Concurrent) %}
    result = Channel(T | Exception).new(1)
    Fiber::ExecutionContext::Concurrent.new("one thread").spawn do
      result.send(job.call)
    rescue error
      result.send(error)
    end
    value = receive(result)
    value.is_a?(Exception) ? raise(value) : value
  {% else %}
    job.call
  {% end %}
end

describe "QUIC with a lot to do" do
  it "transfers 100 MB in both directions at the same time" do
    with_sessions do |client, server|
      up, up_remote = stream_pair(client, server)
      down, down_remote = stream_pair(server, client)
      # How long it takes depends on the machine; an end of progress does not.
      {up, up_remote, down, down_remote}.each { |stream| stream.read_timeout = stream.write_timeout = LIMIT }
      work = WaitGroup.new(4)
      digests = StaticArray(Bytes?, 4).new(nil)
      {-> { send_much(up) }, -> { receive_much(up_remote) },
       -> { send_much(down) }, -> { receive_much(down_remote) }}.each_with_index do |job, index|
        spawn do
          digests[index] = job.call
        ensure
          work.done
        end
      end
      work.wait
      digests[0].should_not be_nil
      digests[1].should eq digests[0]
      digests[2].should_not be_nil
      digests[3].should eq digests[2]
    end
  end

  it "has 1000 streams open at the same time" do
    config = QUIC::Config.new
    config.max_streams_bidi = 1000
    with_server(ECHO, config) do |port|
      Fixtures.client.connect("127.0.0.1", port) do |session|
        streams = Array.new(1000) { session.open_stream? || fail "Not enough streams" }
        session.open_stream?.should be_nil
        streams.each_with_index { |stream, index| stream << "stream " << index }
        streams.each_with_index do |stream, index|
          stream.read_timeout = LIMIT
          stream.close_write
          stream.gets_to_end.should eq "stream #{index}"
          stream.close
        end
        eventually { session.stream_count == 0 }
      end
    end
  end

  it "has 300 connections transferring at the same time" do
    with_server(ECHO) do |port, server|
      client = Fixtures.client
      ready = WaitGroup.new(300)
      results = Channel(Bool | Exception).new(300)
      300.times do |index|
        spawn do
          client.connect("127.0.0.1", port) do |session|
            ready.done
            ready.wait
            data = random_bytes(100_000, index)
            session.open_stream do |stream|
              spawn { stream.write(data); stream.close_write }
              results.send(stream.getb_to_end == data)
            end
          end
        rescue ex
          ready.done
          results.send(ex)
        end
      end
      300.times { receive(results).should eq true }
      # If the machine is so busy that packets are lost, only the idle timeout tells
      # that a client is gone.
      eventually(LIMIT + 30.seconds) { server.sessions.empty? }
    end
  end

  # Only observable if both fibers share a thread, which nothing guarantees with
  # the old scheduler of -Dpreview_mt.
  {% if !flag?(:preview_mt) || flag?(:execution_context) %}
    it "lets other fibers have their turn after every burst of packets" do
      packets = in_one_thread do
        with_sessions do |client, server|
          stream, remote = stream_pair(client, server)
          spawn do
            20.times { stream.write(CHUNK) }
            stream.close_write
          end
          received = in_fiber { IO.copy(remote, IO::Memory.new(20_000_000)) }
          before = 0_u64
          largest = 0_u64
          loop do
            now = client.stats.should_not(be_nil).packets_sent
            largest = Math.max(largest, now - before) if before > 0
            before = now
            select
            when size = received.receive
              size.should eq 20_000_000
              break
            else
              Fiber.yield
            end
          end
          largest
        end
      end
      packets.should be > 0
      # Without giving way it would be thousands. The driver can have several turns if
      # the system has suspended this thread meanwhile.
      packets.should be <= 5 * (QUIC::PacketBatch::QUANTUM // 1200 + 1)
    end
  {% end %}

  it "serves clients that use no connection ID, like browsers" do
    with_server(ECHO) do |port, server|
      tls = Ngtcp2::ClientTLS.new(Fixtures.client_context, alpn: {"spec"})
      config = QUIC::Config.new
      batches = QUIC::BatchPool.new(1452)
      sessions = Array.new(3) do
        remote = Socket::IPAddress.new("127.0.0.1", port)
        link = QUIC::Link.connect(remote, 100_000)
        path = Ngtcp2::Path.new(link.local_address, remote)
        endpoint = QUIC::ClientEndpoint.new(Fixtures.client, batches, QUIC::MemoryBudget.new(config.memory_limit), link, "", config)
        session = QUIC::Session.new(false, config, endpoint, path) do |callbacks|
          Ngtcp2::Connection.client(tls: tls, server_name: "localhost", path: path, callbacks: callbacks,
            settings: config.settings, transport_params: config.transport_params, scid: Ngtcp2::ConnectionID.new(Bytes.empty))
        end
        endpoint.start(session)
        session
      end
      sessions.each_with_index do |session, index|
        session.wait_established(LIMIT)
        session.open_stream do |stream|
          stream << index
          stream.close_write
          stream.gets_to_end.should eq index.to_s
        end
      end
      server.sessions.size.should eq 3
      sessions.each(&.close)
    end
  end
end
