# Measures throughput, latency, memory and idle CPU time over the loopback
# interface:
#
#     crystal build --release tools/benchmark.cr && ./benchmark [--smoke]
#
# Client and server share one thread, so each does about half of the work.
# With --smoke, everything is done once and briefly, to see that it works.
require "./support/fixtures"

module Benchmark
  SMOKE = !ARGV.delete("--smoke").nil?
  TOTAL = SMOKE ? 20_000_000_i64 : 1_000_000_000_i64
  CHUNK = Bytes.new(65_536, 0x55)

  def self.report(name : String, value : String) : Nil
    puts "#{name.ljust(34)} #{value}"
  end

  def self.transfer(stream) : Nil
    left = TOTAL
    while left > 0
      size = Math.min(left, CHUNK.size)
      stream.write(CHUNK[0, size])
      left -= size
    end
    stream.close_write
  end

  def self.consume(stream) : Int64
    buffer = Bytes.new(65_536)
    total = 0_i64
    while (size = stream.read(buffer)) > 0
      total += size
    end
    total
  end

  def self.throughput(client, port) : Nil
    {"upload", "download"}.each do |direction|
      best, cost = 0.0, 0.0
      (SMOKE ? 1 : 3).times do
        client.connect("127.0.0.1", port) do |session|
          cpu, start = Tools.cpu_time, Time.instant
          session.open_stream do |stream|
            stream << direction[0]
            if direction == "upload"
              transfer(stream)
              raise "Lost data" unless stream.gets_to_end == TOTAL.to_s
            else
              stream.close_write
              raise "Lost data" unless consume(stream) == TOTAL
            end
          end
          rate = TOTAL / (Time.instant - start).total_seconds
          best, cost = rate, TOTAL / (Tools.cpu_time - cpu).total_seconds if rate > best
        end
      end
      report direction, "#{(best / 1_000_000).round.to_i} MB/s, #{(cost / 1_000_000).round.to_i} MB per second of CPU time"
    end
  end

  def self.latency(client, port) : Nil
    client.connect("127.0.0.1", port) do |session|
      {10, 50_000}.each do |size|
        data = Bytes.new(size, 0x55)
        times = Array.new(SMOKE ? 20 : 2000) do
          Time.measure do
            session.open_stream do |stream|
              stream << 'e'
              stream.write(data)
              stream.close_write
              raise "Lost data" unless consume(stream) == size
            end
          end
        end
        times.sort!
        report "echo of #{size} bytes", "p50 #{times[times.size // 2].total_microseconds.round.to_i} us, p99 #{times[times.size * 99 // 100].total_microseconds.round.to_i} us"
      end
    end
  end

  def self.handshakes(client, port) : Nil
    count = SMOKE ? 5 : 300
    {false, true}.each do |resume|
      cpu = Tools.cpu_time
      count.times { client.connect("127.0.0.1", port, resume: resume) { |session| session.wait_session_ticket(5.seconds) } }
      report resume ? "resumed handshake" : "handshake", "#{((Tools.cpu_time - cpu).total_microseconds / count).round.to_i} us of CPU time for both sides"
    end
  end

  # Both ends of idle connections.
  def self.idle(client, port) : Nil
    count = SMOKE ? 10 : 500
    client.connect("127.0.0.1", port, &.itself)
    Tools.wait_until("fibers end") { Tools.fibers == 1 }
    resident = Tools.resident
    native, collected = Tools.memory
    sessions = [] of QUIC::Session
    {1, count}.each do |target|
      (target - sessions.size).times { sessions << client.connect("127.0.0.1", port, resume: false) }
      sleep 1.second
      cpu = Tools.cpu_time
      seconds = SMOKE ? 1 : 5
      sleep seconds.seconds
      report "CPU time while #{target} idle", "#{((Tools.cpu_time - cpu).total_seconds / seconds * 100).round(2)}%"
    end
    native_after, collected_after = Tools.memory
    report "memory per connection, both sides",
      "#{(native_after - native) // count // 1000} KB of C heap, #{(collected_after - collected) // count // 1000} KB of garbage collected heap, #{(Tools.resident - resident) // count // 1000} KB resident"
    sessions.each(&.close)
  end

  def self.serve(session) : Nil
    while stream = session.accept_stream
      spawn handle(stream)
    end
  end

  def self.handle(stream) : Nil
    case stream.read_char
    when 'u' then stream << consume(stream)
    when 'd' then transfer(stream)
    when 'e' then IO.copy(stream, stream)
    end
  ensure
    stream.close
  end
end

server = QUIC::Server.new(Fixtures.server_context)
server.handle("spec") { |session| Benchmark.serve(session) }
port = server.bind("127.0.0.1", 0).port
spawn { server.listen }
client = Fixtures.client

puts "Crystal #{Crystal::VERSION}, ngtcp2 #{Ngtcp2.library_version}"
Benchmark.throughput(client, port)
Benchmark.latency(client, port)
Benchmark.handshakes(client, port)
Benchmark.idle(client, port)
server.close
