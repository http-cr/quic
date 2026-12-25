# Opens, uses and closes thousands of connections, while somebody floods the server
# with garbage, and fails if data is damaged, or memory, fibers or sockets are
# not returned:
#
#     soak [CONNECTIONS [THREADS [CONCURRENCY]]]
#
# With more than one thread this also looks for races.
require "wait_group"
require "./support/fixtures"

connections = (ARGV[0]? || 4000).to_i
threads = (ARGV[1]? || 4).to_i
concurrency = (ARGV[2]? || 50).to_i
unless connections >= 2000 && threads > 0 && concurrency > 0
  abort "usage: soak [CONNECTIONS [THREADS [CONCURRENCY]]]"
end

class Soak
  PAYLOAD = Random.new(1).random_bytes(60_000)

  @port : Int32
  @used = Atomic(Int32).new(0)

  # How often each kind of use was completed.
  getter counts = Array(Int32).new(9, 0)
  @counts_mutex = Sync::Mutex.new

  def initialize
    config = QUIC::Config.new
    # Many handshakes at a time are no attack here, but some have to go through
    # Retry.
    config.handshake_limit = 20
    @server = QUIC::Server.new(Fixtures.server_context, config)
    @server.handle("spec") { |session| serve(session) }
    @port = @server.bind("127.0.0.1", 0).port
    @client = Fixtures.client
    spawn { @server.listen }
  end

  private def serve(session) : Nil
    spawn do
      while datagram = session.receive_datagram
        session.send_datagram?(datagram)
      end
    rescue QUIC::Error
      # The connection is over.
    end
    while stream = session.accept_stream
      spawn echo(stream)
    end
  end

  private def echo(stream) : Nil
    IO.copy(stream, stream)
  rescue IO::Error
    # The client resets some.
  ensure
    stream.close
  end

  private def exchange(session, size) : Nil
    session.open_stream do |stream|
      stream.read_timeout = stream.write_timeout = 60.seconds
      stream.write(PAYLOAD[0, size])
      stream.close_write
      raise "Damaged data" unless stream.getb_to_end == PAYLOAD[0, size]
    end
  end

  # Connects, again if necessary: on Linux the buffers of sockets are so small that many
  # packets are lost, and sometimes all of a handshake.
  private def persist(&)
    attempts = 0
    loop do
      return yield
    rescue error : QUIC::ConnectionError
      raise error unless error.reason.kind.handshake_timeout? && (attempts += 1) < 5
    end
  end

  # One connection, whose use depends on *kind*.
  private def use(kind : Int32) : Nil
    session = persist { @client.connect("127.0.0.1", @port, resume: kind.odd?) }
    begin
      exchange(session, 1000)
      case kind
      when 0, 1 then exchange(session, PAYLOAD.size)
      when 2    then parallel(session)
      when 3
        migrate(session)
        exchange(session, 1000)
      when 4
        session.open_stream do |stream|
          stream.write(PAYLOAD)
          stream.reset(1)
        end
        session.open_stream do |stream|
          stream.write(PAYLOAD[0, 1000])
          stream.read_byte
          stream.stop_sending(2)
        end
      when 5
        # Leaves with work left to do.
        session.open_stream.write(PAYLOAD)
      when 6
        raise "Damaged datagram" unless echo_datagram(session) == PAYLOAD[0, 100]
      when 7 then ignore_streams(session)
      when 8
        # Closed by several fibers, while others are at work.
        3.times { spawn { session.open_stream(&.write(PAYLOAD)) rescue nil } }
        spawn { session.close(1) }
      end
      @counts_mutex.synchronize { @counts[kind] += 1 }
    ensure
      session.close
    end
  end

  # The packets that validate the new path can be lost too, and then the connection stays
  # where it was.
  private def migrate(session) : Nil
    attempts = 0
    loop do
      return session.migrate
    rescue error : QUIC::MigrationError
      raise error if (attempts += 1) == 20
    end
  end

  # The answers that nobody reads must not hold up another one.
  private def ignore_streams(session) : Nil
    streams = Array.new(20) do
      session.open_stream.tap do |stream|
        stream.write(PAYLOAD)
        stream.close_write
      end
    end
    exchange(session, PAYLOAD.size)
    streams.each_with_index do |stream, index|
      # Some are left to the end of the connection.
      stream.close if index.odd?
    end
  end

  # Sends a datagram until it comes back. If the system has small buffers for sockets,
  # like Linux, some are lost.
  private def echo_datagram(session) : Bytes
    60.times do
      session.send_datagram(PAYLOAD[0, 100])
      begin
        return session.receive_datagram(1.second) || raise "The connection is over: #{session.close_reason}"
      rescue IO::TimeoutError
      end
    end
    raise "No datagram arrives"
  end

  private def parallel(session) : Nil
    results = Channel(Exception?).new(10)
    10.times do
      spawn do
        exchange(session, 10_000)
        results.send(nil)
      rescue ex
        results.send(ex)
      end
    end
    10.times { results.receive.try { |error| raise error } }
  end

  # Makes *count* connections, *concurrency* at a time.
  def run(count : Int32, concurrency : Int32) : Nil
    @used.set(0)
    errors = Channel(Exception).new(concurrency)
    group = WaitGroup.new(concurrency)
    concurrency.times do
      spawn do
        while (index = @used.add(1)) < count
          use(index % 9)
        end
      rescue error
        errors.send(error)
      ensure
        group.done
      end
    end
    flood = spawn_flood(group)
    group.wait
    flood.receive
    select
    when error = errors.receive
      raise error
    else
    end
    settle
  end

  # Sends garbage until *group* is done.
  private def spawn_flood(group) : Channel(Nil)
    done = Channel(Nil).new
    finished = Atomic(Bool).new(false)
    spawn do
      group.wait
      finished.set(true)
    end
    spawn do
      socket = UDPSocket.new
      socket.connect("127.0.0.1", @port)
      random = Random.new(1)
      until finished.get
        data = random.random_bytes(random.rand(1..1400))
        data[0] |= 0xc0 if random.next_bool
        # An Initial packet of version 1 that cannot be decrypted.
        data = Bytes[0xc0, 0, 0, 0, 1, 8] + random.random_bytes(1300) if random.rand(4) == 0
        socket.send(data) rescue nil
        sleep 200.microseconds
      end
      socket.close
      done.send(nil)
    end
    done
  end

  # Waits until nothing is left of the connections.
  private def settle : Nil
    Tools.wait_until("sessions of the server end") { @server.sessions.empty? }
    Tools.wait_until("fibers end: #{Tools.fibers}") { Tools.fibers == 1 }
    routes = @server.@endpoint.try(&.router.size)
    abort "FAILED: #{routes} connection IDs are left" unless routes == 0
    used = @server.@endpoint.try(&.budget.used)
    abort "FAILED: #{used} bytes of the shared memory are taken" unless used == 0
  end

  def close : Nil
    @server.close
  end
end

Log.setup(:none)
Tools.use_threads(threads)
soak = Soak.new
# Fills caches, and lets the pools of fiber stacks grow.
soak.run(connections // 4, concurrency)
native, collected = Tools.memory
resident, sockets = Tools.resident, Tools.sockets
start = Time.instant
soak.run(connections, concurrency)
elapsed = Time.instant - start
native_after, collected_after = Tools.memory
resident_after, sockets_after = Tools.resident, Tools.sockets

native_growth = (native_after - native) // connections
collected_growth = (collected_after - collected) // connections
puts "#{connections} connections, #{concurrency} at a time in #{threads} threads, in #{elapsed.total_seconds.round(1)} s"
puts "uses of each kind: #{soak.counts.join(", ")}"
puts "growth per connection: #{native_growth} bytes of C heap, #{collected_growth} bytes of garbage collected heap"
puts "resident memory: #{resident // 1_000_000} MB before, #{resident_after // 1_000_000} MB after"
puts "sockets: #{sockets} before, #{sockets_after} after"

abort "FAILED: some uses never happened" if soak.counts.any?(&.zero?)
abort "FAILED: sockets are left open" if sockets_after > sockets
# A leaked connection is more than 50 KB of C heap and 5 KB of garbage collected
# heap. The latter also has pools of packet buffers, whose size varies.
abort "FAILED: memory grows" if native_growth > 1000 || collected_growth > 1000 + 5_000_000 // connections
soak.close
Tools.wait_until("all fibers end") { Tools.fibers == 0 }
puts "PASSED"
