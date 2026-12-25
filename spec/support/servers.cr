# How long anything in a spec may take. Only failing specs wait that long.
LIMIT = 20.seconds

# Runs the block with a server on 127.0.0.1 whose sessions are passed to
# *handler*, and closes it.
def with_server(handler : QUIC::Session ->, config = QUIC::Config.new, *, alpn = "spec", host = "127.0.0.1", &)
  server = QUIC::Server.new(Fixtures.server_context, config)
  server.handle(alpn, &handler)
  address = server.bind(host, 0)
  spawn { server.listen }
  begin
    yield address.port, server
  ensure
    server.close
  end
end

# Runs the block with both sides of a connection.
def with_sessions(client_config = QUIC::Config.new, server_config = QUIC::Config.new, &)
  sessions = Channel(QUIC::Session).new(1)
  handler = ->(session : QUIC::Session) do
    sessions.send(session)
    session.wait_closed
    nil
  end
  with_server(handler, server_config) do |port|
    client = Fixtures.client(config: client_config).connect("127.0.0.1", port)
    begin
      yield client, receive(sessions)
    ensure
      client.close
    end
  end
end

# Both sides of a new stream.
def stream_pair(from : QUIC::Session, to : QUIC::Session, kind = QUIC::StreamKind::Bidirectional) : {QUIC::Stream, QUIC::Stream}
  local = from.open_stream(kind)
  local << "!"
  remote = to.accept_stream(LIMIT).should_not be_nil
  remote.read_timeout = LIMIT
  local.read_timeout = LIMIT
  remote.read_char.should eq '!'
  {local, remote}
end

# Sends back what comes, on every stream.
ECHO = ->(session : QUIC::Session) do
  while stream = session.accept_stream
    spawn echo(stream)
  end
end

def echo(stream : QUIC::Stream) : Nil
  IO.copy(stream, stream)
rescue IO::Error
  # The peer has its reasons.
ensure
  stream.close
end

# Receives from *channel*, but not forever.
def receive(channel : Channel(T)) : T forall T
  select
  when value = channel.receive
    value
  when timeout(LIMIT)
    fail "Nothing happened"
  end
end

# Runs the block in a fiber, and returns a channel with what it returns or
# raises.
def in_fiber(&block : -> T) forall T
  channel = Channel(T | Exception).new(1)
  spawn do
    channel.send(block.call)
  rescue error
    channel.send(error)
  end
  channel
end

# Waits for something that no event tells.
def eventually(limit = LIMIT, file = __FILE__, line = __LINE__, & : -> Bool) : Nil
  deadline = Time.instant + limit
  until yield
    fail("It did not happen", file, line) if Time.instant > deadline
    sleep 2.milliseconds
  end
end

# The names of the fibers that belong to sessions, clients and servers.
def quic_fibers : Array(String)
  names = [] of String
  Fiber.each { |fiber| fiber.name.try { |name| names << name if name.starts_with?("QUIC::") } }
  names
end

# Data that is different at every position.
def random_bytes(size : Int, seed = 1) : Bytes
  Random.new(seed).random_bytes(size)
end

# The garbage collector can get stuck when it has to find several megabytes in one
# piece after there were thousands of fibers. So specs allocate them here, before
# they start.
ZEROS = Bytes.new(10_000_000)
NOISE = random_bytes(3_000_000)

# Reads *io* to the end, and returns whether it has exactly *data*. Needs little memory.
def receives?(io : IO, data : Bytes) : Bool
  buffer = Bytes.new(16_384)
  while (size = io.read(buffer)) > 0
    return false unless size <= data.size && buffer[0, size] == data[0, size]
    data += size
  end
  data.empty?
end

# Reads *io* to the end, and returns how much there was.
def count_bytes(io : IO) : Int64
  buffer = Bytes.new(16_384)
  total = 0_i64
  while (size = io.read(buffer)) > 0
    total += size
  end
  total
end
