# QUIC

A Crystal shard providing high-level QUIC transport protocol support via [ngtcp2](https://github.com/http-cr/ngtcp2).

QUIC is a modern transport protocol that provides multiplexed streams, built-in encryption (TLS 1.3), and connection migration over UDP. This shard offers both high-level convenience APIs (`QUIC::Client`, `QUIC::Server`) and low-level control (`QUIC::Session`, `QUIC::Endpoint`) when needed.

## Features

- **Client and Server** - High-level `QUIC::Client` and `QUIC::Server` APIs
- **Multiplexed Streams** - Efficient concurrent data transfers over a single connection
- **Bidirectional and Unidirectional Streams** - Flexible data flow patterns
- **0-RTT Resumption** - Fast reconnection with session tickets
- **Connection Migration** - Seamlessly switch network paths (WiFi to cellular)
- **TLS 1.3 Integration** - Built-in encryption via OpenSSL (`OpenSSL::SSL::Context`)
- **IO Interface** - Streams implement Crystal's `IO` for familiar read/write operations
- **Session Handlers** - Middleware pattern for processing streams and sessions
- **Datagrams** - Unreliable QUIC DATAGRAM frame delivery (RFC 9221)

## Installation

### System Dependencies

The `http-cr/ngtcp2` shard requires OpenSSL 3.5+ (with QUIC support) and builds or links against `libngtcp2` and `libngtcp2_crypto_ossl`.

**macOS (via Homebrew):**
```bash
brew install openssl@3
```

**Linux (Debian/Ubuntu):**
Install OpenSSL 3.5+ development headers (`libssl-dev`) and C build tools (`cmake`, `pkg-config`).

### Add to shard.yml

```yaml
dependencies:
  quic:
    github: http-cr/quic
```

Then run:

```bash
shards install
```

## Quick Start

### Simple Client

```crystal
require "quic"

# Connect to a QUIC server (blocks until handshake completes)
client = QUIC::Client.connect("127.0.0.1", 4433) do |c|
  c.alpn = ["h3"]
  c.verify_mode = OpenSSL::SSL::VerifyMode::NONE # For self-signed local certs
end

# Open a bidirectional stream (streams implement Crystal's IO)
stream = client.new_stream
stream.puts "Hello, QUIC!"
stream.flush

# Read response
if response = stream.gets
  puts "Received: #{response}"
end

stream.close
client.close
```

### Simple Server

```crystal
require "quic"

# Create OpenSSL server context with certificate, key, and ALPN
ssl_context = OpenSSL::SSL::Context::Server.new
ssl_context.certificate_chain = "examples/certs/server.crt"
ssl_context.private_key = "examples/certs/server.key"
ssl_context.alpn_protocols = ["h3"]

# Create server with a stream handler block (spawned per stream)
server = QUIC::Server.new do |stream, context|
  puts "New stream #{stream.id} from #{context.session.remote_address}"

  buffer = Bytes.new(4096)
  while (bytes_read = stream.read(buffer)) > 0
    stream.write(buffer[0, bytes_read])
    stream.flush
  end
  stream.close
end

address = server.bind("0.0.0.0", 4433, ssl_context)
puts "QUIC server listening on #{address}"
server.listen
```

### Using Session Handlers (Middleware Pattern)

```crystal
require "quic"

class EchoHandler
  include QUIC::Handler

  def call(context : QUIC::Context) : Nil
    stream = context.stream

    buffer = Bytes.new(4096)
    while (bytes_read = stream.read(buffer)) > 0
      stream.write(buffer[0, bytes_read])
      stream.flush
    end
    stream.close

    call_next(context)
  end
end

ssl_context = OpenSSL::SSL::Context::Server.new
ssl_context.certificate_chain = "examples/certs/server.crt"
ssl_context.private_key = "examples/certs/server.key"
ssl_context.alpn_protocols = ["h3"]

server = QUIC::Server.new([
  QUIC::LogHandler.new,
  EchoHandler.new,
])
server.listen("0.0.0.0", 4433, ssl_context)
```

## Advanced Features

### 0-RTT Resumption (Fast Reconnection)

```crystal
# First connection - complete handshake and save the session ticket
client = QUIC::Client.connect("example.com", 443) do |c|
  c.alpn = ["h3"]
end
client.wait_for_handshake
ticket = client.session_ticket
client.close

# Subsequent connection - resume with 0-RTT
client = QUIC::Client.connect("example.com", 443) do |c|
  c.alpn = ["h3"]
  c.zero_rtt = true
  c.session_ticket = ticket
end
```

### Connection Migration

```crystal
client = QUIC::Client.connect("example.com", 443) do |c|
  c.on_path_change do |old_path, new_path|
    puts "Migrated from #{old_path} to #{new_path}"
  end
end

# Manual migration to a new local address
new_local = Socket::IPAddress.new("192.168.1.100", 0)
client.migrate_to(new_local)
```

### Stream Types

```crystal
# Bidirectional stream (both peers can send/receive)
bidi_stream = client.new_stream(:bidirectional)
bidi_stream.write("Request".to_slice)
bidi_stream.flush
response = Bytes.new(1024)
bytes_read = bidi_stream.read(response)

# Unidirectional stream (only initiator sends)
uni_stream = client.new_stream(:unidirectional)
uni_stream.write("One-way message".to_slice)
uni_stream.finish
```

### Datagrams (RFC 9221)

```crystal
client.on_datagram do |data|
  puts "Received datagram: #{String.new(data)}"
end

client.send_datagram("ping".to_slice)
```

## Examples

Generate self-signed certificates for local testing:

```bash
bash examples/generate_certs.sh
```

Then run the echo server and client in separate terminals:

```bash
crystal run examples/simple_server.cr -- 4433
crystal run examples/simple_client.cr -- 127.0.0.1 4433
```

## Development

### Running Tests

```bash
crystal spec
```

### Code Quality

```bash
# Format code
crystal tool format

# Run linter
ameba

# Generate documentation
crystal docs
```

## Contributing

1. Fork it (<https://github.com/http-cr/quic/fork>)
2. Create your feature branch (`git checkout -b my-new-feature`)
3. Write tests for your changes
4. Ensure all tests pass (`crystal spec`)
5. Format code (`crystal tool format`) and run `ameba`
6. Commit your changes (`git commit -am 'Add some feature'`)
7. Push to the branch (`git push origin my-new-feature`)
8. Create a new Pull Request

## License

MIT

## Contributors

- [Stephen Belanger](https://github.com/qard) - creator and maintainer
