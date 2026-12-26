# QUIC

The QUIC transport protocol (RFC 9000, 9001, 9002, 9221, 9369) for Crystal:
connections over UDP with TLS 1.3 and many independent streams, each of which is an
`IO`. Built on [ngtcp2](https://github.com/http-cr/ngtcp2).

- `QUIC::Client` and `QUIC::Server` for any application protocol (ALPN)
- Certificates are verified by default, or by your own code (pinning)
- Streams with backpressure in both directions, priorities, resets with codes, and
  timeouts
- Unreliable datagrams
- Errors that tell why a connection ended, and wake everyone who waits for it
- Session resumption and early data (0-RTT)
- Migration to other networks, NAT rebinding, IPv6, "happy eyeballs"
- Address validation (Retry), stateless reset, version negotiation, path MTU
  discovery, key update

## Installation

```yaml
dependencies:
  quic:
    github: http-cr/quic
    version: ~> 1.0
```

Requires Crystal 1.22.1 or later, Linux or macOS. `shards install` uses the system's
OpenSSL 3.5 or later and ngtcp2 if there are any, and builds them otherwise, which
needs a C compiler, CMake, patch and Perl. See the
[ngtcp2 shard](https://github.com/http-cr/ngtcp2#installation) for details.

## Usage

This program is a server and its client. It needs a certificate for `localhost`,
and that of the authority that issued it.

```crystal
require "quic"

context = OpenSSL::SSL::Context::Server.new
context.certificate_chain = "server.crt"
context.private_key = "server.key"

server = QUIC::Server.new(context)
server.handle("shout") do |session|
  # Each stream in a fiber of its own, until the connection is over.
  session.handle_streams do |stream|
    stream << stream.gets_to_end.upcase
  end
end
address = server.bind("localhost", 0)
spawn { server.listen }

context = OpenSSL::SSL::Context::Client.new
context.ca_certificates = "ca.crt"

client = QUIC::Client.new(alpn: {"shout"}, tls: context)
client.connect("localhost", address.port) do |session|
  session.open_stream do |stream|
    stream << "hello"
    stream.close_write # The server waits for the end.
    puts stream.gets_to_end
  end
end

server.close
```

It prints:

```text
HELLO
```

`shout` is the name of the application protocol, on which both sides have to agree.
A server can have handlers for several.

### Streams

A `QUIC::Stream` is an `IO`. The two directions end separately: `#close_write` ends
yours, and reading returns 0 (or nil) when the peer has ended its own. `#close` ends
both. **Close every stream**, or the peer cannot open others after a while.

```crystal
def upload(session : QUIC::Session, file : IO) : String
  session.open_stream do |stream|
    IO.copy(file, stream) # Waits when the server is slow.
    stream.close_write
    stream.gets_to_end
  end
rescue error : QUIC::StopSending
  "The server does not want it: #{error.code}"
rescue error : QUIC::StreamReset
  "The server gave up: #{error.code}"
rescue error : QUIC::ConnectionError
  "No connection: #{error.reason}"
end
```

The other side gets the streams from `Session#accept_stream`, one by one.
`#handle_streams`, as in the program above, runs a block in a fiber for each. `#each_stream`
does not start fibers; it is for streams that are handled one at a time:

```crystal
def log(session : QUIC::Session, output : IO) : Nil
  session.each_stream do |stream|
    IO.copy(stream, output)
    stream.close
  end
end
```

Better do not write such a loop yourself. A fiber started in
`while stream = session.accept_stream` uses the variable `stream` of the loop, which has
the next stream already when the fiber begins.

A reset never looks like the end of the stream. `QUIC::StreamKind::Unidirectional`
streams go one way only.

```crystal
def push(session : QUIC::Session, data : Bytes) : Nil
  stream = session.open_stream(:unidirectional)
  # Goes first; and among its equals, does not take turns.
  stream.priority = QUIC::Priority.new(0, incremental: false)
  stream.write_timeout = 10.seconds
  stream.write(data)
  stream.close
rescue IO::TimeoutError
  stream.try &.reset(1)
end
```

Writing waits as long as the connection lasts if the peer does not take the data,
unless there is a `#write_timeout`. `Session#open_stream` and `#send_datagram` have a
timeout, too, and can be cancelled from another fiber by closing the channel passed as
`cancel`.

A handler that works on an answer for a while can learn meanwhile that the peer has
given up. `#wait_closed` returns when the stream is over in both directions, and raises
when either side of it is reset:

```crystal
def answer(stream : QUIC::Stream, work : Channel(String), cancel : Channel(Nil)) : Nil
  spawn do
    stream.wait_closed
  rescue IO::Error
    cancel.close
  end
  select
  when result = work.receive
    stream << result
  when cancel.receive?
    # Nobody wants it any more.
  end
end
```

If a stream is reset right after it was opened, the peer may never learn what it was for.
A [draft](https://datatracker.ietf.org/doc/html/draft-ietf-quic-reliable-stream-reset-11)
solves this. When both sides have it enabled, `#reset` can promise that the beginning
arrives:

```crystal
config = QUIC::Config.new
config.reliable_resets = true
```

```crystal
def give_up(stream : QUIC::Stream, header : String) : Nil
  stream.reset(1, reliable_size: header.bytesize)
end
```

Released versions of ngtcp2 cannot do this, but the one that `shards install` builds can.
If your system has an ngtcp2, run `NGTCP2_BUNDLED=1 shards install`. `Config#reliable_resets?`
stays false otherwise, and `Session#reliable_resets?` tells whether the peer takes part.

### Datagrams

They arrive or not, in any order, and are not sent again.

```crystal
def ping(session : QUIC::Session) : Bool
  session.send_datagram("ping".to_slice)
  session.receive_datagram(timeout: 1.second) == "pong".to_slice
rescue IO::TimeoutError
  false
end
```

`Session#max_datagram_size` tells how large they can be, and is nil if the peer does
not support them. When the application is too slow, the oldest are dropped.

### Protocols on top

A protocol with a flow control of its own, for groups of streams for example, can follow
what arrives, what is read and what is dropped with a `QUIC::Stream::Meter`, which is given
to `Stream#meter=`. `Stream#write_some` writes as much as there is room for.

```crystal
class Counter
  include QUIC::Stream::Meter

  def received(arrived : Int64, taken : Int64) : Nil
    # The peer has sent `arrived` bytes on the stream, and `taken` of them were read.
  end
end
```

`Session#export_keying_material` derives secrets that both sides share from the TLS
handshake (RFC 8446, section 7.5).

### Trusting servers

The certificate must be for the name given to `Client#connect`, or its
`server_name`, and issued by an authority that the TLS context trusts. By default
those are the authorities of the system. To trust a particular certificate instead:

```crystal
fingerprint = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08".hexbytes
client = QUIC::Client.new(alpn: {"shout"}, verify_certificate: ->(certificate : QUIC::Certificate) {
  certificate.fingerprint == fingerprint
})
```

A TLS context can be shared by several clients or servers, and used for HTTPS over TCP
as well. Do not change it while it is in use.

### Several hosts

A server can have a context for each of its names. With the verify mode of the context
it decides which hosts demand certificates of clients, and from which authorities:

```crystal
def add_internal_host(server : QUIC::Server) : Nil
  context = OpenSSL::SSL::Context::Server.new
  context.certificate_chain = "other.crt"
  context.private_key = "other.key"
  context.ca_certificates = "ca.crt"
  context.verify_mode = OpenSSL::SSL::VerifyMode::PEER | OpenSSL::SSL::VerifyMode::FAIL_IF_NO_PEER_CERT
  server.add_host("internal.example", context)
end
```

`Session#server_name` tells handlers which one the client asked for.

### Ending connections

When a connection ends, everyone who waits wakes up: `#accept_stream` and
`#receive_datagram` return nil, everything else raises `QUIC::ConnectionError`. Its
`#reason`, also `Session#close_reason`, has the kind, the code and the message.

`Session#close` ends the connection at once, and data on its way is lost. `#drain`
waits until the peer has all of it. The block of `Client#connect` and the handlers of
a server do both at the end.

To stop a server gently:

```crystal
def stop(server : QUIC::Server) : Nil
  server.stop_accepting
  # Here, tell clients to finish, in the way of the application protocol.
  server.drain(30.seconds)
  server.close
end
```

### Early data

A client that comes back can send data together with the first packet. **An attacker
can record such data, and make the server receive it again.** Use it only for what
does no harm if done twice. The server has to allow it with `Config#early_data=`.

```crystal
def ask_quickly(client : QUIC::Client) : String?
  client.connect("localhost", 4433, early_data: true) do |session|
    ask = -> {
      session.open_stream do |stream|
        stream << "hello"
        stream.close_write
        stream.gets_to_end
      end
    }
    begin
      ask.call
    rescue QUIC::EarlyDataRejected
      # The server does not know the client any more. The handshake goes on.
      session.wait_established
      ask.call
    end
  end
end
```

`Stream#early_data?` tells the server which streams could be such a replay. OpenSSL
accepts each ticket only once per process, but several servers with the same ticket
keys, or one that was restarted, cannot know. Early datagrams are dropped by default
even when `Config#early_data?` is true; enable `Config#early_datagrams=` only if you
inspect the early flag via the block overload of `Session#receive_datagram` or if
replayed datagrams are harmless.

### Configuration

`QUIC::Config` has the limits and timeouts, for `Client.new` and `Server.new`:

```crystal
config = QUIC::Config.new
config.max_streams_bidi = 1000                 # that the peer may have open
config.idle_timeout = 1.minute                 # without hearing of the peer
config.keep_alive_interval = 20.seconds        # keeps NATs open; off by default
config.max_connections = 50_000                # of a server
config.secret = QUIC::TokenSecret.new(Bytes.new(32)) # stateless resets after a restart
```

#### Memory

Data waits in memory if the application does not read it, or if the peer does not take
what was written. Every stream has limits for both, so that a slow one holds up neither
others nor the connection:

| | Default | |
|---|---|---|
| `stream_window` | 256 KB | per stream, received and not read |
| `max_stream_window` | 8 MB | the same, for streams that are read as fast as data arrives |
| `connection_window` | 512 KB | per connection, on the way from the peer |
| `max_connection_window` | 16 MB | the same for fast ones, and by how much the windows of all streams can grow together |
| `send_buffer_size` | 128 KB | per stream, written and not sent |
| `send_window` | 16 MB | per connection, sent and not acknowledged |
| `memory_limit` | 512 MB | all of this together, for all connections of a server or client |

`memory_limit` is what counts when many connections, or malicious ones, need a lot. A
connection can take no more of it than it leaves for others, so one alone gets at most
half. But memory that is in use is not taken back: a few dozen connections that ask for
a lot and read nothing can use up nearly all of it. Every connection has
`connection_window` for receiving and 4 KB per stream for sending in addition. So the
others still get on then, but slowly: with 4 KB per stream and round trip. Limit the
connections per client in front of the server, or set `write_timeout` for streams, if
that matters. A server holds at most

    memory_limit + connections × (connection_window + streams × 4 KB + queues)

where `queues` covers per-connection datagram queues (`datagram_receive_queue` and
`datagram_send_queue`, up to ~370 KB with defaults when datagrams are enabled) and
`packet_queue` (up to ~1.5 MB). With the defaults, this is 512 MB plus roughly 1.5–3.5 MB
for every connection that leaves streams and queues full. If that is too much for
`max_connections`, 10 000 by default, lower the number of connections or streams, or the
window. The garbage collector needs additional memory, usually about as much again.

When the memory is used up, peers have to wait until the application has read what they
sent before. Then streams that are not read do hold up others of their connection, once
they have about three quarters of `connection_window`.

Datagrams and packets have limits of their own: `datagram_receive_queue`,
`datagram_send_queue` and `packet_queue`, all per connection.

All connections of a server share the buffer of its socket. Linux allows only 208 KB by
default, whatever `socket_buffer_size` says, so a busy server loses many packets. Allow
more:

```sh
sysctl -w net.core.rmem_max=4194304 net.core.wmem_max=4194304
```

## Concurrency

A connection that is shared by many tasks may be of no use any more although nobody
has noticed, because the peer was restarted, for example. After waiting in vain,
`Session#silent_since?` tells whether that is so.

To save fibers, a single one can wait for new streams, datagrams, and data of some
streams, with `Session#next_arrival`.

All methods can be called from any fiber, also in parallel. Every connection has a
fiber that does its work, and a lock that nobody holds while waiting. So a slow
handler, certificate verifier or connection does not hold up any other.

With several threads in the execution context, connections are spread over them,
while a single connection does not get faster:

```crystal
Fiber::ExecutionContext.default.resize(System.cpu_count.to_i)
```

The garbage collector of Crystal 1.22 can get stuck when a program that has had thousands
of fibers at once allocates about 8 to 16 megabytes in one piece: it looks for a place
forever ([bdwgc#691](https://github.com/bdwgc/bdwgc/issues/691)). This has nothing to do
with QUIC, but servers have many fibers. It happens most often on x86-64 Linux. Two things
help:

* Read and write large bodies in parts, for example with `IO.copy`, instead of
  `gets_to_end`.
* Limit the heap with the environment variable `GC_MAXIMUM_HEAP_SIZE`, for example
  `GC_MAXIMUM_HEAP_SIZE=4G`. This prevented it in all our tests. The program fails when it
  needs more than that, so leave enough room.

Earlier versions of Crystal than 1.22.1 are not supported because their mutexes and
timeouts have bugs
([#17063](https://github.com/crystal-lang/crystal/pull/17063),
[#17640](https://github.com/crystal-lang/crystal/pull/17640)) that corrupt memory
under load.

## Limitations

- No Windows.
- A server bound to `0.0.0.0` or `::` answers from the address that the system
  prefers. If the machine has several, bind to each.
- Packets are sent one by one, without segmentation offload, and without ECN marks in either direction.
- Servers cannot announce a preferred address.
- The end of a connection by a client that is not established yet carries no
  application code (RFC 9000 section 10.2.3).

## Development

```sh
shards install
crystal spec
crystal tool format --check src spec tools
ameba src spec tools
```

The specs use UDP sockets of the loopback interface, and a proxy that loses,
duplicates and reorders packets. They also run the examples in this file and in the
documentation.

| Tool | |
|---|---|
| `tools/interop.sh` | tests against [aioquic](https://github.com/aiortc/aioquic) in both directions |
| `tools/soak.cr` | thousands of connections on several threads, looking for leaks and damaged data |
| `tools/benchmark.cr` | measures throughput, latency, memory and idle CPU time |

## Contributing

1. Fork it (<https://github.com/http-cr/quic/fork>)
2. Create your feature branch (`git checkout -b my-new-feature`)
3. Commit your changes with specs (`git commit -am 'Add some feature'`)
4. Push to the branch (`git push origin my-new-feature`)
5. Create a new pull request

## Contributors

- [Stephen Belanger](https://github.com/Qard) - creator and maintainer

## License

MIT, see [LICENSE](LICENSE).
