# The client for tools/interop.sh:
#
#     interop_client HOST PORT CA_CERTIFICATE SERVER_NAME
#
# Raises at the first check that fails.
require "./support/interop"

private LIMIT = 30.seconds

private def check(condition, message = "Check failed", line = __LINE__) : Nil
  raise "#{message} (line #{line})" unless condition
end

private def command(session, name : Char, data = Bytes.empty) : QUIC::Stream
  stream = session.open_stream(timeout: LIMIT)
  stream.read_timeout = stream.write_timeout = LIMIT
  stream << name
  stream.write(data)
  stream
end

private def check_echo(session, data : Bytes) : Nil
  stream = command(session, 'E')
  spawn do
    stream.write(data)
    stream.close_write
  end
  check stream.getb_to_end == data, "The echo differs"
  stream.close
end

# What the server says on a stream of its own.
private def report(session) : String
  stream = session.accept_stream(LIMIT) || raise "The connection is over"
  check stream.kind.unidirectional?
  stream.read_timeout = LIMIT
  stream.gets_to_end
end

private def expect_error(type : T.class, & : ->) : T forall T
  yield
  raise "Expected #{type}"
rescue error : T
  error
end

host, port, ca, server_name = ARGV
port = port.to_i
context = OpenSSL::SSL::Context::Client.new
context.ca_certificates = ca
client = QUIC::Client.new(alpn: {Interop::ALPN}, tls: context)
STDOUT.sync = true

client.connect(host, port, server_name: server_name) do |session|
  check session.alpn == Interop::ALPN
  results = Channel(Exception?).new
  Interop::STREAMS.times do |seed|
    spawn do
      check_echo(session, Interop.payload(Interop::STREAM_SIZE, seed))
      results.send(nil)
    rescue error
      results.send(error)
    end
  end
  Interop::STREAMS.times { results.receive.try { |error| raise error } }
  session.update_keys
  check_echo(session, "after".to_slice)
  session.wait_session_ticket(LIMIT)
end
puts "ok transfers #{Interop::STREAMS} streams of #{Interop::STREAM_SIZE} bytes, and updates keys"

client.connect(host, port, server_name: server_name) do |session|
  check session.resumed?
  before = session.local_address
  session.migrate
  check session.local_address != before
  check_echo(session, Interop.payload(100_000, 7))
end
puts "ok resumes the session, and moves to another port"

client.connect(host, port, server_name: server_name) do |session|
  stream = command(session, 'R')
  check expect_error(QUIC::StreamReset) { stream.gets_to_end }.code == Interop::RESET_CODE
  stream.close
  stream = command(session, 'S')
  check expect_error(QUIC::StopSending) { loop { stream.write(Bytes.new(10_000)) } }.code == Interop::STOP_CODE
  stream.close
  puts "ok is told that the server resets and stops streams"

  stream = command(session, 'T')
  stream.read_fully(Bytes.new(20_000))
  stream.stop_sending(11)
  check report(session) == "stop 11"
  stream.close
  stream = command(session, 'W', Bytes.new(5000))
  # Until then, a reset would discard the command.
  stream.read_char
  stream.reset(12)
  check report(session) == "reset 12"
  stream.close
  puts "ok tells the server that it resets and stops streams"

  session.send_datagram("unreliable".to_slice)
  check session.receive_datagram(LIMIT) == "unreliable".to_slice
  puts "ok exchanges datagrams"

  command(session, 'C')
  reason = session.wait_closed(LIMIT)
  check reason.kind.remote? && reason.application?
  check({reason.code, reason.message} == {Interop::CLOSE_CODE, Interop::CLOSE_REASON})
  puts "ok is told why the server closed the connection"
end

client.connect(host, port, server_name: server_name, &.wait_session_ticket(LIMIT))
client.connect(host, port, server_name: server_name, early_data: true) do |session|
  check !session.established?
  check_echo(session, "early".to_slice)
  session.wait_established(LIMIT)
  check session.early_data_status.accepted?
end
puts "ok sends early data"

config = QUIC::Config.new
config.versions = {0x1a2a3a4a_u32, Ngtcp2::QUIC_V1}
QUIC::Client.new(alpn: {Interop::ALPN}, tls: context, config: config).connect(host, port, server_name: server_name) do |session|
  check_echo(session, "negotiated".to_slice)
end
puts "ok negotiates the version"

# Contexts cannot be shared by clients with other protocols.
context = OpenSSL::SSL::Context::Client.new
context.ca_certificates = ca
other = QUIC::Client.new(alpn: {"other"}, tls: context)
expect_error(QUIC::ConnectionError) { other.connect(host, port, server_name: server_name) }
expect_error(QUIC::CertificateError) { client.connect(host, port, server_name: "wrong.example") }
puts "ok is refused without a common protocol, and refuses another name"
puts "PASSED"
