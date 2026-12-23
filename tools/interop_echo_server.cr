require "../src/quic"

# External QUIC interop echo server.
#
# Starts a QUIC::Server listening on the specified port with TLS 1.3 and ALPN "echo",
# echoing all data received on bidirectional streams back to the peer.
#
# Usage:
#   crystal run tools/interop_echo_server.cr -- <port> <cert_file> <key_file> [host]

def flush_session(session : QUIC::Session) : Nil
  session.send_stream_data
  session.dequeue_datagrams.each do |datagram|
    session.endpoint.send_datagram(datagram, session.remote_address)
  end
end

def handle_echo_stream(stream : QUIC::Stream, session : QUIC::Session) : Nil
  buffer = Bytes.new(4096)

  loop do
    count = stream.read(buffer)
    if count > 0
      stream.write(buffer[0, count])
      flush_session(session)
    elsif stream.finished_reading?
      break
    else
      sleep 1.millisecond
    end
  end

  stream.close
  flush_session(session)
rescue ex
  STDERR.puts "Stream #{stream.id} error: #{ex.message}"
end

def main
  if ARGV.size < 3
    STDERR.puts "Usage: interop_echo_server <port> <cert_file> <key_file> [host]"
    exit 1
  end

  port = ARGV[0].to_i
  cert_file = ARGV[1]
  key_file = ARGV[2]
  host = ARGV[3]? || "127.0.0.1"

  ssl_context = OpenSSL::SSL::Context::Server.new
  ssl_context.certificate_chain = cert_file
  ssl_context.private_key = key_file
  ssl_context.alpn_protocols = ["echo"]
  ssl_context.verify_mode = OpenSSL::SSL::VerifyMode::NONE

  server = QUIC::Server.new do |stream, context|
    handle_echo_stream(stream, context.session)
  end

  Signal::INT.trap do
    server.close
    exit 0
  end

  Signal::TERM.trap do
    server.close
    exit 0
  end

  address = server.bind(host, port, ssl_context)
  puts "READY #{address}"
  STDOUT.flush

  server.listen
ensure
  server.try(&.close)
end

main
