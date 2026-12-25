# The server for tools/interop.sh:
#
#     interop_server HOST PORT CERTIFICATE KEY [--retry]
require "./support/interop"

private def report(session, text) : Nil
  session.open_stream(:unidirectional, &.<<(text))
end

private def serve(session, stream) : Nil
  case stream.read_char
  when 'E' then IO.copy(stream, stream)
  when 'R' then stream.reset(Interop::RESET_CODE)
  when 'S' then stream.stop_sending(Interop::STOP_CODE)
  when 'C' then session.close(Interop::CLOSE_CODE, Interop::CLOSE_REASON)
  when 'T'
    begin
      loop { stream.write(Bytes.new(10_000)) }
    rescue error : QUIC::StopSending
      report(session, "stop #{error.code}")
    end
  when 'W'
    stream << 'w'
    begin
      stream.gets_to_end
    rescue error : QUIC::StreamReset
      report(session, "reset #{error.code}")
    end
  end
ensure
  stream.close
end

retry = !ARGV.delete("--retry").nil?
host, port, certificate, key = ARGV
context = OpenSSL::SSL::Context::Server.new
context.certificate_chain = certificate
context.private_key = key

config = QUIC::Config.new
config.early_data = true
config.address_validation = :always if retry
server = QUIC::Server.new(context, config)
server.handle(Interop::ALPN) do |session|
  puts "CONNECTED #{session.inspect} resumed=#{session.resumed?}"
  spawn do
    while datagram = session.receive_datagram
      session.send_datagram(datagram)
    end
  end
  while stream = session.accept_stream
    spawn serve(session, stream)
  end
  puts "CLOSED #{session.close_reason}"
end
server.bind(host, port.to_i)
STDOUT.sync = true
puts "READY"
server.listen
