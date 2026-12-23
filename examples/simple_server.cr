require "../src/quic"

# Simple QUIC echo server using the high-level Server API
#
# Usage: crystal run examples/simple_server.cr -- <port>
#
# Example: crystal run examples/simple_server.cr -- 4433

def main
  if ARGV.size < 1
    puts "Usage: simple_server <port>"
    exit 1
  end

  port = ARGV[0].to_i
  cert_file = File.expand_path("certs/server.crt", __DIR__)
  key_file = File.expand_path("certs/server.key", __DIR__)

  unless File.exists?(cert_file) && File.exists?(key_file)
    puts "Error: Certificates not found. Run: bash examples/generate_certs.sh"
    exit 1
  end

  puts "Starting QUIC server on port #{port}..."

  ssl_context = OpenSSL::SSL::Context::Server.new
  ssl_context.certificate_chain = cert_file
  ssl_context.private_key = key_file
  ssl_context.alpn_protocols = ["h3"]

  # Create server with stream handler block
  server = QUIC::Server.new do |stream, context|
    puts "📥 New stream #{stream.id} from #{context.session.remote_address}"
    handle_stream(stream)
  end

  address = server.bind("0.0.0.0", port, ssl_context)
  puts "Server listening on #{address}"
  puts "Waiting for connections... (Press Ctrl+C to stop)"

  server.listen
rescue ex
  puts "Server error: #{ex.message}"
ensure
  server.try(&.close)
end

def handle_stream(stream : QUIC::Stream)
  puts "📨 Stream #{stream.id} opened"

  # Echo server: read data and write it back
  buffer = Bytes.new(4096)
  loop do
    count = stream.read(buffer)
    break if count == 0

    data = buffer[0, count]
    message = String.new(data)
    puts "📨 Stream #{stream.id}: \"#{message}\" (#{count} bytes)"

    # Echo back
    stream.write(data)
    stream.flush
    puts "📤 Stream #{stream.id}: Echoed #{count} bytes"

    # Check if stream is finished
    break if stream.finished_reading?
  end

  puts "✅ Stream #{stream.id} complete"
rescue ex
  puts "Stream error: #{ex.message}"
ensure
  stream.close
end

Process.on_terminate do
  puts "\nShutting down server..."
  exit 0
end

main
