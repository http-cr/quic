require "../src/quic"

# Simple QUIC client using the high-level Client API
#
# Usage: crystal run examples/simple_client.cr -- <host> <port>
#
# Example: crystal run examples/simple_client.cr -- 127.0.0.1 4433

def main
  if ARGV.size < 2
    puts "Usage: simple_client <host> <port>"
    exit 1
  end

  host = ARGV[0]
  port = ARGV[1].to_i

  if host == "0.0.0.0"
    puts "Error: 0.0.0.0 is not a valid destination address. Use 127.0.0.1 for localhost."
    exit 1
  end

  puts "Connecting to #{host}:#{port}..."

  # Connect to server (blocks until handshake completes)
  client = QUIC::Client.connect(host, port) do |config|
    config.alpn = ["h3"]
    config.verify_mode = OpenSSL::SSL::VerifyMode::NONE
  end

  puts "✅ Connected! Handshake complete."

  # Open a bidirectional stream
  stream = client.new_stream
  puts "📤 Opened stream #{stream.id}"

  # Send message
  message = "Hello from Crystal QUIC client!"
  stream.puts message
  stream.flush
  puts "📤 Sent: \"#{message}\""

  # Read response (echo server should send it back)
  if response = stream.gets
    puts "📨 Received: \"#{response}\""
    puts "\n✅ SUCCESS! Full roundtrip completed!"
  else
    puts "\n⚠️  No response received"
  end

  # Clean up
  stream.close
  client.close

  puts "Client finished"
rescue ex
  puts "\n❌ Error: #{ex.message}"
  exit 1
end

main
