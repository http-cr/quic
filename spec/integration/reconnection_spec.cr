require "spec"

# Integration test: Client connection state management
# Tests that Client properly tracks connection state and enforces close() as final

describe "QUIC Client Connection State" do
  it "tracks connection state correctly" do
    next unless QUICIntegrationHelpers.certificates_available?

    server = QUIC::Server.new do |_, _|
      # No-op handler - just let streams exist
    end

    ssl_ctx = QUICIntegrationHelpers.new_server_ssl_context(alpn: ["h3"])
    addr = server.bind("127.0.0.1", 0, ssl_ctx)

    spawn { server.listen }

    client = QUIC::Client.connect("127.0.0.1", addr.port) do |config|
      config.alpn = ["h3"]
      config.verify_mode = OpenSSL::SSL::VerifyMode::NONE
      config.timeout = 5.seconds
    end

    # Should be connected after handshake completes
    client.connected?.should be_true

    # Can create streams
    stream = client.new_stream
    stream.should_not be_nil
    stream.close

    # Close the client
    client.close

    # Should not be connected
    client.connected?.should be_false

    # Attempting to use after close should raise
    expect_raises(QUIC::ConnectionClosed) do
      client.new_stream
    end

    server.close
  end
end
