require "spec"
require "../spec_helper"

# Test stream limit enforcement
# Ensures that Session respects max_streams_bidi and max_streams_uni limits

describe "QUIC::Session stream limits" do
  it "enforces bidirectional stream limit" do
    next unless QUICIntegrationHelpers.certificates_available?

    # Create server with no-op handler
    server = QUIC::Server.new do |_, _|
      # No-op handler - just let streams exist
    end

    ssl_ctx = QUICIntegrationHelpers.new_server_ssl_context
    addr = server.bind("127.0.0.1", 0, ssl_ctx)

    spawn { server.listen }

    client = QUIC::Client.connect("127.0.0.1", addr.port) do |config|
      config.verify_mode = OpenSSL::SSL::VerifyMode::NONE
    end

    # Default limit is 100 bidirectional streams
    # We'll open streams until we hit the limit
    streams = [] of QUIC::Stream

    # Open streams up to the limit (100)
    100.times do
      stream = client.new_stream(:bidirectional)
      streams << stream
    end

    # Attempting to open one more should raise StreamLimitExceeded
    expect_raises(QUIC::StreamLimitExceeded) do
      client.new_stream(:bidirectional)
    end

    # Cleanup
    streams.each(&.close)
    client.close
    server.close
  end

  it "enforces unidirectional stream limit" do
    next unless QUICIntegrationHelpers.certificates_available?

    server = QUIC::Server.new do |_|
      # Let session run
    end

    ssl_ctx = QUICIntegrationHelpers.new_server_ssl_context
    addr = server.bind("127.0.0.1", 0, ssl_ctx)

    spawn { server.listen }

    client = QUIC::Client.connect("127.0.0.1", addr.port) do |config|
      config.verify_mode = OpenSSL::SSL::VerifyMode::NONE
    end

    # Default limit is 100 unidirectional streams
    streams = [] of QUIC::Stream

    # Open streams up to the limit (100)
    100.times do
      stream = client.new_stream(:unidirectional)
      streams << stream
    end

    # Attempting to open one more should raise StreamLimitExceeded
    expect_raises(QUIC::StreamLimitExceeded) do
      client.new_stream(:unidirectional)
    end

    # Cleanup
    streams.each(&.close)
    client.close
    server.close
  end

  it "allows opening streams when under limit" do
    next unless QUICIntegrationHelpers.certificates_available?

    server = QUIC::Server.new do |_|
      # Let session run
    end

    ssl_ctx = QUICIntegrationHelpers.new_server_ssl_context
    addr = server.bind("127.0.0.1", 0, ssl_ctx)

    spawn { server.listen }

    client = QUIC::Client.connect("127.0.0.1", addr.port) do |config|
      config.verify_mode = OpenSSL::SSL::VerifyMode::NONE
    end

    # Should be able to open streams under the limit
    stream1 = client.new_stream(:bidirectional)
    stream1.should_not be_nil

    stream2 = client.new_stream(:unidirectional)
    stream2.should_not be_nil

    # Cleanup
    stream1.close
    stream2.close
    client.close
    server.close
  end

  it "provides clear error message on limit exceeded" do
    next unless QUICIntegrationHelpers.certificates_available?

    server = QUIC::Server.new do |_|
      # Let session run
    end

    ssl_ctx = QUICIntegrationHelpers.new_server_ssl_context
    addr = server.bind("127.0.0.1", 0, ssl_ctx)

    spawn { server.listen }

    client = QUIC::Client.connect("127.0.0.1", addr.port) do |config|
      config.verify_mode = OpenSSL::SSL::VerifyMode::NONE
    end

    # Open maximum bidirectional streams
    streams = [] of QUIC::Stream
    100.times do
      streams << client.new_stream(:bidirectional)
    end

    # Error message should mention:
    # - Type of stream (bidirectional/unidirectional)
    # - The limit value
    begin
      client.new_stream(:bidirectional)
      fail "Expected StreamLimitExceeded to be raised"
    rescue ex : QUIC::StreamLimitExceeded
      message = ex.message || ""
      message.should contain("bidirectional")
      message.should contain("limit")
      message.should contain("100")
    end

    # Cleanup
    streams.each(&.close)
    client.close
    server.close
  end
end
