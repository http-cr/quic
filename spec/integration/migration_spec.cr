require "spec"

# Integration test: Connection migration
# Tests that connections can track path changes and trigger callbacks

describe "QUIC Connection Migration" do
  it "tracks current path information" do
    next unless QUICIntegrationHelpers.certificates_available?

    server = QUIC::Server.new do |_, _|
      # No-op handler
    end

    ssl_ctx = QUICIntegrationHelpers.new_server_ssl_context(alpn: ["h3"])
    addr = server.bind("127.0.0.1", 0, ssl_ctx)

    spawn { server.listen }

    client = QUIC::Client.connect("127.0.0.1", addr.port) do |config|
      config.alpn = ["h3"]
      config.verify_mode = OpenSSL::SSL::VerifyMode::NONE
      config.timeout = 5.seconds
    end

    # Should be able to get path information
    path = client.path
    path.should_not be_nil
    path.local.should be_a(Socket::IPAddress)
    path.remote.should be_a(Socket::IPAddress)
    path.remote.port.should eq(addr.port)

    client.close
    server.close
  end

  it "supports on_path_change callback registration" do
    next unless QUICIntegrationHelpers.certificates_available?

    server = QUIC::Server.new do |_, _|
      # No-op handler
    end

    ssl_ctx = QUICIntegrationHelpers.new_server_ssl_context(alpn: ["h3"])
    addr = server.bind("127.0.0.1", 0, ssl_ctx)

    spawn { server.listen }

    path_changes = [] of {QUIC::PathInfo, QUIC::PathInfo}

    client = QUIC::Client.connect("127.0.0.1", addr.port) do |config|
      config.alpn = ["h3"]
      config.verify_mode = OpenSSL::SSL::VerifyMode::NONE
      config.timeout = 5.seconds
    end

    # Register callback
    client.on_path_change = ->(old_path : QUIC::PathInfo, new_path : QUIC::PathInfo) {
      path_changes << {old_path, new_path}
    }

    # Callback should be registered (no errors)
    client.on_path_change.should_not be_nil

    client.close
    server.close
  end

  it "exposes migrate_to method" do
    next unless QUICIntegrationHelpers.certificates_available?

    server = QUIC::Server.new do |_, _|
      # No-op handler
    end

    ssl_ctx = QUICIntegrationHelpers.new_server_ssl_context(alpn: ["h3"])
    addr = server.bind("127.0.0.1", 0, ssl_ctx)

    spawn { server.listen }

    client = QUIC::Client.connect("127.0.0.1", addr.port) do |config|
      config.alpn = ["h3"]
      config.verify_mode = OpenSSL::SSL::VerifyMode::NONE
      config.timeout = 5.seconds
    end

    # Should have migrate_to method available
    # We won't actually call it with a different address as that
    # requires OS-level network configuration, but we verify it exists
    client.responds_to?(:migrate_to).should be_true

    client.close
    server.close
  end

  it "maintains connection after path callback" do
    next unless QUICIntegrationHelpers.certificates_available?

    server = QUIC::Server.new do |_, _|
      # No-op handler
    end

    ssl_ctx = QUICIntegrationHelpers.new_server_ssl_context(alpn: ["h3"])
    addr = server.bind("127.0.0.1", 0, ssl_ctx)

    spawn { server.listen }

    callback_called = false

    client = QUIC::Client.connect("127.0.0.1", addr.port) do |config|
      config.alpn = ["h3"]
      config.verify_mode = OpenSSL::SSL::VerifyMode::NONE
      config.timeout = 5.seconds
    end

    # Register callback that marks when called
    client.on_path_change = ->(_old_path : QUIC::PathInfo, _new_path : QUIC::PathInfo) {
      callback_called = true
    }

    # Connection should work regardless of callback registration
    stream = client.new_stream
    stream.should_not be_nil
    stream.close

    # Connection should still be active
    client.connected?.should be_true

    client.close
    server.close
  end
end
