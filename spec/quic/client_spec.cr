require "spec"
require "../spec_helper"

private def start_test_server(alpn : Array(String) = ["h3"])
  server = QUIC::Server.new do |stream, _context|
    buffer = Bytes.new(1024)
    count = stream.read(buffer)
    if count > 0
      stream.write(buffer[0, count])
      stream.flush
    end
    stream.close
  end

  ssl_ctx = QUICIntegrationHelpers.new_server_ssl_context(alpn: alpn)
  address = server.bind("127.0.0.1", 0, ssl_ctx)

  spawn { server.listen }
  Fiber.yield

  {server, address}
end

describe QUIC::ClientConfig do
  describe "defaults" do
    it "initializes with safe production defaults" do
      config = QUIC::ClientConfig.new

      config.zero_rtt?.should be_false
      config.session_ticket.should be_nil
      config.alpn.should eq(["h3"])
      config.verify_mode.should eq(OpenSSL::SSL::VerifyMode::PEER)
      config.timeout.should eq(30.seconds)
      config.on_path_change.should be_nil
    end
  end

  describe "options" do
    it "allows configuring ALPN protocols" do
      config = QUIC::ClientConfig.new
      config.alpn = ["echo", "h3"]
      config.alpn.should eq(["echo", "h3"])
    end

    it "allows configuring TLS verify_mode" do
      config = QUIC::ClientConfig.new
      config.verify_mode = OpenSSL::SSL::VerifyMode::NONE
      config.verify_mode.should eq(OpenSSL::SSL::VerifyMode::NONE)
    end

    it "allows configuring handshake timeout" do
      config = QUIC::ClientConfig.new
      config.timeout = 5.seconds
      config.timeout.should eq(5.seconds)
    end

    it "allows configuring 0-RTT and session_ticket" do
      config = QUIC::ClientConfig.new
      config.zero_rtt = true
      config.zero_rtt?.should be_true
      config.session_ticket.should be_nil
    end

    it "stores and invokes the on_path_change callback" do
      config = QUIC::ClientConfig.new
      observed_old : QUIC::PathInfo? = nil
      observed_new : QUIC::PathInfo? = nil

      config.on_path_change do |old_path, new_path|
        observed_old = old_path
        observed_new = new_path
      end

      old_info = QUIC::PathInfo.new(
        Socket::IPAddress.new("127.0.0.1", 40000),
        Socket::IPAddress.new("127.0.0.1", 4433)
      )
      new_info = QUIC::PathInfo.new(
        Socket::IPAddress.new("127.0.0.1", 40001),
        Socket::IPAddress.new("127.0.0.1", 4433)
      )

      if callback = config.on_path_change
        callback.call(old_info, new_info)
      else
        fail "Expected on_path_change callback to be set"
      end

      observed_old.should eq(old_info)
      observed_new.should eq(new_info)
    end
  end
end

describe QUIC::ConnectionClosed do
  it "is a QUIC::Error with a descriptive message" do
    err = QUIC::ConnectionClosed.new
    err.should be_a(QUIC::Error)
    err.message.should eq("Client connection has been explicitly closed")
  end
end

describe QUIC::Client do
  describe ".connect" do
    it "has the expected class method and return type" do
      QUIC::Client.responds_to?(:connect).should be_true
      typeof(QUIC::Client.connect("127.0.0.1", 4433)).should eq(QUIC::Client)
    end

    it "connects to a QUIC server with custom ALPN and VerifyMode::NONE" do
      next unless QUICIntegrationHelpers.certificates_available?

      server, address = start_test_server(alpn: ["echo"])
      client : QUIC::Client? = nil

      begin
        client = QUIC::Client.connect("127.0.0.1", address.port) do |config|
          config.alpn = ["echo"]
          config.verify_mode = OpenSSL::SSL::VerifyMode::NONE
          config.timeout = 5.seconds
        end

        client.connected?.should be_true
        client.endpoint.started?.should be_true
        client.early_data_available?.should be_false
        client.early_data_accepted?.should be_false
        client.wait_for_handshake.should be_nil

        path = client.path
        path.remote.port.should eq(address.port)
        path.local.port.should be > 0
      ensure
        client.try(&.close)
        server.close
      end
    end

    it "opens bidirectional and unidirectional streams and tracks them" do
      next unless QUICIntegrationHelpers.certificates_available?

      server, address = start_test_server(alpn: ["h3"])
      client : QUIC::Client? = nil

      begin
        client = QUIC::Client.connect("127.0.0.1", address.port) do |config|
          config.alpn = ["h3"]
          config.verify_mode = OpenSSL::SSL::VerifyMode::NONE
          config.timeout = 5.seconds
        end

        bidi = client.new_stream(:bidirectional)
        uni = client.new_stream(:unidirectional)

        bidi.bidirectional?.should be_true
        uni.unidirectional?.should be_true
        client.streams.has_key?(bidi.id).should be_true
        client.streams.has_key?(uni.id).should be_true
      ensure
        client.try(&.close)
        server.close
      end
    end

    it "accepts 0-RTT configuration without a saved ticket and falls back to 1-RTT" do
      next unless QUICIntegrationHelpers.certificates_available?

      server, address = start_test_server(alpn: ["h3"])
      client : QUIC::Client? = nil

      begin
        client = QUIC::Client.connect("127.0.0.1", address.port) do |config|
          config.alpn = ["h3"]
          config.verify_mode = OpenSSL::SSL::VerifyMode::NONE
          config.zero_rtt = true
          config.session_ticket = nil
          config.timeout = 5.seconds
        end

        client.connected?.should be_true
        client.early_data_accepted?.should be_false
      ensure
        client.try(&.close)
        server.close
      end
    end
  end

  describe "error handling" do
    it "raises QUIC::HandshakeTimeout when connecting to an unresponsive endpoint" do
      # Bind an unused UDP port without any QUIC server responding on it
      unused_socket = UDPSocket.new
      unused_socket.bind("127.0.0.1", 0)
      unused_port = unused_socket.local_address.port

      begin
        expect_raises(QUIC::HandshakeTimeout) do
          QUIC::Client.connect("127.0.0.1", unused_port) do |config|
            config.verify_mode = OpenSSL::SSL::VerifyMode::NONE
            config.timeout = 250.milliseconds
          end
        end
      ensure
        unused_socket.close
      end
    end

    it "fails handshake when VerifyMode::PEER rejects a self-signed certificate" do
      next unless QUICIntegrationHelpers.certificates_available?

      server, address = start_test_server(alpn: ["h3"])

      begin
        expect_raises(Exception) do
          QUIC::Client.connect("127.0.0.1", address.port) do |config|
            config.alpn = ["h3"]
            config.verify_mode = OpenSSL::SSL::VerifyMode::PEER
            config.timeout = 500.milliseconds
          end
        end
      ensure
        server.close
      end
    end

    it "negotiates when multiple ALPN protocols are offered and one matches" do
      next unless QUICIntegrationHelpers.certificates_available?

      server, address = start_test_server(alpn: ["echo"])
      client : QUIC::Client? = nil

      begin
        client = QUIC::Client.connect("127.0.0.1", address.port) do |config|
          config.alpn = ["h3", "echo"]
          config.verify_mode = OpenSSL::SSL::VerifyMode::NONE
          config.timeout = 5.seconds
        end

        client.connected?.should be_true
      ensure
        client.try(&.close)
        server.close
      end
    end

    it "raises an error when given an invalid IP address" do
      expect_raises(Socket::Error) do
        QUIC::Client.connect("not-a-valid-ip", 4433) do |config|
          config.verify_mode = OpenSSL::SSL::VerifyMode::NONE
          config.timeout = 250.milliseconds
        end
      end
    end

    it "raises QUIC::ConnectionClosed when used after close" do
      next unless QUICIntegrationHelpers.certificates_available?

      server, address = start_test_server(alpn: ["h3"])

      begin
        client = QUIC::Client.connect("127.0.0.1", address.port) do |config|
          config.alpn = ["h3"]
          config.verify_mode = OpenSSL::SSL::VerifyMode::NONE
          config.timeout = 5.seconds
        end

        client.close
        client.connected?.should be_false

        expect_raises(QUIC::ConnectionClosed) { client.new_stream }
        expect_raises(QUIC::ConnectionClosed) { client.streams }
        expect_raises(QUIC::ConnectionClosed) { client.path }
        expect_raises(QUIC::ConnectionClosed) { client.send_datagram("hi".to_slice) }
      ensure
        server.close
      end
    end
  end
end
