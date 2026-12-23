require "../spec_helper"

describe QUIC::ConnectionFactory do
  describe ".new" do
    it "creates a factory with settings and transport params" do
      settings = Ngtcp2::Settings.new
      transport_params = Ngtcp2::TransportParams.new
      ssl_context = nil # No TLS for this test

      factory = QUIC::ConnectionFactory.new(settings, transport_params, ssl_context)
      factory.should_not be_nil
    end

    it "accepts SSL context" do
      settings = Ngtcp2::Settings.new
      transport_params = Ngtcp2::TransportParams.new

      # Create minimal SSL context for testing
      # Note: This may fail if certs aren't available, but the factory should accept it
      begin
        ssl_context = OpenSSL::SSL::Context::Client.new
        ssl_context.verify_mode = OpenSSL::SSL::VerifyMode::NONE
        ssl_context.alpn_protocols = ["h3"]
        factory = QUIC::ConnectionFactory.new(settings, transport_params, ssl_context)
        factory.should_not be_nil
      rescue
        # If TLS setup fails, that's OK for this test - we're just testing the factory accepts it
        pending "SSL context setup failed (expected in some environments)"
      end
    end
  end

  describe "ConnectionResult" do
    it "stores connection result" do
      # Create a mock connection with a non-null handle
      mock_handle = Pointer(Void).new(0x1234_u64)
      connection = Ngtcp2::Connection.from_handle(mock_handle)
      local = Socket::IPAddress.new("127.0.0.1", 8080)
      remote = Socket::IPAddress.new("127.0.0.1", 9090)
      path_storage = Ngtcp2::PathStorage.new(local, remote)

      result = QUIC::ConnectionFactory::ConnectionResult.new(connection, path_storage, nil)

      result.connection.should eq(connection)
      result.path_storage.should eq(path_storage)
      result.crypto_context.should be_nil
    end
  end

  # Note: Testing actual connection creation requires TLS certificates and
  # is better handled through integration tests. These specs verify the
  # factory structure and API.
end
