require "spec"
require "file_utils"
require "../src/quic"

module QUICIntegrationHelpers
  # Ephemeral self-signed certificates generated for the test run
  CERT_DIR  = File.tempname("quic_spec_certs")
  CERT_FILE = File.join(CERT_DIR, "server.crt")
  KEY_FILE  = File.join(CERT_DIR, "server.key")

  @@certs_initialized = false

  # Ensure ephemeral self-signed test certificates exist
  def self.ensure_certificates : Bool
    return true if File.exists?(CERT_FILE) && File.exists?(KEY_FILE)
    return false if @@certs_initialized

    @@certs_initialized = true
    Dir.mkdir_p(CERT_DIR)
    status = Process.run(
      "openssl",
      [
        "req", "-x509", "-newkey", "rsa:2048", "-nodes",
        "-keyout", KEY_FILE,
        "-out", CERT_FILE,
        "-days", "1",
        "-subj", "/C=US/ST=Test/L=Test/O=Test/CN=localhost",
      ],
      output: Process::Redirect::Close,
      error: Process::Redirect::Close
    )
    at_exit { FileUtils.rm_rf(CERT_DIR) }
    status.success? && File.exists?(CERT_FILE) && File.exists?(KEY_FILE)
  end

  # Check if certificates are available
  def self.certificates_available? : Bool
    ensure_certificates
  end

  # Create a standard server SSL context for testing
  def self.new_server_ssl_context(
    alpn : Array(String) = ["h3"],
    verify_mode : OpenSSL::SSL::VerifyMode = OpenSSL::SSL::VerifyMode::NONE,
  ) : OpenSSL::SSL::Context::Server
    ssl_ctx = OpenSSL::SSL::Context::Server.new
    ssl_ctx.certificate_chain = CERT_FILE
    ssl_ctx.private_key = KEY_FILE
    ssl_ctx.alpn_protocols = alpn
    ssl_ctx.verify_mode = verify_mode
    ssl_ctx
  end

  # Server/Client test context
  class TestContext
    getter server_endpoint : QUIC::Endpoint
    getter server_session : QUIC::Session?
    getter server_ssl_ctx : OpenSSL::SSL::Context::Server

    getter client_endpoint : QUIC::Endpoint
    getter client_session : QUIC::Session
    getter client_ssl_ctx : OpenSSL::SSL::Context::Client
    getter client_loop : QUIC::TransportLoop

    getter test_port : Int32
    getter remote_address : Socket::IPAddress

    def initialize(port : Int32 = 0, alpn : Array(String) = ["h3"])
      @test_port = port.zero? ? (14567 + Random.rand(1000)) : port
      @remote_address = Socket::IPAddress.new("127.0.0.1", @test_port)

      # Server setup
      @server_ssl_ctx = OpenSSL::SSL::Context::Server.new
      @server_ssl_ctx.certificate_chain = CERT_FILE
      @server_ssl_ctx.private_key = KEY_FILE
      @server_ssl_ctx.verify_mode = OpenSSL::SSL::VerifyMode::NONE
      @server_ssl_ctx.alpn_protocols = alpn

      @server_endpoint = QUIC::Endpoint.new(host: "0.0.0.0", port: @test_port)
      @server_endpoint.start

      @server_session = nil

      # Client setup
      @client_ssl_ctx = OpenSSL::SSL::Context::Client.new
      @client_ssl_ctx.verify_mode = OpenSSL::SSL::VerifyMode::NONE
      @client_ssl_ctx.alpn_protocols = alpn

      @client_endpoint = QUIC::Endpoint.new(host: "0.0.0.0", port: 0)
      @client_endpoint.start

      client_config = QUIC::Config.new(role: QUIC::Session::Role::Client)
      @client_session = QUIC::Session.new(
        endpoint: @client_endpoint,
        remote_address: @remote_address,
        config: client_config,
        ssl_context: @client_ssl_ctx,
        auto_start_transport: false # Manual transport loop for testing
      )

      @client_loop = QUIC::TransportLoop.new(@client_endpoint, @client_session)
    end

    # Process client tick
    def tick_client(now : UInt64 = QUIC.now_ns)
      @client_loop.tick(now)
    end

    # Process server tick (handles initial packet and creates session if needed)
    def tick_server(now : UInt64 = QUIC.now_ns)
      if datagram = @server_endpoint.receive_datagram
        unless @server_session
          create_server_session(datagram)
        end

        if srv = @server_session
          srv.receive_datagram(datagram.payload, datagram.remote)
          srv.send_stream_data
          srv.dequeue_datagrams.each do |response|
            @server_endpoint.send_datagram(response, datagram.remote)
          end
          srv.handle_timeout(now)
          srv.dequeue_datagrams.each do |response|
            @server_endpoint.send_datagram(response, datagram.remote)
          end
        end
      end
    end

    # Run event loop for both client and server
    def run_loop(iterations : Int32 = 300, timeout : Time::Span = 3.seconds, &)
      start_time = Time.instant

      iterations.times do
        break if (Time.instant - start_time) > timeout

        now = QUIC.now_ns
        tick_client(now)

        # Yield to block for custom logic
        result = yield self, now
        break if result == :break

        tick_server(now)
        sleep 5.milliseconds
      end
    end

    # Cleanup resources
    def close
      @server_session.try &.close
      @server_endpoint.close
      @client_session.close
      @client_endpoint.close
    end

    private def create_server_session(datagram)
      # Parse the incoming packet to extract connection IDs
      version_cid = Ngtcp2::LibNgtcp2::VersionCID.new
      result = Ngtcp2::LibNgtcp2.ngtcp2_pkt_decode_version_cid(
        pointerof(version_cid),
        datagram.payload.to_unsafe,
        datagram.payload.size.to_u64,
        0_u64
      )

      if result != 0
        raise "Failed to parse initial packet: error #{result}"
      end

      # For server: client's DCID becomes our SCID, client's SCID becomes our DCID
      # Convert to Bytes for Config
      server_dcid_bytes = Bytes.new(version_cid.scidlen.to_i) { |i| version_cid.scid[i] }
      server_scid_bytes = Bytes.new(version_cid.dcidlen.to_i) { |i| version_cid.dcid[i] }

      server_config = QUIC::Config.new(
        role: QUIC::Session::Role::Server,
        original_dcid: server_scid_bytes, # Original DCID (from client's perspective, which is our SCID)
        server_dcid: server_dcid_bytes,
        server_scid: server_scid_bytes
      )
      server_config.client_chosen_version = version_cid.version

      @server_session = QUIC::Session.new(
        endpoint: @server_endpoint,
        remote_address: datagram.remote,
        config: server_config,
        ssl_context: @server_ssl_ctx,
        auto_start_transport: false # Manual transport loop for testing
      )
    end
  end
end
