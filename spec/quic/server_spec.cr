require "spec"
require "../spec_helper"

# Test handlers for server spec
module ServerSpecHelpers
  class TestHandler
    include QUIC::Handler

    def call(context : QUIC::Context) : Nil
      # Handler implementation
    end
  end

  class Handler1
    include QUIC::Handler

    def call(context : QUIC::Context) : Nil
      call_next(context)
    end
  end

  class Handler2
    include QUIC::Handler

    def call(context : QUIC::Context) : Nil
      # Final handler
    end
  end
end

describe QUIC::Server do
  describe ".new" do
    it "creates a server with a stream handler block" do
      server = QUIC::Server.new do |_, _|
        # Handler block for streams
      end

      server.should be_a(QUIC::Server)
      server.closed?.should be_false
      server.listening?.should be_false
      server.close
    end

    it "accepts a handler class" do
      server = QUIC::Server.new(ServerSpecHelpers::TestHandler.new)
      server.should be_a(QUIC::Server)
      server.close
    end

    it "accepts an array of handlers" do
      server = QUIC::Server.new([
        ServerSpecHelpers::Handler1.new,
        ServerSpecHelpers::Handler2.new,
      ])
      server.should be_a(QUIC::Server)
      server.close
    end
  end

  describe "#bind" do
    it "binds to host:port with TLS config" do
      next unless QUICIntegrationHelpers.certificates_available?

      server = QUIC::Server.new { |_, _| }

      ssl_ctx = QUICIntegrationHelpers.new_server_ssl_context

      addr = server.bind("127.0.0.1", 0, ssl_ctx)

      addr.should be_a(Socket::IPAddress)
      addr.address.should eq("127.0.0.1")
      addr.port.should be > 0
      server.close
    end

    it "allows custom ALPN protocols" do
      next unless QUICIntegrationHelpers.certificates_available?

      server = QUIC::Server.new { |_, _| }

      ssl_ctx = QUICIntegrationHelpers.new_server_ssl_context(alpn: ["custom-protocol"])

      addr = server.bind("127.0.0.1", 0, ssl_ctx)

      addr.should be_a(Socket::IPAddress)
      server.close
    end

    it "supports multiple endpoints" do
      next unless QUICIntegrationHelpers.certificates_available?

      server = QUIC::Server.new { |_, _| }

      ssl_ctx = QUICIntegrationHelpers.new_server_ssl_context

      addr1 = server.bind("127.0.0.1", 0, ssl_ctx)
      addr2 = server.bind("127.0.0.1", 0, ssl_ctx)

      server.addresses.size.should eq(2)
      addr1.port.should_not eq(addr2.port)
      server.close
    end

    it "prevents binding to running server" do
      next unless QUICIntegrationHelpers.certificates_available?

      server = QUIC::Server.new { |_, _| }
      ssl_ctx = QUICIntegrationHelpers.new_server_ssl_context
      server.bind("127.0.0.1", 0, ssl_ctx)

      spawn { server.listen }
      Fiber.yield # Let listen start

      expect_raises(Exception, /running/) do
        ssl_ctx2 = QUICIntegrationHelpers.new_server_ssl_context
        server.bind("127.0.0.1", 0, ssl_ctx2)
      end

      server.close
    end

    it "prevents binding to closed server" do
      next unless QUICIntegrationHelpers.certificates_available?

      server = QUIC::Server.new { |_, _| }
      server.close

      expect_raises(Exception, /closed/) do
        ssl_ctx = QUICIntegrationHelpers.new_server_ssl_context
        server.bind("127.0.0.1", 0, ssl_ctx)
      end
    end
  end

  describe "#listen" do
    it "requires at least one bound endpoint" do
      server = QUIC::Server.new { |_, _| }

      expect_raises(Exception, /no endpoints/) do
        server.listen
      end

      server.close
    end

    it "handles incoming streams via handler block" do
      next unless QUICIntegrationHelpers.certificates_available?

      received = Channel(QUIC::Stream).new

      server = QUIC::Server.new do |stream, _|
        received.send(stream)
      end

      ssl_ctx = QUICIntegrationHelpers.new_server_ssl_context
      addr = server.bind("127.0.0.1", 0, ssl_ctx)

      spawn { server.listen }

      # Create client connection
      client = QUIC::Client.connect("127.0.0.1", addr.port) do |config|
        config.verify_mode = OpenSSL::SSL::VerifyMode::NONE
      end

      # Open a stream from client to trigger handler
      stream = client.new_stream
      stream.puts "Hello"

      # Handler should receive the stream
      server_stream = received.receive
      server_stream.should be_a(QUIC::Stream)

      # Cleanup
      stream.close
      client.close
      server.close
    end

    it "handles multiple streams" do
      next unless QUICIntegrationHelpers.certificates_available?

      received = Channel(QUIC::Stream).new

      server = QUIC::Server.new do |stream, _|
        received.send(stream)
      end

      ssl_ctx = QUICIntegrationHelpers.new_server_ssl_context
      addr = server.bind("127.0.0.1", 0, ssl_ctx)

      spawn { server.listen }

      # Create client connection
      client = QUIC::Client.connect("127.0.0.1", addr.port) do |config|
        config.verify_mode = OpenSSL::SSL::VerifyMode::NONE
      end

      # Open two streams from client
      stream1 = client.new_stream
      stream1.puts "Hello 1"

      stream2 = client.new_stream
      stream2.puts "Hello 2"

      # Handler should receive both streams
      server_stream1 = received.receive
      server_stream2 = received.receive

      server_stream1.should be_a(QUIC::Stream)
      server_stream2.should be_a(QUIC::Stream)

      # Cleanup
      stream1.close
      stream2.close
      client.close
      server.close
    end

    it "prevents re-starting running server" do
      next unless QUICIntegrationHelpers.certificates_available?

      server = QUIC::Server.new { |_, _| }
      ssl_ctx = QUICIntegrationHelpers.new_server_ssl_context
      server.bind("127.0.0.1", 0, ssl_ctx)

      spawn { server.listen }
      Fiber.yield # Let listen start

      expect_raises(Exception, /running/) do
        server.listen
      end

      server.close
    end

    it "convenience method binds and listens in one call" do
      next unless QUICIntegrationHelpers.certificates_available?

      received = Channel(QUIC::Stream).new

      server = QUIC::Server.new do |stream, _|
        received.send(stream)
      end

      # Spawn listen with bind in one call
      ssl_ctx = QUICIntegrationHelpers.new_server_ssl_context
      spawn do
        server.listen("127.0.0.1", 0, ssl_ctx)
      end

      # Wait for server to bind
      Fiber.yield
      sleep 0.1.seconds

      # Get bound address via addresses method
      addr = server.addresses.first

      # Create client connection
      client = QUIC::Client.connect("127.0.0.1", addr.port) do |config|
        config.verify_mode = OpenSSL::SSL::VerifyMode::NONE
      end

      # Open a stream from client to trigger handler
      stream = client.new_stream
      stream.puts "Hello"

      # Handler should receive the stream
      server_stream = received.receive
      server_stream.should be_a(QUIC::Stream)

      # Cleanup
      stream.close
      client.close
      server.close
    end
  end

  describe "#addresses" do
    it "returns array of bound addresses" do
      next unless QUICIntegrationHelpers.certificates_available?

      server = QUIC::Server.new { |_, _| }

      ssl_ctx = QUICIntegrationHelpers.new_server_ssl_context

      addr1 = server.bind("127.0.0.1", 0, ssl_ctx)
      addr2 = server.bind("127.0.0.1", 0, ssl_ctx)

      addrs = server.addresses
      addrs.size.should eq(2)
      addrs[0].should eq(addr1)
      addrs[1].should eq(addr2)

      server.close
    end
  end

  describe "#each_address" do
    it "iterates over bound addresses" do
      next unless QUICIntegrationHelpers.certificates_available?

      server = QUIC::Server.new { |_, _| }

      ssl_ctx = QUICIntegrationHelpers.new_server_ssl_context

      addr1 = server.bind("127.0.0.1", 0, ssl_ctx)
      addr2 = server.bind("127.0.0.1", 0, ssl_ctx)

      collected = [] of Socket::IPAddress
      server.each_address do |addr|
        collected << addr
      end

      collected.size.should eq(2)
      collected[0].should eq(addr1)
      collected[1].should eq(addr2)

      server.close
    end
  end

  describe "#close" do
    it "closes all endpoints" do
      next unless QUICIntegrationHelpers.certificates_available?

      server = QUIC::Server.new { |_, _| }
      ssl_ctx = QUICIntegrationHelpers.new_server_ssl_context
      server.bind("127.0.0.1", 0, ssl_ctx)

      server.close

      server.closed?.should be_true
      server.listening?.should be_false
    end

    it "is idempotent" do
      server = QUIC::Server.new { |_, _| }
      server.close
      server.close # Should not raise

      server.closed?.should be_true
    end
  end
end
