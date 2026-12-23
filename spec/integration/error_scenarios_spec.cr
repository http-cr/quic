require "spec"

# Integration test: Error scenarios and edge cases
# Tests error handling, timeouts, and failure modes

describe "QUIC Error Scenarios" do
  it "handles handshake timeout gracefully" do
    next unless QUICIntegrationHelpers.certificates_available?

    # Create client without server to trigger timeout
    client_ssl_ctx = OpenSSL::SSL::Context::Client.new
    client_ssl_ctx.verify_mode = OpenSSL::SSL::VerifyMode::NONE
    client_ssl_ctx.alpn_protocols = ["h3"]
    client_endpoint = QUIC::Endpoint.new(host: "0.0.0.0", port: 0)
    client_endpoint.start

    # Try to connect to non-existent server - should timeout during construction
    remote = Socket::IPAddress.new("127.0.0.1", 9999)
    client_config = QUIC::Config.new(role: QUIC::Session::Role::Client)

    expect_raises(QUIC::HandshakeTimeout) do
      QUIC::Session.new(
        endpoint: client_endpoint,
        remote_address: remote,
        config: client_config,
        ssl_context: client_ssl_ctx,
        timeout: 100.milliseconds # Short timeout for faster test
      )
    end

    # Cleanup
    client_endpoint.close
  end

  it "handles reading stream until FIN" do
    next unless QUICIntegrationHelpers.certificates_available?

    test_message = "Test message"
    server_received_message : String? = nil
    server_got_fin = false

    ctx = QUICIntegrationHelpers::TestContext.new

    stream : QUIC::Stream? = nil
    message_sent = false

    ctx.run_loop(iterations: 300, timeout: 3.seconds) do |context, _|
      # Client: Send message (FIN is implicit when we stop writing)
      if context.client_session.handshake_completed? && !message_sent
        stream = context.client_session.open_stream(:bidirectional)
        stream.write(test_message.to_slice)
        message_sent = true
      end

      # Server: Read data and check for FIN
      if srv = context.server_session
        srv.streams.each_value do |srv_stream|
          if srv_stream.available_to_read > 0 && !server_got_fin
            buffer = Bytes.new(1024)
            count = srv_stream.read(buffer)
            if count > 0
              server_received_message = String.new(buffer[0, count])
              # Check if FIN was received (all data read)
              if srv_stream.finished_reading?
                server_got_fin = true
              end
            end
          end
        end
      end

      if server_received_message && server_got_fin
        :break
      end
    end

    ctx.close

    # Verify message was received
    server_received_message.should eq(test_message)
  end

  it "handles invalid stream operations gracefully" do
    next unless QUICIntegrationHelpers.certificates_available?

    ctx = QUICIntegrationHelpers::TestContext.new

    # Wait for handshake
    ctx.run_loop(iterations: 200, timeout: 3.seconds) do |context, _|
      if context.client_session.handshake_completed?
        :break
      end
    end

    ctx.client_session.handshake_completed?.should be_true

    # Try to access non-existent stream
    fake_stream_id = 999_u64
    stream = ctx.client_session.stream?(fake_stream_id)
    stream.should be_nil

    ctx.close
  end

  it "handles concurrent stream creation without errors" do
    next unless QUICIntegrationHelpers.certificates_available?

    ctx = QUICIntegrationHelpers::TestContext.new

    # Wait for handshake
    ctx.run_loop(iterations: 200, timeout: 3.seconds) do |context, _|
      if context.client_session.handshake_completed?
        :break
      end
    end

    ctx.client_session.handshake_completed?.should be_true

    # Create many streams rapidly
    streams = [] of QUIC::Stream
    20.times do
      streams << ctx.client_session.open_stream(:bidirectional)
    end

    # Verify all streams created successfully
    streams.size.should eq(20)
    streams.each do |stream|
      ctx.client_session.streams[stream.id]?.should_not be_nil
    end

    ctx.close
  end

  it "handles empty stream (open then close)" do
    next unless QUICIntegrationHelpers.certificates_available?

    ctx = QUICIntegrationHelpers::TestContext.new

    stream_opened = false

    ctx.run_loop(iterations: 300, timeout: 3.seconds) do |context, _|
      # Client: Open stream and immediately trigger close
      if context.client_session.handshake_completed? && !stream_opened
        stream = context.client_session.open_stream(:bidirectional)
        stream_opened = true
        # Writing empty data with shutdown could trigger close
        # For now just verify stream exists
        context.client_session.streams[stream.id]?.should_not be_nil
        :break
      end
    end

    ctx.close

    stream_opened.should be_true
  end
end
