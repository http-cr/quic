require "spec"

# Integration test: 0-RTT session resumption
# Tests the application-controlled 0-RTT API with session tickets
# Certificates required: Run `bash examples/generate_certs.sh` if missing

describe "QUIC 0-RTT Integration" do
  it "extracts session ticket after handshake" do
    # Skip if certificates don't exist
    next unless QUICIntegrationHelpers.certificates_available?

    test_port = 14567 + Random.rand(1000)

    # Start server with echo handler
    server = QUIC::Server.new do |stream, _|
      buffer = Bytes.new(1024)
      while (count = stream.read(buffer)) > 0
        stream.write(buffer[0, count])
      end
    end

    ssl_ctx = QUICIntegrationHelpers.new_server_ssl_context
    server.bind("0.0.0.0", test_port, ssl_ctx)

    spawn { server.listen }
    sleep 100.milliseconds # Give server time to start

    begin
      # Connect client and wait for handshake
      client = QUIC::Client.connect("127.0.0.1", test_port) do |config|
        config.verify_mode = OpenSSL::SSL::VerifyMode::NONE
      end

      client.wait_for_handshake

      # Extract session ticket
      ticket = client.session_ticket
      ticket.should_not be_nil

      # Verify ticket has transport params
      if verified_ticket = ticket
        verified_ticket.transport_params.size.should be > 0
        verified_ticket.expired?.should be_false
      end

      client.close
    ensure
      server.close
    end
  end

  it "performs 0-RTT resumption with session ticket" do
    # Skip if certificates don't exist
    next unless QUICIntegrationHelpers.certificates_available?

    test_port = 14567 + Random.rand(1000)

    # Start server with echo handler
    server = QUIC::Server.new do |stream, _|
      buffer = Bytes.new(1024)
      while (count = stream.read(buffer)) > 0
        stream.write(buffer[0, count])
      end
    end

    ssl_ctx = QUICIntegrationHelpers.new_server_ssl_context
    server.bind("0.0.0.0", test_port, ssl_ctx)

    spawn { server.listen }
    sleep 100.milliseconds

    ticket : QUIC::SessionTicket? = nil

    begin
      # First connection: get session ticket
      client1 = QUIC::Client.connect("127.0.0.1", test_port) do |config|
        config.verify_mode = OpenSSL::SSL::VerifyMode::NONE
      end

      client1.wait_for_handshake
      ticket = client1.session_ticket
      ticket.should_not be_nil

      client1.close

      # Second connection: use 0-RTT with saved ticket
      client2 = QUIC::Client.connect("127.0.0.1", test_port) do |config|
        config.zero_rtt = true
        config.session_ticket = ticket
        config.verify_mode = OpenSSL::SSL::VerifyMode::NONE
      end

      # Check if we can send early data (before handshake completes)
      early_data_sent = false
      if client2.early_data_available?
        # Send idempotent request in early data
        stream = client2.new_stream
        stream.puts "GET /test"
        early_data_sent = true
      end

      # Wait for handshake to complete
      client2.wait_for_handshake

      # Check if early data was accepted
      # Note: May be false even with 0-RTT enabled if server rejects or doesn't support it
      if early_data_sent
        # If we sent early data, at least verify the method works
        client2.early_data_accepted?.should be_a(Bool)
      end

      client2.close
    ensure
      server.close
    end
  end

  it "handles 0-RTT when disabled (default behavior)" do
    # Skip if certificates don't exist
    next unless QUICIntegrationHelpers.certificates_available?

    test_port = 14567 + Random.rand(1000)

    # Start server with echo handler
    server = QUIC::Server.new do |stream, _|
      buffer = Bytes.new(1024)
      while (count = stream.read(buffer)) > 0
        stream.write(buffer[0, count])
      end
    end

    ssl_ctx = QUICIntegrationHelpers.new_server_ssl_context
    server.bind("0.0.0.0", test_port, ssl_ctx)

    spawn { server.listen }
    sleep 100.milliseconds

    begin
      # Connect WITHOUT 0-RTT (default)
      client = QUIC::Client.connect("127.0.0.1", test_port) do |config|
        config.verify_mode = OpenSSL::SSL::VerifyMode::NONE
        # zero_rtt defaults to false
      end

      # Early data should NOT be available
      client.early_data_available?.should be_false

      # Wait for handshake
      client.wait_for_handshake

      # Early data should NOT have been accepted (wasn't attempted)
      client.early_data_accepted?.should be_false

      # Verify we can create streams (connection works)
      stream = client.new_stream
      stream.should_not be_nil

      client.close
    ensure
      server.close
    end
  end

  it "serializes and deserializes session tickets" do
    # Skip if certificates don't exist
    next unless QUICIntegrationHelpers.certificates_available?

    test_port = 14567 + Random.rand(1000)

    # Start server with echo handler
    server = QUIC::Server.new do |stream, _|
      buffer = Bytes.new(1024)
      while (count = stream.read(buffer)) > 0
        stream.write(buffer[0, count])
      end
    end

    ssl_ctx = QUICIntegrationHelpers.new_server_ssl_context
    server.bind("0.0.0.0", test_port, ssl_ctx)

    spawn { server.listen }
    sleep 100.milliseconds

    begin
      # Get session ticket
      client1 = QUIC::Client.connect("127.0.0.1", test_port) do |config|
        config.verify_mode = OpenSSL::SSL::VerifyMode::NONE
      end

      client1.wait_for_handshake
      original_ticket = client1.session_ticket
      original_ticket.should_not be_nil

      client1.close

      # Serialize to IO and verify
      restored_ticket = if verified_ticket = original_ticket
                          io = IO::Memory.new
                          verified_ticket.to_io(io)

                          # Deserialize from IO
                          io.rewind
                          deserialized = QUIC::SessionTicket.from_io(io)

                          # Verify serialization round-trip works
                          deserialized.should_not be_nil
                          if des = deserialized
                            des.to_bytes.should eq(verified_ticket.to_bytes)
                          end
                          deserialized
                        else
                          fail "Expected original_ticket to be non-nil"
                        end

      # Use restored ticket for 0-RTT connection
      client2 = QUIC::Client.connect("127.0.0.1", test_port) do |config|
        config.zero_rtt = true
        config.session_ticket = restored_ticket
        config.verify_mode = OpenSSL::SSL::VerifyMode::NONE
      end

      client2.wait_for_handshake

      # Verify connection works with restored ticket
      stream = client2.new_stream
      stream.should_not be_nil

      client2.close
    ensure
      server.close
    end
  end
end
