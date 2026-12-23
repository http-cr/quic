require "spec"

# Integration test: Echo server with bidirectional communication
# Certificates required: Run `bash examples/generate_certs.sh` if missing

describe "QUIC Echo Integration" do
  it "completes full echo roundtrip" do
    # Skip if certificates don't exist (can generate with examples/generate_certs.sh)
    next unless QUICIntegrationHelpers.certificates_available?

    test_message = "Hello from QUIC integration test!"
    received_response : String? = nil

    # Create test context with server/client setup
    ctx = QUICIntegrationHelpers::TestContext.new

    stream : QUIC::Stream? = nil
    message_sent = false

    # Run event loop with echo server logic
    ctx.run_loop do |context, _|
      # Send message after handshake
      if context.client_session.handshake_completed? && !message_sent
        stream = context.client_session.open_stream(:bidirectional)
        stream.write(test_message.to_slice)
        message_sent = true
      end

      # Server: Echo any received data
      if srv = context.server_session
        srv.streams.each_value do |srv_stream|
          if srv_stream.available_to_read > 0
            buffer = Bytes.new(1024)
            count = srv_stream.read(buffer)
            if count > 0
              srv_stream.write(buffer[0, count])
            end
          end
        end
      end

      # Check for response
      if message_sent && !received_response
        if st = stream
          if st.available_to_read > 0
            buffer = Bytes.new(1024)
            count = st.read(buffer)
            if count > 0
              received_response = String.new(buffer[0, count])
              :break # Signal to exit loop
            end
          end
        end
      end
    end

    # Cleanup
    ctx.close

    # Assertions
    received_response.should_not be_nil
    received_response.should eq(test_message)
  end
end
