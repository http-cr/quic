require "spec"

# Integration test: Unidirectional streams
# Tests client-initiated and server-initiated unidirectional streams (critical for HTTP/3)

describe "QUIC Unidirectional Streams" do
  it "client sends data on unidirectional stream" do
    next unless QUICIntegrationHelpers.certificates_available?

    test_message = "Unidirectional client-to-server message"
    server_received = false
    received_message : String? = nil

    ctx = QUICIntegrationHelpers::TestContext.new

    stream : QUIC::Stream? = nil
    message_sent = false

    ctx.run_loop do |context, _|
      # Client: Open unidirectional stream and send
      if context.client_session.handshake_completed? && !message_sent
        stream = context.client_session.open_stream(:unidirectional)
        stream.should_not be_nil
        stream.kind.should eq QUIC::Stream::Kind::Unidirectional
        stream.write(test_message.to_slice)
        message_sent = true
      end

      # Server: Receive on unidirectional stream
      if srv = context.server_session
        srv.streams.each_value do |srv_stream|
          if srv_stream.available_to_read > 0 && !server_received
            buffer = Bytes.new(1024)
            count = srv_stream.read(buffer)
            if count > 0
              received_message = String.new(buffer[0, count])
              server_received = true
            end
          end
        end
      end

      if server_received
        :break
      end
    end

    ctx.close

    # Verify
    server_received.should be_true
    received_message.should eq test_message
  end

  it "handles multiple unidirectional streams from client" do
    next unless QUICIntegrationHelpers.certificates_available?

    GC.disable # Disable GC to test if it's a GC-related issue

    stream_count = 5
    streams = [] of QUIC::Stream
    stream_messages = {} of UInt64 => String
    server_received_messages = {} of UInt64 => String

    ctx = QUICIntegrationHelpers::TestContext.new

    ctx.run_loop(iterations: 500, timeout: 5.seconds) do |context, _|
      # Client: Open multiple unidirectional streams
      if context.client_session.handshake_completed? && streams.empty?
        stream_count.times do |i|
          stream = context.client_session.open_stream(:unidirectional)
          streams << stream
          message = "Unidirectional stream #{i}"
          stream_messages[stream.id] = message
          stream.write(message.to_slice)
        end
      end

      # Server: Receive from all streams
      if srv = context.server_session
        srv.streams.each_value do |srv_stream|
          if srv_stream.available_to_read > 0 && !server_received_messages.has_key?(srv_stream.id)
            buffer = Bytes.new(1024)
            count = srv_stream.read(buffer)
            if count > 0
              server_received_messages[srv_stream.id] = String.new(buffer[0, count])
            end
          end
        end
      end

      # Exit when all messages received
      if server_received_messages.size >= stream_count
        :break
      end
    end

    ctx.close

    GC.enable # Re-enable GC

    # Verify all streams and messages
    streams.size.should eq stream_count
    server_received_messages.size.should eq stream_count

    streams.each do |stream|
      expected = stream_messages[stream.id]
      received = server_received_messages[stream.id]?
      received.should_not be_nil
      received.should eq expected
    end
  end

  it "transfers large data on unidirectional stream" do
    next unless QUICIntegrationHelpers.certificates_available?

    # 100KB on unidirectional stream
    data_size = 102_400
    send_data = Bytes.new(data_size) { |i| (i % 256).to_u8 }

    stream : QUIC::Stream? = nil
    data_sent = false
    received_data = Bytes.new(0)

    ctx = QUICIntegrationHelpers::TestContext.new

    ctx.run_loop(iterations: 1000, timeout: 10.seconds) do |context, _|
      # Client: Send large data
      if context.client_session.handshake_completed? && !data_sent
        stream = context.client_session.open_stream(:unidirectional)
        stream.write(send_data)
        data_sent = true
      end

      # Server: Receive data
      if srv = context.server_session
        srv.streams.each_value do |srv_stream|
          if srv_stream.available_to_read > 0
            buffer = Bytes.new(65536)
            count = srv_stream.read(buffer)
            if count > 0
              old_size = received_data.size
              new_data = Bytes.new(old_size + count)
              new_data.copy_from(received_data) if old_size > 0
              new_data[old_size, count].copy_from(buffer[0, count])
              received_data = new_data
            end
          end
        end
      end

      if received_data.size >= data_size
        :break
      end
    end

    ctx.close

    # Verify
    received_data.size.should eq data_size
    received_data.should eq send_data
  end

  it "verifies unidirectional stream IDs follow RFC spec" do
    next unless QUICIntegrationHelpers.certificates_available?

    client_uni_streams = [] of QUIC::Stream
    stream_count = 3

    ctx = QUICIntegrationHelpers::TestContext.new

    ctx.run_loop(iterations: 200, timeout: 3.seconds) do |context, _|
      # Client: Open unidirectional streams
      if context.client_session.handshake_completed? && client_uni_streams.size < stream_count
        stream = context.client_session.open_stream(:unidirectional)
        client_uni_streams << stream
      end

      if client_uni_streams.size >= stream_count
        sleep 50.milliseconds
        :break
      end
    end

    ctx.close

    # Verify stream IDs
    # Client-initiated unidirectional streams have bit 0 = 0 (client) and bit 1 = 1 (uni)
    # So they should be: 2, 6, 10, 14, ... (4n + 2)
    client_uni_streams.each do |stream|
      stream_id = stream.id
      # Check bit 0 = 0 (client-initiated)
      (stream_id & 0x1).should eq 0
      # Check bit 1 = 1 (unidirectional)
      (stream_id & 0x2).should eq 2
    end
  end
end
