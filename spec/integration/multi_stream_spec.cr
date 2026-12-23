require "spec"

# Integration test: Multi-stream concurrency
# Tests ability to handle many concurrent bidirectional streams (critical for HTTP/3)

describe "QUIC Multi-Stream Concurrency" do
  it "handles 10 concurrent bidirectional streams" do
    next unless QUICIntegrationHelpers.certificates_available?

    stream_count = 10
    streams = [] of QUIC::Stream
    stream_data = {} of UInt64 => String
    received_data = {} of UInt64 => String

    ctx = QUICIntegrationHelpers::TestContext.new

    # Run event loop
    ctx.run_loop do |context, _|
      # Open streams after handshake
      if context.client_session.handshake_completed? && streams.empty?
        stream_count.times do |i|
          stream = context.client_session.open_stream(:bidirectional)
          streams << stream
          message = "Stream #{i} message: #{Random.rand(1000)}"
          stream_data[stream.id] = message
          stream.write(message.to_slice)
        end
      end

      # Server: Echo data from all streams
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

      # Client: Collect responses from all streams
      streams.each do |stream|
        if stream.available_to_read > 0 && !received_data.has_key?(stream.id)
          buffer = Bytes.new(1024)
          count = stream.read(buffer)
          if count > 0
            received_data[stream.id] = String.new(buffer[0, count])
          end
        end
      end

      # Exit when all responses received
      if received_data.size == stream_count
        :break
      end
    end

    ctx.close

    # Assertions
    streams.size.should eq stream_count
    received_data.size.should eq stream_count

    # Verify each stream got correct echo response
    streams.each do |stream|
      sent_message = stream_data[stream.id]
      received_message = received_data[stream.id]?
      received_message.should_not be_nil
      received_message.should eq sent_message
    end
  end

  it "handles streams with different data sizes concurrently" do
    next unless QUICIntegrationHelpers.certificates_available?

    # Different sizes: 10B, 100B, 1KB, 10KB
    stream_sizes = [10, 100, 1_000, 10_000]
    streams = [] of QUIC::Stream
    stream_data = {} of UInt64 => Bytes
    received_data = {} of UInt64 => Bytes

    ctx = QUICIntegrationHelpers::TestContext.new

    ctx.run_loop(iterations: 500, timeout: 5.seconds) do |context, _|
      # Open streams with different sized payloads
      if context.client_session.handshake_completed? && streams.empty?
        stream_sizes.each_with_index do |size, i|
          stream = context.client_session.open_stream(:bidirectional)
          streams << stream
          # Create payload of specific size with pattern
          data = Bytes.new(size) { |j| ((i * 10) + (j % 256)).to_u8 }
          stream_data[stream.id] = data
          stream.write(data)
        end
      end

      # Server: Echo data
      if srv = context.server_session
        srv.streams.each_value do |srv_stream|
          if srv_stream.available_to_read > 0
            buffer = Bytes.new(20_000) # Large enough for biggest stream
            count = srv_stream.read(buffer)
            if count > 0
              srv_stream.write(buffer[0, count])
            end
          end
        end
      end

      # Client: Collect responses
      streams.each do |stream|
        next if received_data.has_key?(stream.id)

        if stream.available_to_read > 0
          expected_size = stream_data[stream.id].size
          buffer = Bytes.new(expected_size)
          count = stream.read(buffer)
          if count > 0
            if !received_data.has_key?(stream.id)
              received_data[stream.id] = Bytes.new(0)
            end
            # Accumulate data (might arrive in chunks)
            old_data = received_data[stream.id]
            new_data = Bytes.new(old_data.size + count)
            new_data.copy_from(old_data)
            new_data[old_data.size, count].copy_from(buffer[0, count])
            received_data[stream.id] = new_data
          end
        end
      end

      # Check if all data received
      all_complete = streams.all? do |stream|
        expected_size = stream_data[stream.id].size
        received_size = received_data[stream.id]?.try(&.size) || 0
        received_size == expected_size
      end

      if all_complete
        :break
      end
    end

    ctx.close

    # Verify all streams received complete data
    streams.each do |stream|
      sent = stream_data[stream.id]
      received = received_data[stream.id]?
      received.should_not be_nil
      received.should eq sent
    end
  end

  it "handles interleaved stream writes" do
    next unless QUICIntegrationHelpers.certificates_available?

    stream_count = 5
    streams = [] of QUIC::Stream
    message_counts = Hash(UInt64, Int32).new(0)
    expected_messages = 3 # Send 3 messages per stream
    all_messages_sent = false

    ctx = QUICIntegrationHelpers::TestContext.new

    ctx.run_loop(iterations: 500, timeout: 5.seconds) do |context, _|
      # Open streams after handshake
      if context.client_session.handshake_completed? && streams.empty?
        stream_count.times do |_|
          stream = context.client_session.open_stream(:bidirectional)
          streams << stream
          message_counts[stream.id] = 0
        end
      end

      # Interleave writes across streams (one message per stream per iteration)
      if !streams.empty? && !all_messages_sent
        streams.each do |stream|
          if message_counts[stream.id] < expected_messages
            msg = "Stream #{stream.id} msg #{message_counts[stream.id]}"
            stream.write(msg.to_slice)
            message_counts[stream.id] += 1
          end
        end

        # Check if all messages sent
        if streams.all? { |stream| message_counts[stream.id] >= expected_messages }
          all_messages_sent = true
        end
      end

      # Server: Echo immediately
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

      # Exit after sending all messages (give time for server to process)
      if all_messages_sent
        sleep 100.milliseconds # Give time for server to echo
        :break
      end
    end

    ctx.close

    # Verify all streams created
    streams.size.should eq stream_count
    streams.each do |stream|
      message_counts[stream.id].should eq expected_messages
    end
  end
end
