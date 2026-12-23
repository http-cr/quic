require "spec"

# Integration test: Large data transfers
# Tests flow control and data integrity for large payloads (critical for HTTP/3)

describe "QUIC Large Data Transfer" do
  it "transfers 256KB of data with flow control" do
    next unless QUICIntegrationHelpers.certificates_available?

    # Create 256KB of predictable data (reduced from 1MB for test speed)
    data_size = 262_144 # 256KB
    send_data = Bytes.new(data_size) { |i| (i % 256).to_u8 }

    stream : QUIC::Stream? = nil
    data_sent = false
    received_buffer = IO::Memory.new(data_size) # Pre-allocate for efficiency

    ctx = QUICIntegrationHelpers::TestContext.new

    ctx.run_loop(iterations: 1000, timeout: 10.seconds) do |context, _|
      # Open stream and send large data
      if context.client_session.handshake_completed? && !data_sent
        stream = context.client_session.open_stream(:bidirectional)
        stream.write(send_data)
        data_sent = true
      end

      # Server: Echo data as it arrives
      if srv = context.server_session
        srv.streams.each_value do |srv_stream|
          if srv_stream.available_to_read > 0
            buffer = Bytes.new(65536) # 64KB chunks
            count = srv_stream.read(buffer)
            if count > 0
              srv_stream.write(buffer[0, count])
            end
          end
        end
      end

      # Client: Accumulate received data
      if st = stream
        if st.available_to_read > 0
          buffer = Bytes.new(65536)
          count = st.read(buffer)
          if count > 0
            received_buffer.write(buffer[0, count]) # O(1) append instead of O(n) copy
          end
        end
      end

      # Exit when all data received
      if received_buffer.pos >= data_size
        :break
      end
    end

    ctx.close

    # Assertions
    received_data = received_buffer.to_slice
    received_data.size.should eq data_size
    received_data.should eq send_data
  end

  it "transfers 128KB with flow control (echo test)" do
    next unless QUICIntegrationHelpers.certificates_available?

    # 128KB transfer (reduced from 512KB for test speed)
    data_size = 131_072
    send_data = Bytes.new(data_size) { |i| ((i + 128) % 256).to_u8 }

    stream : QUIC::Stream? = nil
    data_sent = false
    received_buffer = IO::Memory.new(data_size)

    ctx = QUICIntegrationHelpers::TestContext.new

    ctx.run_loop(iterations: 800, timeout: 8.seconds) do |context, _|
      # Send data
      if context.client_session.handshake_completed? && !data_sent
        stream = context.client_session.open_stream(:bidirectional)
        stream.write(send_data)
        data_sent = true
      end

      # Server: Echo
      if srv = context.server_session
        srv.streams.each_value do |srv_stream|
          if srv_stream.available_to_read > 0
            buffer = Bytes.new(65536)
            count = srv_stream.read(buffer)
            if count > 0
              srv_stream.write(buffer[0, count])
            end
          end
        end
      end

      # Client: Receive
      if st = stream
        if st.available_to_read > 0
          buffer = Bytes.new(65536)
          count = st.read(buffer)
          if count > 0
            received_buffer.write(buffer[0, count])
          end
        end
      end

      if received_buffer.pos >= data_size
        :break
      end
    end

    ctx.close

    # Verify
    received_data = received_buffer.to_slice
    received_data.size.should eq data_size
    received_data.should eq send_data
  end

  it "transfers multiple large payloads sequentially on same stream" do
    next unless QUICIntegrationHelpers.certificates_available?

    chunk_size = 32_768 # 32KB (reduced from 100KB for test speed)
    chunk_count = 5
    chunks_sent = 0
    total_bytes_received = 0

    stream : QUIC::Stream? = nil

    ctx = QUICIntegrationHelpers::TestContext.new

    ctx.run_loop(iterations: 600, timeout: 6.seconds) do |context, _|
      # Open stream
      if context.client_session.handshake_completed? && stream.nil?
        stream = context.client_session.open_stream(:bidirectional)
      end

      # Send chunks sequentially
      if st = stream
        if chunks_sent < chunk_count
          data = Bytes.new(chunk_size) { |i| ((chunks_sent * 10 + i) % 256).to_u8 }
          st.write(data)
          chunks_sent += 1
          sleep 10.milliseconds
        end
      end

      # Server: Echo all data
      if srv = context.server_session
        srv.streams.each_value do |srv_stream|
          if srv_stream.available_to_read > 0
            buffer = Bytes.new(65536)
            count = srv_stream.read(buffer)
            if count > 0
              srv_stream.write(buffer[0, count])
            end
          end
        end
      end

      # Client: Read echoed data
      if st = stream
        if st.available_to_read > 0
          buffer = Bytes.new(65536)
          count = st.read(buffer)
          if count > 0
            total_bytes_received += count
          end
        end
      end

      # Exit when all chunks sent and received
      if chunks_sent >= chunk_count && total_bytes_received >= (chunk_size * chunk_count)
        :break
      end
    end

    ctx.close

    # Verify all chunks transferred
    chunks_sent.should eq chunk_count
    total_bytes_received.should eq(chunk_size * chunk_count)
  end

  it "maintains data integrity for random large payload" do
    next unless QUICIntegrationHelpers.certificates_available?

    # Generate random 64KB payload (reduced from 256KB for test speed)
    data_size = 65_536
    send_data = Bytes.new(data_size) { Random.rand(256).to_u8 }

    stream : QUIC::Stream? = nil
    data_sent = false
    received_buffer = IO::Memory.new(data_size)

    ctx = QUICIntegrationHelpers::TestContext.new

    ctx.run_loop(iterations: 500, timeout: 5.seconds) do |context, _|
      # Send data
      if context.client_session.handshake_completed? && !data_sent
        stream = context.client_session.open_stream(:bidirectional)
        stream.write(send_data)
        data_sent = true
      end

      # Server: Echo
      if srv = context.server_session
        srv.streams.each_value do |srv_stream|
          if srv_stream.available_to_read > 0
            buffer = Bytes.new(65536)
            count = srv_stream.read(buffer)
            if count > 0
              srv_stream.write(buffer[0, count])
            end
          end
        end
      end

      # Client: Receive
      if st = stream
        if st.available_to_read > 0
          buffer = Bytes.new(65536)
          count = st.read(buffer)
          if count > 0
            received_buffer.write(buffer[0, count])
          end
        end
      end

      if received_buffer.pos >= data_size
        :break
      end
    end

    ctx.close

    # Verify exact match
    received_data = received_buffer.to_slice
    received_data.size.should eq data_size
    received_data.should eq send_data
  end
end
