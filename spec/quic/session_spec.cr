require "spec"
require "../spec_helper"
require "socket"
require "./support/endpoint_helpers_spec"

describe QUIC::Session do
  it "initializes with default settings and transport params" do
    endpoint = QUICSpec::RecordingEndpoint.new(QUICSpec::FakeUDPSocket.new)
    begin
      endpoint.start

      remote = Socket::IPAddress.new("127.0.0.1", 4433)
      session = QUIC::Session.new(endpoint: endpoint, remote_address: remote)

      # Verify session is initialized but not started
      session.started?.should be_false
      # Note: Settings and transport params are now internal implementation details
      # hidden by the FFI wrapper layer. Observable behavior is tested through
      # integration tests.
    ensure
      endpoint.try &.close
    end
  end

  it "queues datagrams for transmission" do
    endpoint = QUICSpec::RecordingEndpoint.new(QUICSpec::FakeUDPSocket.new)
    begin
      endpoint.start

      remote = Socket::IPAddress.new("127.0.0.1", 4433)
      session = QUIC::Session.new(endpoint: endpoint, remote_address: remote)

      payload_one = Bytes[0x01_u8, 0x02_u8]
      payload_two = Bytes[0xFF_u8]

      session.queue_datagram(payload_one)
      session.queue_datagram(payload_two)

      queued = session.dequeue_datagrams
      queued.should eq [payload_one, payload_two]
      session.dequeue_datagrams.empty?.should be_true
    ensure
      endpoint.try &.close
    end
  end

  it "starts successfully with TLS context" do
    endpoint = QUICSpec::RecordingEndpoint.new(QUICSpec::FakeUDPSocket.new)
    begin
      endpoint.start

      remote = Socket::IPAddress.new("127.0.0.1", 4433)
      ssl_ctx = OpenSSL::SSL::Context::Client.new
      ssl_ctx.verify_mode = OpenSSL::SSL::VerifyMode::NONE
      ssl_ctx.alpn_protocols = ["h3"]
      session = QUIC::Session.new(endpoint: endpoint, remote_address: remote, ssl_context: ssl_ctx, auto_start_transport: false)

      # Verify session started successfully
      session.started?.should be_true
      # Note: Path building is now internal to ConnectionFactory,
      # no longer calls endpoint.build_path

      session.close
    ensure
      endpoint.try &.close
    end
  end

  describe "callback handlers" do
    it "on_handshake_completed sets handshake_completed flag" do
      endpoint = QUICSpec::RecordingEndpoint.new(QUICSpec::FakeUDPSocket.new)
      begin
        endpoint.start
        remote = Socket::IPAddress.new("127.0.0.1", 4433)
        session = QUIC::Session.new(endpoint: endpoint, remote_address: remote)

        session.handshake_completed?.should be_false
        session.on_handshake_completed
        session.handshake_completed?.should be_true
      ensure
        endpoint.try &.close
      end
    end

    it "on_recv_stream_data creates stream for remote-initiated bidirectional stream" do
      endpoint = QUICSpec::RecordingEndpoint.new(QUICSpec::FakeUDPSocket.new)
      begin
        endpoint.start
        remote = Socket::IPAddress.new("127.0.0.1", 4433)
        config = QUIC::Config.new(role: QUIC::Session::Role::Client)
        session = QUIC::Session.new(endpoint: endpoint, remote_address: remote, config: config)

        # Server-initiated bidirectional stream (bit 0 = 1 for server, bit 1 = 0 for bidirectional)
        # Stream ID = 1 (0b01)
        stream_id = 1_i64
        data = "Hello QUIC".to_slice
        fin = false

        session.streams.size.should eq(0)
        session.on_recv_stream_data(stream_id, data, fin)

        session.streams.size.should eq(1)
        stream = session.streams[stream_id.to_u64]?
        stream.should_not be_nil
        stream.try(&.kind).should eq(QUIC::Stream::Kind::Bidirectional)
        stream.try(&.available_to_read).should eq(data.size)
      ensure
        endpoint.try &.close
      end
    end

    it "on_recv_stream_data creates stream for remote-initiated unidirectional stream" do
      endpoint = QUICSpec::RecordingEndpoint.new(QUICSpec::FakeUDPSocket.new)
      begin
        endpoint.start
        remote = Socket::IPAddress.new("127.0.0.1", 4433)
        config = QUIC::Config.new(role: QUIC::Session::Role::Client)
        session = QUIC::Session.new(endpoint: endpoint, remote_address: remote, config: config)

        # Server-initiated unidirectional stream (bit 0 = 1 for server, bit 1 = 1 for unidirectional)
        # Stream ID = 3 (0b11)
        stream_id = 3_i64
        data = "Unidirectional data".to_slice
        fin = false

        session.streams.size.should eq(0)
        session.on_recv_stream_data(stream_id, data, fin)

        session.streams.size.should eq(1)
        stream = session.streams[stream_id.to_u64]?
        stream.should_not be_nil
        stream.try(&.kind).should eq(QUIC::Stream::Kind::Unidirectional)
      ensure
        endpoint.try &.close
      end
    end

    it "on_recv_stream_data delivers data to existing stream" do
      endpoint = QUICSpec::RecordingEndpoint.new(QUICSpec::FakeUDPSocket.new)
      begin
        endpoint.start
        remote = Socket::IPAddress.new("127.0.0.1", 4433)
        config = QUIC::Config.new(role: QUIC::Session::Role::Client)
        ssl_ctx = OpenSSL::SSL::Context::Client.new
        ssl_ctx.verify_mode = OpenSSL::SSL::VerifyMode::NONE
        ssl_ctx.alpn_protocols = ["h3"]

        session = QUIC::Session.new(endpoint: endpoint, remote_address: remote, config: config, ssl_context: ssl_ctx, auto_start_transport: false)

        # Send data to stream (on_recv_stream_data will create it if it doesn't exist)
        stream_id = 1_i64
        data1 = "First chunk".to_slice
        data2 = "Second chunk".to_slice

        session.on_recv_stream_data(stream_id, data1, false)
        stream = session.streams[stream_id.to_u64]?
        stream.should_not be_nil
        if verified_stream = stream
          verified_stream.available_to_read.should eq(data1.size)
        end

        session.on_recv_stream_data(stream_id, data2, false)
        stream = session.streams[stream_id.to_u64]?
        stream.should_not be_nil
        if verified_stream = stream
          verified_stream.available_to_read.should eq(data1.size + data2.size)
        end

        session.close
      ensure
        endpoint.try &.close
      end
    end

    it "on_recv_stream_data handles FIN flag" do
      endpoint = QUICSpec::RecordingEndpoint.new(QUICSpec::FakeUDPSocket.new)
      begin
        endpoint.start
        remote = Socket::IPAddress.new("127.0.0.1", 4433)
        config = QUIC::Config.new(role: QUIC::Session::Role::Client)
        session = QUIC::Session.new(endpoint: endpoint, remote_address: remote, config: config)

        stream_id = 1_i64
        data = "Final data".to_slice
        fin = true

        session.on_recv_stream_data(stream_id, data, fin)

        stream = session.streams[stream_id.to_u64]?
        stream.should_not be_nil

        # FIN received but data not yet read - not finished reading
        stream.try(&.finished_reading?).should be_false

        # Read all the data
        buffer = Bytes.new(data.size)
        stream.try(&.read(buffer))

        # Now finished reading (FIN received and all data read)
        stream.try(&.finished_reading?).should be_true
      ensure
        endpoint.try &.close
      end
    end

    it "on_stream_close removes stream from hash" do
      endpoint = QUICSpec::RecordingEndpoint.new(QUICSpec::FakeUDPSocket.new)
      begin
        endpoint.start
        remote = Socket::IPAddress.new("127.0.0.1", 4433)
        session = QUIC::Session.new(endpoint: endpoint, remote_address: remote)

        # Create a stream via on_recv_stream_data (simulates receiving data from remote)
        stream_id = 4_i64
        session.on_recv_stream_data(stream_id, "test".to_slice, false)

        session.streams.size.should eq(1)

        # Close the stream
        session.on_stream_close(stream_id, 0_u64)

        session.streams.size.should eq(0)
        session.streams[stream_id.to_u64]?.should be_nil
      ensure
        endpoint.try &.close
      end
    end

    it "on_stream_close with error code" do
      endpoint = QUICSpec::RecordingEndpoint.new(QUICSpec::FakeUDPSocket.new)
      begin
        endpoint.start
        remote = Socket::IPAddress.new("127.0.0.1", 4433)
        session = QUIC::Session.new(endpoint: endpoint, remote_address: remote)

        # Create stream via on_recv_stream_data
        stream_id = 8_i64
        session.on_recv_stream_data(stream_id, "test".to_slice, false)

        # Close with error code
        error_code = 42_u64
        session.on_stream_close(stream_id, error_code)

        session.streams[stream_id.to_u64]?.should be_nil
      ensure
        endpoint.try &.close
      end
    end

    it "on_acked_stream_data_offset doesn't crash" do
      endpoint = QUICSpec::RecordingEndpoint.new(QUICSpec::FakeUDPSocket.new)
      begin
        endpoint.start
        remote = Socket::IPAddress.new("127.0.0.1", 4433)
        session = QUIC::Session.new(endpoint: endpoint, remote_address: remote)

        # Should not crash
        session.on_acked_stream_data_offset(0_i64, 0_u64, 100_u64)
      ensure
        endpoint.try &.close
      end
    end
  end

  describe "next_stream_id (tested indirectly through open_stream)" do
    it "generates correct stream IDs for client unidirectional streams" do
      next unless QUICIntegrationHelpers.certificates_available?

      ctx = QUICIntegrationHelpers::TestContext.new

      # Wait for handshake to complete
      ctx.run_loop(iterations: 200, timeout: 3.seconds) do |context, _|
        if context.client_session.handshake_completed?
          :break
        end
      end

      # Handshake must complete before we can open streams
      ctx.client_session.handshake_completed?.should be_true

      # Client unidirectional: initiator=0, direction=1 → bit pattern 0bXXXX10
      stream1 = ctx.client_session.open_stream(:unidirectional)
      stream2 = ctx.client_session.open_stream(:unidirectional)
      stream3 = ctx.client_session.open_stream(:unidirectional)

      # Verify bit 0 = 0 (client-initiated) and bit 1 = 1 (unidirectional)
      (stream1.id & 0x1).should eq(0) # Client-initiated
      (stream1.id & 0x2).should eq(2) # Unidirectional
      (stream2.id & 0x1).should eq(0)
      (stream2.id & 0x2).should eq(2)
      (stream3.id & 0x1).should eq(0)
      (stream3.id & 0x2).should eq(2)

      # Verify IDs are increasing
      stream2.id.should be > stream1.id
      stream3.id.should be > stream2.id

      ctx.close
    end

    it "generates correct stream IDs for server unidirectional streams" do
      next unless QUICIntegrationHelpers.certificates_available?

      ctx = QUICIntegrationHelpers::TestContext.new

      # Wait for handshake to complete
      server_handshake_complete = false
      ctx.run_loop(iterations: 200, timeout: 3.seconds) do |context, _|
        if srv = context.server_session
          if srv.handshake_completed?
            server_handshake_complete = true
            :break
          end
        end
      end

      # Handshake must complete before we can open streams
      server_handshake_complete.should be_true
      server_session = ctx.server_session
      server_session.should_not be_nil

      if srv = server_session
        # Server unidirectional: initiator=1, direction=1 → bit pattern 0bXXXX11
        stream1 = srv.open_stream(:unidirectional)
        stream2 = srv.open_stream(:unidirectional)
        stream3 = srv.open_stream(:unidirectional)

        # Verify bit 0 = 1 (server-initiated) and bit 1 = 1 (unidirectional)
        (stream1.id & 0x1).should eq(1) # Server-initiated
        (stream1.id & 0x2).should eq(2) # Unidirectional
        (stream2.id & 0x1).should eq(1)
        (stream2.id & 0x2).should eq(2)
        (stream3.id & 0x1).should eq(1)
        (stream3.id & 0x2).should eq(2)

        # Verify IDs are increasing
        stream2.id.should be > stream1.id
        stream3.id.should be > stream2.id
      end

      ctx.close
    end
  end

  describe "open_stream" do
    it "opens unidirectional stream" do
      next unless QUICIntegrationHelpers.certificates_available?

      ctx = QUICIntegrationHelpers::TestContext.new

      # Wait for handshake to complete
      ctx.run_loop(iterations: 200, timeout: 3.seconds) do |context, _|
        if context.client_session.handshake_completed?
          :break
        end
      end

      # Handshake must complete before we can open streams
      ctx.client_session.handshake_completed?.should be_true

      stream = ctx.client_session.open_stream(:unidirectional)
      stream.should_not be_nil
      stream.kind.should eq(QUIC::Stream::Kind::Unidirectional)
      ctx.client_session.streams[stream.id]?.should_not be_nil

      ctx.close
    end

    # Note: Opening bidirectional streams requires completing the handshake first.
    # This is tested in the integration test (spec/integration/echo_test_spec.cr)
    # where a full client-server handshake occurs.
  end

  describe "error handling" do
    it "handles close with error code" do
      endpoint = QUICSpec::RecordingEndpoint.new(QUICSpec::FakeUDPSocket.new)
      begin
        endpoint.start
        remote = Socket::IPAddress.new("127.0.0.1", 4433)
        session = QUIC::Session.new(endpoint: endpoint, remote_address: remote)

        # Should not crash when closing with error code
        session.close(error_code: 42_u64)
        session.started?.should be_false
        session.streams.size.should eq 0
      ensure
        endpoint.try &.close
      end
    end

    it "handles multiple close calls gracefully" do
      endpoint = QUICSpec::RecordingEndpoint.new(QUICSpec::FakeUDPSocket.new)
      begin
        endpoint.start
        remote = Socket::IPAddress.new("127.0.0.1", 4433)
        ssl_ctx = OpenSSL::SSL::Context::Client.new
        ssl_ctx.verify_mode = OpenSSL::SSL::VerifyMode::NONE
        ssl_ctx.alpn_protocols = ["h3"]
        session = QUIC::Session.new(endpoint: endpoint, remote_address: remote, ssl_context: ssl_ctx, auto_start_transport: false)

        session.started?.should be_true

        # Close multiple times should not crash
        session.close
        session.started?.should be_false
        session.close # Second close
        session.started?.should be_false
      ensure
        endpoint.try &.close
      end
    end

    it "closes all streams when session closes" do
      endpoint = QUICSpec::RecordingEndpoint.new(QUICSpec::FakeUDPSocket.new)
      begin
        endpoint.start
        remote = Socket::IPAddress.new("127.0.0.1", 4433)
        session = QUIC::Session.new(endpoint: endpoint, remote_address: remote)

        # Create streams via on_recv_stream_data (simulating received streams)
        session.on_recv_stream_data(1_i64, "test1".to_slice, false)
        session.on_recv_stream_data(5_i64, "test2".to_slice, false)

        session.streams.size.should eq 2

        # Close session
        session.close

        # All streams should be cleared
        session.streams.size.should eq 0
      ensure
        endpoint.try &.close
      end
    end
  end

  describe "stream management" do
    it "retrieves stream by ID" do
      endpoint = QUICSpec::RecordingEndpoint.new(QUICSpec::FakeUDPSocket.new)
      begin
        endpoint.start
        remote = Socket::IPAddress.new("127.0.0.1", 4433)
        session = QUIC::Session.new(endpoint: endpoint, remote_address: remote)

        # Create a stream via on_recv_stream_data
        session.on_recv_stream_data(4_i64, "test".to_slice, false)

        # Retrieve it
        retrieved = session.stream?(4_u64)
        retrieved.should_not be_nil
        retrieved.try(&.id).should eq 4_u64

        # Non-existent stream
        missing = session.stream?(999_u64)
        missing.should be_nil
      ensure
        endpoint.try &.close
      end
    end

    it "closes stream by ID" do
      endpoint = QUICSpec::RecordingEndpoint.new(QUICSpec::FakeUDPSocket.new)
      begin
        endpoint.start
        remote = Socket::IPAddress.new("127.0.0.1", 4433)
        session = QUIC::Session.new(endpoint: endpoint, remote_address: remote)

        # Create streams via on_recv_stream_data
        session.on_recv_stream_data(8_i64, "test1".to_slice, false)
        session.on_recv_stream_data(12_i64, "test2".to_slice, false)

        session.streams.size.should eq 2

        # Close one stream
        session.close_stream(8_u64)

        session.streams.size.should eq 1
        session.stream?(8_u64).should be_nil
        session.stream?(12_u64).should_not be_nil
      ensure
        endpoint.try &.close
      end
    end
  end

  describe "timer management" do
    it "schedules and retrieves timeout" do
      endpoint = QUICSpec::RecordingEndpoint.new(QUICSpec::FakeUDPSocket.new)
      begin
        endpoint.start
        remote = Socket::IPAddress.new("127.0.0.1", 4433)
        session = QUIC::Session.new(endpoint: endpoint, remote_address: remote)

        # Initially no timeout
        session.next_timeout.should be_nil

        # Schedule a timeout
        deadline = 123456789_u64
        session.schedule_timeout(deadline)

        # Should return the deadline
        session.next_timeout.should eq deadline
      ensure
        endpoint.try &.close
      end
    end

    it "clears timeout" do
      endpoint = QUICSpec::RecordingEndpoint.new(QUICSpec::FakeUDPSocket.new)
      begin
        endpoint.start
        remote = Socket::IPAddress.new("127.0.0.1", 4433)
        session = QUIC::Session.new(endpoint: endpoint, remote_address: remote)

        # Schedule a timeout
        deadline = 123456789_u64
        session.schedule_timeout(deadline)
        session.next_timeout.should eq deadline

        # Clear it
        session.clear_timeout
        session.next_timeout.should be_nil
      ensure
        endpoint.try &.close
      end
    end
  end
end
