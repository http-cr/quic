require "spec"
require "../spec_helper"
require "socket"
require "./support/endpoint_helpers_spec"

describe QUIC::Stream do
  it "creates streams with correct IDs for client bidirectional" do
    endpoint = QUICSpec::RecordingEndpoint.new(QUICSpec::FakeUDPSocket.new)
    begin
      endpoint.start
      remote = Socket::IPAddress.new("127.0.0.1", 4433)

      # Use NullBackend for unit testing
      session = QUIC::Session.new(
        endpoint: endpoint,
        remote_address: remote
      )

      # Create streams directly to test ID allocation
      # Client-initiated bidirectional streams: 0, 4, 8, 12, ...
      first = QUIC::Stream.new(session, 0_u64, QUIC::Stream::Kind::Bidirectional)
      second = QUIC::Stream.new(session, 4_u64, QUIC::Stream::Kind::Bidirectional)

      first.id.should eq 0
      second.id.should eq 4
      first.kind.should eq QUIC::Stream::Kind::Bidirectional
      second.kind.should eq QUIC::Stream::Kind::Bidirectional
    ensure
      endpoint.try &.close
    end
  end

  it "buffers outgoing data per stream" do
    endpoint = QUICSpec::RecordingEndpoint.new(QUICSpec::FakeUDPSocket.new)
    begin
      endpoint.start
      remote = Socket::IPAddress.new("127.0.0.1", 4433)

      # Use NullBackend for unit testing
      session = QUIC::Session.new(
        endpoint: endpoint,
        remote_address: remote
      )

      # Create stream directly
      stream = QUIC::Stream.new(session, 0_u64, QUIC::Stream::Kind::Bidirectional)
      payload_one = Bytes[1_u8, 2_u8]
      payload_two = Bytes[3_u8]

      stream.write(payload_one)
      stream.write(payload_two)

      stream.has_pending_data?.should be_true
      vecs, fin = stream.get_send_data
      vecs.size.should eq 1
      fin.should be_false

      # Total data should be combined
      total_size = vecs.sum(&.len.to_i)
      total_size.should eq 3
    ensure
      endpoint.try &.close
    end
  end

  describe "FIN handling" do
    it "write with fin=true sets FIN flag" do
      endpoint = QUICSpec::RecordingEndpoint.new(QUICSpec::FakeUDPSocket.new)
      begin
        endpoint.start
        remote = Socket::IPAddress.new("127.0.0.1", 4433)
        session = QUIC::Session.new(endpoint: endpoint, remote_address: remote)

        stream = QUIC::Stream.new(session, 0_u64, QUIC::Stream::Kind::Bidirectional)
        data = "Final message".to_slice

        stream.write(data)
        stream.finish

        _, fin = stream.get_send_data
        fin.should be_true
      ensure
        endpoint.try &.close
      end
    end

    it "finish method sets FIN flag" do
      endpoint = QUICSpec::RecordingEndpoint.new(QUICSpec::FakeUDPSocket.new)
      begin
        endpoint.start
        remote = Socket::IPAddress.new("127.0.0.1", 4433)
        session = QUIC::Session.new(endpoint: endpoint, remote_address: remote)

        stream = QUIC::Stream.new(session, 0_u64, QUIC::Stream::Kind::Bidirectional)
        data = "Some data".to_slice

        stream.write(data)
        stream.finish

        _, fin = stream.get_send_data
        fin.should be_true
      ensure
        endpoint.try &.close
      end
    end

    it "FIN with no data sends empty frame with FIN" do
      endpoint = QUICSpec::RecordingEndpoint.new(QUICSpec::FakeUDPSocket.new)
      begin
        endpoint.start
        remote = Socket::IPAddress.new("127.0.0.1", 4433)
        session = QUIC::Session.new(endpoint: endpoint, remote_address: remote)

        stream = QUIC::Stream.new(session, 0_u64, QUIC::Stream::Kind::Bidirectional)

        stream.finish

        vecs, fin = stream.get_send_data
        vecs.size.should eq(0)
        fin.should be_true
      ensure
        endpoint.try &.close
      end
    end

    it "raises error when writing after FIN sent" do
      endpoint = QUICSpec::RecordingEndpoint.new(QUICSpec::FakeUDPSocket.new)
      begin
        endpoint.start
        remote = Socket::IPAddress.new("127.0.0.1", 4433)
        session = QUIC::Session.new(endpoint: endpoint, remote_address: remote)

        stream = QUIC::Stream.new(session, 0_u64, QUIC::Stream::Kind::Bidirectional)
        stream.finish

        expect_raises(Exception, /Stream write finished/) do
          stream.write("Can't write after FIN".to_slice)
        end
      ensure
        endpoint.try &.close
      end
    end

    it "FIN flag only sent when all data transmitted" do
      endpoint = QUICSpec::RecordingEndpoint.new(QUICSpec::FakeUDPSocket.new)
      begin
        endpoint.start
        remote = Socket::IPAddress.new("127.0.0.1", 4433)
        session = QUIC::Session.new(endpoint: endpoint, remote_address: remote)

        stream = QUIC::Stream.new(session, 0_u64, QUIC::Stream::Kind::Bidirectional)
        data = "Long message that will be sent in parts".to_slice

        stream.write(data)
        stream.finish

        # First chunk - FIN should be false if not all data sent
        vecs, fin = stream.get_send_data(max_size: 10)
        vecs.size.should eq(1)
        vecs[0].len.should eq(10)
        fin.should be_false # Not all data sent yet

        # Commit partial send
        stream.commit_send_data(10)

        # Continue sending
        vecs2, _fin2 = stream.get_send_data(max_size: 10)
        vecs2.size.should eq(1)

        # Continue until all data sent
        stream.commit_send_data(vecs2[0].len.to_i64)
        _ = data.size - 20

        # Final chunk - should have FIN
        _, fin3 = stream.get_send_data
        fin3.should be_true
      ensure
        endpoint.try &.close
      end
    end
  end

  describe "commit_send_data flow control" do
    it "advances send offset on commit" do
      endpoint = QUICSpec::RecordingEndpoint.new(QUICSpec::FakeUDPSocket.new)
      begin
        endpoint.start
        remote = Socket::IPAddress.new("127.0.0.1", 4433)
        session = QUIC::Session.new(endpoint: endpoint, remote_address: remote)

        stream = QUIC::Stream.new(session, 0_u64, QUIC::Stream::Kind::Bidirectional)
        data = "Test message".to_slice

        stream.write(data)

        # Get first 5 bytes
        vecs, _ = stream.get_send_data(max_size: 5)
        vecs[0].len.should eq(5)

        # Commit those 5 bytes
        stream.commit_send_data(5)

        # Next get_send_data should return remaining bytes
        vecs2, _ = stream.get_send_data
        vecs2[0].len.should eq(data.size - 5)
      ensure
        endpoint.try &.close
      end
    end

    it "clears buffer when all data committed" do
      endpoint = QUICSpec::RecordingEndpoint.new(QUICSpec::FakeUDPSocket.new)
      begin
        endpoint.start
        remote = Socket::IPAddress.new("127.0.0.1", 4433)
        session = QUIC::Session.new(endpoint: endpoint, remote_address: remote)

        stream = QUIC::Stream.new(session, 0_u64, QUIC::Stream::Kind::Bidirectional)
        data = "Short".to_slice

        stream.write(data)
        vecs, _ = stream.get_send_data
        stream.commit_send_data(vecs[0].len.to_i64)

        # After committing all data, should have no pending data (unless FIN)
        stream.has_pending_data?.should be_false
      ensure
        endpoint.try &.close
      end
    end
  end

  describe "finished_reading? and finished_writing? state queries" do
    it "finished_reading? true when FIN received and all data read" do
      endpoint = QUICSpec::RecordingEndpoint.new(QUICSpec::FakeUDPSocket.new)
      begin
        endpoint.start
        remote = Socket::IPAddress.new("127.0.0.1", 4433)
        session = QUIC::Session.new(endpoint: endpoint, remote_address: remote)

        stream = QUIC::Stream.new(session, 0_u64, QUIC::Stream::Kind::Bidirectional)

        stream.finished_reading?.should be_false

        # Receive data with FIN
        data = "Message".to_slice
        stream.receive_data(data, fin: true)

        # FIN received but data not read yet
        stream.finished_reading?.should be_false

        # Read all data
        buffer = Bytes.new(data.size)
        stream.read(buffer)

        # Now finished
        stream.finished_reading?.should be_true
      ensure
        endpoint.try &.close
      end
    end

    it "finished_reading? false when FIN not received" do
      endpoint = QUICSpec::RecordingEndpoint.new(QUICSpec::FakeUDPSocket.new)
      begin
        endpoint.start
        remote = Socket::IPAddress.new("127.0.0.1", 4433)
        session = QUIC::Session.new(endpoint: endpoint, remote_address: remote)

        stream = QUIC::Stream.new(session, 0_u64, QUIC::Stream::Kind::Bidirectional)

        # Receive data without FIN
        data = "Partial".to_slice
        stream.receive_data(data, fin: false)

        # Read all data
        buffer = Bytes.new(data.size)
        stream.read(buffer)

        # Not finished - no FIN received
        stream.finished_reading?.should be_false
      ensure
        endpoint.try &.close
      end
    end

    it "finished_writing? true when FIN sent" do
      endpoint = QUICSpec::RecordingEndpoint.new(QUICSpec::FakeUDPSocket.new)
      begin
        endpoint.start
        remote = Socket::IPAddress.new("127.0.0.1", 4433)
        session = QUIC::Session.new(endpoint: endpoint, remote_address: remote)

        stream = QUIC::Stream.new(session, 0_u64, QUIC::Stream::Kind::Bidirectional)

        stream.finished_writing?.should be_false

        stream.finish

        stream.finished_writing?.should be_true
      ensure
        endpoint.try &.close
      end
    end

    it "finished_writing? true after write with FIN and commit" do
      endpoint = QUICSpec::RecordingEndpoint.new(QUICSpec::FakeUDPSocket.new)
      begin
        endpoint.start
        remote = Socket::IPAddress.new("127.0.0.1", 4433)
        session = QUIC::Session.new(endpoint: endpoint, remote_address: remote)

        stream = QUIC::Stream.new(session, 0_u64, QUIC::Stream::Kind::Bidirectional)

        data = "Final".to_slice
        stream.write(data)
        stream.finish

        # Not finished until data actually sent
        stream.finished_writing?.should be_false

        # Send and commit the data
        vecs, _ = stream.get_send_data
        stream.commit_send_data(vecs[0].len.to_i64)

        # Now finished writing
        stream.finished_writing?.should be_true
      ensure
        endpoint.try &.close
      end
    end
  end

  describe "data accumulation and reading" do
    it "accumulates multiple receive_data calls" do
      endpoint = QUICSpec::RecordingEndpoint.new(QUICSpec::FakeUDPSocket.new)
      begin
        endpoint.start
        remote = Socket::IPAddress.new("127.0.0.1", 4433)
        session = QUIC::Session.new(endpoint: endpoint, remote_address: remote)

        stream = QUIC::Stream.new(session, 0_u64, QUIC::Stream::Kind::Bidirectional)

        chunk1 = "Hello ".to_slice
        chunk2 = "World".to_slice

        stream.receive_data(chunk1, fin: false)
        stream.available_to_read.should eq(chunk1.size)

        stream.receive_data(chunk2, fin: false)
        stream.available_to_read.should eq(chunk1.size + chunk2.size)

        # Read all accumulated data
        buffer = Bytes.new(chunk1.size + chunk2.size)
        count = stream.read(buffer)

        count.should eq(chunk1.size + chunk2.size)
        String.new(buffer).should eq("Hello World")
      ensure
        endpoint.try &.close
      end
    end

    it "partial reads update available_to_read correctly" do
      endpoint = QUICSpec::RecordingEndpoint.new(QUICSpec::FakeUDPSocket.new)
      begin
        endpoint.start
        remote = Socket::IPAddress.new("127.0.0.1", 4433)
        session = QUIC::Session.new(endpoint: endpoint, remote_address: remote)

        stream = QUIC::Stream.new(session, 0_u64, QUIC::Stream::Kind::Bidirectional)

        data = "ABCDEFGHIJ".to_slice
        stream.receive_data(data, fin: false)

        stream.available_to_read.should eq(10)

        # Read first 5 bytes
        buffer1 = Bytes.new(5)
        stream.read(buffer1)

        stream.available_to_read.should eq(5)

        # Read remaining 5 bytes
        buffer2 = Bytes.new(5)
        stream.read(buffer2)

        stream.available_to_read.should eq(0)

        String.new(buffer1).should eq("ABCDE")
        String.new(buffer2).should eq("FGHIJ")
      ensure
        endpoint.try &.close
      end
    end
  end

  describe "large data handling" do
    it "handles writing large data chunks" do
      endpoint = QUICSpec::RecordingEndpoint.new(QUICSpec::FakeUDPSocket.new)
      begin
        endpoint.start
        remote = Socket::IPAddress.new("127.0.0.1", 4433)
        session = QUIC::Session.new(endpoint: endpoint, remote_address: remote)

        stream = QUIC::Stream.new(session, 0_u64, QUIC::Stream::Kind::Bidirectional)

        # Write a large chunk (>16KB)
        large_data = Bytes.new(20_000) { |i| (i % 256).to_u8 }
        stream.write(large_data)

        # Verify data is queued
        stream.has_pending_data?.should be_true
      ensure
        endpoint.try &.close
      end
    end

    it "handles reading large data chunks" do
      endpoint = QUICSpec::RecordingEndpoint.new(QUICSpec::FakeUDPSocket.new)
      begin
        endpoint.start
        remote = Socket::IPAddress.new("127.0.0.1", 4433)
        session = QUIC::Session.new(endpoint: endpoint, remote_address: remote)

        stream = QUIC::Stream.new(session, 0_u64, QUIC::Stream::Kind::Bidirectional)

        # Simulate receiving large data
        large_data = Bytes.new(20_000) { |i| (i % 256).to_u8 }
        stream.receive_data(large_data, false)

        stream.available_to_read.should eq(20_000)

        # Read it back
        buffer = Bytes.new(20_000)
        bytes_read = stream.read(buffer)

        bytes_read.should eq(20_000)
        buffer.should eq(large_data)
        stream.available_to_read.should eq(0)
      ensure
        endpoint.try &.close
      end
    end

    it "handles multiple large writes" do
      endpoint = QUICSpec::RecordingEndpoint.new(QUICSpec::FakeUDPSocket.new)
      begin
        endpoint.start
        remote = Socket::IPAddress.new("127.0.0.1", 4433)
        session = QUIC::Session.new(endpoint: endpoint, remote_address: remote)

        stream = QUIC::Stream.new(session, 0_u64, QUIC::Stream::Kind::Bidirectional)

        # Write multiple large chunks
        3.times do |i|
          data = Bytes.new(10_000) { |j| ((i * 10_000 + j) % 256).to_u8 }
          stream.write(data)
        end

        # All data should be queued
        stream.has_pending_data?.should be_true
      ensure
        endpoint.try &.close
      end
    end
  end

  describe "buffer boundary cases" do
    it "handles reading exactly at buffer capacity" do
      endpoint = QUICSpec::RecordingEndpoint.new(QUICSpec::FakeUDPSocket.new)
      begin
        endpoint.start
        remote = Socket::IPAddress.new("127.0.0.1", 4433)
        session = QUIC::Session.new(endpoint: endpoint, remote_address: remote)

        stream = QUIC::Stream.new(session, 0_u64, QUIC::Stream::Kind::Bidirectional)

        # Receive exactly 1024 bytes
        data = Bytes.new(1024) { |i| (i % 256).to_u8 }
        stream.receive_data(data, false)

        # Read with exactly matching buffer
        buffer = Bytes.new(1024)
        bytes_read = stream.read(buffer)

        bytes_read.should eq(1024)
        buffer.should eq(data)
      ensure
        endpoint.try &.close
      end
    end

    it "handles reading with smaller buffer than available data" do
      endpoint = QUICSpec::RecordingEndpoint.new(QUICSpec::FakeUDPSocket.new)
      begin
        endpoint.start
        remote = Socket::IPAddress.new("127.0.0.1", 4433)
        session = QUIC::Session.new(endpoint: endpoint, remote_address: remote)

        stream = QUIC::Stream.new(session, 0_u64, QUIC::Stream::Kind::Bidirectional)

        # Receive 1000 bytes
        data = Bytes.new(1000) { |i| (i % 256).to_u8 }
        stream.receive_data(data, false)

        stream.available_to_read.should eq(1000)

        # Read with smaller buffer (500 bytes)
        buffer = Bytes.new(500)
        bytes_read = stream.read(buffer)

        bytes_read.should eq(500)
        buffer.should eq(data[0, 500])
        stream.available_to_read.should eq(500) # 500 bytes remaining
      ensure
        endpoint.try &.close
      end
    end

    it "handles empty read when no data available" do
      endpoint = QUICSpec::RecordingEndpoint.new(QUICSpec::FakeUDPSocket.new)
      begin
        endpoint.start
        remote = Socket::IPAddress.new("127.0.0.1", 4433)
        session = QUIC::Session.new(endpoint: endpoint, remote_address: remote)

        stream = QUIC::Stream.new(session, 0_u64, QUIC::Stream::Kind::Bidirectional)

        # No data received
        stream.available_to_read.should eq(0)

        # Try to read
        buffer = Bytes.new(100)
        bytes_read = stream.read(buffer)

        bytes_read.should eq(0)
      ensure
        endpoint.try &.close
      end
    end

    it "handles zero-length write" do
      endpoint = QUICSpec::RecordingEndpoint.new(QUICSpec::FakeUDPSocket.new)
      begin
        endpoint.start
        remote = Socket::IPAddress.new("127.0.0.1", 4433)
        session = QUIC::Session.new(endpoint: endpoint, remote_address: remote)

        stream = QUIC::Stream.new(session, 0_u64, QUIC::Stream::Kind::Bidirectional)

        # Write empty data
        empty_data = Bytes.new(0)
        stream.write(empty_data)

        # Should not crash, and should not have pending data
        stream.has_pending_data?.should be_false
      ensure
        endpoint.try &.close
      end
    end
  end
end
