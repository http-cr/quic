require "spec"
require "../spec_helper"
require "./support/endpoint_helpers_spec"

describe QUIC::Stream do
  describe "IO inheritance" do
    it "is a proper IO subclass" do
      endpoint = QUICSpec::RecordingEndpoint.new(QUICSpec::FakeUDPSocket.new)
      endpoint.start
      session = QUIC::Session.new(endpoint: endpoint, remote_address: Socket::IPAddress.new("127.0.0.1", 4433))

      stream = QUIC::Stream.new(session, 0_u64, QUIC::Stream::Kind::Bidirectional)

      # Stream should be an IO
      stream.should be_a(IO)

      session.close
      endpoint.close
    end

    it "supports puts and gets" do
      endpoint = QUICSpec::RecordingEndpoint.new(QUICSpec::FakeUDPSocket.new)
      endpoint.start
      session = QUIC::Session.new(endpoint: endpoint, remote_address: Socket::IPAddress.new("127.0.0.1", 4433))

      stream = QUIC::Stream.new(session, 0_u64, QUIC::Stream::Kind::Bidirectional)

      # Write using puts
      stream.puts "Hello, World!"

      # Simulate receiving echoed data
      echoed_data = "Hello, World!\n"
      stream.receive_data(echoed_data.to_slice, false)

      # Read using gets
      line = stream.gets
      line.should eq("Hello, World!")

      session.close
      endpoint.close
    end

    it "supports << operator" do
      endpoint = QUICSpec::RecordingEndpoint.new(QUICSpec::FakeUDPSocket.new)
      endpoint.start
      session = QUIC::Session.new(endpoint: endpoint, remote_address: Socket::IPAddress.new("127.0.0.1", 4433))

      stream = QUIC::Stream.new(session, 0_u64, QUIC::Stream::Kind::Bidirectional)

      # Write using <<
      stream << "Test message"

      # Should have buffered data
      stream.has_pending_data?.should be_true

      session.close
      endpoint.close
    end

    it "reads from received data buffer" do
      endpoint = QUICSpec::RecordingEndpoint.new(QUICSpec::FakeUDPSocket.new)
      endpoint.start
      session = QUIC::Session.new(endpoint: endpoint, remote_address: Socket::IPAddress.new("127.0.0.1", 4433))

      stream = QUIC::Stream.new(session, 0_u64, QUIC::Stream::Kind::Bidirectional)

      # Receive data
      test_data = "Test data"
      stream.receive_data(test_data.to_slice, false)

      # Read using IO#read
      buffer = Bytes.new(100)
      count = stream.read(buffer)

      count.should eq(test_data.size)
      String.new(buffer[0, count]).should eq(test_data)

      session.close
      endpoint.close
    end

    it "returns 0 when reading from closed stream" do
      endpoint = QUICSpec::RecordingEndpoint.new(QUICSpec::FakeUDPSocket.new)
      endpoint.start
      session = QUIC::Session.new(endpoint: endpoint, remote_address: Socket::IPAddress.new("127.0.0.1", 4433))

      stream = QUIC::Stream.new(session, 0_u64, QUIC::Stream::Kind::Bidirectional)

      # Receive FIN
      stream.receive_data(Bytes.new(0), true)

      # Reading should return 0 (EOF)
      buffer = Bytes.new(100)
      count = stream.read(buffer)
      count.should eq(0)

      session.close
      endpoint.close
    end

    it "writes conform to IO contract" do
      endpoint = QUICSpec::RecordingEndpoint.new(QUICSpec::FakeUDPSocket.new)
      endpoint.start
      session = QUIC::Session.new(endpoint: endpoint, remote_address: Socket::IPAddress.new("127.0.0.1", 4433))

      stream = QUIC::Stream.new(session, 0_u64, QUIC::Stream::Kind::Bidirectional)

      # IO#write should work
      data = "Test write"
      stream.write(data.to_slice)

      stream.has_pending_data?.should be_true

      session.close
      endpoint.close
    end

    it "supports IO.copy between streams" do
      endpoint = QUICSpec::RecordingEndpoint.new(QUICSpec::FakeUDPSocket.new)
      endpoint.start
      session = QUIC::Session.new(endpoint: endpoint, remote_address: Socket::IPAddress.new("127.0.0.1", 4433))

      stream1 = QUIC::Stream.new(session, 0_u64, QUIC::Stream::Kind::Bidirectional)
      stream2 = QUIC::Stream.new(session, 4_u64, QUIC::Stream::Kind::Bidirectional)

      # Put data in stream1
      test_data = "Data to copy"
      stream1.receive_data(test_data.to_slice, true)

      # Use IO.copy to transfer data
      IO.copy(stream1, stream2)

      # stream2 should have the data buffered
      stream2.has_pending_data?.should be_true

      session.close
      endpoint.close
    end
  end
end
