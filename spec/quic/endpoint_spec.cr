require "spec"
require "../spec_helper"
require "socket"
require "./support/endpoint_helpers_spec"

describe QUIC::Endpoint do
  it "sends datagrams through adapter" do
    socket = QUICSpec::FakeUDPSocket.new("127.0.0.1", 0)
    endpoint = QUIC::Endpoint.new(host: "127.0.0.1", port: 0, socket: socket)
    remote = Socket::IPAddress.new("127.0.0.1", 4433)

    begin
      endpoint.start
      payload = Bytes[0x01_u8, 0x02_u8]
      endpoint.send_datagram(payload, remote)

      socket.sent_packets.size.should eq 1
      sent_payload, sent_remote = socket.sent_packets.first
      sent_payload.should eq payload
      sent_remote.should eq remote
    ensure
      endpoint.close
    end
  end
  it "binds to requested address" do
    socket = QUICSpec::FakeUDPSocket.new
    endpoint = QUIC::Endpoint.new(host: "127.0.0.1", port: 0, socket: socket)

    begin
      endpoint.start
      endpoint.started?.should be_true

      bound = endpoint.bound_address
      bound.address.should eq "127.0.0.1"
      bound.port.should eq 55_555
    ensure
      endpoint.close
    end
  end

  it "builds path storage using socket address" do
    socket = QUICSpec::FakeUDPSocket.new
    endpoint = QUIC::Endpoint.new(host: "127.0.0.1", port: 0, socket: socket)
    remote = Socket::IPAddress.new("127.0.0.1", 4433)

    begin
      endpoint.start

      storage = endpoint.build_path(remote)

      storage.path.value.local.addrlen.should eq endpoint.bound_address.size
      storage.path.value.remote.addrlen.should eq remote.size
    ensure
      endpoint.close
    end
  end

  describe "receive_datagram" do
    it "receives datagram from fake socket" do
      socket = QUICSpec::FakeUDPSocket.new("127.0.0.1", 0)
      endpoint = QUIC::Endpoint.new(host: "127.0.0.1", port: 0, socket: socket)

      begin
        endpoint.start

        # Queue a datagram in the fake socket
        remote = Socket::IPAddress.new("127.0.0.1", 4433)
        payload = Bytes[0xAA_u8, 0xBB_u8, 0xCC_u8]
        socket.enqueue_receive(String.new(payload), remote)

        # Receive it
        datagram = endpoint.receive_datagram
        datagram.should_not be_nil
        datagram.try(&.payload).should eq(payload)
        datagram.try(&.remote).should eq(remote)
      ensure
        endpoint.close
      end
    end

    it "returns nil when no datagram available" do
      socket = QUICSpec::FakeUDPSocket.new("127.0.0.1", 0)
      endpoint = QUIC::Endpoint.new(host: "127.0.0.1", port: 0, socket: socket)

      begin
        endpoint.start

        # No datagrams queued
        datagram = endpoint.receive_datagram
        datagram.should be_nil
      ensure
        endpoint.close
      end
    end

    it "receives multiple datagrams in order" do
      socket = QUICSpec::FakeUDPSocket.new("127.0.0.1", 0)
      endpoint = QUIC::Endpoint.new(host: "127.0.0.1", port: 0, socket: socket)

      begin
        endpoint.start

        remote = Socket::IPAddress.new("127.0.0.1", 4433)
        payload1 = Bytes[0x01_u8]
        payload2 = Bytes[0x02_u8]
        payload3 = Bytes[0x03_u8]

        socket.enqueue_receive(String.new(payload1), remote)
        socket.enqueue_receive(String.new(payload2), remote)
        socket.enqueue_receive(String.new(payload3), remote)

        datagram1 = endpoint.receive_datagram
        datagram1.try(&.payload).should eq(payload1)

        datagram2 = endpoint.receive_datagram
        datagram2.try(&.payload).should eq(payload2)

        datagram3 = endpoint.receive_datagram
        datagram3.try(&.payload).should eq(payload3)

        datagram4 = endpoint.receive_datagram
        datagram4.should be_nil
      ensure
        endpoint.close
      end
    end

    it "receives datagrams with custom max_size" do
      socket = QUICSpec::FakeUDPSocket.new("127.0.0.1", 0)
      endpoint = QUIC::Endpoint.new(host: "127.0.0.1", port: 0, socket: socket)

      begin
        endpoint.start

        remote = Socket::IPAddress.new("127.0.0.1", 4433)
        payload = Bytes.new(100, &.to_u8)
        socket.enqueue_receive(String.new(payload), remote)

        datagram = endpoint.receive_datagram(max_size: 200)
        datagram.try(&.payload).should eq(payload)
      ensure
        endpoint.close
      end
    end
  end

  describe "error conditions" do
    it "raises when sending before start" do
      endpoint = QUIC::Endpoint.new(host: "127.0.0.1", port: 0)
      remote = Socket::IPAddress.new("127.0.0.1", 4433)
      payload = Bytes[0x01_u8]

      expect_raises(Exception, /endpoint not started/) do
        endpoint.send_datagram(payload, remote)
      end
    end

    it "raises when receiving before start" do
      endpoint = QUIC::Endpoint.new(host: "127.0.0.1", port: 0)

      expect_raises(Exception, /endpoint not started/) do
        endpoint.receive_datagram
      end
    end

    it "raises when getting bound_address before start" do
      endpoint = QUIC::Endpoint.new(host: "127.0.0.1", port: 0)

      expect_raises(Exception, /endpoint not started/) do
        endpoint.bound_address
      end
    end

    it "raises when building path before start" do
      endpoint = QUIC::Endpoint.new(host: "127.0.0.1", port: 0)
      remote = Socket::IPAddress.new("127.0.0.1", 4433)

      expect_raises(Exception, /endpoint not started/) do
        endpoint.build_path(remote)
      end
    end

    it "handles double start gracefully" do
      socket = QUICSpec::FakeUDPSocket.new
      endpoint = QUIC::Endpoint.new(host: "127.0.0.1", port: 0, socket: socket)

      begin
        endpoint.start
        endpoint.started?.should be_true

        # Second start should be no-op
        endpoint.start
        endpoint.started?.should be_true
      ensure
        endpoint.close
      end
    end

    it "handles double close gracefully" do
      socket = QUICSpec::FakeUDPSocket.new
      endpoint = QUIC::Endpoint.new(host: "127.0.0.1", port: 0, socket: socket)

      endpoint.start
      endpoint.close
      endpoint.started?.should be_false

      # Second close should be no-op
      endpoint.close
      endpoint.started?.should be_false
    end
  end
end
