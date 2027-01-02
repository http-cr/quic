require "../../spec_helper"

private class Recorder
  include QUIC::Receiver
  getter packets = Channel(String).new(100)
  getter errors = Atomic(Int32).new(0)

  def receive(link, data, remote, local) : Nil
    packets.send(String.new(data))
  end

  def receive_error(link, error) : Nil
    errors.add(1)
  end
end

describe QUIC::Link do
  it "goes on after errors, and lets others run" do
    server = UDPSocket.new
    server.bind("127.0.0.1", 0)
    address = server.local_address
    link = QUIC::Link.connect(address, 65_536)
    path = Ngtcp2::Path.new(link.local_address, address)
    recorder = Recorder.new
    spawn { link.read(recorder, 100) }
    2.times do
      # Nobody is there, which the system tells the reader or the next one who sends.
      server.close
      before = recorder.errors.get
      failed = 0
      eventually do
        failed += 1 unless link.transmit("lost".to_slice, path).none?
        failed > 0 || recorder.errors.get > before
      end
      # Often enough for either of them.
      20.times do
        link.transmit("lost".to_slice, path)
        Fiber.yield
      end

      server = UDPSocket.new
      server.bind(address)
      buffer = Bytes.new(100)
      server.read_timeout = LIMIT
      eventually { link.transmit("ping".to_slice, path).none? }
      client = nil
      eventually do
        size, client = server.receive(buffer)
        # A lost one can be late.
        String.new(buffer[0, size]) == "ping"
      end
      client.should eq link.local_address
      server.send("pong", link.local_address)
      receive(recorder.packets).should eq "pong"
    end
  ensure
    link.try(&.close)
    server.try(&.close)
  end

  it "stops reading when it is closed" do
    link = QUIC::Link.bind(Socket::IPAddress.new("127.0.0.1", 0), 65_536)
    recorder = Recorder.new
    reader = in_fiber { link.read(recorder, 100) }
    copy = link.@socket.duplicate
    copy.local_address.should eq link.local_address
    copy.close
    Fiber.yield
    link.close
    receive(reader).should be_nil
    recorder.errors.get.should eq 0
  end

  # The event loop wakes only those who wait already.
  it "stops a reader that is about to wait for the first time" do
    sockets = ["127.0.0.1", "0.0.0.0", "::1", "::"].map do |host|
      address = Socket::IPAddress.new(host, 0)
      QUIC::UDPSocket.new(address.family, 65_536).tap(&.bind(address))
    end
    sockets << QUIC::UDPSocket.new(Socket::Family::INET, 65_536).tap(&.connect(Socket::IPAddress.new("127.0.0.1", 9)))
    sockets.each do |socket|
      socket.interrupt
      receive(in_fiber { Crystal::EventLoop.current.wait_readable(socket) }).should be_nil
      2.times do
        receive(in_fiber { socket.receive?(Bytes.new(100)) }).should be_a IO::Error
        {% if flag?(:linux) %}
          receive(in_fiber { socket.receive_batch([Bytes.new(100)], 0) { } }).should be_a IO::Error
        {% end %}
      end
      receive(in_fiber { socket.close }).should be_nil
      socket.interrupt
    end
  end

  it "can be closed at any moment, also while the reader is replaced" do
    # Nobody is there, so that the system reports errors.
    unused = UDPSocket.new
    unused.bind("127.0.0.1", 0)
    address = unused.local_address
    unused.close
    300.times do |idx|
      link = QUIC::Link.connect(address, 65_536)
      path = Ngtcp2::Path.new(link.local_address, address)
      reader = in_fiber { link.read(Recorder.new, 100) }
      (idx % 4).times { link.transmit("lost".to_slice, path) }
      Fiber.yield if idx.odd?
      receive(in_fiber { link.close }).should be_nil
      receive(reader).should be_nil
    end
  end
end
