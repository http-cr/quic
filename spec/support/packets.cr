# Packets as an attacker or a broken peer could send them.
module Packets
  # The first datagrams of *count* clients that nobody answers.
  def self.client_hellos(count : Int32) : Array(Bytes)
    sink = UDPSocket.new
    sink.bind("127.0.0.1", 0)
    # The client may be too slow to send anything within its timeout.
    sink.read_timeout = 200.milliseconds
    config = QUIC::Config.new
    config.handshake_timeout = 50.milliseconds
    client = Fixtures.client(config: config)
    seen = Set(Bytes).new
    packets = [] of Bytes
    buffer = Bytes.new(65_536)
    while packets.size < count
      in_fiber { client.connect("127.0.0.1", sink.local_address.port) }
      size = sink.receive(buffer)[0] rescue next
      id = Ngtcp2::Packet.decode_version_cid(buffer[0, size], 16).should_not be_nil
      # Clients send several.
      packets << buffer[0, size].dup if seen.add?(id.dcid.dup)
    end
    packets
  ensure
    sink.try(&.close)
  end

  # Sends *packet* from a new socket, and returns the answer.
  def self.exchange(port : Int32, packet : Bytes) : Bytes
    socket = UDPSocket.new
    begin
      socket.connect("127.0.0.1", port)
      socket.read_timeout = LIMIT
      socket.send(packet)
      buffer = Bytes.new(65_536)
      size, _ = socket.receive(buffer)
      buffer[0, size]
    ensure
      socket.close
    end
  end
end
