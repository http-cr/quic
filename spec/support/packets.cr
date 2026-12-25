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

  # All datagrams of the first message of a client, which nobody answers.
  def self.hello(alpn = Fixtures::ALPN, token = Bytes.empty) : Array(Bytes)
    tls = Ngtcp2::ClientTLS.new(Fixtures.client_context, alpn: alpn)
    nobody = Socket::IPAddress.new("127.0.0.1", 9)
    connection = Ngtcp2::Connection.client(tls: tls, server_name: "localhost", path: Ngtcp2::Path.new(nobody, nobody),
      transport_params: QUIC::Config.new.transport_params, token: token)
    packets = [] of Bytes
    buffer = Bytes.new(1452)
    while (result = connection.write_packet(buffer)).packet?
      packets << buffer[0, result.size].dup
    end
    packets
  ensure
    connection.try(&.destroy)
  end

  def self.exchange(port : Int32, packet : Bytes) : Bytes
    exchange(port, {packet})
  end

  # Sends *packets* from a new socket, and returns the first answer.
  def self.exchange(port : Int32, packets : Enumerable(Bytes)) : Bytes
    socket = UDPSocket.new
    begin
      socket.connect("127.0.0.1", port)
      socket.read_timeout = LIMIT
      packets.each { |packet| socket.send(packet) }
      buffer = Bytes.new(65_536)
      size, _ = socket.receive(buffer)
      buffer[0, size]
    ensure
      socket.close
    end
  end
end
