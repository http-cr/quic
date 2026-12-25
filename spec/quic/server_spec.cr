require "../spec_helper"

private WAIT = ->(session : QUIC::Session) { session.wait_closed; nil }

describe QUIC::Server do
  it "serves several protocols, preferring those added first" do
    server = QUIC::Server.new(Fixtures.server_context)
    {"one", "two"}.each do |name|
      server.handle(name, &.open_stream(:unidirectional, &.<<(name)))
    end
    port = server.bind("127.0.0.1", 0).port
    spawn { server.listen }
    begin
      { {"two"} => "two", {"one"} => "one", {"two", "one"} => "one", {"none", "two"} => "two" }.each do |offer, expected|
        Fixtures.client(offer).connect("127.0.0.1", port) do |session|
          session.alpn.should eq expected
          session.accept_stream(LIMIT).try(&.gets_to_end).should eq expected
        end
      end
      error = expect_raises(QUIC::ConnectionError) { Fixtures.client({"none"}).connect("127.0.0.1", port) }
      error.reason.kind.remote?.should be_true
      # The TLS alert no_application_protocol.
      error.reason.code.should eq 0x178
      error.reason.graceful?.should be_false
    ensure
      server.close
    end
  end

  it "serves several hosts" do
    server = QUIC::Server.new(Fixtures.server_context)
    server.add_host("Other.Example", Fixtures.server_context("other"))
    server.add_host("*.wild.example", Fixtures.server_context("other"))
    names = Channel(String?).new(10)
    server.handle("spec") { |session| names.send(session.server_name); session.wait_closed }
    port = server.bind("127.0.0.1", 0).port
    spawn { server.listen }
    begin
      {
        "other.example"  => "other",
        "OTHER.example"  => "other",
        "a.wild.example" => "other",
        "server.example" => "server",
        "127.0.0.1"      => "server",
      }.each do |name, certificate|
        session = Fixtures.client.connect("127.0.0.1", port, server_name: name)
        session.peer_certificate.should eq Fixtures.certificate(certificate)
        receive(names).should eq(name == "127.0.0.1" ? nil : name.downcase)
        session.close
      end
      # A wildcard is for one label only.
      expect_raises(QUIC::CertificateError) { Fixtures.client.connect("127.0.0.1", port, server_name: "a.b.wild.example") }
    ensure
      server.close
    end
  end

  it "demands certificates of clients for exactly those hosts that want them" do
    strict = ->(name : String) do
      context = Fixtures.server_context(name)
      context.ca_certificates = "#{Fixtures::DIRECTORY}/ca.crt"
      context.verify_mode = OpenSSL::SSL::VerifyMode::PEER | OpenSSL::SSL::VerifyMode::FAIL_IF_NO_PEER_CERT
      context
    end
    lax = ->(name : String) { Fixtures.server_context(name) }
    identified = Fixtures.client_context
    identified.certificate_chain = "#{Fixtures::DIRECTORY}/client.crt"
    identified.private_key = "#{Fixtures::DIRECTORY}/client.key"

    { {lax, strict, "other.example"}, {strict, lax, "server.example"} }.each do |main, additional, guarded|
      server = QUIC::Server.new(main.call("server"))
      server.add_host("other.example", additional.call("other"))
      server.handle("spec") do |session|
        session.open_stream(:unidirectional, &.<<(session.peer_certificate ? "known" : "anonymous"))
        session.wait_closed
      end
      port = server.bind("127.0.0.1", 0).port
      spawn { server.listen }
      begin
        {"server.example", "other.example"}.each do |name|
          session = Fixtures.client.connect("127.0.0.1", port, server_name: name)
          if name == guarded
            session.wait_closed(LIMIT).code.should eq 0x174 # certificate_required
            QUIC::Client.new(alpn: {"spec"}, tls: identified).connect("127.0.0.1", port, server_name: name) do |other|
              other.accept_stream(LIMIT).try(&.gets_to_end).should eq "known"
            end
          else
            session.accept_stream(LIMIT).try(&.gets_to_end).should eq "anonymous"
            session.close
          end
        end
      ensure
        server.close
      end
    end
  end

  it "rejects names of hosts that no client can ask for" do
    server = QUIC::Server.new(Fixtures.server_context)
    {"", "a b.example", "*.*.example"}.each do |name|
      expect_raises(ArgumentError, "Invalid host name") { server.add_host(name, Fixtures.server_context) }
    end
    server.close
  end

  it "shares its TLS context with other servers and protocols" do
    context = Fixtures.server_context
    servers = {"one", "two"}.map do |name|
      server = QUIC::Server.new(context)
      server.handle(name, &.open_stream(:unidirectional, &.<<(name)))
      server.bind("127.0.0.1", 0)
      spawn { server.listen }
      server
    end
    tls = Fixtures.client_context
    clients = {"one", "two"}.map { |name| QUIC::Client.new(alpn: {name}, tls: tls) }
    2.times do
      servers.zip(clients, {"one", "two"}) do |server, client, name|
        client.connect("127.0.0.1", server.addresses[0].port) do |session|
          session.alpn.should eq name
          session.accept_stream(LIMIT).try(&.gets_to_end).should eq name
        end
      end
    end
    servers.each(&.close)
  end

  it "asks for certificates of clients" do
    context = Fixtures.server_context
    context.ca_certificates = "#{Fixtures::DIRECTORY}/ca.crt"
    context.verify_mode = OpenSSL::SSL::VerifyMode::PEER | OpenSSL::SSL::VerifyMode::FAIL_IF_NO_PEER_CERT
    server = QUIC::Server.new(context)
    certificates = Channel(QUIC::Certificate?).new(1)
    server.handle("spec") { |session| certificates.send(session.peer_certificate); session.wait_closed }
    port = server.bind("127.0.0.1", 0).port
    spawn { server.listen }
    begin
      tls = Fixtures.client_context
      tls.certificate_chain = "#{Fixtures::DIRECTORY}/client.crt"
      tls.private_key = "#{Fixtures::DIRECTORY}/client.key"
      QUIC::Client.new(alpn: {"spec"}, tls: tls).connect("127.0.0.1", port) do
        receive(certificates).should eq Fixtures.certificate("client")
      end

      # With TLS 1.3 the client is done before the server looks at this.
      reason = Fixtures.client.connect("127.0.0.1", port).wait_closed(LIMIT)
      reason.kind.remote?.should be_true
      reason.code.should eq 0x174 # certificate_required
    ensure
      server.close
    end
  end

  describe "handlers" do
    it "do not affect other sessions if they are slow or raise" do
      calls = Atomic(Int32).new(0)
      stuck = Channel(Nil).new
      handler = ->(session : QUIC::Session) do
        case calls.add(1)
        when 0 then stuck.receive?
        when 1 then raise "oops"
        else        ECHO.call(session)
        end
        nil
      end
      with_server(handler) do |port, server|
        client = Fixtures.client
        client.connect("127.0.0.1", port)
        eventually { calls.get == 1 }
        reason = client.connect("127.0.0.1", port).wait_closed(LIMIT)
        reason.kind.remote?.should be_true
        reason.application?.should be_false
        reason.code.should eq 1 # INTERNAL_ERROR
        reason.message.should_not contain "oops"
        client.connect("127.0.0.1", port) do |session|
          session.open_stream do |stream|
            stream << "x"
            stream.close_write
            stream.gets_to_end.should eq "x"
          end
        end
        server.sessions.size.should be >= 1
        stuck.close
      end
    end

    it "have their data delivered when they return" do
      data = random_bytes(3_000_000)
      handler = ->(session : QUIC::Session) do
        session.open_stream(:unidirectional, &.write(data))
        nil
      end
      with_server(handler) do |port|
        session = Fixtures.client.connect("127.0.0.1", port)
        session.accept_stream(LIMIT).try(&.getb_to_end).should eq data
        session.wait_closed(LIMIT).graceful?.should be_true
      end
    end

    it "are not called when the handshake fails" do
      called = false
      with_server(->(_session : QUIC::Session) { called = true; nil }) do |port, server|
        expect_raises(QUIC::CertificateError) do
          Fixtures.client.connect("127.0.0.1", port, server_name: "wrong.example")
        end
        eventually { server.sessions.empty? }
        called.should be_false
      end
    end
  end

  describe "#close" do
    it "tells all clients, releases the port, and ends all fibers" do
      eventually { quic_fibers.empty? }
      server = QUIC::Server.new(Fixtures.server_context)
      server.handle("spec", &WAIT)
      address = server.bind("127.0.0.1", 0)
      server.addresses.should eq [address]
      server.listening?.should be_false
      listener = in_fiber { server.listen }
      sessions = Array.new(5) { Fixtures.client.connect("127.0.0.1", address.port) }
      server.listening?.should be_true
      # Before, the code would not be sent, because anybody could see it.
      eventually { server.sessions.size == 5 && server.sessions.all?(&.established?) }
      server.close(3, "maintenance")
      receive(listener).should be_nil
      sessions.each do |session|
        reason = session.wait_closed(LIMIT)
        reason.code.should eq 3
        reason.message.should eq "maintenance"
      end
      server.closed?.should be_true
      server.listening?.should be_false
      server.close

      again = UDPSocket.new
      again.bind(address)
      again.close
      eventually { quic_fibers.empty? }
    end

    it "works before and without #listen" do
      server = QUIC::Server.new(Fixtures.server_context)
      address = server.bind("127.0.0.1", 0)
      server.close
      server.sessions.should be_empty
      again = UDPSocket.new
      again.bind(address)
      again.close
      expect_raises(QUIC::Error, "closed") { server.listen }
      expect_raises(QUIC::Error, "closed") { server.bind("127.0.0.1", 0) }
    end
  end

  describe "#drain" do
    it "refuses new connections, and waits for the others" do
      with_server(ECHO) do |port, server|
        session = Fixtures.client.connect("127.0.0.1", port)
        stream = session.open_stream
        stream << "x"
        stream.read_char.should eq 'x'
        server.drain(1.millisecond).should be_false

        error = expect_raises(QUIC::ConnectionError) { Fixtures.client.connect("127.0.0.1", port) }
        error.reason.kind.remote?.should be_true
        error.reason.code.should eq 2 # CONNECTION_REFUSED

        drained = in_fiber { server.drain(LIMIT) }
        stream << "y"
        stream.read_char.should eq 'y'
        session.close
        receive(drained).should be_true
      end
    end
  end

  it "cannot be changed while listening" do
    with_server(WAIT) do |_, server|
      eventually { server.listening? }
      expect_raises(QUIC::Error, "listening") { server.handle("x") { } }
      expect_raises(QUIC::Error, "listening") { server.add_host("x", Fixtures.server_context) }
      expect_raises(QUIC::Error, "listening") { server.listen }
    end
  end

  it "needs an address and a handler" do
    server = QUIC::Server.new(Fixtures.server_context)
    expect_raises(ArgumentError, "Invalid application protocol") { server.handle("") { } }
    expect_raises(QUIC::Error, "not bound") { server.listen }
    server.bind("127.0.0.1", 0)
    expect_raises(QUIC::Error, "no handlers") { server.listen }
    server.close
  end

  it "listens at several addresses" do
    with_server(ECHO) do |port, server|
      eventually { server.listening? }
      other = server.bind("::1", 0)
      server.addresses.size.should eq 2
      { {"127.0.0.1", port}, {"::1", other.port} }.each do |host, number|
        Fixtures.client.connect(host, number) do |session|
          session.open_stream do |stream|
            stream << host
            stream.close_write
            stream.gets_to_end.should eq host
          end
        end
      end
      expect_raises(Socket::BindError) { server.bind("127.0.0.1", port) }
    end
  end

  it "listens at all addresses" do
    {"0.0.0.0" => "127.0.0.1", "::" => "::1"}.each do |any, host|
      with_server(ECHO, host: any) do |port|
        Fixtures.client.connect(host, port, &.open_stream(&.<<("x")))
      end
    end
  end

  it "refuses connections above the limit" do
    config = QUIC::Config.new
    config.max_connections = 2
    with_server(WAIT, config) do |port, server|
      client = Fixtures.client
      first = client.connect("127.0.0.1", port)
      client.connect("127.0.0.1", port)
      error = expect_raises(QUIC::ConnectionError) { client.connect("127.0.0.1", port) }
      error.reason.code.should eq 2 # CONNECTION_REFUSED
      first.close
      eventually { server.sessions.size == 1 }
      client.connect("127.0.0.1", port).closed?.should be_false
    end
  end

  describe "address validation" do
    it "answers with Retry if asked to, unless the client comes back" do
      config = QUIC::Config.new
      config.address_validation = :always
      with_server(ECHO, config) do |port, server|
        answer = Packets.exchange(port, Packets.client_hellos(1).first)
        (answer[0] & 0xf0).should eq 0xf0 # Retry
        server.sessions.should be_empty

        Network.open(port) do |network|
          retries = 0
          network.drop = ->(from_client : Bool, data : Bytes) do
            retries += 1 if !from_client && data[0] & 0xf0 == 0xf0
            false
          end
          client = Fixtures.client
          client.connect("127.0.0.1", network.port) do |session|
            session.wait_session_ticket(LIMIT)
            # The token may come later.
            eventually { client.cache.@servers.each_value.any?(&.token) }
          end
          # One for each packet of the client's first message.
          first = retries
          first.should be > 0
          client.connect("127.0.0.1", network.port, &.resumed?).should be_true
          retries.should eq first
          # Another client knows nothing.
          Fixtures.client.connect("127.0.0.1", network.port, &.resumed?).should be_false
          retries.should be > first
        end
      end
    end

    it "starts under load, and lets clients through" do
      config = QUIC::Config.new
      config.handshake_limit = 3
      with_server(ECHO, config) do |port, server|
        flood = UDPSocket.new
        flood.connect("127.0.0.1", port)
        Packets.client_hellos(20).each { |packet| flood.send(packet) }
        eventually { server.sessions.size == 3 }
        # Not one more, and real clients are not kept out.
        Fixtures.client.connect("127.0.0.1", port, &.open_stream(&.<<("x")))
        server.sessions.size.should be <= 4
        flood.close
      end
    end

    it "limits what failed handshakes leave behind" do
      config = QUIC::Config.new
      config.handshake_limit = 3
      with_server(ECHO, config) do |port, server|
        eventually { server.listening? }
        endpoint = server.@endpoint.should_not be_nil
        # Nobody has to be at the address that these are from.
        kinds = Array.new(20) do
          kind = Packets.exchange(port, Packets.hello({"other"}))[0] & 0xf0
          eventually { server.sessions.empty? }
          endpoint.handshaking.should be <= 3
          kind
        end
        # First Initial packets that end the connection, then Retry.
        kinds.first.should eq 0xc0
        kinds.should contain(0xf0)
        endpoint.router.sessions.size.should be <= 3

        # When they are gone, nothing is left of them.
        endpoint.router.sessions.each(&.abandon)
        eventually { endpoint.handshaking == 0 && endpoint.router.size == 0 }
        endpoint.@lingering.should be_empty
        (Packets.exchange(port, Packets.hello)[0] & 0xf0).should eq 0xc0
      end
    end

    it "does not let failed handshakes stay without limit even if it is off" do
      config = QUIC::Config.new
      config.handshake_limit = 3
      config.address_validation = :never
      with_server(ECHO, config) do |port, server|
        20.times do
          (Packets.exchange(port, Packets.hello({"other"}))[0] & 0xf0).should eq 0xc0
        end
        endpoint = server.@endpoint.should_not be_nil
        eventually { server.sessions.empty? && endpoint.router.sessions.size <= 3 && endpoint.handshaking <= 3 }
      end
    end

    it "limits sessions that are over, but still answer" do
      config = QUIC::Config.new
      config.max_connections = 2
      config.handshake_limit = 1
      endpoint = QUIC::ServerEndpoint.new(config, Ngtcp2::ServerTLS.new(Fixtures.server_context, alpn: {"spec"})) { }
      sessions = Array.new(3) { Fixtures.idle_session }
      sessions.map { |session| endpoint.linger?(session) }.should eq [true, true, false]
      endpoint.session_finished(sessions[0])
      endpoint.linger?(sessions[2]).should be_true

      failed = Array.new(2) { Fixtures.idle_session }
      endpoint.@handshaking.concat(failed)
      endpoint.linger?(failed[0]).should be_false
      endpoint.session_finished(failed[0])
      endpoint.linger?(failed[1]).should be_true
    end

    it "sends more than it got only to clients that have a token" do
      # More than fits in three times what a client sends at first.
      chain = File.tempfile("chain", ".crt") do |file|
        file << File.read("#{Fixtures::DIRECTORY}/server.crt")
        20.times { file << File.read("#{Fixtures::DIRECTORY}/ca.crt") }
      end
      context = OpenSSL::SSL::Context::Server.new
      context.certificate_chain = chain.path
      context.private_key = "#{Fixtures::DIRECTORY}/server.key"
      config = QUIC::Config.new
      server = QUIC::Server.new(context, config)
      server.handle("spec", &WAIT)
      port = server.bind("127.0.0.1", 0).port
      spawn { server.listen }

      address = Socket::IPAddress.new("127.0.0.1", 0)
      {config.secret.address_token(address), Bytes.empty}.each do |token|
        socket = UDPSocket.new
        socket.recv_buffer_size = 1_000_000
        socket.connect("127.0.0.1", port)
        hello = Packets.hello(token: token)
        hello.each { |data| socket.send(data) }
        limit = 3 * hello.sum(&.size)
        received = 0
        buffer = Bytes.new(2000)
        socket.read_timeout = token.empty? ? 300.milliseconds : LIMIT
        begin
          until received > limit
            received += socket.receive(buffer)[0]
          end
        rescue IO::TimeoutError
        end
        received.should be > 1200
        (received > limit).should eq !token.empty?
        socket.close
      end
    ensure
      server.try(&.close)
      chain.try(&.delete)
    end

    it "rejects tokens that somebody else got" do
      config = QUIC::Config.new
      config.address_validation = :always
      with_server(ECHO, config) do |port, server|
        Network.open(port) do |network|
          stolen = [] of Bytes
          network.drop = ->(from_client : Bool, data : Bytes) do
            token = Ngtcp2::Packet.accept(data).try(&.token) if from_client
            stolen << data.dup if token && !token.empty?
            !stolen.empty?
          end
          attempt = in_fiber { Fixtures.client.connect("127.0.0.1", network.port) }
          eventually { !stolen.empty? }
          answer = Packets.exchange(port, stolen[0])
          # An Initial with INVALID_TOKEN.
          (answer[0] & 0xf0).should eq 0xc0
          server.sessions.should be_empty
          network.drop = ->(_from_client : Bool, _data : Bytes) { false }
          receive(attempt).as(QUIC::Session).close
        end
      end
    end
  end

  it "answers unknown versions with those it speaks" do
    with_server(WAIT) do |port|
      hello = Packets.client_hellos(1).first
      IO::ByteFormat::BigEndian.encode(0x1a2a3a4a_u32, hello + 1)
      answer = Packets.exchange(port, hello)
      ids = Ngtcp2::Packet.decode_version_cid(answer, 16).should_not be_nil
      ids.version.should eq 0
      versions = answer + (7 + ids.dcid.size + ids.scid.size)
      Array.new(versions.size // 4) { |index| IO::ByteFormat::BigEndian.decode(UInt32, versions + index * 4) }
        .should contain(Ngtcp2::QUIC_V1)
      # Small packets could be used to make it send more than it got.
      socket = UDPSocket.new
      socket.connect("127.0.0.1", port)
      socket.send(hello[0, 1000])
      socket.read_timeout = 50.milliseconds
      expect_raises(IO::TimeoutError) { socket.receive(Bytes.new(2000)) }
      socket.close
    end
  end

  describe "with hostile packets" do
    it "answers them less and less often when the connection is over" do
      with_server(ECHO) do |port, server|
        eventually { server.listening? }
        socket = UDPSocket.new
        socket.connect("127.0.0.1", port)
        buffer = Bytes.new(2000)
        # How many packets come before nothing does for a while.
        answers = -> do
          count = 0
          socket.read_timeout = 50.milliseconds
          begin
            loop do
              socket.receive(buffer)
              count += 1
            end
          rescue IO::TimeoutError
          end
          count
        end
        hello = Packets.hello({"other"})
        hello.each { |data| socket.send(data) }
        endpoint = server.@endpoint.should_not be_nil
        eventually { server.sessions.empty? && endpoint.router.sessions.size == 1 }
        answers.call.should be > 0
        100.times do
          socket.send(hello.last)
          # Lets the server receive every packet on its own.
          3.times { Fiber.yield }
        end
        # After 1, 2, 4, 8, 16, 32 and 64 packets, if none was lost.
        count = answers.call
        count.should be > 0
        count.should be <= 7
        endpoint.router.sessions.size.should eq 1
        socket.close
      end
    end

    it "ignores garbage, and does not keep anything of it" do
      with_server(ECHO) do |port, server|
        socket = UDPSocket.new
        socket.connect("127.0.0.1", port)
        random = Random.new(1)
        hello = Packets.client_hellos(1).first
        client = Fixtures.client
        send = -> do
          20.times do
            data = random.random_bytes(random.rand(1..1500))
            socket.send(data)
            # As an Initial packet that cannot be decrypted, for a new connection.
            data = hello.dup
            random.random_bytes(data[6, 8])
            random.random_bytes(data + 100)
            socket.send(data)
            # Truncated, or with a bad length.
            socket.send(hello[0, random.rand(1..1199)])
            data = hello.dup
            data[random.rand(5..60)] ^= random.rand(1_u8..255_u8)
            socket.send(data)
          end
          # Everything was processed when this is.
          client.connect("127.0.0.1", port, &.open_stream(&.<<("x")))
          eventually { server.sessions.empty? }
          server.@endpoint.try(&.router.sessions.each(&.abandon))
          eventually { server.@endpoint.try(&.router.size) == 0 }
        end
        # A connection is about 100 KB, and most packets look like a new one.
        NativeHeap.growth(20) { send.call }.should be < 20 * 80 * 1000
        socket.close
        eventually { !quic_fibers.includes?("QUIC::Session") }
      end
    end

    it "does not let anybody take over or end a connection" do
      with_server(ECHO) do |port, server|
        Network.open(port) do |network|
          recorded = [] of Bytes
          network.drop = ->(from_client : Bool, data : Bytes) { recorded << data.dup if from_client; false }
          Fixtures.client.connect("127.0.0.1", network.port) do |session|
            stream = session.open_stream
            stream << "x"
            stream.read_char.should eq 'x'
            before = server.sessions.first
            address = before.remote_address

            attacker = UDPSocket.new
            attacker.connect("127.0.0.1", port)
            random = Random.new(2)
            recorded.dup.each do |data|
              # The same packet, and variations with the same connection ID.
              attacker.send(data)
              forged = data.dup
              random.random_bytes(forged + (data[0].bit(7) == 1 ? 60 : 17))
              attacker.send(forged)
              forged[0] = 0xc3_u8
              attacker.send(forged)
              forged[0] = 0x40_u8
              attacker.send(forged)
            end
            attacker.close
            20.times do
              stream << "y"
              stream.read_char.should eq 'y'
            end
            server.sessions.should eq [before]
            before.remote_address.should eq address
          end
        end
      end
    end

    it "does not send stateless resets without limit" do
      with_server(WAIT) do |port|
        socket = UDPSocket.new
        socket.recv_buffer_size = 1_000_000
        socket.connect("127.0.0.1", port)
        data = Bytes.new(100, 0x55)
        answers = 0
        spawn do
          buffer = Bytes.new(100)
          loop do
            size, _ = socket.receive(buffer)
            size.should be < 100
            answers += 1
          end
        rescue IO::Error
        end
        started = Time.instant
        4000.times do |index|
          socket.send(data)
          Fiber.yield if index % 20 == 0
        end
        Fixtures.client.connect("127.0.0.1", port, &.itself)
        elapsed = Time.instant - started
        answers.should be > 100
        answers.should be <= 1000 * (1 + elapsed.total_seconds)
        socket.close
      end
    end
  end

  it "tells clients of an earlier process that their connection is gone" do
    config = QUIC::Config.new
    config.secret = QUIC::TokenSecret.new(Bytes.new(32, 7))
    with_server(ECHO, config) do |port|
      with_server(ECHO, config) do |other_port|
        Network.open(port) do |network|
          session = Fixtures.client.connect("127.0.0.1", network.port)
          stream = session.open_stream
          stream << "x"
          stream.read_char.should eq 'x'
          network.server_port = other_port
          network.rebind
          stream.read_timeout = LIMIT
          error = expect_raises(QUIC::ConnectionError, "The peer reset the connection") do
            # Fails if a late acknowledgement was answered already.
            stream << "more than the reset that this gets as an answer"
            stream.read_char
          end
          error.reason.kind.stateless_reset?.should be_true
        end
      end
    end
  end

  it "returns everything after many connections" do
    with_server(ECHO) do |port, server|
      client = Fixtures.client
      growth = NativeHeap.growth(100) do
        client.connect("127.0.0.1", port) do |session|
          session.open_stream do |stream|
            stream << "x"
            stream.close_write
            stream.gets_to_end
          end
        end
      end
      eventually { server.sessions.empty? }
      server.@endpoint.try(&.router.sessions.each(&.abandon))
      eventually { quic_fibers.count(&.!=("QUIC::Server 127.0.0.1:#{port}")) == 0 }
      server.@endpoint.try(&.router.size).should eq 0
      # Each connection used more than this before.
      growth.should be < 100 * 10_000
    end
  end
end
