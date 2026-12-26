require "../spec_helper"

private WAIT = ->(session : QUIC::Session) { session.wait_closed; nil }

# A server that accepts early data, and tells for each stream if it was.
private EARLY = ->(session : QUIC::Session) do
  while stream = session.accept_stream
    stream << stream.gets_to_end << ' ' << stream.early_data?
    stream.close
  end
end

private def early_config : QUIC::Config
  config = QUIC::Config.new
  config.early_data = true
  config
end

private def ask(session, text) : String
  session.open_stream do |stream|
    stream << text
    stream.close_write
    stream.gets_to_end
  end
end

# A socket that never answers.
private def with_black_hole(&)
  socket = UDPSocket.new
  socket.bind("127.0.0.1", 0)
  begin
    yield socket.local_address.port, socket
  ensure
    socket.close
  end
end

describe QUIC::Client do
  describe "verification" do
    it "accepts the certificate of the server for all of its names" do
      with_server(WAIT) do |port|
        {"127.0.0.1", "localhost", "server.example"}.each do |name|
          Fixtures.client.connect("127.0.0.1", port, server_name: name, &.server_name).should eq name
        end
      end
    end

    it "quickly rejects a certificate for another name, and tells both sides" do
      with_server(WAIT) do |port, server|
        error = expect_raises(QUIC::CertificateError) do
          Fixtures.client.connect("127.0.0.1", port, server_name: "wrong.example")
        end
        error.message.to_s.should match(/hostname mismatch/i)
        error.reason.kind.error?.should be_true
        # The server learns why, even though the session was never established.
        # It keeps its routes for a moment.
        session = server.@endpoint.try(&.router.sessions.first?).should_not be_nil
        reason = session.wait_closed(LIMIT)
        reason.kind.remote?.should be_true
        reason.code.should eq 0x12a # bad_certificate
      end
    end

    it "rejects a certificate of an unknown authority" do
      with_server(WAIT) do |port|
        expect_raises(QUIC::CertificateError, "unable to get local issuer certificate") do
          QUIC::Client.new(alpn: {"spec"}).connect("127.0.0.1", port)
        end
      end
    end

    it "accepts everything if the TLS context says so" do
      with_server(WAIT) do |port|
        tls = OpenSSL::SSL::Context::Client.new
        tls.verify_mode = :none
        QUIC::Client.new(alpn: {"spec"}, tls: tls).connect("127.0.0.1", port, server_name: "wrong.example", &.itself)
      end
    end

    it "asks the application instead if there is a verifier" do
      with_server(ECHO) do |port|
        hash = Fixtures.certificate("server").fingerprint
        pinned = ->(certificate : QUIC::Certificate) { certificate.fingerprint == hash }
        client = QUIC::Client.new(alpn: {"spec"}, verify_certificate: pinned)
        client.connect("127.0.0.1", port, server_name: "wrong.example") { |session| ask(session, "x").should eq "x" }

        asked = 0
        other = ->(_certificate : QUIC::Certificate) { asked += 1; false }
        client = QUIC::Client.new(alpn: {"spec"}, tls: Fixtures.client_context, verify_certificate: other)
        expect_raises(QUIC::CertificateError, "rejected by verifier") { client.connect("127.0.0.1", port) }
        asked.should eq 1

        broken = ->(_certificate : QUIC::Certificate) { raise "oops"; true }
        client = QUIC::Client.new(alpn: {"spec"}, verify_certificate: broken)
        expect_raises(QUIC::CertificateError) { client.connect("127.0.0.1", port) }
      end
    end

    it "does not show anything of the server while the verifier thinks" do
      handler = ->(session : QUIC::Session) do
        session.open_stream(:unidirectional, &.<<("hello"))
        session.send_datagram("hello".to_slice)
        session.wait_closed
        nil
      end
      with_server(handler) do |port|
        decision = Channel(Bool).new
        verifier = ->(_certificate : QUIC::Certificate) { decision.receive }
        client = QUIC::Client.new(alpn: {"spec"}, verify_certificate: verifier)
        session = in_fiber { client.connect("127.0.0.1", port) }
        # The driver waits for the decision, and others are not held up by it.
        decision.send(true)
        session = receive(session).as(QUIC::Session)
        session.accept_stream(LIMIT).try(&.gets_to_end).should eq "hello"
        session.receive_datagram(LIMIT).should eq "hello".to_slice
        session.close
      end
    end
  end

  describe "finding the server" do
    it "tries all addresses of a name" do
      # Whichever comes first for localhost, one of these is the other one.
      {"127.0.0.1", "::1"}.each do |host|
        with_server(ECHO, host: host) do |port|
          Fixtures.client.connect("localhost", port) do |session|
            session.server_name.should eq "localhost"
            session.remote_address.address.should eq host
            ask(session, "x").should eq "x"
          end
        end
      end
    end

    it "does not wait for an address that never answers" do
      # IPv6 or IPv4, whichever is tried first, is a black hole. Attempts that are
      # not needed any more end long before this:
      config = QUIC::Config.new
      config.handshake_timeout = 1.hour
      config.idle_timeout = nil
      {"127.0.0.1", "::1"}.each do |host|
        with_server(ECHO, host: host) do |port|
          other = UDPSocket.new(host == "::1" ? Socket::Family::INET : Socket::Family::INET6)
          other.bind(host == "::1" ? "127.0.0.1" : "::1", port)
          Fixtures.client(config: config).connect("localhost", port, &.remote_address).address.should eq host
          eventually { quic_fibers.none?(&.starts_with?("QUIC::Client")) }
          other.close
        end
      end
    end

    it "notices when nobody is there" do
      port = with_black_hole { |number| number }
      started = Time.instant
      {"127.0.0.1", "localhost"}.each do |host|
        error = expect_raises(QUIC::ConnectionError, "Nobody answers") { Fixtures.client.connect(host, port) }
        error.reason.kind.unreachable?.should be_true
      end
      (Time.instant - started).should be < QUIC::Config.new.handshake_timeout
      eventually { quic_fibers.empty? }
    end

    it "gives up when nobody answers" do
      with_black_hole do |port|
        config = QUIC::Config.new
        config.handshake_timeout = 100.milliseconds
        error = expect_raises(QUIC::ConnectionError, "handshake timed out") do
          Fixtures.client(config: config).connect("127.0.0.1", port)
        end
        error.reason.kind.handshake_timeout?.should be_true
      end
    end

    it "connects to addresses with a zone" do
      # The first interface is the loopback interface.
      with_server(ECHO, host: "::1") do |port|
        Fixtures.client.connect("::1%1", port, server_name: "localhost") { |session| ask(session, "x").should eq "x" }
        accept = ->(_certificate : QUIC::Certificate) { true }
        QUIC::Client.new(alpn: {"spec"}, verify_certificate: accept).connect("::1%1", port) { |session| ask(session, "x").should eq "x" }
      end
    end

    {% if flag?(:darwin) %}
      it "connects to link-local addresses" do
        with_server(ECHO, host: "fe80::1%lo0") do |port|
          accept = ->(_certificate : QUIC::Certificate) { true }
          QUIC::Client.new(alpn: {"spec"}, verify_certificate: accept).connect("fe80::1%lo0", port) { |session| ask(session, "x").should eq "x" }
        end
      end
    {% end %}

    it "raises for names without address, and bad arguments" do
      expect_raises(Socket::Error) { Fixtures.client.connect("nobody.invalid", 1) }
      expect_raises(Socket::Error | ArgumentError) { Fixtures.client.connect("127.0.0.1", 100_000) }
      expect_raises(ArgumentError) { QUIC::Client.new(alpn: [] of String) }
    end

    it "connects from a given address" do
      with_server(WAIT) do |port|
        probe = UDPSocket.new
        probe.bind("127.0.0.1", 0)
        address = probe.local_address
        probe.close
        Fixtures.client.connect("localhost", port, local_address: address, &.local_address).should eq address
      end
    end
  end

  describe "with versions" do
    it "tries another one if the server does not speak the first" do
      with_server(ECHO) do |port|
        config = QUIC::Config.new
        config.versions = {0x1a2a3a4a_u32, Ngtcp2::QUIC_V2}
        Fixtures.client(config: config).connect("127.0.0.1", port) do |session|
          session.version.should eq Ngtcp2::QUIC_V2
          ask(session, "x").should eq "x"
        end
      end
    end

    it "gives up if there is none in common" do
      with_black_hole do |port, socket|
        spawn do
          request = Bytes.new(2000)
          size, client = socket.receive(request)
          ids = Ngtcp2::Packet.decode_version_cid(request[0, size], 16) || raise "Not a long header packet"
          answer = Bytes.new(1200)
          size = Ngtcp2::Packet.write_version_negotiation(answer, ids, {0x5a5a5a5a_u32})
          socket.send(answer[0, size], client)
        end
        error = expect_raises(QUIC::ConnectionError, "none of the QUIC versions") { Fixtures.client.connect("127.0.0.1", port) }
        error.reason.kind.version_negotiation?.should be_true
      end
    end
  end

  describe "resumption" do
    it "happens by itself" do
      with_server(WAIT) do |port|
        client = Fixtures.client
        client.connect("127.0.0.1", port) do |session|
          session.resumed?.should be_false
          session.wait_session_ticket(LIMIT)
        end
        client.connect("127.0.0.1", port) do |session|
          session.resumed?.should be_true
          # Known from the first time.
          session.peer_certificate.should eq Fixtures.certificate("server")
        end
        client.connect("127.0.0.1", port, resume: false, &.resumed?).should be_false
      end
    end

    it "works with a ticket that was stored elsewhere" do
      with_server(WAIT) do |port|
        bytes = Fixtures.client.connect("127.0.0.1", port, &.wait_session_ticket(LIMIT).to_slice)
        ticket = QUIC::SessionTicket.new(bytes)
        Fixtures.client.connect("127.0.0.1", port, ticket: ticket, &.resumed?).should be_true
        # It is only good for the server that it is from.
        expect_raises(ArgumentError) { Fixtures.client.connect("127.0.0.1", port, server_name: "localhost", ticket: ticket) }
        eventually { quic_fibers.count(&.starts_with?("QUIC::Client")) == 0 }
      end
    end
  end

  describe "resumption with other settings" do
    it "does not accept a ticket that was obtained with less verification" do
      with_server(WAIT) do |port|
        tls = OpenSSL::SSL::Context::Client.new
        tls.verify_mode = :none
        ticket = QUIC::Client.new(alpn: {"spec"}, tls: tls).connect("127.0.0.1", port, &.wait_session_ticket(LIMIT))
        expect_raises(ArgumentError, "not verified") { Fixtures.client.connect("127.0.0.1", port, ticket: ticket) }

        tls = OpenSSL::SSL::Context::Client.new
        ticket = Fixtures.client.connect("127.0.0.1", port, &.wait_session_ticket(LIMIT))
        expect_raises(ArgumentError, "other authorities") do
          QUIC::Client.new(alpn: {"spec"}, tls: tls).connect("127.0.0.1", port, ticket: ticket)
        end
      end
    end
  end

  it "ignores address validation tokens that it could not use" do
    handler = ->(session : QUIC::Session) do
      session.synchronize { session.connection?.try(&.submit_new_token(Bytes.new(600, 1))) }
      ECHO.call(session)
    end
    with_server(handler) do |port|
      client = Fixtures.client
      3.times do
        client.connect("127.0.0.1", port) do |session|
          ask(session, "x").should eq "x"
          session.wait_session_ticket(LIMIT)
        end
      end
    end
  end

  describe "early data" do
    it "is not sent to an address that the name does not have any more" do
      with_server(EARLY, early_config) do |port|
        client = Fixtures.client
        client.connect("127.0.0.1", port, &.wait_session_ticket(LIMIT))
        with_black_hole do |other_port|
          client.cache.@servers.each_value { |server| server.address = Socket::IPAddress.new("127.0.0.1", other_port) }
          client.connect("127.0.0.1", port, early_data: true) do |session|
            session.remote_address.port.should eq port
            ask(session, "x").should eq "x true"
          end
        end
      end
    end

    it "is sent before the handshake" do
      with_server(EARLY, early_config) do |port|
        Network.open(port) do |network|
          client = Fixtures.client
          client.connect("127.0.0.1", network.port, early_data: true) do |session|
            # The first time there is no ticket.
            session.established?.should be_true
            session.early_data_status.not_offered?.should be_true
            session.wait_session_ticket(LIMIT)
            ask(session, "a").should eq "a false"
          end

          # Nothing comes back until there is early data.
          answered = false
          network.drop = ->(from_client : Bool, _data : Bytes) { !from_client && !answered }
          client.connect("127.0.0.1", network.port, early_data: true) do |session|
            session.established?.should be_false
            session.alpn.should eq "spec"
            session.early_data_status.pending?.should be_true
            stream = session.open_stream
            stream << "b"
            stream.close_write
            answered = true
            stream.gets_to_end.should eq "b true"
            session.wait_established(LIMIT)
            session.early_data_status.accepted?.should be_true
            ask(session, "c").should eq "c false"
          end
        end
      end
    end

    it "has to be repeated if the server rejects it" do
      with_server(EARLY, early_config) do |port, server|
        client = Fixtures.client
        client.connect("127.0.0.1", port, early_data: true, &.wait_session_ticket(LIMIT))
        server.close
        # Another process, that cannot read the ticket.
        other = QUIC::Server.new(Fixtures.server_context, early_config)
        other.handle("spec", &EARLY)
        other.bind("127.0.0.1", port)
        spawn { other.listen }
        client.connect("127.0.0.1", port, early_data: true) do |session|
          stream = session.open_stream
          stream << "x"
          stream.close_write
          other_stream = session.open_stream
          session.send_datagram("lost".to_slice)
          expect_raises(QUIC::EarlyDataRejected) { stream.gets_to_end }
          expect_raises(QUIC::EarlyDataRejected) { stream.wait_closed(LIMIT) }
          expect_raises(QUIC::EarlyDataRejected) { other_stream << "y" }
          {stream, other_stream}.all?(&.rejected?).should be_true
          session.wait_established(LIMIT)
          session.stream_count.should eq 0
          session.early_data_status.rejected?.should be_true
          # The new stream has the same ID.
          session.open_stream do |again|
            again.id.should eq stream.id
            again.rejected?.should be_false
            again << "x"
            again.close_write
            again.gets_to_end.should eq "x false"
          end
          stream.close
          ask(session, "y").should eq "y false"
        end
        other.close
      end
    end

    it "is rejected after a restart if what the application announces has changed" do
      context = Fixtures.server_context
      client = Fixtures.client
      port = 0
      statuses = {"a", "b", "b"}.map do |announced|
        config = early_config
        config.early_data_context = announced.to_slice
        # The same context, and so the same ticket keys.
        server = QUIC::Server.new(context, config)
        server.handle("spec", &EARLY)
        port = server.bind("127.0.0.1", port).port
        spawn { server.listen }
        status = client.connect("127.0.0.1", port, early_data: true) do |session|
          session.wait_established(LIMIT)
          session.wait_session_ticket(LIMIT)
          session.early_data_status
        end
        server.close
        status
      end
      statuses.should eq({Ngtcp2::EarlyDataStatus::NotOffered, Ngtcp2::EarlyDataStatus::Rejected, Ngtcp2::EarlyDataStatus::Accepted})
    end

    it "is not sent if the server does not want it" do
      with_server(EARLY) do |port|
        client = Fixtures.client
        client.connect("127.0.0.1", port, &.wait_session_ticket(LIMIT))
        client.connect("127.0.0.1", port, early_data: true) do |session|
          session.established?.should be_true
          session.early_data_status.not_offered?.should be_true
        end
      end
    end

    it "is not processed twice when it is replayed" do
      streams = Channel(String).new(10)
      handler = ->(session : QUIC::Session) do
        while stream = session.accept_stream
          streams.send("#{stream.gets_to_end} #{stream.early_data?}")
          stream.close
        end
      end
      with_server(handler, early_config) do |port|
        Network.open(port) do |network|
          client = Fixtures.client
          client.connect("127.0.0.1", network.port, early_data: true, &.wait_session_ticket(LIMIT))
          recorded = [] of Bytes
          network.drop = ->(from_client : Bool, data : Bytes) { recorded << data.dup if from_client; false }
          client.connect("127.0.0.1", network.port, early_data: true) do |session|
            session.open_stream(:unidirectional, &.<<("order"))
          end
          receive(streams).should eq "order true"
          # OpenSSL remembers the tickets it has seen, as the documentation says.
          attacker = UDPSocket.new
          attacker.connect("127.0.0.1", port)
          recorded.each { |data| attacker.send(data) }
          client.connect("127.0.0.1", network.port, resume: false, &.open_stream(:unidirectional, &.<<("later")))
          receive(streams).should eq "later false"
          attacker.close
        end
      end
    end

    it "asks the verifier before sending any" do
      with_server(EARLY, early_config) do |port|
        accept = true
        verifier = ->(_certificate : QUIC::Certificate) { accept }
        client = QUIC::Client.new(alpn: {"spec"}, verify_certificate: verifier)
        client.connect("127.0.0.1", port, &.wait_session_ticket(LIMIT))
        client.connect("127.0.0.1", port, early_data: true) do |session|
          session.established?.should be_false
          ask(session, "x").should eq "x true"
          session.wait_session_ticket(LIMIT)
        end
        accept = false
        # Neither sent early nor at all.
        expect_raises(QUIC::CertificateError) { client.connect("127.0.0.1", port, early_data: true) }
      end
    end
  end

  it "closes the session after the block, whatever happens" do
    with_server(ECHO) do |port|
      session = nil
      Fixtures.client.connect("127.0.0.1", port) { |other| session = other; 42 }.should eq 42
      session.try(&.closed?).should be_true
      expect_raises(ArgumentError, "oops") do
        Fixtures.client.connect("127.0.0.1", port) do |other|
          session = other
          raise ArgumentError.new("oops")
        end
      end
      session.try(&.closed?).should be_true
    end
  end

  it "can be used by many fibers at once" do
    with_server(ECHO) do |port|
      client = Fixtures.client
      results = Array.new(50) { |index| in_fiber { client.connect("127.0.0.1", port) { |session| ask(session, index.to_s) } } }
      results.map { |channel| receive(channel) }.should eq Array.new(50, &.to_s)
    end
  end

  it "copies the configuration" do
    config = QUIC::Config.new
    client = Fixtures.client(config: config)
    config.idle_timeout = 1.hour
    client.config.idle_timeout.should eq 30.seconds
  end
end
