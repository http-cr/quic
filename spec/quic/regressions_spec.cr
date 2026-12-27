require "../spec_helper"

private def adopt_udp_socket(fd : Int32) : QUIC::UDPSocket
  QUIC::UDPSocket.adopt_for_spec(fd)
end

class QUIC::UDPSocket
  def self.adopt_for_spec(fd : Int32) : self
    new(LibC.fcntl(fd, F_DUPFD_CLOEXEC, 0), Socket::Family::UNIX, true)
  end
end

private class DiscardedMeter
  include QUIC::Stream::Meter

  def initialize(@calls : Channel({Int64, Int64}))
  end

  def discarded(from : Int64, to : Int64) : Nil
    @calls.send({from, to})
  end
end

describe "QUIC review regressions" do
  it "bounds concurrent handlers in handle_streams against rapid resets" do
    config = QUIC::Config.new
    config.max_streams_bidi = 4
    active = Atomic(Int32).new(0)
    peak = Atomic(Int32).new(0)
    gate = Channel(Nil).new

    handler = ->(session : QUIC::Session) do
      session.handle_streams do |_|
        now = active.add(1) + 1
        loop do
          prev = peak.get
          break if now <= prev || peak.compare_and_set(prev, now)[1]
        end
        gate.receive?
        active.sub(1)
      end
    end

    with_server(handler, config) do |port|
      client = Fixtures.client.connect("127.0.0.1", port)
      begin
        # Open and immediately reset/stop_sending streams. Only max_streams_bidi
        # should be allowed while handlers are still running.
        4.times do
          s = client.open_stream(timeout: LIMIT)
          s.reset(1)
          s.stop_sending(1)
          s.close
        end
        eventually { active.get == 4 }
        sleep 20.milliseconds
        client.open_stream?.should be_nil
        peak.get.should eq 4
        gate.close
        eventually { active.get == 0 }
        # After handlers finish and close their streams, new streams can open again.
        s = client.open_stream(timeout: LIMIT)
        s.close
      ensure
        gate.close
        client.close
      end
    end
  end

  it "holds already-reset unidirectional streams when accept_stream(hold: true) is used" do
    config = QUIC::Config.new
    config.max_streams_uni = 4
    held = [] of QUIC::Stream

    with_sessions(server_config: config) do |client, server|
      4.times do
        s = client.open_stream(:unidirectional, timeout: LIMIT)
        s.reset(1)
        s.close
      end
      4.times do
        stream = server.accept_stream(LIMIT, hold: true).should_not be_nil
        held << stream
      end
      sleep 20.milliseconds
      client.open_stream?(:unidirectional).should be_nil
      held.each(&.close)
      s = client.open_stream(:unidirectional, timeout: LIMIT)
      s.close
    end
  end

  it "flushes reset and stop_sending before a handler's close sends CONNECTION_CLOSE" do
    5.times do
      handler = ->(session : QUIC::Session) do
        stream = session.accept_stream(LIMIT).should_not be_nil
        stream.reset(42)
        stream.stop_sending(43)
        stream.close
      end
      with_server(handler) do |port|
        client = Fixtures.client.connect("127.0.0.1", port)
        begin
          stream = client.open_stream
          stream.read_timeout = LIMIT
          stream << "hi"
          expect_raises(QUIC::StreamReset) { stream.gets_to_end }.code.should eq 42
        ensure
          client.close
        end
      end
    end
  end

  it "drops 0-RTT datagrams by default and marks them when early_datagrams is enabled" do
    {false, true}.each do |allow_early_datagrams|
      config = QUIC::Config.new
      config.early_data = true
      config.early_datagrams = allow_early_datagrams
      received = Channel({Bytes, Bool}).new(2)

      handler = ->(session : QUIC::Session) do
        while result = session.receive_datagram(LIMIT) { |data, early| {data, early} }
          received.send(result)
          break if result[0] == "after".to_slice
        end
      end

      with_server(handler, config) do |port|
        client = Fixtures.client
        client.connect("127.0.0.1", port, early_data: true, &.wait_session_ticket(LIMIT))
        client.connect("127.0.0.1", port, early_data: true) do |session|
          session.send_datagram("early".to_slice)
          session.wait_established(LIMIT)
          session.send_datagram("after".to_slice)
          first = receive(received)
          if allow_early_datagrams
            first.should eq({"early".to_slice, true})
            receive(received).should eq({"after".to_slice, false})
          else
            first.should eq({"after".to_slice, false})
          end
        end
      end
    end
  end

  it "rotates next_arrival fairly across new streams, watched streams, and datagrams" do
    with_sessions do |client, server|
      local, remote = stream_pair(client, server)
      server.watch(remote)
      local << "watched"
      client.send_datagram("dgram".to_slice)
      3.times { client.open_stream << "new" }
      client.drain(LIMIT).should be_true
      eventually { server.synchronize { server.@accepted.size == 3 && server.@received_datagrams.size == 1 && remote.readable_now? } }

      seen = Array.new(3) { server.next_arrival(LIMIT) }
      seen.any? { |item| item.is_a?(Bytes) && item == "dgram".to_slice }.should be_true
      seen.any? { |item| item.is_a?(QUIC::Stream) && item.same?(remote) }.should be_true
      seen.any? { |item| item.is_a?(QUIC::Stream) && !item.same?(remote) }.should be_true
    end
  end

  it "returns unused memory reservations when write_some writes less than offered or raises" do
    config = QUIC::Config.new
    config.memory_limit = 512_000
    with_sessions(client_config: config) do |client, _server|
      streams = Array.new(20) { client.open_stream }
      payload = Bytes.new(65_536, 1_u8)
      streams.each do |stream|
        stream.write_some(payload) { |_| 0 }.should eq 0
        expect_raises(Exception, "boom") { stream.write_some(payload) { |_| raise "boom" } }
      end
      client.@endpoint.budget.used.should eq 0
      streams.each(&.close)
    end
  end

  it "exposes peer_certificate during 0-RTT on resumed mTLS connections" do
    server_ctx = Fixtures.server_context
    server_ctx.ca_certificates = "#{Fixtures::DIRECTORY}/ca.crt"
    server_ctx.verify_mode = OpenSSL::SSL::VerifyMode::PEER | OpenSSL::SSL::VerifyMode::FAIL_IF_NO_PEER_CERT

    client_ctx = Fixtures.client_context
    client_ctx.certificate_chain = "#{Fixtures::DIRECTORY}/client.crt"
    client_ctx.private_key = "#{Fixtures::DIRECTORY}/client.key"

    config = QUIC::Config.new
    config.early_data = true
    early_certs = Channel(Bool).new(2)

    server = QUIC::Server.new(server_ctx, config)
    server.handle("spec") do |session|
      session.handle_streams do |stream|
        if stream.early_data?
          early_certs.send(!session.peer_certificate.nil?)
        end
        stream << stream.gets_to_end
      end
    end
    address = server.bind("127.0.0.1", 0)
    spawn { server.listen }
    begin
      client = QUIC::Client.new(alpn: {"spec"}, tls: client_ctx)
      client.connect("127.0.0.1", address.port, early_data: true, &.wait_session_ticket(LIMIT))
      client.connect("127.0.0.1", address.port, early_data: true) do |session|
        session.open_stream do |stream|
          stream << "hello"
          stream.close_write
          stream.gets_to_end.should eq "hello"
        end
        receive(early_certs).should be_true
      end
    ensure
      server.close
    end
  end

  it "bounds a slow certificate verifier by handshake_timeout and notifies the peer" do
    server = QUIC::Server.new(Fixtures.server_context)
    server.handle("spec", &ECHO)
    address = server.bind("127.0.0.1", 0)
    spawn { server.listen }
    release_verifier = Channel(Nil).new
    begin
      config = QUIC::Config.new
      config.handshake_timeout = 200.milliseconds
      client = QUIC::Client.new(alpn: {"spec"}, tls: Fixtures.client_context, config: config,
        verify_certificate: ->(_cert : QUIC::Certificate) { release_verifier.receive?; true })
      started = Time.instant
      expect_raises(QUIC::ConnectionError) { client.connect("127.0.0.1", address.port) }
      (Time.instant - started).should be < 2.seconds
      # Server receives the transport CONNECTION_CLOSE and drops the session.
      eventually { server.sessions.empty? }
    ensure
      release_verifier.close
      server.close
    end
  end

  it "drains stream resets promptly even under steady datagram traffic" do
    with_sessions do |client, server|
      stop = Atomic(Bool).new(false)
      done = Channel(Nil).new(1)
      spawn do
        payload = Bytes.new(200, 1_u8)
        until stop.get
          client.send_datagram?(payload)
          sleep 2.milliseconds
        end
        done.send(nil)
      end
      begin
        stream = client.open_stream
        stream << "hello"
        stream.reset(7)
        stream.close
        started = Time.instant
        client.drain(2.seconds).should be_true
        (Time.instant - started).should be < 1.second
        # Ensure server observed the reset on the stream.
        remote = server.accept_stream(LIMIT).should_not be_nil
        remote.read_timeout = LIMIT
        expect_raises(QUIC::StreamReset) { remote.gets_to_end }.code.should eq 7
        remote.close
      ensure
        stop.set(true)
        done.receive
      end
    end
  end

  it "wakes all concurrent writers on UDPSocket#transmit after EAGAIN" do
    reader, writer = UNIXSocket.pair(Socket::Type::STREAM)
    begin
      Socket.set_blocking(reader.fd, false)
      Socket.set_blocking(writer.fd, false)
      udp = adopt_udp_socket(writer.fd)
      path = Ngtcp2::Path.new(Socket::IPAddress.new("127.0.0.1", 1), Socket::IPAddress.new("127.0.0.1", 2))
      chunk = Bytes.new(1024, 0xaa_u8)
      # Fill the socket send buffer until EAGAIN.
      loop do
        break if LibC.send(writer.fd, chunk, chunk.size, 0) < 0
      end

      finished = Atomic(Int32).new(0)
      done = Channel(Errno).new(8)
      8.times do
        spawn do
          err = udp.transmit(chunk, path)
          finished.add(1)
          done.send(err)
        end
      end
      sleep 20.milliseconds

      drain_buf = Bytes.new(4096)
      spawn do
        until finished.get == 8
          if LibC.recv(reader.fd, drain_buf, drain_buf.size, 0) < 0
            sleep 5.milliseconds
          end
        end
      end

      8.times do
        receive(done).should eq Errno::NONE
      end
      udp.close
    ensure
      reader.close unless reader.closed?
      writer.close unless writer.closed?
    end
  end

  it "does not report eof_now? or clean EOF after stop_sending discards unread data" do
    with_sessions do |client, server|
      local, remote = stream_pair(client, server)
      local << "unread payload"
      local.close_write
      client.drain(LIMIT).should be_true
      eventually { server.synchronize { !remote.@incoming.empty? && remote.@read_state.received? } }
      remote.eof_now?.should be_false
      remote.stop_sending(9)
      remote.eof_now?.should be_false
      expect_raises(IO::Error, "Reading was stopped") { remote.read(Bytes.new(16)) }
      local.close
      remote.close
    end
  end

  it "reports clean eof_now?, tracks read_offset, and counts dropped_packets" do
    with_sessions do |client, server|
      local, remote = stream_pair(client, server)
      before = remote.read_offset
      local << "hello"
      local.close_write
      client.drain(LIMIT).should be_true
      buf = Bytes.new(5)
      remote.read_fully(buf)
      (remote.read_offset - before).should eq 5
      eventually { remote.eof_now? }
      remote.read(Bytes.new(16)).should eq 0
      local.close
      remote.close
      client.dropped_packets.should eq 0
    end
  end

  it "does not busy-loop the driver when draining an unacknowledged reset against a silent peer" do
    with_server(ECHO) do |port|
      Network.open(port) do |network|
        client = Fixtures.client.connect("127.0.0.1", network.port)
        begin
          stream = client.open_stream
          stream << "hi"
          stream.read_fully(Bytes.new(2))
          network.drop = ->(_from_client : Bool, _data : Bytes) { true }
          stream.reset(7)
          stream.close
          before = Process.times
          client.drain(600.milliseconds).should be_false
          after = Process.times
          cpu = (after.utime - before.utime) + (after.stime - before.stime)
          cpu.should be < 0.25
        ensure
          client.close
        end
      end
    end
  end

  it "drains a half-open stream reset under steady datagram traffic at 20ms RTT" do
    with_server(->(session : QUIC::Session) {
      stream = session.accept_stream(LIMIT)
      session.wait_closed(LIMIT)
      stream.try(&.close)
    }) do |port|
      Network.open(port) do |network|
        network.delay = 10.milliseconds
        client = Fixtures.client.connect("127.0.0.1", network.port)
        stop = Atomic(Bool).new(false)
        done = Channel(Nil).new(1)
        spawn do
          payload = Bytes.new(200, 1_u8)
          until stop.get
            client.send_datagram?(payload)
            sleep 5.milliseconds
          end
          done.send(nil)
        end
        begin
          stream = client.open_stream
          stream << "hello"
          sleep 40.milliseconds
          # Half-open reset: stream stays open for reading while write side is reset.
          stream.reset(9)
          client.drain(2.seconds).should be_true
          stream.close
        ensure
          stop.set(true)
          done.receive
          client.close
        end
      end
    end
  end

  it "rejects Server#add_host immediately when the main context has on_server_name" do
    main = Fixtures.server_context
    main.on_server_name { |_| nil }
    server = QUIC::Server.new(main)
    expect_raises(ArgumentError, "on_server_name") { server.add_host("server.example", Fixtures.server_context) }
    server.close
  end

  it "preserves the actual destination local IP via IP_PKTINFO on wildcard binds" do
    seen_local = Channel(Socket::IPAddress).new(2)
    {"0.0.0.0" => "127.0.0.1", "::" => "::1"}.each do |wildcard, loopback|
      server = QUIC::Server.new(Fixtures.server_context)
      server.handle("spec") do |session|
        seen_local.send(session.local_address)
        ECHO.call(session)
      end
      address = server.bind(wildcard, 0)
      spawn { server.listen }
      begin
        Fixtures.client.connect(loopback, address.port) do |session|
          session.open_stream do |stream|
            stream << "pktinfo"
            stream.close_write
            stream.gets_to_end.should eq "pktinfo"
          end
        end
        local = receive(seen_local)
        local.address.should eq loopback
        local.port.should eq address.port
      ensure
        server.close
      end
    end
  end

  it "continues sending remaining packets in transmit_batch after an EMSGSIZE packet" do
    receiver = QUIC::UDPSocket.new(Socket::Family::INET, 65_536)
    sender = QUIC::UDPSocket.new(Socket::Family::INET, 65_536)
    begin
      receiver.bind(Socket::IPAddress.new("127.0.0.1", 0))
      sender.bind(Socket::IPAddress.new("127.0.0.1", 0))
      path = Ngtcp2::Path.new(sender.local_address, receiver.local_address)
      # 65,508 bytes exceeds the IPv4 UDP maximum (65,507) on both macOS and Linux -> EMSGSIZE.
      oversized = Bytes.new(65_508, 0xff_u8)
      batch = [
        {"pkt-a".to_slice, path},
        {oversized, path},
        {"pkt-b".to_slice, path},
        {"pkt-c".to_slice, path},
      ]
      err = sender.transmit_batch(batch)
      err.should eq Errno::EMSGSIZE

      got = [] of String
      buf = Bytes.new(64)
      3.times do
        pkt = receiver.receive?(buf).should_not be_nil
        got << String.new(buf[0, pkt[0]])
      end
      got.should eq %w(pkt-a pkt-b pkt-c)
    ensure
      sender.close
      receiver.close
    end
  end

  it "calls Meter#discarded on reset even when no credited bytes were buffered" do
    discarded_calls = Channel({Int64, Int64}).new(4)
    meter = DiscardedMeter.new(discarded_calls)

    with_sessions do |client, server|
      local, remote = stream_pair(client, server)
      local.meter = meter
      local.reset(5)
      from, to = receive(discarded_calls)
      from.should eq to
      local.close
      remote.close
    end
  end
end
