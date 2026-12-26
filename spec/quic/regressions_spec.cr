require "../spec_helper"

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

  it "bounds a slow certificate verifier by handshake_timeout" do
    with_server(ECHO) do |port|
      config = QUIC::Config.new
      config.handshake_timeout = 200.milliseconds
      client = QUIC::Client.new(alpn: {"spec"}, tls: Fixtures.client_context, config: config,
        verify_certificate: ->(_cert : QUIC::Certificate) { sleep 5.seconds; true })
      started = Time.instant
      expect_raises(QUIC::ConnectionError) { client.connect("127.0.0.1", port) }
      (Time.instant - started).should be < 2.seconds
    end
  end
end
