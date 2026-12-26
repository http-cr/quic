require "../spec_helper"

# Raises when somebody wants to know what it is.
private class Unspeakable < Exception
  def message : String?
    raise ArgumentError.new("The log failed")
  end
end

# Writes until this fails. In small pieces: after thousands of fibers, the garbage
# collector may search forever for one large piece of memory on x86-64 Linux.
private def fill(stream) : Nil
  loop { stream.write(Bytes.new(16_384)) }
end

private alias Outcome = Exception | QUIC::Stream | Bytes | UInt8 | QUIC::CloseReason | Bool | Nil

describe QUIC::Session do
  it "exports keying material" do
    with_sessions do |client, server|
      material = client.export_keying_material("EXPERIMENTAL-spec", "a".to_slice, size: 32)
      server.export_keying_material("EXPERIMENTAL-spec", "a".to_slice, size: 32).should eq material
      server.export_keying_material("EXPERIMENTAL-spec", "b".to_slice, size: 32).should_not eq material
      client.close
      expect_raises(QUIC::ConnectionError) { client.export_keying_material("EXPERIMENTAL-spec", size: 32) }
    end
  end

  describe "#accept_stream" do
    it "returns streams that were opened before anybody asked" do
      with_sessions do |client, server|
        5.times { |index| client.open_stream(:unidirectional, &.<<(index)) }
        client.drain(LIMIT).should be_true
        Array.new(5) { server.accept_stream(LIMIT).try(&.gets_to_end) }.sort_by!(&.to_s).should eq %w(0 1 2 3 4)
      end
    end

    it "returns nil when the connection is over, after streams that came before" do
      with_sessions do |client, server|
        client.open_stream(:unidirectional, &.<<("last words"))
        client.drain(LIMIT)
        client.close
        server.wait_closed(LIMIT)
        server.accept_stream.try(&.gets_to_end).should eq "last words"
        server.accept_stream.should be_nil
      end
    end

    it "times out" do
      with_sessions do |_, server|
        expect_raises(IO::TimeoutError) { server.accept_stream(1.millisecond) }
      end
    end
  end

  describe "#each_stream" do
    it "gives each block a stream of its own, also if it starts a fiber, until the connection is over" do
      with_sessions do |client, server|
        ids = Channel(Int64).new(50)
        done = in_fiber do
          server.each_stream { |stream| spawn { ids.send(stream.id) } }
        end
        opened = Array.new(50) { client.open_stream(&.id) }
        Array.new(50) { receive(ids) }.sort!.should eq opened.sort
        client.close
        receive(done).should be_nil
      end
    end
  end

  describe "#handle_streams" do
    it "handles all streams at the same time, and closes them" do
      with_sessions do |client, server|
        gate = Channel(Nil).new
        handled = Channel(QUIC::Stream).new(50)
        done = in_fiber do
          server.handle_streams do |stream|
            text = stream.gets_to_end
            handled.send(stream)
            gate.receive?
            stream << text
          end
        end
        streams = Array.new(50) { |index| client.open_stream.tap { |stream| stream << index; stream.close_write } }
        remotes = Array.new(50) { receive(handled) }
        gate.close
        streams.each_with_index do |stream, index|
          stream.read_timeout = LIMIT
          stream.gets_to_end.should eq index.to_s
        end
        eventually { remotes.all?(&.closed?) }
        client.close
        receive(done).should be_nil
      end
    end

    it "resets the stream if the block raises, and goes on" do
      with_sessions do |client, server|
        spawn do
          server.handle_streams(error_code: 7) do |stream|
            raise(stream.gets_to_end == "io" ? IO::Error.new("oops") : ArgumentError.new("oops"))
          end
        end
        Log.capture("quic", :error) do |logs|
          {"io", "argument"}.each do |text|
            stream = client.open_stream
            stream.read_timeout = LIMIT
            stream << text
            stream.close_write
            expect_raises(QUIC::StreamReset) { stream.gets_to_end }.code.should eq 7
          end
          # Only once: peers can cause the other one.
          logs.next(:error, /Unhandled exception/)
          logs.empty
        end
      end
    end

    it "asks the peer to stop if the block raises" do
      with_sessions do |client, server|
        spawn { server.handle_streams(error_code: 7) { |_| raise IO::Error.new("oops") } }
        stream = client.open_stream
        stream.write_timeout = LIMIT
        expect_raises(QUIC::StopSending) { loop { stream.write(Bytes.new(10_000)) } }.code.should eq 7
      end
    end

    it "resets the stream even if the error cannot be logged" do
      with_sessions do |client, server|
        # The fiber says on standard error what has happened to it.
        spawn { server.handle_streams(error_code: 7) { |_| raise Unspeakable.new } }
        Log.builder.bind("quic", :error, Log::IOBackend.new(IO::Memory.new, dispatcher: :sync))
        begin
          stream = client.open_stream
          stream.read_timeout = LIMIT
          stream << "x"
          expect_raises(QUIC::StreamReset) { stream.gets_to_end }.code.should eq 7
        ensure
          Log.setup(:none)
        end
      end
    end

    it "returns only when all blocks have returned" do
      with_sessions do |client, server|
        started, gate = Channel(Nil).new, Channel(Nil).new
        done = in_fiber do
          server.handle_streams do |_|
            started.close
            gate.receive?
          end
        end
        client.open_stream.close
        started.receive?
        client.close
        server.wait_closed(LIMIT)
        select
        when done.receive then fail "It has returned"
        when timeout(20.milliseconds)
        end
        gate.close
        receive(done).should be_nil
      end
    end
  end

  describe "#silent_since?" do
    it "tells whether the peer has not answered for too long" do
      with_server(ECHO) do |port|
        network = Network.new(port)
        session = Fixtures.client.connect("127.0.0.1", network.port)
        network.drop = ->(_from_client : Bool, _data : Bytes) { true }
        sent = Time.instant
        session.open_stream << "x"
        session.silent_since?(sent).should be_false
        eventually { session.silent_since?(sent) }
        # Packets that are not from the peer are no sign of life.
        session.deliver(Bytes.new(50, 0x40_u8), session.@endpoint.as(QUIC::ClientEndpoint).@links[0], session.remote_address)
        eventually { (session.stats.try(&.packets_discarded) || 0) > 0 }
        session.silent_since?(sent).should be_true
        network.drop = ->(_from_client : Bool, _data : Bytes) { false }
        eventually { !session.silent_since?(sent) }
        session.close
        session.silent_since?(Time.instant).should be_true
        network.close
      end
    end
  end

  describe "#open_stream" do
    it "gives up when it is cancelled" do
      config = QUIC::Config.new
      config.max_streams_bidi = 0
      with_sessions(server_config: config) do |client, _|
        {nil, LIMIT}.each do |timeout|
          cancel = Channel(Nil).new
          opener = in_fiber { client.open_stream(timeout: timeout, cancel: cancel) }
          eventually { client.synchronize { !client.@openers.empty? } }
          cancel.close
          receive(opener).should be_a(QUIC::Cancelled)
          client.synchronize { client.@openers.empty? }.should be_true
          expect_raises(QUIC::Cancelled) { client.open_stream(timeout: timeout, cancel: cancel) }
        end
        expect_raises(IO::TimeoutError) { client.open_stream(timeout: 1.millisecond, cancel: Channel(Nil).new) }
        client.closed?.should be_false
      end
    end

    it "waits while the limit is reached, and goes on when streams are closed" do
      config = QUIC::Config.new
      config.max_streams_bidi = 2
      with_sessions(server_config: config) do |client, server|
        pairs = Array.new(2) { stream_pair(client, server) }
        client.open_stream?.should be_nil
        expect_raises(IO::TimeoutError) { client.open_stream(timeout: 1.millisecond) }
        # The other kind has its own limit.
        client.open_stream(:unidirectional).close

        opener = in_fiber { client.open_stream }
        # Closing one side is not enough.
        pairs[0][0].close_write
        pairs[0][1].gets_to_end
        client.open_stream?.should be_nil
        pairs[0][1].close
        receive(opener).should be_a(QUIC::Stream)
      end
    end

    it "does not count streams as closed that the application did not take" do
      config = QUIC::Config.new
      config.max_streams_uni = 3
      with_sessions(server_config: config) do |client, server|
        3.times { client.open_stream(:unidirectional, &.close) }
        client.drain(LIMIT)
        client.open_stream?(:unidirectional).should be_nil
        server.accept_stream(LIMIT).try(&.gets_to_end).should eq ""
        client.open_stream(:unidirectional, timeout: LIMIT).close
      end
    end

    it "tells the peer at once that a stream was taken that is over" do
      config = QUIC::Config.new
      config.max_streams_uni = 2
      config.idle_timeout = 1.hour
      with_sessions(client_config: config, server_config: config) do |client, server|
        2.times { client.open_stream(:unidirectional, &.close) }
        # Nothing else is going to wake the server: neither packets nor timers.
        {client, server}.each do |session|
          eventually { session.synchronize { session.connection?.try(&.expiry).try(&.> Ngtcp2.timestamp + 60_000_000_000) } || false }
        end
        client.open_stream?(:unidirectional).should be_nil
        server.accept_stream(LIMIT).should_not be_nil
        client.open_stream(:unidirectional, timeout: LIMIT).close
      end
    end

    it "does not count streams as closed that are held, until they are released or closed" do
      config = QUIC::Config.new
      config.max_streams_uni = 2
      with_sessions(server_config: config) do |client, server|
        {->(stream : QUIC::Stream) { stream.release }, ->(stream : QUIC::Stream) { stream.close }}.each do |finish|
          remotes = Array.new(2) do
            client.open_stream(:unidirectional, timeout: LIMIT, &.<<("x"))
            remote = server.accept_stream(LIMIT).should_not be_nil
            remote.hold
            remote.gets_to_end.should eq "x"
            remote
          end
          eventually { remotes.all?(&.@over) }
          remotes.none?(&.finished?).should be_true
          open, other = stream_pair(client, server)
          other.finished?.should be_false
          {open, other}.each(&.close)
          3.times { stream_pair(client, server).each(&.close) }
          client.open_stream?(:unidirectional).should be_nil
          remotes.each { |remote| finish.call(remote) }
          remotes.all?(&.finished?).should be_true
        end
        client.open_stream(:unidirectional, timeout: LIMIT).close
      end
    end

    it "does not count streams as closed whose data was not read" do
      config = QUIC::Config.new
      config.max_streams_uni = 3
      with_sessions(server_config: config) do |client, server|
        3.times { client.open_stream(:unidirectional, &.<<("x")) }
        remotes = Array.new(3) { server.accept_stream(LIMIT).should_not be_nil }
        client.drain(LIMIT).should be_true
        # A few round trips later, the server could have said so.
        3.times { stream_pair(client, server).each(&.close) }
        client.open_stream?(:unidirectional).should be_nil
        remotes[0].gets_to_end.should eq "x"
        client.open_stream(:unidirectional, timeout: LIMIT).close
      end
    end

    it "closes the stream after the block, or resets it" do
      with_sessions do |client, server|
        client.open_stream(&.<<("x")).should be_a(QUIC::Stream)
        server.accept_stream(LIMIT).try(&.gets_to_end).should eq "x"

        expect_raises(ArgumentError, "oops") do
          client.open_stream(error_code: 5) do |stream|
            stream << "y"
            raise ArgumentError.new("oops")
          end
        end
        stream = server.accept_stream(LIMIT).should_not be_nil
        expect_raises(QUIC::StreamReset) { stream.gets_to_end }.code.should eq 5
      end
    end

    it "opens thousands of streams, one after the other and at the same time" do
      with_server(ECHO) do |port|
        Fixtures.client.connect("127.0.0.1", port) do |session|
          2_000.times do |index|
            session.open_stream do |stream|
              stream << index
              stream.close_write
              stream.gets_to_end.should eq index.to_s
            end
          end

          results = Channel(Bool).new
          1_000.times do |index|
            spawn do
              session.open_stream do |stream|
                data = random_bytes(3_000, index)
                stream.write(data)
                stream.close_write
                results.send(stream.getb_to_end == data)
              end
            rescue
              results.send(false)
            end
          end
          Array.new(1_000) { receive(results) }.count(false).should eq 0
          session.stream_count.should be <= 128
        end
      end
    end
  end

  describe "#send_datagram" do
    it "sends datagrams in both directions" do
      with_sessions do |client, server|
        client.send_datagram("ping".to_slice)
        server.receive_datagram(LIMIT).should eq "ping".to_slice
        server.send_datagram?("pong".to_slice).should be_true
        client.receive_datagram(LIMIT).should eq "pong".to_slice
        largest = client.max_datagram_size.should_not be_nil
        largest.should be > 1100
        client.send_datagram(Bytes.new(largest, 1))
        server.receive_datagram(LIMIT).should eq Bytes.new(largest, 1)
      end
    end

    it "works while flow control stops all streams" do
      config = QUIC::Config.new
      config.connection_window = config.max_connection_window = 10_000
      # So that data has to be read before more may come.
      config.memory_limit = 0
      with_sessions(server_config: config) do |client, server|
        local, _ = stream_pair(client, server)
        local.write(Bytes.new(20_000))
        10_u8.times do |index|
          # Otherwise the next acknowledgement would wake the session anyway.
          eventually { client.stats.try(&.bytes_in_flight) == 0 }
          client.send_datagram(Bytes[index])
          server.receive_datagram(LIMIT).should eq Bytes[index]
        end
      end
    end

    it "drops datagrams that became too large, instead of getting stuck" do
      with_sessions do |client, server|
        # As if the path had changed since it was accepted.
        client.synchronize { client.@queued_datagrams.push(Bytes.new(60_000)) }
        client.send_datagram("small".to_slice)
        server.receive_datagram(LIMIT).should eq "small".to_slice
      end
    end

    it "sends empty datagrams" do
      with_sessions do |client, server|
        client.send_datagram(Bytes.empty)
        server.receive_datagram(LIMIT).should eq Bytes.empty
      end
    end

    it "gives up when it is cancelled" do
      with_server(ECHO) do |port|
        network = Network.new(port)
        session = Fixtures.client.connect("127.0.0.1", network.port)
        network.drop = ->(_from_client : Bool, _data : Bytes) { true }
        cancel = Channel(Nil).new
        sender = in_fiber { loop { session.send_datagram(Bytes.new(1000), cancel: cancel) } }
        eventually { session.synchronize { !session.@datagram_senders.empty? } }
        cancel.close
        receive(sender).should be_a(QUIC::Cancelled)
        session.closed?.should be_false
        network.close
        session.close
      end
    end

    it "gives up after the timeout" do
      config = QUIC::Config.new
      config.datagram_send_queue = 1
      with_server(ECHO) do |port|
        Network.open(port) do |network|
          client = Fixtures.client(config: config).connect("127.0.0.1", network.port)
          # The congestion window is full when nothing is acknowledged.
          network.drop = ->(_from_client : Bool, _data : Bytes) { true }
          error = expect_raises(IO::TimeoutError, "Too many datagrams") do
            loop { client.send_datagram(Bytes.new(1000), timeout: 100.milliseconds) }
          end
          error.should_not be_nil
          client.closed?.should be_false
          client.close
        end
      end
    end

    it "raises if the datagram is too large" do
      with_sessions do |client, _|
        expect_raises(QUIC::DatagramError, "too large") { client.send_datagram(Bytes.new(65_000)) }
      end
    end

    it "raises if the peer does not support datagrams" do
      config = QUIC::Config.new
      config.datagrams = false
      with_sessions(client_config: config) do |client, server|
        server.max_datagram_size.should be_nil
        server.peer_transport_params.try(&.max_datagram_frame_size).should eq 0
        expect_raises(QUIC::DatagramError, "does not support") { server.send_datagram(Bytes[1]) }
        client.send_datagram(Bytes[1])
      end
    end

    it "does not get stuck if one is queued for a peer without support" do
      config = QUIC::Config.new
      config.datagrams = false
      with_sessions(client_config: config) do |client, server|
        server.synchronize { server.@queued_datagrams.push(Bytes.empty) }
        server.wake
        stream_pair(server, client)
        server.closed?.should be_false
        server.synchronize { server.@queued_datagrams.empty? }.should be_true
      end
    end

    it "waits when too many are queued" do
      config = QUIC::Config.new
      config.datagram_send_queue = 2
      session = Fixtures.idle_session(config)
      # Without a driver, nothing leaves the queue.
      with_sessions(client_config: config) do |client, server|
        client.synchronize do
          2.times { client.@queued_datagrams.push(Bytes[1]) }
        end
        client.send_datagram?(Bytes[2]).should be_false
        sender = in_fiber { client.send_datagram(Bytes[3]) }
        client.wake
        receive(sender).should be_nil
        Array.new(3) { server.receive_datagram(LIMIT) }.should eq [Bytes[1], Bytes[1], Bytes[3]]
      end
      session.closed?.should be_false
    end
  end

  describe "#receive_datagram" do
    it "drops the oldest when the application is slow, and counts them" do
      config = QUIC::Config.new
      config.datagram_receive_queue = 3
      with_sessions(server_config: config) do |client, server|
        10_u8.times { |index| client.send_datagram(Bytes[index]) }
        eventually { server.dropped_datagrams == 7 }
        Array.new(3) { server.receive_datagram(LIMIT) }.should eq [Bytes[7], Bytes[8], Bytes[9]]
        expect_raises(IO::TimeoutError) { server.receive_datagram(1.millisecond) }
      end
    end

    it "returns nil when the connection is over" do
      with_sessions do |client, server|
        receiver = in_fiber { server.receive_datagram }
        client.close
        receive(receiver).should be_nil
      end
    end
  end

  describe "#close" do
    it "tells the peer the code and reason" do
      with_sessions do |client, server|
        client.close(99, "bye")
        reason = server.wait_closed(LIMIT)
        reason.kind.remote?.should be_true
        reason.application?.should be_true
        reason.code.should eq 99
        reason.message.should eq "bye"
        reason.graceful?.should be_true
        reason.to_s.should eq "The peer closed the connection: Application error 0x63: bye"

        reason = client.close_reason.should_not be_nil
        reason.kind.local?.should be_true
        reason.code.should eq 99
      end
    end

    it "tells the peer at any time, no matter how long the reason is" do
      reason = "ü" * 50_000
      sessions = Channel(QUIC::Session).new(2)
      closing = false
      handler = ->(session : QUIC::Session) do
        closing ? session.close(7, reason) : session.wait_closed
        sessions.send(session)
      end
      with_server(handler) do |port|
        # Right after the handshake, when there is less room in a packet.
        Fixtures.client.connect("127.0.0.1", port).close(7, reason)
        server = receive(sessions)
        closing = true
        client = Fixtures.client.connect("127.0.0.1", port)
        client.wait_closed(LIMIT)
        {server, client}.each do |session|
          remote = session.close_reason.should_not be_nil
          remote.kind.remote?.should be_true
          remote.code.should eq 7
          remote.message.size.should be >= 100
          reason.starts_with?(remote.message).should be_true
        end
      end
    end

    it "wakes everyone on both sides" do
      with_sessions do |client, server|
        waiting = [] of Channel(Outcome)
        client_pairs = {stream_pair(client, server), stream_pair(client, server)}
        server_pairs = {stream_pair(server, client), stream_pair(server, client)}
        {
          {client, client_pairs[0][0], server_pairs[0][1]},
          {server, server_pairs[1][0], client_pairs[1][1]},
        }.each do |session, local, remote|
          session.@config.@max_streams_bidi.times { session.open_stream? }
          waiting << in_fiber { local.read_byte.as(Outcome) }
          waiting << in_fiber { fill(remote).as(Outcome) }
          eventually { session.synchronize { !remote.@writers.empty? } }
          waiting << in_fiber { session.open_stream.as(Outcome) }
          waiting << in_fiber { session.drain(1.hour).as(Outcome) }
          waiting << in_fiber { session.accept_stream.as(Outcome) }
          waiting << in_fiber { session.receive_datagram.as(Outcome) }
          waiting << in_fiber { session.wait_closed.as(Outcome) }
        end
        {client, server}.each { |session| eventually { session.synchronize { !session.@openers.empty? && !session.@acceptors.empty? } } }
        server.close(7)
        results = waiting.map { |channel| receive(channel) }
        results.each_slice(7) do |(read, write, open, drain, accept, datagram, closed)|
          {read, write, open}.each { |error| error.should(be_a(QUIC::ConnectionError)).reason.code.should eq 7 }
          drain.should be_false
          accept.should be_nil
          datagram.should be_nil
          closed.should be_a(QUIC::CloseReason)
        end
      end
    end

    it "frees the memory of ngtcp2 and OpenSSL at once" do
      with_sessions do |client, server|
        connections = {client, server}.map do |session|
          session.synchronize { session.@connection }.should_not be_nil
        end
        client.close
        connections[0].destroyed?.should be_true
        server.wait_closed(LIMIT)
        eventually { connections[1].destroyed? }
        # What is left are the numbers.
        client.stats.try(&.packets_sent).should_not eq 0
      end
    end

    it "can be called by many fibers at once, and later" do
      with_sessions do |client, server|
        closers = Array.new(10) { |index| in_fiber { (index.even? ? client : server).close(index) } }
        closers.each { |closer| receive(closer).should be_nil }
        client.close
        client.closed?.should be_true
        expect_raises(QUIC::ConnectionError) { client.open_stream }
        expect_raises(QUIC::ConnectionError) { client.send_datagram(Bytes[1]) }
        client.max_datagram_size.should be_nil
        client.stats.should_not be_nil
      end
    end

    it "loses data without drain, and does not with it" do
      with_sessions do |client, server|
        stream = client.open_stream
        spawn { stream.write(NOISE); stream.close }
        remote = server.accept_stream(LIMIT).should_not be_nil
        reader = in_fiber { receives?(remote, NOISE) }
        eventually { stream.closed? }
        client.close(drain: LIMIT)
        receive(reader).should eq true
      end
    end

    it "lets data that arrived be read" do
      with_sessions do |client, server|
        local, remote = stream_pair(client, server)
        local << "partial"
        client.drain(LIMIT)
        client.close
        server.wait_closed(LIMIT)
        remote.read_string(7).should eq "partial"
        # It is not complete, and must not look like it.
        expect_raises(QUIC::ConnectionError) { remote.read_byte }
      end
    end
  end

  describe "#drain" do
    it "gives up after the timeout" do
      config = QUIC::Config.new
      config.stream_window = config.max_stream_window = 1000
      with_sessions(server_config: config) do |client, _|
        client.open_stream.write(Bytes.new(2000))
        client.drain(5.milliseconds).should be_false
      end
    end

    it "does not wait for streams that are reset" do
      with_sessions do |client, server|
        local, _ = stream_pair(client, server)
        local.write(Bytes.new(client.config.send_buffer_size))
        local.reset(0)
        client.drain(LIMIT).should be_true
      end
    end
  end

  it "ends when nothing is heard of the peer, and wakes everyone" do
    config = QUIC::Config.new
    config.idle_timeout = 300.milliseconds
    with_server(ECHO, config) do |port, server|
      Network.open(port) do |network|
        session = Fixtures.client.connect("127.0.0.1", network.port)
        stream = session.open_stream
        stream << "x"
        stream.read_char.should eq 'x'
        reader = in_fiber { stream.read_byte }
        network.drop = ->(_client : Bool, _data : Bytes) { true }
        error = receive(reader).should be_a(QUIC::ConnectionError)
        error.reason.kind.idle_timeout?.should be_true
        error.reason.code.should be_nil
        eventually { server.sessions.empty? }
      end
    end
  end

  it "works with a peer that announces an idle timeout of centuries" do
    config = QUIC::Config.new
    config.idle_timeout = nil
    with_server(ECHO, config) do |port, server|
      client = Fixtures.client(config: config)
      # More than a Time::Span of nanoseconds could hold, but not more than ngtcp2.
      native = pointerof(client.@transport_params.@native)
      native.value.max_idle_timeout = 12_000_000_000_000_000_000_u64
      client.connect("127.0.0.1", port) do |session|
        session.open_stream do |stream|
          stream.read_timeout = LIMIT
          stream << "x"
          stream.read_char.should eq 'x'
          remote = server.sessions.first
          remote.peer_transport_params.try(&.max_idle_timeout).should eq 12_000_000_000.seconds
          # No other timer is left.
          eventually do
            remote.synchronize { remote.connection?.try(&.expiry).try(&.> Int64::MAX) } || remote.closed?
          end
          stream << "y"
          stream.read_char.should eq 'y'
        end
      end
    end
  end

  it "does not believe reports that nobody is there any more" do
    # Anybody can send these ICMP messages.
    with_server(ECHO) do |port|
      network = Network.new(port)
      session = Fixtures.client.connect("127.0.0.1", network.port)
      stream = session.open_stream
      stream << "x"
      stream.read_char.should eq 'x'
      address = network.address
      network.close
      stream << "y"
      expect_raises(IO::TimeoutError) { session.wait_closed(100.milliseconds) }
      # It works again.
      network = Network.new(port, address: address)
      stream.read_char.should eq 'y'
      session.close
      network.close
    end
  end

  it "is kept alive if asked to" do
    config = QUIC::Config.new
    config.idle_timeout = 200.milliseconds
    config.keep_alive_interval = 50.milliseconds
    with_sessions(client_config: config) do |client, server|
      expect_raises(IO::TimeoutError) { client.wait_closed(500.milliseconds) }
      stream_pair(client, server)
    end
  end

  it "updates keys" do
    with_sessions do |client, server|
      local, remote = stream_pair(client, server)
      {client, server}.each do |session|
        eventually do
          session.update_keys
          true
        rescue QUIC::Error
          # Too early after the handshake or the last time.
          false
        end
        local << "x"
        remote.read_char.should eq 'x'
        remote << "y"
        local.read_char.should eq 'y'
      end
      expect_raises(QUIC::Error, "cannot be updated") { 2.times { client.update_keys } }
    end
  end

  it "describes the connection" do
    with_sessions do |client, server|
      client.alpn.should eq "spec"
      server.alpn.should eq "spec"
      client.server?.should be_false
      server.server?.should be_true
      client.server_name.should eq "127.0.0.1"
      server.server_name.should be_nil
      client.peer_certificate.should eq Fixtures.certificate("server")
      server.peer_certificate.should be_nil
      client.remote_address.should eq server.local_address
      client.local_address.should eq server.remote_address
      client.peer_transport_params.try(&.initial_max_streams_bidi).should eq 128
      client.established?.should be_true
      client.early_data_status.not_offered?.should be_true
      client.stats.try(&.packets_sent).should_not eq 0
      client.inspect.should contain("client")
    end
  end

  describe "#migrate" do
    it "moves the connection to another port, and leaves no socket behind" do
      with_sessions do |client, server|
        local, remote = stream_pair(client, server)
        old = client.local_address
        client.migrate
        client.local_address.should_not eq old
        client.@endpoint.as(QUIC::ClientEndpoint).@links.size.should eq 1
        local << "x"
        remote.read_char.should eq 'x'
        eventually { server.remote_address == client.local_address }
      end
    end

    it "waits until the server allows it" do
      with_server(ECHO) do |port|
        Fixtures.client.connect("127.0.0.1", port) do |session|
          # Immediately after the handshake.
          session.migrate
          session.open_stream do |stream|
            stream << "x"
            stream.close_write
            stream.gets_to_end.should eq "x"
          end
        end
      end
    end

    it "moves the connection to a given address" do
      with_sessions do |client, server|
        stream_pair(client, server)
        probe = UDPSocket.new
        probe.bind("127.0.0.1", 0)
        address = probe.local_address
        probe.close
        client.migrate(address)
        client.local_address.should eq address
      end
    end

    it "stays if the new path does not work" do
      with_server(ECHO) do |port|
        Network.open(port) do |network|
          Fixtures.client.connect("127.0.0.1", network.port) do |session|
            stream = session.open_stream
            stream << "x"
            stream.read_char.should eq 'x'
            old = session.local_address
            network.only_client = old
            expect_raises(QUIC::MigrationError, "does not work") { session.migrate }
            session.local_address.should eq old
            stream << "y"
            stream.read_char.should eq 'y'
          end
        end
      end
    end

    it "raises on servers, and if the address cannot be used" do
      with_sessions do |client, server|
        expect_raises(QUIC::MigrationError, "Only clients") { server.migrate }
        expect_raises(QUIC::MigrationError, "cannot be used") { client.migrate(Socket::IPAddress.new("192.0.2.1", 0)) }
        expect_raises(QUIC::MigrationError, "cannot be used") { client.migrate(Socket::IPAddress.new("::1", 0)) }
      end
    end
  end

  it "survives a NAT that changes the port" do
    with_server(ECHO) do |port, server|
      Network.open(port) do |network|
        Fixtures.client.connect("127.0.0.1", network.port) do |session|
          stream = session.open_stream
          stream << "x"
          stream.read_char.should eq 'x'
          before = server.sessions.first.remote_address
          network.rebind
          data = random_bytes(500_000)
          spawn { stream.write(data) }
          received = Bytes.new(data.size)
          stream.read_fully(received)
          received.should eq data
          server.sessions.first.remote_address.should_not eq before
        end
      end
    end
  end
end
