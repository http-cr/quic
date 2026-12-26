require "../spec_helper"

# What the peer of a stream that is only reset does.
private def limited_config(stream_window = 262_144, connection_window = 524_288, streams = 128, memory_limit = 536_870_912_i64) : QUIC::Config
  config = QUIC::Config.new
  config.stream_window = config.max_stream_window = stream_window
  config.connection_window = config.max_connection_window = connection_window
  config.max_streams_bidi = config.max_streams_uni = streams
  config.memory_limit = memory_limit
  config
end

private def reliable_config : QUIC::Config
  config = QUIC::Config.new
  config.reliable_resets = true
  config
end

private class Meter
  include QUIC::Stream::Meter

  getter arrived = 0_i64
  getter taken = 0_i64
  getter discards = [] of {Int64, Int64}
  getter? released = false

  def received(@arrived : Int64, @taken : Int64) : Nil
  end

  def discarded(from : Int64, to : Int64) : Nil
    discards << {from, to}
  end

  def released : Nil
    @released = true
  end

  def state
    {arrived, taken, released?}
  end
end

describe QUIC::Stream do
  describe "as an IO" do
    it "blocks until there is data, and returns 0 only at the end" do
      with_sessions do |client, server|
        local, remote = stream_pair(client, server)
        reader = in_fiber { remote.gets_to_end }
        local << "one"
        Fiber.yield
        local << "two"
        local.close_write
        receive(reader).should eq "onetwo"
        remote.read(Bytes.new(1)).should eq 0
        remote.read(Bytes.new(1)).should eq 0
      end
    end

    it "can be read by line, as the README says" do
      with_sessions do |client, server|
        local, remote = stream_pair(client, server)
        local.puts "Hello, QUIC!"
        remote.gets.should eq "Hello, QUIC!"
        local.print "a\nb"
        local.close_write
        remote.each_line.to_a.should eq ["a", "b"]
      end
    end

    it "can be peeked at" do
      with_sessions do |client, server|
        local, remote = stream_pair(client, server)
        local << "ab"
        remote.peek.first.should eq 'a'.ord
        remote.read_string(2).should eq "ab"
        local.close_write
        remote.peek.should be_empty
      end
    end

    it "does not wait to read nothing" do
      with_sessions do |client, _|
        client.open_stream.read(Bytes.empty).should eq 0
      end
    end

    it "copies what is written" do
      with_sessions do |client, server|
        local, remote = stream_pair(client, server)
        data = "abc".to_slice.dup
        local.write(data)
        data.fill(0)
        remote.read_string(3).should eq "abc"
      end
    end

    it "times out" do
      with_sessions do |client, server|
        local, remote = stream_pair(client, server)
        remote.read_timeout = 1.millisecond
        expect_raises(IO::TimeoutError) { remote.read_byte }
        local << "x"
        remote.read_timeout = LIMIT
        remote.read_char.should eq 'x'

        local.write_timeout = 1.millisecond
        expect_raises(IO::TimeoutError) { local.write(ZEROS) }
      end
    end

    it "raises when closed, and can be closed again" do
      with_sessions do |client, server|
        local, _ = stream_pair(client, server)
        local.closed?.should be_false
        2.times { local.close }
        local.closed?.should be_true
        expect_raises(IO::Error, "Closed stream") { local.read_byte }
        expect_raises(IO::Error, "Closed stream") { local << "x" }
      end
    end

    it "wakes its other fibers when closed" do
      with_sessions do |client, server|
        local, _ = stream_pair(client, server)
        reader = in_fiber { local.read_byte }
        writer = in_fiber { local.write(ZEROS) }
        eventually { client.synchronize { !local.@readers.empty? && !local.@writers.empty? } }
        local.close
        receive(reader).should be_a(IO::Error)
        receive(writer).should be_a(IO::Error)
      end
    end
  end

  it "knows its ID, kind and origin" do
    with_sessions do |client, server|
      {
        {client, server, QUIC::StreamKind::Bidirectional, 0},
        {client, server, QUIC::StreamKind::Unidirectional, 2},
        {server, client, QUIC::StreamKind::Bidirectional, 1},
        {server, client, QUIC::StreamKind::Unidirectional, 3},
      }.each do |from, target, kind, expected|
        local = from.open_stream(kind)
        local << "x"
        remote = target.accept_stream(LIMIT).should_not be_nil
        {local, remote}.each do |stream|
          stream.id.should eq expected
          stream.kind.should eq kind
        end
        local.local?.should be_true
        local.writable?.should be_true
        local.readable?.should eq kind.bidirectional?
        remote.local?.should be_false
        remote.readable?.should be_true
        remote.writable?.should eq kind.bidirectional?
        remote.session.should be target
      end
    end
  end

  it "has only one direction if it is unidirectional" do
    with_sessions do |client, server|
      local = client.open_stream(:unidirectional)
      local << "x"
      remote = server.accept_stream(LIMIT).should_not be_nil
      expect_raises(IO::Error, "cannot be read") { local.read_byte }
      expect_raises(IO::Error, "cannot be read") { local.stop_sending(0) }
      expect_raises(IO::Error, "cannot be written") { remote << "x" }
      expect_raises(IO::Error, "cannot be written") { remote.reset(0) }
      expect_raises(IO::Error, "cannot be written") { remote.close_write }
      local.close
      remote.gets_to_end.should eq "x"
      remote.close
    end
  end

  describe "resets" do
    it "tells a reader the code, instead of ending like a complete stream" do
      with_sessions do |client, server|
        {client, server}.each_permutation do |(from, to)|
          local, remote = stream_pair(from, to)
          reader = in_fiber { remote.read_byte }
          local.reset(0x3141414141414140)
          error = receive(reader).should be_a(QUIC::StreamReset)
          error.code.should eq 0x3141414141414140
          remote.reset_code.should eq 0x3141414141414140
          # And again.
          expect_raises(QUIC::StreamReset) { remote.gets_to_end }
          expect_raises(IO::Error, "Stream was reset") { local << "x" }
        end
      end
    end

    it "affects one direction only" do
      with_sessions do |client, server|
        local, remote = stream_pair(client, server)
        local.reset(0)
        expect_raises(QUIC::StreamReset) { remote.read_byte }
        remote << "still here"
        remote.close_write
        local.gets_to_end.should eq "still here"
      end
    end

    it "does nothing after everything arrived" do
      with_sessions do |client, server|
        local, remote = stream_pair(client, server)
        local << "x"
        local.close_write
        client.drain(LIMIT).should be_true
        local.reset(1)
        remote.gets_to_end.should eq "x"
        remote.reset_code.should be_nil
      end
    end

    it "tells a writer that the peer does not want more" do
      with_sessions do |client, server|
        local, remote = stream_pair(client, server)
        writer = in_fiber { local.write(ZEROS) }
        remote.stop_sending(77)
        error = receive(writer).should be_a(QUIC::StopSending)
        error.code.should eq 77
        local.stop_code.should eq 77
        expect_raises(IO::Error, "Reading was stopped") { remote.read_byte }
        remote << "other direction"
        remote.close_write
        local.gets_to_end.should eq "other direction"
      end
    end

    it "asks the peer to stop when a stream is closed that was not read" do
      with_sessions do |client, server|
        local, remote = stream_pair(client, server)
        writer = in_fiber { local.write(ZEROS) }
        remote.close
        receive(writer).should be_a(QUIC::StopSending)
        local.stop_code.should eq 0
      end
    end

    it "rejects codes that do not fit" do
      with_sessions do |client, _|
        stream = client.open_stream
        expect_raises(ArgumentError) { stream.reset(-1) }
        expect_raises(ArgumentError) { stream.stop_sending(1_u64 << 62) }
      end
    end
  end

  describe "reliable resets" do
    it "are only possible if the peer has asked for them" do
      with_sessions do |client, server|
        client.reliable_resets?.should be_false
        local, remote = stream_pair(client, server)
        # Does no harm.
        local.reset(7, reliable_size: 1)
        expect_raises(QUIC::StreamReset) { remote.read_byte }
      end
    end

    it "check what they promise" do
      with_sessions do |client, server|
        local, _ = stream_pair(client, server)
        expect_raises(ArgumentError, "reliable_size out of range: 2") { local.reset(0, reliable_size: 2) }
        expect_raises(ArgumentError) { local.reset(0, reliable_size: -1) }
        local << "still open"
      end
    end

    it "come too late when the peer has asked to stop" do
      config = QUIC::Config.new
      config.stream_window = config.max_stream_window = 1000
      with_sessions(QUIC::Config.new, config) do |client, server|
        local, remote = stream_pair(client, server)
        local.write(Bytes.new(5000))
        remote.stop_sending(1)
        eventually { !local.stop_code.nil? }
        # Less than that was sent.
        local.reset(0, reliable_size: 5000)
      end
    end

    if Ngtcp2.reset_stream_at?
      it "deliver the beginning of a stream that nobody knew of" do
        with_sessions(reliable_config, reliable_config) do |client, server|
          {client, server}.each_permutation do |(from, to)|
            from.reliable_resets?.should be_true
            10.times do |index|
              local = from.open_stream(:unidirectional)
              local << "header" << "x" * (index * 300)
              local.reset(index, reliable_size: 6)
              expect_raises(IO::Error, "Stream was reset") { local << "x" }
              local.close

              remote = to.accept_stream(LIMIT).should_not be_nil
              remote.read_timeout = LIMIT
              remote.read_string(6).should eq "header"
              error = expect_raises(QUIC::StreamReset) { remote.gets_to_end }
              error.code.should eq index
              remote.close
            end
          end
        end
      end

      it "wait until the peer lets them send that much" do
        limited = reliable_config
        limited.stream_window = limited.max_stream_window = 1000
        with_sessions(reliable_config, limited) do |client, server|
          local, remote = stream_pair(client, server)
          data = random_bytes(5000)
          local.write(data)
          local.reset(9, reliable_size: 3001)
          local.reset(10)
          client.drain(50.milliseconds).should be_false
          received = Bytes.new(3000)
          remote.read_fully(received)
          received.should eq data[0, 3000]
          error = expect_raises(QUIC::StreamReset) { remote.gets_to_end }
          error.code.should eq 9
          client.drain(LIMIT).should be_true
          eventually { client.buffered_bytes == 0 && server.buffered_bytes == 0 }
        end
      end

      it "end when the peer does not want the rest either" do
        limited = reliable_config
        limited.stream_window = limited.max_stream_window = 1000
        with_sessions(reliable_config, limited) do |client, server|
          local, remote = stream_pair(client, server)
          local.write(random_bytes(5000))
          local.reset(9, reliable_size: 3000)
          remote.stop_sending(3)
          remote.close
          eventually { local.stop_code == 3 }
          client.drain(LIMIT).should be_true
          local.close
          eventually { client.stream_count == 0 && server.stream_count == 0 }
        end
      end

      it "survive a bad network" do
        results = Channel(String).new(100)
        handler = ->(session : QUIC::Session) do
          session.handle_streams do |stream|
            header = stream.read_string(100)
            code = begin
              stream.gets_to_end
              nil
            rescue error : QUIC::StreamReset
              error.code
            end
            results.send("#{header.to_i} #{code}")
          end
        end
        with_server(handler, reliable_config) do |port|
          Network.open(port) do |network|
            client = Fixtures.client(config: reliable_config).connect("127.0.0.1", network.port)
            network.loss = 0.2
            network.reordering = 0.2
            100.times do |index|
              stream = client.open_stream(:unidirectional, timeout: LIMIT)
              stream << index.to_s.rjust(100, '0') << "x" * 3000
              stream.reset(index, reliable_size: 100)
              stream.close
            end
            Array.new(100) { receive(results) }.sort_by!(&.to_i(strict: false)).should eq Array.new(100) { |index| "#{index} #{index}" }
            network.loss = 0.0
            client.close
          end
        end
      end
    else
      it "are not available" do
        config = QUIC::Config.new
        config.reliable_resets = true
        config.reliable_resets?.should be_false
      end
    end
  end

  describe "#write_some" do
    it "takes what there is room for" do
      config = QUIC::Config.new
      config.send_buffer_size = 1000
      with_sessions(config) do |client, _|
        stream = client.open_stream
        stream.write_some(Bytes.empty).should eq 0
        stream.write_some(Bytes.new(5000)).should eq 1000
        stream.bytes_written.should eq 1000
        stream.close_write
        expect_raises(IO::Error, "Closed stream") { stream.write_some(Bytes.new(1)) }
      end
    end

    it "takes as much as the block wants" do
      config = QUIC::Config.new
      config.send_buffer_size = 1000
      with_sessions(config) do |client, server|
        local, remote = stream_pair(client, server)
        rooms = [] of Int32
        local.write_some("abcdef".to_slice) { |room| rooms << room; 0 }.should eq 0
        local.write_some("abcdef".to_slice) { |room| rooms << room; 3 }.should eq 3
        rooms.should eq [6, 6]
        local.close_write
        remote.gets_to_end.should eq "abc"
        expect_raises(IO::Error, "Closed stream") { local.write_some(Bytes.new(1)) { fail "called" } }
      end
    end
  end

  describe "#meter=" do
    it "tells what arrives, and what the application takes" do
      with_sessions do |client, server|
        local, remote = stream_pair(client, server)
        meter = Meter.new
        remote.meter = meter
        meter.state.should eq({1, 1, false})
        local << "0123456789"
        eventually { meter.arrived == 11 }
        remote.read_string(4)
        meter.state.should eq({11, 5, false})
        remote.bytes_read.should eq 5
        local.close_write
        remote.gets_to_end
        meter.state.should eq({11, 11, false})
        remote.close
        eventually { meter.released? }
      end
    end

    it "tells what will not be sent" do
      config = QUIC::Config.new
      config.stream_window = config.max_stream_window = 1000
      with_sessions(QUIC::Config.new, config) do |client, server|
        {true, false}.each do |by_peer|
          local, remote = stream_pair(client, server)
          meter = Meter.new
          local.meter = meter
          local.write(Bytes.new(5000))
          eventually { client.buffered_bytes == 4001 }
          by_peer ? remote.stop_sending(1) : local.reset(1)
          eventually { meter.discards.size > 0 }
          meter.discards.should eq [{5001, 1000}]
          local.bytes_written.should eq 1000
          remote.close
          local.close
        end
      end
    end

    if Ngtcp2.reset_stream_at?
      it "tells the size of streams that are not read to the end" do
        with_sessions do |client, server|
          {true, false}.each do |with_reset|
            local, remote = stream_pair(client, server, QUIC::StreamKind::Unidirectional)
            meter = Meter.new
            remote.meter = meter
            remote.stop_sending(1)
            local << "x" * 1000 rescue nil
            with_reset ? local.reset(0) : local.close
            remote.close
            eventually { meter.released? }
            meter.state.should eq({local.bytes_written, local.bytes_written, true})
          end
        end
      end
    end
  end

  describe "#wait_closed" do
    it "returns when both sides have received everything" do
      with_sessions do |client, server|
        local, remote = stream_pair(client, server)
        waiters = {local, remote}.map { |stream| in_fiber { stream.wait_closed } }
        local << "question"
        local.close_write
        remote.gets_to_end.should eq "question"
        expect_raises(IO::TimeoutError) { remote.wait_closed(1.millisecond) }
        remote << "answer"
        remote.close
        waiters.each { |waiter| receive(waiter).should be_nil }
        local.gets_to_end.should eq "answer"
        # Also later, and when the connection is over.
        client.close
        local.wait_closed(LIMIT)
      end
    end

    it "tells that the peer has given up, without reading or writing" do
      with_sessions do |client, server|
        local, remote = stream_pair(client, server)
        # Data that nobody reads does not hide it.
        local << "x"
        waiter = in_fiber { remote.wait_closed }
        local.reset(5)
        receive(waiter).should(be_a(QUIC::StreamReset)).code.should eq 5

        local, remote = stream_pair(client, server)
        waiter = in_fiber { remote.wait_closed }
        local.stop_sending(6)
        receive(waiter).should(be_a(QUIC::StopSending)).code.should eq 6
        expect_raises(QUIC::StopSending) { remote.wait_closed }
      end
    end

    it "raises when the connection ends before" do
      with_sessions do |client, server|
        _, remote = stream_pair(client, server)
        waiter = in_fiber { remote.wait_closed }
        client.close(3)
        receive(waiter).should(be_a(QUIC::ConnectionError)).reason.code.should eq 3
      end
    end
  end

  describe "flow control" do
    it "blocks a writer whose peer does not read, and bounds memory on both sides" do
      config = limited_config(stream_window: 100_000)
      with_sessions(server_config: config) do |client, server|
        local, remote = stream_pair(client, server)
        written = Atomic(Int32).new(0)
        spawn do
          loop do
            local.write(Bytes.new(10_000))
            written.add(10_000)
          end
        rescue IO::Error
          # Closed at the end.
        end
        # Whoever is waiting now, waits for the reader.
        eventually { client.synchronize { !local.@writers.empty? } && server.synchronize { remote.@incoming.bytesize } >= 99_999 }
        server.synchronize { remote.@incoming.bytesize }.should be <= 100_000
        written.get.should be <= client.config.send_buffer_size + 100_000
        # And goes on when there is one.
        remote.skip(2_000_000)
        written.get.should be > client.config.send_buffer_size + 100_000
      end
    end

    it "tells how much was written before a timeout" do
      with_sessions(server_config: limited_config(stream_window: 50_000)) do |client, server|
        local, _ = stream_pair(client, server)
        local.write_timeout = 50.milliseconds
        expect_raises(IO::TimeoutError) { local.write(ZEROS[0, 1_000_000]) }
        local.bytes_written.should eq 50_000 + client.config.send_buffer_size
      end
    end

    it "does not block other streams if one is not read" do
      with_sessions(server_config: limited_config(stream_window: 50_000)) do |client, server|
        stuck, _ = stream_pair(client, server)
        spawn { stuck.write(Bytes.new(100_000)) rescue nil }
        local, remote = stream_pair(client, server)
        spawn { local.write(ZEROS[0, 1_000_000]) }
        remote.skip(1_000_000)
      end
    end

    it "ends streams while the connection window is full" do
      with_sessions(server_config: limited_config(stream_window: 50_000, connection_window: 50_000, memory_limit: 0)) do |client, server|
        first, first_remote = stream_pair(client, server)
        second, second_remote = stream_pair(client, server)
        first.write(Bytes.new(60_000))
        eventually { server.synchronize { first_remote.@incoming.bytesize } > 40_000 }
        second.close_write
        second_remote.gets_to_end.should eq ""
      end
    end

    it "returns credit for data that nobody will read" do
      # Without this, the connection window would be used up after a few rounds.
      with_sessions(server_config: limited_config(stream_window: 40_000, connection_window: 50_000, memory_limit: 0)) do |client, server|
        10.times do |round|
          local, remote = stream_pair(client, server)
          local.write(Bytes.new(30_000))
          eventually { server.synchronize { remote.@incoming.bytesize } == 30_000 }
          case round % 3
          when 0 then remote.close
          when 1 then remote.stop_sending(1)
          else
            local.reset(1)
            eventually { !remote.reset_code.nil? }
            expect_raises(QUIC::StreamReset) { remote.gets_to_end }
          end
          {local, remote}.each(&.close)
        end
      end
    end

    it "transfers more than the windows, with a small reader" do
      with_sessions(server_config: limited_config(stream_window: 5_000, connection_window: 6_000)) do |client, server|
        local, remote = stream_pair(client, server)
        data = random_bytes(200_000)
        spawn { local.write(data); local.close_write }
        result = IO::Memory.new
        buffer = Bytes.new(999)
        while (size = remote.read(buffer)) > 0
          result.write(buffer[0, size])
        end
        result.to_slice.should eq data
      end
    end
  end

  it "sends urgent data first" do
    # A window that is smaller than what waits makes streams compete.
    config = QUIC::Config.new
    config.send_buffer_size = 500_000
    with_sessions(client_config: config, server_config: limited_config(stream_window: 1_000_000, connection_window: 100_000, memory_limit: 0)) do |client, server|
      slow, slow_remote = stream_pair(client, server)
      fast, fast_remote = stream_pair(client, server)
      slow.priority = QUIC::Priority.new(7)
      fast.priority = QUIC::Priority.new(0)
      slow.write(Bytes.new(500_000))
      eventually { server.synchronize { slow_remote.@incoming.bytesize } > 90_000 }
      fast.write(Bytes.new(500_000))
      # Reading gives credit, which only the urgent stream gets.
      received = server.synchronize { slow_remote.@incoming.bytesize }
      slow_remote.read_fully(Bytes.new(received))
      fast_remote.read_fully(Bytes.new(500_000))
      server.synchronize { slow_remote.@incoming.bytesize }.should be < 100_000
      slow_remote.read_fully(Bytes.new(500_000 - received))
    end
  end
end
