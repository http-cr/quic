require "../spec_helper"

describe "QUIC::Session#next_arrival" do
  it "returns streams, data of watched streams, and datagrams" do
    with_sessions do |client, server|
      local, remote = stream_pair(client, server)
      server.watch(remote)
      arrival = in_fiber { server.next_arrival(LIMIT) }
      local << "one"
      receive(arrival).should eq remote
      # As long as there is something to read.
      server.next_arrival(LIMIT).should eq remote
      remote.read_string(3).should eq "one"
      expect_raises(IO::TimeoutError, "Nothing arrived") { server.next_arrival(1.millisecond) }

      arrival = in_fiber { server.next_arrival(LIMIT) }
      client.send_datagram("ping".to_slice)
      receive(arrival).should eq "ping".to_slice

      arrival = in_fiber { server.next_arrival(LIMIT) }
      other = client.open_stream
      other << "two"
      accepted = receive(arrival).should be_a(QUIC::Stream)
      accepted.id.should eq other.id
      # It is not watched.
      expect_raises(IO::TimeoutError) { server.next_arrival(1.millisecond) }
      accepted.read_timeout = LIMIT
      accepted.read_string(3).should eq "two"
    end
  end

  it "tells about data that was there before" do
    with_sessions do |client, server|
      local, remote = stream_pair(client, server)
      local << "one"
      eventually { server.buffered_bytes == 3 }
      arrival = in_fiber { server.next_arrival(LIMIT) }
      eventually { server.synchronize { !server.@arrival_waiters.empty? } }
      server.watch(remote)
      receive(arrival).should eq remote
      server.unwatch(remote)
      expect_raises(IO::TimeoutError) { server.next_arrival(1.millisecond) }
    end
  end

  it "tells about the end of a stream until it is closed" do
    with_sessions do |client, server|
      {->(stream : QUIC::Stream) { stream.close_write }, ->(stream : QUIC::Stream) { stream.reset(5) }}.each do |finish|
        local, remote = stream_pair(client, server)
        server.watch(remote)
        arrival = in_fiber { server.next_arrival(LIMIT) }
        finish.call(local)
        receive(arrival).should eq remote
        server.next_arrival(LIMIT).should eq remote
        remote.close
        expect_raises(IO::TimeoutError) { server.next_arrival(1.millisecond) }
      end
    end
  end

  it "returns what arrived before the end of the connection, and then nil" do
    with_sessions do |client, server|
      local, remote = stream_pair(client, server)
      _, idle = stream_pair(client, server)
      server.watch(idle)
      server.watch(remote)
      local << "last"
      client.send_datagram("ping".to_slice)
      client.open_stream << "new"
      client.drain(LIMIT).should be_true
      eventually { server.synchronize { server.@accepted.size == 1 && server.@received_datagrams.size == 1 } }
      client.close
      server.wait_closed(LIMIT)
      server.next_arrival.should be_a(QUIC::Stream)
      server.next_arrival.should eq remote
      remote.read_string(4).should eq "last"
      server.next_arrival.should eq "ping".to_slice
      server.next_arrival.should be_nil
    end
  end

  it "wakes up when the connection ends" do
    with_sessions do |client, server|
      arrival = in_fiber { server.next_arrival }
      eventually { server.synchronize { !server.@arrival_waiters.empty? } }
      client.close
      receive(arrival).should be_nil
    end
  end
end
