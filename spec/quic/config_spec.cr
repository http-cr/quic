require "../spec_helper"

describe QUIC::Config do
  it "has defaults that work" do
    config = QUIC::Config.new
    config.max_streams_bidi.should eq 128
    config.idle_timeout.should eq 30.seconds
    config.versions.should eq [Ngtcp2::QUIC_V1]
    config.datagrams?.should be_true
    config.early_data?.should be_false
  end

  it "rejects values that make no sense" do
    config = QUIC::Config.new
    expect_raises(ArgumentError, "stream_window out of range: 0") { config.stream_window = 0 }
    expect_raises(ArgumentError) { config.idle_timeout = Time::Span.zero }
    expect_raises(ArgumentError) { config.max_udp_payload_size = 1199 }
    expect_raises(ArgumentError) { config.max_streams_uni = -1 }
    expect_raises(ArgumentError) { config.versions = [] of UInt32 }
    expect_raises(ArgumentError) { config.versions = {Ngtcp2::QUIC_V1, 5_u32} }
    # Alone it could never work.
    expect_raises(ArgumentError) { config.versions = {0x1a2a3a4a_u32} }
    config.stream_window.should eq 262_144
    config.versions.should eq [Ngtcp2::QUIC_V1]
  end

  it "is what the peer is told" do
    config = QUIC::Config.new
    config.stream_window = 1001
    config.connection_window = 1002
    config.max_streams_bidi = 1003
    config.max_streams_uni = 1004
    config.idle_timeout = 1005.seconds
    config.datagrams = false
    with_sessions(client_config: config) do |_, server|
      params = server.peer_transport_params.should_not be_nil
      params.initial_max_stream_data_bidi_local.should eq 1001
      params.initial_max_stream_data_bidi_remote.should eq 1001
      params.initial_max_stream_data_uni.should eq 1001
      params.initial_max_data.should eq 1002
      params.initial_max_streams_bidi.should eq 1003
      params.initial_max_streams_uni.should eq 1004
      params.max_idle_timeout.should eq 1005.seconds
      params.max_datagram_frame_size.should eq 0
      params.max_udp_payload_size.should eq 1500
    end
  end

  it "limits the size of packets" do
    {1200, 1452, 8000}.each do |limit|
      config = QUIC::Config.new
      config.max_udp_payload_size = limit
      with_server(ECHO, config) do |port|
        Network.open(port) do |network|
          largest = 0
          network.drop = ->(_from_client : Bool, data : Bytes) { largest = Math.max(largest, data.size); false }
          Fixtures.client(config: config).connect("127.0.0.1", network.port) do |session|
            # Until larger packets were tried.
            eventually do
              session.open_stream do |stream|
                stream << "x" * 100_000
                stream.close_write
                stream.gets_to_end.size.should eq 100_000
              end
              # Not every size is tried.
              largest > limit - 10
            end
          end
          largest.should be <= limit
        end
      end
    end
  end

  it "can turn off the idle timeout" do
    config = QUIC::Config.new
    config.idle_timeout = nil
    with_sessions(config, config) do |client, _|
      client.peer_transport_params.try(&.max_idle_timeout).should be_nil
    end
  end
end
