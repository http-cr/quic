require "spec"
require "../spec_helper"

describe QUIC::Config do
  it "defaults to client role and sane presets" do
    config = QUIC::Config.new

    config.role.should eq QUIC::Session::Role::Client
    config.max_idle_timeout.should eq 30.seconds
    config.max_datagram_frame_size.should eq 0_u64
  end

  it "converts overrides into transport params" do
    config = QUIC::Config.new(role: QUIC::Session::Role::Server,
      max_idle_timeout: 10.milliseconds,
      max_datagram_frame_size: 1_200,
      datagram_enabled: true)

    config.max_datagram_frame_size.should eq 1_200_u64

    settings = Ngtcp2::Settings.new
    params = Ngtcp2::TransportParams.new

    config.apply!(settings: settings, transport_params: params)

    config.role.should eq QUIC::Session::Role::Server
    params.max_idle_timeout.should eq 10.milliseconds
    params.max_datagram_frame_size.should eq 1_200_u64
  end

  it "validates datagram size" do
    expect_raises(ArgumentError) { QUIC::Config.new(max_datagram_frame_size: 0, datagram_enabled: true) }
  end

  describe "apply! transport parameters" do
    it "sets stream limits correctly" do
      config = QUIC::Config.new

      settings = Ngtcp2::Settings.new
      params = Ngtcp2::TransportParams.new

      config.apply!(settings: settings, transport_params: params)

      params.max_streams_bidi.should eq 100_u64
      params.max_streams_uni.should eq 100_u64
    end

    it "sets stream data flow control limits" do
      config = QUIC::Config.new

      settings = Ngtcp2::Settings.new
      params = Ngtcp2::TransportParams.new

      config.apply!(settings: settings, transport_params: params)

      # 1MB per stream
      params.max_stream_data_bidi_local.should eq 1_048_576_u64
      params.max_stream_data_bidi_remote.should eq 1_048_576_u64
      params.max_stream_data_uni.should eq 1_048_576_u64
    end

    it "sets connection-level flow control limit" do
      config = QUIC::Config.new

      settings = Ngtcp2::Settings.new
      params = Ngtcp2::TransportParams.new

      config.apply!(settings: settings, transport_params: params)

      # 10MB connection-wide limit (critical for data transmission)
      params.max_data.should eq 10_485_760_u64
    end

    it "sets grease_quic_bit to 0" do
      config = QUIC::Config.new

      settings = Ngtcp2::Settings.new
      params = Ngtcp2::TransportParams.new

      config.apply!(settings: settings, transport_params: params)

      params.grease_quic_bit?.should be_false
    end

    it "sets original_dcid_present to 0 for client role" do
      config = QUIC::Config.new(role: QUIC::Session::Role::Client)

      settings = Ngtcp2::Settings.new
      params = Ngtcp2::TransportParams.new

      config.apply!(settings: settings, transport_params: params)

      # Client must set original_dcid_present to 0
      params.original_dcid_present?.should be_false
    end

    it "sets original_dcid_present to 1 for server role when original_dcid is provided" do
      original_dcid_bytes = Bytes[1_u8, 2_u8, 3_u8, 4_u8, 5_u8, 6_u8, 7_u8, 8_u8]
      config = QUIC::Config.new(role: QUIC::Session::Role::Server, original_dcid: original_dcid_bytes)

      settings = Ngtcp2::Settings.new
      params = Ngtcp2::TransportParams.new

      config.apply!(settings: settings, transport_params: params)

      # Server must set original_dcid_present to 1 when original_dcid is provided
      params.original_dcid_present?.should be_true
      # Note: The FFI wrapper doesn't expose the raw CID bytes for testing,
      # but we verify it was set by checking original_dcid_present? is true
    end

    it "applies all parameters together correctly" do
      config = QUIC::Config.new(
        role: QUIC::Session::Role::Client,
        max_idle_timeout: 60.seconds,
        datagram_enabled: true,
        max_datagram_frame_size: 1500_u64
      )

      settings = Ngtcp2::Settings.new
      params = Ngtcp2::TransportParams.new

      config.apply!(settings: settings, transport_params: params)

      # Verify all 11 parameters are set
      params.max_idle_timeout.should eq 60.seconds
      params.max_datagram_frame_size.should eq 1500_u64
      params.grease_quic_bit?.should be_false
      params.max_streams_bidi.should eq 100_u64
      params.max_streams_uni.should eq 100_u64
      params.max_stream_data_bidi_local.should eq 1_048_576_u64
      params.max_stream_data_bidi_remote.should eq 1_048_576_u64
      params.max_stream_data_uni.should eq 1_048_576_u64
      params.max_data.should eq 10_485_760_u64
      params.original_dcid_present?.should be_false
    end
  end

  describe "property setters" do
    it "sets and retrieves server_dcid" do
      config = QUIC::Config.new

      # Set the property as Bytes
      data = Bytes[1_u8, 2_u8, 3_u8, 4_u8, 5_u8]
      config.server_dcid = data

      # Retrieve it
      retrieved = config.server_dcid
      retrieved.should_not be_nil
      retrieved.should eq data
    end

    it "sets and retrieves server_scid" do
      config = QUIC::Config.new

      # Set the property as Bytes
      data = Bytes[6_u8, 7_u8, 8_u8, 9_u8, 10_u8]
      config.server_scid = data

      # Retrieve it
      retrieved = config.server_scid
      retrieved.should_not be_nil
      retrieved.should eq data
    end

    it "sets and retrieves client_chosen_version" do
      config = QUIC::Config.new

      # Set a version (e.g., QUIC v1 = 0x00000001)
      version = 0x00000001_u32
      config.client_chosen_version = version

      # Retrieve it
      config.client_chosen_version.should eq version
    end

    it "allows setting properties to nil" do
      config = QUIC::Config.new

      # Set properties to non-nil values first
      data = Bytes[1_u8, 2_u8, 3_u8]

      config.server_dcid = data
      config.server_scid = data
      config.client_chosen_version = 0x00000001_u32

      # Now set them back to nil
      config.server_dcid = nil
      config.server_scid = nil
      config.client_chosen_version = nil

      # Verify they're nil
      config.server_dcid.should be_nil
      config.server_scid.should be_nil
      config.client_chosen_version.should be_nil
    end

    it "properties default to nil" do
      config = QUIC::Config.new

      config.server_dcid.should be_nil
      config.server_scid.should be_nil
      config.client_chosen_version.should be_nil
    end
  end
end
