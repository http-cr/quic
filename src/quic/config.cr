require "time"

module QUIC
  # Low-level QUIC connection configuration.
  #
  # `Config` provides fine-grained control over QUIC connection parameters,
  # including transport parameters, flow control limits, and protocol features.
  # These settings are applied to the underlying ngtcp2 connection.
  #
  # ## When to Use
  #
  # - Use `Config` for low-level control over QUIC connection parameters
  # - Use `ClientConfig` for high-level client configuration with convenience features
  # - Most applications should use `ClientConfig` or the defaults provided by `Client`/`Server`
  #
  # ## Flow Control Defaults
  #
  # - Stream data limit (bidirectional/unidirectional): 1 MB per stream
  # - Connection data limit: 10 MB total
  # - Max concurrent streams: 100 bidirectional, 100 unidirectional
  #
  # ## Usage
  #
  # ```
  # # Custom configuration with larger idle timeout and datagrams enabled
  # config = QUIC::Config.new(
  #   role: QUIC::Session::Role::Client,
  #   max_idle_timeout: 60.seconds,
  #   datagram_enabled: true,
  #   max_datagram_frame_size: 1400_u64
  # )
  #
  # session = QUIC::Session.new(
  #   endpoint: endpoint,
  #   remote_address: remote,
  #   config: config
  # )
  # ```
  class Config
    # Default idle timeout before connection is closed (30 seconds).
    DEFAULT_IDLE_TIMEOUT = 30.seconds

    # The role of the session (`Session::Role::Client` or `Session::Role::Server`).
    #
    # ```
    # config = QUIC::Config.new(role: QUIC::Session::Role::Server)
    # config.role.server? # => true
    # ```
    getter role : Session::Role

    # Maximum time the connection can be idle before being closed (default: `30.seconds`).
    #
    # ```
    # config = QUIC::Config.new(max_idle_timeout: 60.seconds)
    # config.max_idle_timeout # => 00:01:00
    # ```
    getter max_idle_timeout : Time::Span

    # Returns `true` if QUIC datagrams (RFC 9221) are enabled (default: `false`).
    #
    # ```
    # config = QUIC::Config.new(datagram_enabled: true)
    # config.datagram_enabled? # => true
    # ```
    getter? datagram_enabled : Bool

    # Maximum size of QUIC datagram frames in bytes.
    #
    # Defaults to `0` when datagrams are disabled, or `1200` when `datagram_enabled` is `true`.
    #
    # ```
    # config = QUIC::Config.new(datagram_enabled: true, max_datagram_frame_size: 1400_u64)
    # config.max_datagram_frame_size # => 1400_u64
    # ```
    getter max_datagram_frame_size : UInt64

    # Server's original destination Connection ID from the client's Initial packet.
    #
    # Used in transport parameters for server sessions.
    #
    # ```
    # config = QUIC::Config.new(role: QUIC::Session::Role::Server)
    # config.original_dcid = dcid_bytes
    # ```
    property original_dcid : Bytes?

    # Server's destination Connection ID used when creating a server connection.
    #
    # ```
    # config = QUIC::Config.new(role: QUIC::Session::Role::Server)
    # config.server_dcid = client_scid_bytes
    # ```
    property server_dcid : Bytes?

    # Server's source Connection ID used when creating a server connection.
    #
    # ```
    # config = QUIC::Config.new(role: QUIC::Session::Role::Server)
    # config.server_scid = server_scid_bytes
    # ```
    property server_scid : Bytes?

    # QUIC version chosen by the client (used for server sessions).
    #
    # ```
    # config = QUIC::Config.new(role: QUIC::Session::Role::Server)
    # config.client_chosen_version = QUIC::PROTO_VER_V1
    # ```
    property client_chosen_version : UInt32?

    # Custom PMTU (Path MTU) discovery probe sizes in bytes.
    #
    # If `nil`, ngtcp2 uses its default probe sizes.
    #
    # ```
    # config = QUIC::Config.new
    # config.pmtud_probes = [1280_u16, 1400_u16]
    # ```
    property pmtud_probes : Array(UInt16)?

    # Disables PMTU discovery when `true` (default: `false`, PMTUD enabled).
    #
    # ```
    # config = QUIC::Config.new(no_pmtud: true)
    # config.no_pmtud? # => true
    # ```
    property? no_pmtud : Bool

    # Burst size for the ngtcp2 glitch rate limiter.
    #
    # Limits rapid state changes to mitigate certain denial-of-service patterns.
    #
    # ```
    # config = QUIC::Config.new
    # config.glitch_ratelim_burst = 1000_u64
    # ```
    property glitch_ratelim_burst : UInt64?

    # Rate for the ngtcp2 glitch rate limiter.
    #
    # ```
    # config = QUIC::Config.new
    # config.glitch_ratelim_rate = 100_u64
    # ```
    property glitch_ratelim_rate : UInt64?

    # Enables or disables 0-RTT resumption for faster reconnection (default: `true`).
    #
    # ```
    # config = QUIC::Config.new(zero_rtt_enabled: false)
    # config.zero_rtt_enabled? # => false
    # ```
    property? zero_rtt_enabled : Bool

    # Enables or disables connection migration across network paths (default: `true`).
    #
    # ```
    # config = QUIC::Config.new(migration_enabled: false)
    # config.migration_enabled? # => false
    # ```
    property? migration_enabled : Bool

    # Creates a new QUIC configuration.
    #
    # - *role*: Session role (`Session::Role::Client` or `Session::Role::Server`), default: `Session::Role::Client`
    # - *max_idle_timeout*: Idle timeout, default: `30.seconds`
    # - *datagram_enabled*: Enable QUIC datagrams, default: `false`
    # - *max_datagram_frame_size*: Max datagram size in bytes, default: `1200` if enabled, `0` otherwise
    # - *original_dcid*: Server's original DCID (server only)
    # - *server_dcid*: Server's DCID (server only)
    # - *server_scid*: Server's SCID (server only)
    # - *pmtud_probes*: Custom PMTU probe sizes
    # - *no_pmtud*: Disable PMTUD, default: `false`
    # - *glitch_ratelim_burst*: Glitch rate limiter burst size
    # - *glitch_ratelim_rate*: Glitch rate limiter rate
    # - *zero_rtt_enabled*: Enable 0-RTT resumption, default: `true`
    # - *migration_enabled*: Enable connection migration, default: `true`
    #
    # Raises `ArgumentError` if *datagram_enabled* is `true` and *max_datagram_frame_size* is `0`.
    #
    # ```
    # config = QUIC::Config.new(
    #   role: QUIC::Session::Role::Client,
    #   max_idle_timeout: 45.seconds,
    #   datagram_enabled: true
    # )
    # ```
    def initialize(*, role : Session::Role = Session::Role::Client,
                   max_idle_timeout : Time::Span = DEFAULT_IDLE_TIMEOUT,
                   datagram_enabled : Bool = false,
                   max_datagram_frame_size : UInt64 = datagram_enabled ? 1_200_u64 : 0_u64,
                   original_dcid : Bytes? = nil,
                   server_dcid : Bytes? = nil,
                   server_scid : Bytes? = nil,
                   pmtud_probes : Array(UInt16)? = nil,
                   no_pmtud : Bool = false,
                   glitch_ratelim_burst : UInt64? = nil,
                   glitch_ratelim_rate : UInt64? = nil,
                   zero_rtt_enabled : Bool = true,
                   migration_enabled : Bool = true)
      if datagram_enabled && max_datagram_frame_size == 0
        raise ArgumentError.new("max_datagram_frame_size must be > 0 when datagrams are enabled")
      end

      @role = role
      @max_idle_timeout = max_idle_timeout
      @datagram_enabled = datagram_enabled
      @max_datagram_frame_size = datagram_enabled ? max_datagram_frame_size : 0_u64
      @original_dcid = original_dcid
      @server_dcid = server_dcid
      @server_scid = server_scid
      @pmtud_probes = pmtud_probes
      @no_pmtud = no_pmtud
      @glitch_ratelim_burst = glitch_ratelim_burst
      @glitch_ratelim_rate = glitch_ratelim_rate
      @zero_rtt_enabled = zero_rtt_enabled
      @migration_enabled = migration_enabled
    end

    # Applies this configuration to ngtcp2 settings and transport parameters.
    #
    # **IMPORTANT**: This method mutates the provided *settings* and *transport_params*
    # objects in-place. It sets flow control limits, timeout values, and protocol features.
    #
    # ## Flow Control Values Set
    #
    # - Max bidirectional streams: 100
    # - Max unidirectional streams: 100
    # - Max stream data (bidirectional local): 1 MB (1,048,576 bytes)
    # - Max stream data (bidirectional remote): 1 MB (1,048,576 bytes)
    # - Max stream data (unidirectional): 1 MB (1,048,576 bytes)
    # - Max connection data: 10 MB (10,485,760 bytes)
    #
    # - *settings*: ngtcp2 settings object to configure
    # - *transport_params*: ngtcp2 transport parameters object to configure
    #
    # Used internally by `Session` during connection initialization.
    #
    # ```
    # settings = Ngtcp2::Settings.new
    # transport_params = Ngtcp2::TransportParams.new
    # config = QUIC::Config.new(max_idle_timeout: 60.seconds)
    # config.apply!(settings: settings, transport_params: transport_params)
    # ```
    def apply!(*, settings : Ngtcp2::Settings, transport_params : Ngtcp2::TransportParams)
      transport_params
        .max_idle_timeout(max_idle_timeout)
        .max_datagram_frame_size(@max_datagram_frame_size)
        .grease_quic_bit(false)
        .max_streams_bidi(100_u64)
        .max_streams_uni(100_u64)
        .max_stream_data_bidi_local(1_048_576_u64)  # 1MB
        .max_stream_data_bidi_remote(1_048_576_u64) # 1MB
        .max_stream_data_uni(1_048_576_u64)         # 1MB
        .max_data(10_485_760_u64)                   # 10MB

      # Server CID configuration
      if @role == Session::Role::Server && (dcid = @original_dcid)
        cid = Ngtcp2::ConnectionID.new(dcid)
        transport_params.original_dcid(cid)
      else
        # CRITICAL: For client connections, original_dcid_present MUST be 0
        transport_params.clear_original_dcid
      end

      # PMTUD configuration (V2)
      settings.no_pmtud(@no_pmtud)
      if probes = @pmtud_probes
        settings.pmtud_probes(probes)
      end

      # Glitch rate limiter configuration (V3)
      if burst = @glitch_ratelim_burst
        settings.glitch_ratelim_burst(burst)
      end
      if rate = @glitch_ratelim_rate
        settings.glitch_ratelim_rate(rate)
      end
    end
  end
end
