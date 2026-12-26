module QUIC
  # The settings of a `Client` or `Server`, which copies them when it is created.
  #
  # ```
  # config = QUIC::Config.new
  # config.idle_timeout = 1.minute
  # config.max_streams_bidi = 1000
  # ```
  #
  # Values out of range raise `ArgumentError`.
  class Config
    private macro setting(name, type, default, condition = nil)
      getter {{ name }} : {{ type }} = {{ default }}

      def {{ name }}=(value : {{ type }})
        {% if condition %}
          unless {{ condition }}
            raise ArgumentError.new("{{ name }} out of range: #{value}")
          end
        {% end %}
        @{{ name }} = value
      end
    end

    # How long a handshake may take, before the connection is given up.
    setting handshake_timeout, Time::Span, 10.seconds, value.positive?

    # How long nothing may be received, before the connection is given up. The
    # peer has a say too: the shorter time counts. Nil means forever, so that a
    # peer that vanished is noticed only when something is sent.
    setting idle_timeout, Time::Span?, 30.seconds, value.nil? || value.positive?

    # Sends something when nothing was received for this long, which keeps the
    # connection and the state of NATs alive. Should be less than half of the
    # idle timeout. Nil, the default, lets idle connections end.
    setting keep_alive_interval, Time::Span?, nil, value.nil? || value.positive?

    # How long to wait for written data to arrive when a session is closed at
    # the end of a block or of a server's handler.
    setting drain_timeout, Time::Span, 5.seconds, !value.negative?

    # How many bidirectional streams the peer may have open at a time. A stream
    # counts until both sides are done with it, and the application read or
    # closed it.
    setting max_streams_bidi, Int32, 128, !value.negative?

    # How many unidirectional streams the peer may have open at a time.
    setting max_streams_uni, Int32, 128, !value.negative?

    # How many bytes the peer may send on a stream before the application reads
    # them. This is what a stream that the application does not read can cost.
    setting stream_window, Int32, 262_144, value.positive?

    # How many bytes of all streams together may be on their way from the peer.
    #
    # Bytes that arrived do not count, even if the application has not read them. So
    # it can leave streams alone for as long as it likes, without holding up the
    # others. Only if `#memory_limit` is reached do unread bytes count.
    setting connection_window, Int32, 524_288, value.positive?

    # While the application reads as fast as the peer sends, windows grow up to
    # these sizes, so that they do not limit the throughput of long paths.
    setting max_stream_window, Int32, 8_388_608, value.positive?

    # The same for the connection. This is also by how much the windows of its
    # streams can grow, together.
    setting max_connection_window, Int32, 16_777_216, value.positive?

    # How many bytes of a stream are kept until they can be sent. `Stream#write`
    # blocks when there are more.
    setting send_buffer_size, Int32, 131_072, value.positive?

    # How many bytes of all streams together may be on their way to the peer. They
    # are kept until it acknowledges them. A connection cannot be faster than this
    # per round trip.
    setting send_window, Int32, 16_777_216, value.positive?

    # How much memory all sessions of the client or server may use for data in
    # streams, in bytes, except for a small amount that each of them is guaranteed:
    # `#connection_window` for receiving, and 4096 bytes per stream for sending.
    #
    # When there is not enough, each session gets only a share, which makes it
    # slower: peers have to wait until the application has read what they sent
    # before, and writers until the peer has what they wrote before. A session never
    # gets more than it leaves for the others.
    setting memory_limit, Int64, 536_870_912_i64, !value.negative?

    # Whether the peer may send datagrams (RFC 9221).
    property? datagrams : Bool = true

    # How many received datagrams wait for `Session#receive_datagram`, before the
    # oldest are dropped.
    setting datagram_receive_queue, Int32, 256, value.positive?

    # How many datagrams wait to be sent, before `Session#send_datagram` blocks.
    setting datagram_send_queue, Int32, 64, value.positive?

    # The largest UDP payload to send, and to receive if it is more than 1500. The
    # default fits Ethernet with IPv6. A connection starts with 1200 bytes and
    # probes for more.
    setting max_udp_payload_size, Int32, 1452, 1200 <= value <= 65_527

    setting congestion_control, CongestionControl, CongestionControl::Cubic

    # The size of the kernel's buffers of each socket. The kernel may allow less:
    # on Linux, raise `net.core.rmem_max` and `net.core.wmem_max`.
    setting socket_buffer_size, Int32, 4_194_304, value.positive?

    # How many received packets wait for a session that is busy, before more are
    # dropped, which makes the peer slow down.
    setting packet_queue, Int32, 1024, value.positive?

    # For clients: the QUIC versions to use, best first. The first is tried
    # first. Servers speak versions 1 and 2 always.
    getter versions : Array(UInt32) = [Ngtcp2::QUIC_V1]

    # For servers: how many connections there may be. More are refused.
    setting max_connections, Int32, 10_000, value.positive?

    # For servers: how many handshakes may be in progress before clients have to
    # prove their address, with `AddressValidation::UnderLoad`.
    setting handshake_limit, Int32, 200, !value.negative?

    # For servers: when to make clients prove their address.
    setting address_validation, AddressValidation, AddressValidation::UnderLoad

    # For servers: whether clients that come back may send data before the
    # handshake is complete (0-RTT). **An attacker can send such data again**, to
    # this server and to others with the same ticket keys. OpenSSL accepts each
    # ticket only once per process, but that does not help after a restart or
    # with several processes. So act on it only if it does no harm to do so
    # twice; `Stream#early_data?` tells.
    property? early_data : Bool = false

    # For servers: whether to deliver datagrams received before the handshake is
    # complete (0-RTT). Off by default even when `#early_data?` is true, because
    # `Session#receive_datagram` and `Session#next_arrival` return bare `Bytes`
    # without marking replays; enable this only when using the block overload of
    # `Session#receive_datagram` or when replayed datagrams are harmless.
    property? early_datagrams : Bool = false

    # Whether the peer may reset streams so that a part of them arrives nevertheless, see
    # *reliable_size* of `Stream#reset`. This is a
    # [draft](https://datatracker.ietf.org/doc/html/draft-ietf-quic-reliable-stream-reset-11).
    # What arrived of any stream before it was reset can be read then, before `Stream#read`
    # raises.
    #
    # Stays false if the ngtcp2 in use does not know this; see `Ngtcp2.reset_stream_at?`.
    getter? reliable_resets : Bool = false

    def reliable_resets=(value : Bool)
      @reliable_resets = value && Ngtcp2.reset_stream_at?
      value
    end

    # For servers: what the application announced at the start of a connection, and
    # clients rely on when they send early data in the next. If it is not the same any
    # more, for example after a restart with the same ticket keys, sessions are not
    # resumed, and early data is rejected.
    property early_data_context : Bytes = Bytes.empty

    # For servers: keys for the tokens that the server hands out. Random by
    # default. Set it to one that stays the same over restarts, and all clients
    # of the previous process are told at once that their connections are gone,
    # rather than having to time out. Keep it confidential.
    property secret : TokenSecret = TokenSecret.random

    def versions=(value : Enumerable(UInt32))
      versions = value.to_a
      raise ArgumentError.new("No QUIC versions") if versions.empty?
      versions.each_with_index do |version, index|
        # A reserved version exercises version negotiation.
        next if Ngtcp2.supported_version?(version) || (index == 0 && versions.size > 1 && Ngtcp2.reserved_version?(version))
        raise ArgumentError.new("Unsupported QUIC version: 0x#{version.to_s(16)}")
      end
      @versions = versions
      value
    end

    # :nodoc:
    def settings : Ngtcp2::Settings
      settings = Ngtcp2::Settings.new
      settings.handshake_timeout = handshake_timeout
      settings.max_tx_udp_payload_size = max_udp_payload_size
      settings.congestion_control = congestion_control
      # `Session` adapts the windows itself.
      settings.max_window = 0
      settings.max_stream_window = 0
      # The defaults of ngtcp2 stop at the size of Ethernet.
      if max_udp_payload_size > 1452
        settings.pmtud_probes = [1452, max_udp_payload_size // 2, max_udp_payload_size].uniq.select(&.> 1200).sort!
      end
      settings
    end

    # :nodoc:
    #
    # The largest UDP payload to receive.
    def receive_size : Int32
      Math.max(max_udp_payload_size, 1500)
    end

    # :nodoc:
    def transport_params : Ngtcp2::TransportParams
      params = Ngtcp2::TransportParams.new
      params.initial_max_data = connection_window
      params.initial_max_stream_data_bidi_local = stream_window
      params.initial_max_stream_data_bidi_remote = stream_window
      params.initial_max_stream_data_uni = stream_window
      params.initial_max_streams_bidi = max_streams_bidi
      params.initial_max_streams_uni = max_streams_uni
      params.max_idle_timeout = idle_timeout
      params.max_udp_payload_size = receive_size
      params.active_connection_id_limit = 8
      params.max_datagram_frame_size = datagrams? ? 65_535 : 0
      params.reset_stream_at = reliable_resets?
      params
    end
  end
end
