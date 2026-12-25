{% if compare_versions(Crystal::VERSION, "1.22.1") < 0 %}
  {% raise "quic requires Crystal 1.22.1 or later, because of bugs in mutexes and timeouts of earlier ones" %}
{% end %}

require "log"
require "socket"
require "openssl"
require "ngtcp2"
require "sync/mutex"
require "wait_group"

require "./quic/errors"
require "./quic/close_reason"
require "./quic/priority"
require "./quic/address_validation"
require "./quic/config"
require "./quic/internal/endpoint"
require "./quic/internal/receiver"
require "./quic/internal/*"
require "./quic/stream_kind"
require "./quic/stream"
require "./quic/session"
require "./quic/server"
require "./quic/client"

# The QUIC transport protocol (RFC 9000): connections with many independent
# streams, encrypted with TLS 1.3, over UDP.
#
# `Client#connect` and the handlers of a `Server` give you a `Session`, which is
# one connection. It opens and accepts `Stream`s, each of which is an `IO`, and
# exchanges unreliable datagrams.
#
# All methods of all classes can be called from any fiber, also in parallel,
# unless they say otherwise. Methods that have to wait block the calling fiber
# only.
module QUIC
  VERSION = {{ read_file("#{__DIR__}/../shard.yml").lines.find(&.starts_with?("version:")).split(":")[1].strip }}

  Log = ::Log.for("quic")

  # A certificate. See `Session#peer_certificate` and `Client.new`.
  alias Certificate = Ngtcp2::Certificate

  # What a client needs to resume a session. See `Session#session_ticket`.
  alias SessionTicket = Ngtcp2::SessionTicket

  # Limits a peer announced. See `Session#peer_transport_params`.
  alias TransportParams = Ngtcp2::TransportParams

  # Counters and round-trip times of a session. See `Session#stats`.
  alias Stats = Ngtcp2::Stats

  # Derives Retry tokens, address validation tokens and stateless reset tokens.
  # See `Config#secret`.
  alias TokenSecret = Ngtcp2::TokenSecret

  # See `Config#congestion_control`.
  alias CongestionControl = Ngtcp2::CongestionControl
end
