require "log"
require "socket"
require "ngtcp2"
require "openssl"

# QUIC transport protocol implementation for Crystal.
#
# This shard provides a high-level interface for building QUIC clients and servers,
# built on top of the ngtcp2 library. QUIC is a modern transport protocol that
# provides multiplexed streams, built-in encryption, and connection migration.
#
# ## Features
#
# - **Client and Server**: Full support for both QUIC clients and servers
# - **Multiplexed Streams**: Efficient concurrent data transfers over a single connection
# - **Bidirectional and Unidirectional Streams**: Flexible data flow patterns
# - **0-RTT Resumption**: Fast reconnection with session tickets
# - **Connection Migration**: Seamlessly switch network paths (WiFi to cellular)
# - **TLS 1.3 Integration**: Built-in encryption via OpenSSL
# - **IO Interface**: Streams implement Crystal's `IO` for familiar read/write operations
#
# ## Dependencies
#
# - **libngtcp2** (>= 1.0.0): Core QUIC protocol implementation
# - **libngtcp2_crypto_ossl**: OpenSSL-based crypto backend for ngtcp2
# - **OpenSSL** (>= 1.1.1): TLS 1.3 support
#
# ## Quick Start - Client
#
# ```
# require "quic"
#
# # Create a client
# client = QUIC::Client.new("example.com", 4433)
#
# # Connect to the server
# client.connect do |session|
#   # Open a bidirectional stream
#   stream = session.open_stream
#
#   # Send a request
#   stream.write("GET / HTTP/1.1\r\nHost: example.com\r\n\r\n".to_slice)
#   stream.flush
#
#   # Read response
#   buffer = Bytes.new(4096)
#   bytes_read = stream.read(buffer)
#   puts String.new(buffer[0, bytes_read])
#
#   stream.close
# end
# ```
#
# ## Quick Start - Server
#
# ```
# require "quic"
#
# # Create SSL context with certificate and key
# ssl_context = OpenSSL::SSL::Context::Server.new
# ssl_context.certificate_chain = "cert.pem"
# ssl_context.private_key = "key.pem"
#
# # Create server
# server = QUIC::Server.new(ssl_context)
# server.bind("0.0.0.0", 4433)
#
# # Handle incoming connections
# server.listen do |session|
#   # Process streams for this session
#   session.streams.each do |id, stream|
#     # Echo data back
#     buffer = Bytes.new(4096)
#     while (bytes_read = stream.read(buffer)) > 0
#       stream.write(buffer[0, bytes_read])
#     end
#     stream.close
#   end
# end
# ```
#
# ## Architecture
#
# - `QUIC::Client` - High-level client interface with automatic reconnection
# - `QUIC::Server` - High-level server interface with handler middleware
# - `QUIC::Session` - Represents an active QUIC connection
# - `QUIC::Stream` - Bidirectional or unidirectional data channel
# - `QUIC::Endpoint` - UDP socket wrapper for QUIC transport
# - `QUIC::SessionHandler` - Middleware pattern for processing sessions
#
# ## Further Reading
#
# See `Client`, `Server`, `Session`, and `Stream` class documentation for detailed
# usage and examples.
module QUIC
  # The version of this QUIC shard.
  VERSION = "1.0.0"

  # QUIC protocol version 1 (RFC 9000).
  PROTO_VER_V1 = Ngtcp2::LibNgtcp2::NGTCP2_PROTO_VER_V1

  # Stream flag indicating FIN (end of stream).
  WRITE_STREAM_FLAG_FIN = Ngtcp2::LibNgtcp2::WriteStreamFlag::Fin.value

  # Reference instant for monotonic clock (used for ngtcp2 timestamps)
  @@clock_reference = Time.instant

  # Returns the current time in nanoseconds since module initialization.
  #
  # Provides monotonically increasing timestamps for ngtcp2's internal
  # timing mechanisms. All QUIC connections use this shared time source.
  #
  # Returns nanoseconds as `UInt64`.
  def self.now_ns : UInt64
    (Time.instant - @@clock_reference).total_nanoseconds.to_u64
  end
end

require "./quic/errors"
require "./quic/config"
require "./quic/timer"
require "./quic/stream"
require "./quic/path_info"
require "./quic/session_ticket"
require "./quic/client_config"
require "./quic/connection_factory"
require "./quic/endpoint"
require "./quic/bound_endpoint"
require "./quic/transport_loop"
require "./quic/context"
require "./quic/handler"
require "./quic/session_handler"
require "./quic/session"
require "./quic/server"
require "./quic/client"
require "./quic/handlers/log_handler"
