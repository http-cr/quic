require "openssl"

module QUIC
  # :nodoc:
  # Pairs a bound UDP `Endpoint` with its server TLS configuration.
  #
  # Each `BoundEndpoint` associates an `Endpoint` (UDP socket wrapper) with an
  # `OpenSSL::SSL::Context::Server`. This enables a single `QUIC::Server` to
  # listen on multiple addresses or ports, each with its own TLS certificate
  # and configuration.
  #
  # ```
  # endpoint = QUIC::Endpoint.new(host: "127.0.0.1", port: 4433).start
  # ssl_context = OpenSSL::SSL::Context::Server.new
  # ssl_context.certificate_chain = "cert.pem"
  # ssl_context.private_key = "key.pem"
  #
  # bound = QUIC::BoundEndpoint.new(endpoint, ssl_context)
  # puts "Listening on #{bound.bound_address}"
  # bound.close
  # ```
  class BoundEndpoint
    # Returns the underlying UDP `Endpoint`.
    #
    # ```
    # endpoint = bound.endpoint
    # puts endpoint.started?
    # ```
    getter endpoint : Endpoint

    # Returns the server TLS context associated with this endpoint.
    #
    # ```
    # ssl_ctx = bound.ssl_context
    # ```
    getter ssl_context : OpenSSL::SSL::Context::Server

    # Creates a new `BoundEndpoint` pairing *endpoint* with *ssl_context*.
    #
    # ```
    # bound = QUIC::BoundEndpoint.new(endpoint, ssl_context)
    # ```
    def initialize(@endpoint : Endpoint, @ssl_context : OpenSSL::SSL::Context::Server)
    end

    # Returns the actual bound address of the underlying endpoint.
    #
    # Delegates to `Endpoint#bound_address`.
    #
    # ```
    # addr = bound.bound_address
    # puts "Bound to #{addr.address}:#{addr.port}"
    # ```
    delegate :bound_address, to: @endpoint

    # Receives a UDP datagram from the underlying endpoint (non-blocking).
    #
    # Delegates to `Endpoint#receive_datagram`.
    #
    # ```
    # if datagram = bound.receive_datagram
    #   puts "Received #{datagram.payload.size} bytes from #{datagram.remote}"
    # end
    # ```
    delegate :receive_datagram, to: @endpoint

    # Sends a UDP datagram via the underlying endpoint.
    #
    # Delegates to `Endpoint#send_datagram`.
    #
    # ```
    # bound.send_datagram(payload, remote_address)
    # ```
    delegate :send_datagram, to: @endpoint

    # Closes the underlying UDP endpoint and releases its socket.
    #
    # Delegates to `Endpoint#close`.
    #
    # ```
    # bound.close
    # ```
    delegate :close, to: @endpoint
  end
end
