require "openssl"

module QUIC
  # Internal: Represents a bound endpoint with its TLS configuration
  #
  # Each BoundEndpoint pairs an Endpoint (UDP socket wrapper) with its
  # TLS configuration (SSL context). This allows a single Server to manage
  # multiple endpoints, each with potentially different TLS certificates.
  #
  # This class is an implementation detail and not part of the public API.
  class BoundEndpoint
    getter endpoint : Endpoint
    getter ssl_context : OpenSSL::SSL::Context::Server

    def initialize(@endpoint : Endpoint, @ssl_context : OpenSSL::SSL::Context::Server)
    end

    # Delegate common endpoint methods for convenience
    delegate :bound_address, :receive_datagram, :send_datagram, :close, to: @endpoint
  end
end
