module QUIC
  # Configuration builder for QUIC Client connections
  #
  # Used with block-based configuration in Client.connect:
  # ```
  # client = QUIC::Client.connect("example.com", 443) do |c|
  #   c.zero_rtt = true
  #   c.session_ticket = saved_ticket
  #   c.alpn = ["h3"]
  #   c.timeout = 30.seconds
  #
  #   c.on_path_change do |old_path, new_path|
  #     puts "Migrated from #{old_path} to #{new_path}"
  #   end
  # end
  # ```
  class ClientConfig
    # Enable 0-RTT early data (default: false for safety)
    # Only enable for connections where you'll send idempotent requests first
    property? zero_rtt : Bool = false

    # Session ticket from previous connection for 0-RTT resumption
    property session_ticket : SessionTicket? = nil

    # ALPN protocols (default: ["h3"] for HTTP/3)
    property alpn : Array(String) = ["h3"]

    # TLS verification mode (default: PEER for production)
    property verify_mode : OpenSSL::SSL::VerifyMode = OpenSSL::SSL::VerifyMode::PEER

    # Handshake timeout (default: 30 seconds)
    property timeout : Time::Span = 30.seconds

    # Callback for path changes (connection migration)
    @on_path_change : Proc(PathInfo, PathInfo, Nil)?

    def initialize
    end

    # Set callback for path changes
    def on_path_change(&block : PathInfo, PathInfo -> Nil)
      @on_path_change = block
    end

    # Get the path change callback
    def on_path_change : Proc(PathInfo, PathInfo, Nil)?
      @on_path_change
    end
  end
end
