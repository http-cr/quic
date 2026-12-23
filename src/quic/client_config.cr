module QUIC
  # Configuration builder for `QUIC::Client` connections.
  #
  # Used with block-based configuration in `Client.connect`:
  #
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
    # Enables or disables 0-RTT early data (default: `false` for safety).
    #
    # Only enable 0-RTT for connections where initial requests are idempotent
    # (such as `GET` or `HEAD`), as 0-RTT data is susceptible to replay attacks.
    #
    # ```
    # config = QUIC::ClientConfig.new
    # config.zero_rtt = true
    # config.zero_rtt? # => true
    # ```
    property? zero_rtt : Bool = false

    # Session ticket from a previous connection used for 0-RTT resumption.
    #
    # ```
    # config = QUIC::ClientConfig.new
    # config.session_ticket = saved_ticket
    # ```
    property session_ticket : SessionTicket? = nil

    # ALPN protocol identifiers advertised during the TLS handshake (default: `["h3"]`).
    #
    # ```
    # config = QUIC::ClientConfig.new
    # config.alpn = ["h3", "hq-interop"]
    # ```
    property alpn : Array(String) = ["h3"]

    # TLS certificate verification mode (default: `OpenSSL::SSL::VerifyMode::PEER`).
    #
    # ```
    # config = QUIC::ClientConfig.new
    # config.verify_mode = OpenSSL::SSL::VerifyMode::NONE # Development only
    # ```
    property verify_mode : OpenSSL::SSL::VerifyMode = OpenSSL::SSL::VerifyMode::PEER

    # Maximum duration to wait for the QUIC handshake to complete (default: `30.seconds`).
    #
    # ```
    # config = QUIC::ClientConfig.new
    # config.timeout = 10.seconds
    # ```
    property timeout : Time::Span = 30.seconds

    # Callback for path changes (connection migration)
    @on_path_change : Proc(PathInfo, PathInfo, Nil)?

    # Creates a new `ClientConfig` with default settings.
    #
    # ```
    # config = QUIC::ClientConfig.new
    # config.alpn # => ["h3"]
    # ```
    def initialize
    end

    # Registers a callback invoked when the connection migrates to a new network path.
    #
    # The block receives the previous `PathInfo` and the new `PathInfo`.
    #
    # ```
    # config = QUIC::ClientConfig.new
    # config.on_path_change do |old_path, new_path|
    #   puts "Path changed from #{old_path} to #{new_path}"
    # end
    # ```
    def on_path_change(&block : PathInfo, PathInfo -> Nil)
      @on_path_change = block
    end

    # Returns the registered path change callback, or `nil` if none is set.
    #
    # ```
    # if callback = config.on_path_change
    #   puts "Path change callback configured"
    # end
    # ```
    def on_path_change : Proc(PathInfo, PathInfo, Nil)?
      @on_path_change
    end
  end
end
