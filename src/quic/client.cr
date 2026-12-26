module QUIC
  # Connects to servers.
  #
  # ```
  # client = QUIC::Client.new(alpn: {"echo"})
  # client.connect("localhost", 4433) do |session|
  #   puts session.alpn
  # end
  # ```
  #
  # By default the certificate of the server must be for the name given to
  # `#connect`, and issued by an authority that the system trusts. To trust another
  # authority, or everyone, pass a TLS context:
  #
  # ```
  # context = OpenSSL::SSL::Context::Client.new
  # context.ca_certificates = "ca.crt"
  # QUIC::Client.new(alpn: {"echo"}, tls: context)
  # ```
  #
  # To trust particular certificates instead, whatever their name and issuer, pass
  # *verify_certificate*. This is how WebTransport does `serverCertificateHashes`:
  #
  # ```
  # trusted = [Bytes.new(32)]
  # QUIC::Client.new(alpn: {"echo"}, verify_certificate: ->(certificate : QUIC::Certificate) {
  #   trusted.includes?(certificate.fingerprint)
  # })
  # ```
  #
  # It is called on a fiber of its own, before `#connect` returns and before
  # anything is sent that depends on it. The handshake fails if it does not return
  # within `Config#handshake_timeout`; verifiers that do blocking I/O should set
  # their own timeout so timed-out calls do not keep a fiber running.
  #
  # Create one client and use it for all connections: it remembers what servers
  # sent to make the next handshake cheaper.
  class Client
    # How long to wait for one address before trying the next as well (RFC 8305).
    private STAGGER = 250.milliseconds

    getter config : Config

    # :nodoc:
    getter cache = ResumptionCache.new

    @tls : Ngtcp2::ClientTLS
    @settings : Ngtcp2::Settings
    @transport_params : Ngtcp2::TransportParams
    @batches : BatchPool
    # :nodoc:
    getter budget : MemoryBudget
    @verifier : (Certificate -> Bool)?

    # *alpn* are the application protocols to offer, best first. The *tls* context
    # can be shared with other clients, also for HTTPS over TCP, but must not be
    # changed while it is in use.
    def initialize(*, alpn : Enumerable(String), tls : OpenSSL::SSL::Context::Client = OpenSSL::SSL::Context::Client.new,
                   config : Config = Config.new, verify_certificate : (Certificate -> Bool)? = nil)
      @config = config.dup
      @verifier = verify_certificate
      # The session asks the verifier, where it does not hold up anything else.
      accept = ->(_certificate : Certificate) { true } if verify_certificate
      @tls = Ngtcp2::ClientTLS.new(tls, alpn: alpn, verifier: accept)
      @settings = @config.settings
      @transport_params = @config.transport_params
      @batches = BatchPool.new(@config.max_udp_payload_size)
      @budget = MemoryBudget.new(@config.memory_limit)
    end

    # Connects to *host*, a name or an address, and returns when the handshake is
    # complete. If the name has several addresses, they are tried in turn, with
    # only a short wait in between.
    #
    # *server_name* is the name to ask for, and to verify the certificate against,
    # if that is not *host*. *local_address* is where to connect from.
    #
    # The session is resumed, which saves some work, with *ticket* or, if *resume*,
    # with one from an earlier connection to the same server. The certificate is not
    # verified again then, so a *ticket* has to be from a client that verified it with
    # the same authorities and settings.
    #
    # With *early_data*, and if the ticket allows it, returns before the handshake
    # begins, so that data can be sent at once (0-RTT). **An attacker can make the
    # server receive such data several times.** So use it only for what does no
    # harm when it is done twice, until `Session#wait_established` returns. The
    # server can also reject it: then streams opened before raise
    # `EarlyDataRejected`, and have to be done again. If the ticket does not allow
    # early data, this is the same as without. Early data goes to one address only: the
    # one of the last connection, if the name still has it.
    #
    # Raises `CertificateError` if the server is not trusted, another
    # `ConnectionError` if there is no connection, `Socket::Error` if the name has
    # no address, and `ArgumentError` if something is wrong with the arguments.
    def connect(host : String, port : Int32, *, server_name : String = host, local_address : Socket::IPAddress? = nil,
                resume : Bool = true, ticket : SessionTicket? = nil, early_data : Bool = false) : Session
      key = "#{server_name}/#{host}:#{port}"
      known = resume ? cache.take(key) : nil
      ticket ||= known.try(&.ticket)
      options = Attempt::Options.new(server_name, local_address, ticket, known.try(&.token), early_data, key)

      if early_data && ticket && ticket.early_data?
        # Data can be sent to one address only.
        candidates = addresses(host, port, local_address)
        address = known.try(&.address).try { |last| last if last.in?(candidates) }
        return attempt(address || candidates.first, options).establish
      end
      connect(addresses(host, port, local_address), options)
    end

    # Same as above, but passes the session to the block, and closes it at the end.
    # Data that was written is still delivered, if it does not take longer than
    # `Config#drain_timeout`; unless the block raises, which closes the session at
    # once.
    def connect(host : String, port : Int32, *, server_name : String = host, local_address : Socket::IPAddress? = nil,
                resume : Bool = true, ticket : SessionTicket? = nil, early_data : Bool = false, & : Session -> T) : T forall T
      session = connect(host, port, server_name: server_name, local_address: local_address, resume: resume,
        ticket: ticket, early_data: early_data)
      begin
        result = yield session
        session.drain(config.drain_timeout)
        result
      ensure
        session.close
      end
    end

    # The addresses of *host* in the order the system prefers, but with the
    # families taking turns.
    private def addresses(host, port, local_address) : Array(Socket::IPAddress)
      family = local_address.try(&.family) || Socket::Family::UNSPEC
      addresses = Socket::Addrinfo.udp(host, port, family).map(&.ip_address).uniq!
      raise Socket::Error.new("No address for #{host}") if addresses.empty?
      first, second = addresses.partition { |address| address.family == addresses[0].family }
      first.flat_map { |address| [address, second.shift?].compact }.concat(second)
    end

    # Tries all addresses until one works.
    private def connect(addresses : Array(Socket::IPAddress), options) : Session
      return attempt(addresses[0], options).establish if addresses.size == 1
      race(addresses, options)
    end

    private def race(addresses, options) : Session
      results = Channel(Session | Exception).new(addresses.size)
      attempts = [] of Attempt
      result = nil
      pending = 0
      error = nil
      begin
        until addresses.empty? && pending == 0
          if address = addresses.shift?
            attempt = attempt(address, options)
            attempts << attempt
            pending += 1
            spawn(name: "QUIC::Client connect") do
              results.send(attempt.establish)
            rescue ex
              results.send(ex)
            end
          end
          select
          when result = results.receive
            pending -= 1
            return result if result.is_a?(Session)
            # The first one that says more than that there is nobody.
            error = result if error.nil? || unreachable?(error)
          when timeout(addresses.empty? ? config.handshake_timeout * 2 : STAGGER)
          end
        end
        raise error || Error.new("No address")
      ensure
        attempts.each(&.cancel(except: result))
      end
    end

    private def unreachable?(error) : Bool
      error.is_a?(ConnectionError) && error.reason.kind.unreachable?
    end

    private def attempt(address, options) : Attempt
      Attempt.new(self, address, options, @config, @tls, @settings, @transport_params, @batches, @verifier)
    end
  end
end

require "./client/*"
