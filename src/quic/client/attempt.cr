module QUIC
  class Client
    # :nodoc:
    #
    # Connects to one address.
    class Attempt
      record Options,
        server_name : String,
        local_address : Socket::IPAddress?,
        ticket : SessionTicket?,
        token : Bytes?,
        early_data : Bool,
        key : String

      @mutex = Sync::Mutex.new
      @session : Session?
      @cancelled = false

      def initialize(@client : Client, @address : Socket::IPAddress, @options : Options, @config : Config, @tls : Ngtcp2::ClientTLS,
                     @settings : Ngtcp2::Settings, @transport_params : Ngtcp2::TransportParams, @batches : BatchPool,
                     @verifier : (Certificate -> Bool)?)
      end

      # Returns the session when the handshake is complete, or immediately if early
      # data can be sent.
      def establish : Session
        ticket = @options.ticket
        version = ticket.try(&.version) || @config.versions[0]
        session = open(version, ticket, @settings)
        begin
          session.wait_established unless session.early_data_status.pending?
          session
        rescue error : ConnectionError
          raise error unless error.reason.kind.version_negotiation?
          negotiate(session, version, error).tap(&.wait_established)
        end
      end

      # Ends the attempt, unless its session is *except*.
      def cancel(except : Session | Exception | Nil) : Nil
        session = @mutex.synchronize do
          @cancelled = true
          @session
        end
        close(session) if session && !session.same?(except)
      end

      private def close(session) : Nil
        session.request_close(Ngtcp2::CloseInfo.transport(:no_error))
      end

      # Tries again with a version that the server speaks.
      private def negotiate(failed : Session, version : UInt32, error : ConnectionError) : Session
        offered = failed.offered_versions
        other = @config.versions.find { |candidate| candidate != version && candidate.in?(offered) }
        raise error unless other
        settings = @config.settings
        settings.original_version = version
        # To verify that the choice would have been the same without an attacker
        # that forges the list of the server.
        settings.preferred_versions = @config.versions.select { |candidate| Ngtcp2.supported_version?(candidate) }
        open(other, nil, settings)
      end

      private def open(version, ticket, settings) : Session
        link = open_link
        endpoint = ClientEndpoint.new(@client, @batches, @client.budget, link, @options.key, @config)
        path = Ngtcp2::Path.new(link.local_address, @address)
        session = Session.new(false, @config, endpoint, path, @verifier) do |callbacks|
          Ngtcp2::Connection.client(tls: @tls, server_name: @options.server_name, path: path, callbacks: callbacks,
            settings: settings, transport_params: @transport_params, version: version, ticket: ticket,
            early_data: @options.early_data, token: @options.token || Bytes.empty)
        end
        begin
          trusted = session.prepare(ticket)
        rescue ex
          link.close
          raise ex
        end
        unless trusted
          link.close
          return open(version, nil, settings)
        end
        endpoint.start(session)
        cancelled = @mutex.synchronize do
          @session = session
          @cancelled
        end
        close(session) if cancelled
        session
      end

      private def open_link : Link
        Link.connect(@address, @config.socket_buffer_size, @options.local_address)
      rescue error : Socket::Error
        raise ConnectionError.new(CloseReason.new(:unreachable, cause: error))
      end
    end
  end
end
