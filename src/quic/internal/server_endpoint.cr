module QUIC
  # :nodoc:
  #
  # The part of a `Server` that handles packets: gives them to the sessions they
  # are for, creates sessions, and answers what belongs to none.
  class ServerEndpoint
    include Endpoint
    include Receiver

    # Short header packets do not tell the size of the connection ID.
    CID_SIZE = 16
    # How many stateless resets to send per second.
    RESET_RATE = 1000
    # How long tokens from earlier connections prove the address of a client.
    TOKEN_LIFETIME = 1.day

    getter batches : BatchPool
    getter packet_pool : PacketPool
    getter budget : MemoryBudget
    getter router = Router.new

    @settings : Ngtcp2::Settings
    @transport_params : Ngtcp2::TransportParams
    @mutex = Sync::Mutex.new
    @links = [] of Link
    # Sessions that were never established, also if they failed, as long as they use
    # memory.
    @handshaking = Set(Session).new
    # Sessions that are over, but still answer.
    @lingering = Set(Session).new
    # Sessions that are not over for the application.
    @open = Set(Session).new
    @accepting = true
    @reset_bucket = TokenBucket.new(RESET_RATE)
    # Woken when a session ends.
    @changes = Waiters.new

    def initialize(@config : Config, @tls : Ngtcp2::ServerTLS, &@handler : Session ->)
      @batches = BatchPool.new(@config.max_udp_payload_size)
      @packet_pool = PacketPool.new(@config.receive_size)
      @budget = MemoryBudget.new(@config.memory_limit)
      @settings = @config.settings
      @transport_params = @config.transport_params
    end

    def add(link : Link) : Nil
      @mutex.synchronize { @links += [link] }
    end

    # The sessions that are not over.
    def sessions : Array(Session)
      @mutex.synchronize { @open.to_a }
    end

    # How many handshakes are in progress, or failed a short while ago.
    def handshaking : Int32
      @mutex.synchronize { @handshaking.size }
    end

    # Refuses new connections from now on.
    def stop_accepting : Nil
      @mutex.synchronize { @accepting = false }
    end

    # Waits until all sessions are over, or *timeout* is.
    def wait_idle(timeout : Time::Span) : Bool
      deadline = Time.instant + timeout
      @mutex.synchronize do
        until @open.empty?
          remaining = deadline - Time.instant
          return false unless remaining.positive? && @changes.wait(@mutex, remaining)
        end
      end
      true
    end

    # `Receiver`

    def receive(link : Link, data : Bytes, remote : Socket::IPAddress, local : Socket::IPAddress) : Nil
      return unless ids = Ngtcp2::Packet.decode_version_cid(data, CID_SIZE)
      if session = find(ids.dcid)
        buf = @packet_pool.take(data.size)
        slice = buf[0, data.size]
        slice.copy_from(data)
        session.deliver(slice, link, remote, local, buffer: buf)
      elsif !ids.long_header?
        reset(link, data, ids, remote, local)
      elsif ids.negotiation_required?
        reply(link, remote, local) { |buffer| Ngtcp2::Packet.write_version_negotiation(buffer, ids) }
      elsif header = Ngtcp2::Packet.accept(data)
        accept(link, data, header, remote, local)
      end
    rescue ex
      # The next packet may be all right.
      Log.error(exception: ex) { "Cannot handle a packet from #{remote}" }
    end

    def receive_error(link : Link, error : IO::Error) : Nil
      Log.debug(exception: error) { "Cannot receive at #{link.local_address}" }
    end

    private def find(id : Bytes) : Session?
      @router[Ngtcp2::ConnectionID.new(id)]? if id.size <= Ngtcp2::ConnectionID::MAX_SIZE
    end

    # Tells the peer that its connection is gone. Not for every packet, because
    # anybody can make them up.
    private def reset(link, data, ids, remote, local) : Nil
      return unless reset_allowed?
      token = @config.secret.stateless_reset_token(Ngtcp2::ConnectionID.new(ids.dcid))
      reply(link, remote, local) { |buffer| Ngtcp2::Packet.write_stateless_reset(buffer, token, data.size) }
    end

    private def reset_allowed? : Bool
      @mutex.synchronize { @reset_bucket.take? }
    end

    private def reply(link, remote, local, & : Bytes -> Int32) : Nil
      buffer = uninitialized UInt8[1200]
      size = yield buffer.to_slice
      link.transmit(buffer.to_slice[0, size], Ngtcp2::Path.new(local, remote)) if size > 0
    end

    private def accept(link, data, header, remote, local) : Nil
      original = nil
      validated = false
      case TokenSecret.type_of(header.token)
      when .retry?
        original = @config.secret.verify_retry_token(header.token, header.version, remote, header.dcid)
        return refuse(link, header, remote, local, :invalid_token) unless original
      when .new_token?
        validated = !@config.secret.verify_address_token(header.token, remote, timeout: TOKEN_LIFETIME).nil?
      end
      if original.nil? && !validated && validation_required?
        return retry(link, header, remote, local)
      end

      path = Ngtcp2::Path.new(local, remote)
      id = Ngtcp2::ConnectionID.random(CID_SIZE)
      session = Session.new(true, @config, self, path) do |callbacks|
        Ngtcp2::Connection.server(tls: @tls, header: header, path: path, callbacks: callbacks, settings: @settings,
          transport_params: @transport_params, scid: id, retry_original_dcid: original, address_validated: validated,
          reset_secret: @config.secret)
      end
      return refuse(link, header, remote, local, :connection_refused) unless admit(session)
      if other = @router.add?(session, [header.dcid, id])
        # The same packet came to another socket at the same time.
        session_closed(session)
        session_finished(session)
        return other.deliver(data.dup, link, remote, local)
      end
      unless @mutex.synchronize { @accepting }
        session_closed(session)
        session_finished(session)
        return refuse(link, header, remote, local, :connection_refused)
      end
      session.deliver(data.dup, link, remote, local)
      session.start
    end

    private def admit(session) : Bool
      @mutex.synchronize do
        return false if !@accepting || @open.size >= @config.max_connections
        @open << session
        @handshaking << session
      end
      true
    end

    private def validation_required? : Bool
      case @config.address_validation
      in .never?      then false
      in .always?     then true
      in .under_load? then handshaking >= @config.handshake_limit
      end
    end

    private def refuse(link, header, remote, local, error : Ngtcp2::TransportErrorCode) : Nil
      reply(link, remote, local) { |buffer| Ngtcp2::Packet.write_connection_close(buffer, header, error) }
    end

    private def retry(link, header, remote, local) : Nil
      id = Ngtcp2::ConnectionID.random(CID_SIZE)
      token = @config.secret.retry_token(header.version, remote, id, header.dcid)
      reply(link, remote, local) { |buffer| Ngtcp2::Packet.write_retry(buffer, header, id, token) }
    end

    # `Endpoint`

    def transmit(data : Bytes, path : Ngtcp2::Path) : Nil
      find_link(path.local).try(&.transmit(data, path))
    end

    def transmit(batch : PacketBatch) : Nil
      packets = batch.packets
      return if packets.empty?
      first_local = packets[0][1].local
      if packets.all? { |_, path| path.local == first_local }
        find_link(first_local).try(&.transmit_batch(packets))
      else
        batch.each { |packet, path| transmit(packet, path) }
      end
    end

    private def find_link(local : Socket::IPAddress) : Link?
      links = @links
      links.size == 1 ? links[0] : links.find(&.matches?(local))
    end

    def update_routes(session : Session, added : Array(Ngtcp2::ConnectionID), removed : Array(Ngtcp2::ConnectionID)) : Nil
      @router.update(session, added, removed)
    end

    def session_ready(session : Session) : Nil
      spawn(name: "QUIC::Server handler") { handle(session) }
    end

    private def handle(session) : Nil
      @handler.call(session)
      session.close(drain: @config.drain_timeout)
    rescue ex
      # Handlers need not care about connections that end.
      Log.error(exception: ex) { "Unhandled exception in session handler" } unless ex.is_a?(ConnectionError) && session.closed?
      session.request_close(Ngtcp2::CloseInfo.transport(:internal_error))
    end

    def session_established(session : Session) : Nil
      @mutex.synchronize { @handshaking.delete(session) }
    end

    def session_closed(session : Session) : Nil
      @mutex.synchronize do
        @open.delete(session)
        @changes.wake
      end
    end

    # Anybody can start handshakes that fail, from any address. If they stayed
    # without limit, they would use more memory than sessions may.
    def linger?(session : Session) : Bool
      @mutex.synchronize do
        next @handshaking.size <= @config.handshake_limit if @handshaking.includes?(session)
        next false if @lingering.size >= @config.max_connections
        @lingering << session
        true
      end
    end

    def session_finished(session : Session) : Nil
      @router.remove(session)
      @mutex.synchronize do
        @handshaking.delete(session)
        @lingering.delete(session)
      end
    end

    def remember(session : Session, ticket : SessionTicket?, token : Bytes?) : Nil
    end
  end
end
