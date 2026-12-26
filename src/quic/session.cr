module QUIC
  # A QUIC connection. From `Client#connect`, or given to a handler of a
  # `Server`.
  #
  # ```
  # QUIC::Client.new(alpn: {"echo"}).connect("localhost", 4433) do |session|
  #   session.open_stream do |stream|
  #     stream << "Hello"
  #     stream.close_write
  #     puts stream.gets_to_end
  #   end
  # end
  # ```
  #
  # Nothing that the peer does before the application looks is missed: streams it
  # opened wait for `#accept_stream`, and datagrams for `#receive_datagram`.
  # Streams that are not accepted, and data that is not read, make the peer wait on
  # that stream, but not on others; they do not use more than a limited amount of
  # memory. See `Config#memory_limit`.
  #
  # Every session needs a call of `#close`, unless the peer closes it, except that
  # the block of `Client#connect` and the handlers of a `Server` do so at the end.
  #
  # When the connection is over, for whatever reason, all fibers waiting for
  # something of it wake up: `#accept_stream` and `#receive_datagram` return nil,
  # and everything else raises a `ConnectionError`, whose `ConnectionError#reason`
  # is `#close_reason`.
  class Session
    getter? server : Bool

    # :nodoc:
    getter config : Config

    # Guards all instance variables that change, those of the streams, and the
    # connection. Callbacks of ngtcp2 run with it locked. No other lock may be
    # held when locking it, and only those of `Inbox`, `Wakeup` and `MemoryBudget`,
    # which are never held while waiting for anything, may be locked while holding it.
    @mutex = Sync::Mutex.new
    @wakeup = Wakeup.new
    @inbox : Inbox

    @connection : Ngtcp2::Connection?
    @streams = {} of Int64 => Stream
    @scheduler = Scheduler.new

    @alpn : String?
    @server_name : String?
    @peer_certificate : Certificate?
    @peer_transport_params : TransportParams?
    @version : UInt32?
    @resumed = false
    # When the last genuine packet of the peer was read, and how many there were.
    @heard_at = Time.instant
    @packets_heard = 0_u64
    @path : Ngtcp2::Path
    @stats : Stats?

    # For everything that has no list of its own, because it is rare.
    @changes = Waiters.new

    # Creates a session that does nothing until `#start`. *create* is called
    # on the fiber that drives the session, unless `#prepare` is called before.
    #
    # :nodoc:
    def initialize(@server, @config, @endpoint : Endpoint, @path, @verifier = nil,
                   &@create : Ngtcp2::Callbacks -> Ngtcp2::Connection)
      @inbox = Inbox.new(@config.packet_queue)
      @account = MemoryAccount.new(@endpoint.budget)
      @promised = @window = @config.connection_window.to_i64
      @stream_growth_left = @config.max_connection_window.to_i64
    end

    # The local address. The IP address is unspecified if the server is bound to
    # an unspecified one.
    def local_address : Socket::IPAddress
      synchronize { @path.local }
    end

    # The address of the peer. It can change at any time, when the peer moves to
    # another network, or a NAT gives it another port.
    def remote_address : Socket::IPAddress
      synchronize { @path.remote }
    end

    # The application protocol. Raises `ConnectionError` if the connection failed
    # before there was one.
    def alpn : String
      synchronize { @alpn || (check_open; raise Error.new("The handshake is not complete")) }
    end

    # The name of the server that the client wants to talk to. For servers this
    # is a DNS name in lower case (SNI), or nil if the client did not send one,
    # for example because it uses an IP address.
    def server_name : String?
      synchronize { @server_name }
    end

    # The certificate of the peer. Nil for clients that sent none; servers ask for
    # one if the verify mode of the TLS context says so.
    def peer_certificate : Certificate?
      synchronize { @peer_certificate }
    end

    # The limits that the peer announced. Nil until the handshake is complete.
    def peer_transport_params : TransportParams?
      synchronize { @peer_transport_params }
    end

    # Whether the peer supports a *reliable_size* in `Stream#reset`. False until the
    # handshake is complete.
    def reliable_resets? : Bool
      synchronize { can_reset_reliably? }
    end

    # The QUIC version, for example `Ngtcp2::QUIC_V1`. Nil until the handshake is
    # complete.
    def version : UInt32?
      synchronize { @version }
    end

    # Whether a session ticket saved the certificate part of the handshake.
    def resumed? : Bool
      synchronize { @resumed }
    end

    # Round-trip times, congestion control and counters. When the connection is
    # over, those of the end. Nil if it never began.
    def stats : Stats?
      synchronize { @connection.try(&.stats) || @stats }
    end

    # Whether the peer has probably disappeared: nothing was heard of it since *instant*,
    # although it should have been after so long. Use this after waiting in vain for an
    # answer to something that was sent at *instant*, to decide whether to keep the
    # connection. If nobody asks, `Config#idle_timeout` ends it some time.
    def silent_since?(instant : Time::Instant) : Bool
      synchronize do
        next true unless connection = connection?
        # A peer that lives acknowledges what it gets, and probes are sent more than
        # once meanwhile (RFC 9002 section 6.2).
        @heard_at <= instant && Time.instant - instant > connection.pto * 3
      end
    end

    # Derives *size* bytes of secret keying material for another purpose from the handshake
    # (RFC 8446 section 7.5). Both sides get the same for the same arguments. *label* has to be
    # registered, or begin with "EXPERIMENTAL".
    #
    # Raises `ConnectionError` if the connection is over, and `Error` if the handshake is not
    # complete.
    def export_keying_material(label : String, context : Bytes = Bytes.empty, *, size : Int32) : Bytes
      synchronize do
        connection.export_keying_material(label, context, size: size)
      rescue error : Ngtcp2::InvalidStateError
        raise Error.new("The handshake is not complete", cause: error)
      end
    end

    # Switches to new encryption keys. This happens by itself often enough, so
    # there is hardly a reason to call it. Raises `Error` if the last time was too
    # recent, or the peer has not used the keys of the last time yet.
    def update_keys : Nil
      synchronize do
        connection.initiate_key_update
      rescue error : Ngtcp2::LibraryError
        raise Error.new("The keys cannot be updated now", cause: error)
      end
    ensure
      # Writing also prepares the keys for the next time.
      wake
    end

    def inspect(io : IO) : Nil
      io << "#<QUIC::Session " << (server? ? "server" : "client") << ' ' << @path << '>'
    end

    # :nodoc:
    def self.check_code(code : Int) : UInt64
      raise ArgumentError.new("Error code out of range: #{code}") unless 0 <= code <= Ngtcp2::MAX_VARINT
      code.to_u64
    end

    # :nodoc:
    def synchronize(&)
      @mutex.synchronize { yield }
    end

    # :nodoc:
    #
    # Tells the driver that there is something to do.
    def wake : Nil
      @wakeup.wake
    end

    # The rest is called with the lock held.

    # :nodoc:
    #
    # Waits until *waiters* are woken. Returns false after *deadline*. Raises `Cancelled`
    # when *cancel* is closed.
    def wait(waiters : Waiters, deadline : Time::Instant? = nil, cancel : Channel(Nil)? = nil) : Bool
      raise Cancelled.new if cancel.try(&.closed?)
      return waiters.wait(@mutex, nil, cancel) || raise Cancelled.new unless deadline
      remaining = deadline - Time.instant
      return false unless remaining.positive?
      waiters.wait(@mutex, remaining, cancel) || (cancel.try(&.closed?) ? raise Cancelled.new : false)
    end

    # :nodoc:
    def can_reset_reliably? : Bool
      @peer_transport_params.try(&.reset_stream_at?) || false
    end

    # :nodoc:
    def connection? : Ngtcp2::Connection?
      @connection unless @close_reason
    end

    private def connection : Ngtcp2::Connection
      connection? || begin
        check_open
        raise Error.new("The connection has not begun")
      end
    end

    private def deadline(timeout : Time::Span?) : Time::Instant?
      Time.instant + timeout if timeout
    end
  end
end

require "./session/*"
