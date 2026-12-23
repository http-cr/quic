module QUIC
  # Session ticket for QUIC 0-RTT connection resumption.
  #
  # Holds the TLS 1.3 session state and encoded QUIC transport parameters from a
  # previous connection. Tickets can be kept in memory for same-process
  # resumption or serialized via `#to_bytes` / `#to_io` for persistent storage.
  #
  # **Security Warning**: 0-RTT early data can be replayed by attackers. Only
  # use 0-RTT for idempotent operations (such as `GET` or `HEAD`). Non-idempotent
  # operations (`POST`, `PUT`, `DELETE`) must wait for handshake completion.
  #
  # Example (same process):
  #
  # ```
  # ticket = client.session_ticket
  # # Later, reuse directly
  # new_client = QUIC::Client.connect("example.com", 443) do |c|
  #   c.zero_rtt = true
  #   c.session_ticket = ticket
  # end
  # ```
  #
  # Example (persistent storage):
  #
  # ```
  # if ticket = client.session_ticket
  #   File.write("ticket.bin", ticket.to_bytes)
  # end
  # # Later
  # ticket = QUIC::SessionTicket.from_bytes(File.read("ticket.bin").to_slice)
  # ```
  class SessionTicket
    # The underlying OpenSSL/ngtcp2 TLS 1.3 session handle.
    #
    # ```
    # ssl_session = ticket.tls_session
    # ```
    getter tls_session : Ngtcp2::SSLSession

    # Encoded QUIC transport parameters remembered from the server.
    #
    # ```
    # params = ticket.transport_params
    # ```
    getter transport_params : Bytes

    # UTC timestamp when this session ticket was created.
    #
    # ```
    # age = Time.utc - ticket.created_at
    # ```
    getter created_at : Time

    # Hostname (or address) associated with this session ticket.
    #
    # ```
    # puts "Ticket for #{ticket.hostname}"
    # ```
    getter hostname : String

    # Creates a new `SessionTicket` from *tls_session*, *transport_params*, and *hostname*.
    #
    # ```
    # ticket = QUIC::SessionTicket.new(tls_session, transport_params, "example.com")
    # ```
    def initialize(@tls_session : Ngtcp2::SSLSession, @transport_params : Bytes, @hostname : String)
      @created_at = Time.utc
    end

    # Deserializes a `SessionTicket` from a byte slice previously produced by `#to_bytes`.
    #
    # Returns `nil` if *data* is truncated or cannot be decoded.
    #
    # ```
    # raw = File.read("ticket.bin").to_slice
    # if ticket = QUIC::SessionTicket.from_bytes(raw)
    #   puts "Loaded ticket (expired: #{ticket.expired?})"
    # end
    # ```
    def self.from_bytes(data : Bytes) : SessionTicket?
      return nil if data.size < 4

      session_length = IO::ByteFormat::BigEndian.decode(Int32, data[0, 4])
      return nil if session_length <= 0 || (4 + session_length) > data.size

      session_bytes = data[4, session_length]
      tls_session = Ngtcp2::SSLSession.from_bytes(session_bytes)
      return nil unless tls_session

      transport_params_offset = 4 + session_length
      transport_params = data[transport_params_offset..-1].dup

      new(tls_session, transport_params, "")
    end

    # Serializes this session ticket into a byte slice suitable for persistent storage.
    #
    # Returns an empty `Bytes` slice if the underlying TLS session cannot be serialized.
    #
    # ```
    # bytes = ticket.to_bytes
    # File.write("ticket.bin", bytes) unless bytes.empty?
    # ```
    def to_bytes : Bytes
      session_bytes = @tls_session.to_bytes
      return Bytes.empty if session_bytes.empty?

      io = IO::Memory.new
      io.write_bytes(session_bytes.size, IO::ByteFormat::BigEndian)
      io.write(session_bytes)
      io.write(@transport_params)
      io.to_slice.dup
    end

    # Deserializes a length-prefixed `SessionTicket` from *io*.
    #
    # Returns `nil` if the payload cannot be decoded.
    #
    # ```
    # ticket = File.open("ticket.bin", "r") { |io| QUIC::SessionTicket.from_io(io) }
    # ```
    def self.from_io(io : IO) : SessionTicket?
      size = io.read_bytes(Int32, IO::ByteFormat::BigEndian)
      data = Bytes.new(size)
      io.read_fully(data)
      from_bytes(data)
    end

    # Serializes this session ticket as a length-prefixed blob to *io*.
    #
    # ```
    # File.open("ticket.bin", "w") { |io| ticket.to_io(io) }
    # ```
    def to_io(io : IO) : Nil
      bytes = to_bytes
      io.write_bytes(bytes.size, IO::ByteFormat::BigEndian)
      io.write(bytes)
    end

    # Returns `true` if this ticket is older than 2 hours and should not be used for 0-RTT.
    #
    # ```
    # unless ticket.expired?
    #   client = QUIC::Client.connect("example.com", 443) do |c|
    #     c.zero_rtt = true
    #     c.session_ticket = ticket
    #   end
    # end
    # ```
    def expired? : Bool
      # TLS 1.3 session tickets typically valid for hours
      Time.utc - @created_at > 2.hours
    end

    # No finalize needed - Ngtcp2::SSLSession handles cleanup
  end
end
