module QUIC
  # Session ticket for 0-RTT resumption
  #
  # Holds TLS session state and QUIC transport parameters. Can be kept in memory
  # for same-process resumption, or serialized for cross-process/persistent storage.
  #
  # **Security Warning**: 0-RTT data can be replayed by attackers. Only use
  # 0-RTT for idempotent operations (GET, HEAD). Non-idempotent operations
  # (POST, PUT, DELETE) must wait for handshake completion.
  #
  # Example (same process):
  # ```
  # ticket = client.session_ticket
  # # Later, reuse directly
  # new_client = QUIC::Client.connect("example.com", 443) { |c| c.session_ticket = ticket }
  # ```
  #
  # Example (persistent storage):
  # ```
  # ticket = client.session_ticket
  # File.write("ticket.bin", ticket.to_bytes) if ticket
  # # Later
  # ticket = QUIC::SessionTicket.from_bytes(File.read("ticket.bin").to_slice)
  # ```
  class SessionTicket
    getter tls_session : Ngtcp2::SSLSession
    getter transport_params : Bytes
    getter created_at : Time
    getter hostname : String

    def initialize(@tls_session : Ngtcp2::SSLSession, @transport_params : Bytes, @hostname : String)
      @created_at = Time.utc
    end

    # Deserialize from bytes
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

    # Serialize to bytes for storage
    def to_bytes : Bytes
      session_bytes = @tls_session.to_bytes
      return Bytes.empty if session_bytes.empty?

      io = IO::Memory.new
      io.write_bytes(session_bytes.size, IO::ByteFormat::BigEndian)
      io.write(session_bytes)
      io.write(@transport_params)
      io.to_slice.dup
    end

    # Deserialize from IO
    def self.from_io(io : IO) : SessionTicket?
      size = io.read_bytes(Int32, IO::ByteFormat::BigEndian)
      data = Bytes.new(size)
      io.read_fully(data)
      from_bytes(data)
    end

    # Serialize to IO
    def to_io(io : IO) : Nil
      bytes = to_bytes
      io.write_bytes(bytes.size, IO::ByteFormat::BigEndian)
      io.write(bytes)
    end

    def expired? : Bool
      # TLS 1.3 session tickets typically valid for hours
      Time.utc - @created_at > 2.hours
    end

    # No finalize needed - Ngtcp2::SSLSession handles cleanup
  end
end
