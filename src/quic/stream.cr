module QUIC
  class Session
  end

  # Represents a QUIC stream for bidirectional or unidirectional data transfer.
  #
  # `Stream` provides a full `IO` interface for reading and writing data over
  # a QUIC connection. Streams are lightweight, multiplexed channels within
  # a single QUIC connection, allowing many concurrent data transfers.
  #
  # ## Stream Types
  #
  # - **Bidirectional**: Both peers can send and receive data
  # - **Unidirectional**: Only the initiator can send data
  #
  # ## IO Interface
  #
  # Stream inherits from `IO`, providing familiar methods:
  # - `#write(data)`: Buffer data for sending
  # - `#read(buffer)`: Read received data
  # - `#flush`: Force buffered data to be sent immediately
  # - `#close`: Gracefully close the stream (sends FIN)
  # - `#puts`, `#gets`, `#<<`: Standard IO convenience methods
  #
  # ## Buffer Management
  #
  # Streams maintain separate read and write buffers:
  # - **Write buffer**: Data written by the application is buffered until sent
  # - **Read buffer**: Data received from the peer is buffered until read
  # - **Send offset**: Tracks which portion of the write buffer has been sent
  #
  # ## Usage
  #
  # ```
  # # Open a stream
  # stream = session.open_stream
  #
  # # Write data
  # stream.write("GET / HTTP/1.1\r\n".to_slice)
  # stream.write("Host: example.com\r\n\r\n".to_slice)
  # stream.flush # Force send
  #
  # # Read response
  # buffer = Bytes.new(4096)
  # bytes_read = stream.read(buffer)
  # response = String.new(buffer[0, bytes_read])
  #
  # # Close stream (sends FIN)
  # stream.close
  #
  # # Or close with error code
  # stream.close(error_code: 0x010B_u64) # HTTP/3 REQUEST_CANCELLED
  # ```
  class Stream < IO
    # The type of stream: bidirectional or unidirectional.
    #
    # In QUIC, stream types determine data flow direction:
    # - `Bidirectional`: Both peers can send and receive on the stream
    # - `Unidirectional`: Only the stream initiator can send data
    #
    # The stream type is determined when the stream is created and cannot change.
    #
    # ```
    # stream = session.open_stream(QUIC::Stream::Kind::Unidirectional)
    # stream.kind.unidirectional? # => true
    # ```
    enum Kind
      # Both peers can send and receive data on this stream.
      Bidirectional
      # Only the stream initiator can send data.
      Unidirectional
    end

    # The parent `Session` this stream belongs to.
    #
    # ```
    # peer = stream.session.remote_address
    # ```
    getter session : Session

    # The unique stream ID assigned by QUIC.
    #
    # ```
    # puts "Stream ##{stream.id}"
    # ```
    getter id : UInt64

    # The type of this stream (`Kind::Bidirectional` or `Kind::Unidirectional`).
    #
    # ```
    # puts stream.kind
    # ```
    getter kind : Kind

    # Creates a new stream.
    #
    # Streams are typically created through `Session#open_stream` or
    # `Client#new_stream` rather than constructed directly.
    #
    # - *session*: The parent session
    # - *id*: The QUIC stream ID
    # - *kind*: The stream type
    #
    # ```
    # stream = QUIC::Stream.new(session, 0_u64, QUIC::Stream::Kind::Bidirectional)
    # ```
    def initialize(@session : Session, @id : UInt64, @kind : Kind)
      @write_buffer = IO::Memory.new # Buffer for data to be sent
      @read_buffer = IO::Memory.new  # Buffer for received data
      @send_offset = 0               # Tracks how much of write buffer has been sent
      @read_pos = 0                  # Tracks read position in read buffer
      @fin_received = false          # Whether peer sent FIN (end of stream)
      @fin_sent = false              # Whether we sent FIN
      @closed = false                # Whether stream is closed
    end

    # Returns `true` if this is a bidirectional stream.
    #
    # Bidirectional streams allow both peers to send and receive data.
    #
    # ```
    # stream = session.open_stream(:bidirectional)
    # stream.bidirectional? # => true
    # ```
    def bidirectional? : Bool
      @kind == Kind::Bidirectional
    end

    # Returns `true` if this is a unidirectional stream.
    #
    # Unidirectional streams only allow the initiator to send data.
    #
    # ```
    # stream = session.open_stream(:unidirectional)
    # stream.unidirectional? # => true
    # ```
    def unidirectional? : Bool
      @kind == Kind::Unidirectional
    end

    # Writes *slice* to the stream's send buffer.
    #
    # Data is buffered until `#flush` is called or the transport loop sends it.
    # Implements Crystal's `IO#write`.
    #
    # Raises if the stream has already been finished with `#finish`.
    #
    # ```
    # stream.write("Hello, QUIC!".to_slice)
    # stream.flush
    # ```
    def write(slice : Bytes) : Nil
      raise "Stream write finished" if @fin_sent
      @write_buffer.write(slice)
      nil
    end

    # Flushes buffered write data, triggering immediate transmission via the session.
    #
    # Implements Crystal's `IO#flush`.
    #
    # ```
    # stream.write("ping".to_slice)
    # stream.flush
    # ```
    def flush : Nil
      @session.send_stream_data
      nil
    end

    # Marks the stream as finished for writing (schedules a FIN flag).
    #
    # After calling this, no more data can be written to the stream.
    # For the standard `IO` interface, use `#close` instead.
    #
    # ```
    # stream.write("final chunk".to_slice)
    # stream.finish
    # stream.flush
    # ```
    def finish
      @fin_sent = true
    end

    # :nodoc:
    # Returns `true` if there is buffered data or a FIN flag pending transmission.
    #
    # Used internally by `Session` to find streams that need packet generation.
    #
    # ```
    # stream.write("hello".to_slice)
    # stream.has_pending_data? # => true
    # ```
    def has_pending_data? : Bool
      buffered_size = @write_buffer.tell
      (@send_offset < buffered_size) || @fin_sent
    end

    # :nodoc:
    # Retrieves pending data to be handed to ngtcp2 for transmission.
    #
    # Used internally by `Session` to construct `STREAM` frames.
    #
    # - *max_size*: Maximum number of bytes to retrieve (default: `16384`)
    #
    # Returns `{Array(Ngtcp2::LibNgtcp2::Vec), Bool}` where the boolean indicates
    # whether the FIN flag should be set on this chunk.
    #
    # ```
    # vecs, fin = stream.get_send_data(max_size: 4096)
    # ```
    def get_send_data(max_size : Int32 = 16384) : {Array(Ngtcp2::LibNgtcp2::Vec), Bool}
      return {[] of Ngtcp2::LibNgtcp2::Vec, false} unless has_pending_data?

      buffered_size = @write_buffer.tell
      available = buffered_size - @send_offset
      to_send = Math.min(available, max_size).to_i

      if to_send > 0
        # Get slice of data from current send offset
        all_data = @write_buffer.to_slice
        data_slice = all_data[@send_offset, to_send]

        # Use Ngtcp2::Vec to create the vector (eliminates direct pointer manipulation)
        vecs = Ngtcp2::Vec.from_slices([data_slice])

        # Check if this is the last chunk
        fin = @fin_sent && (@send_offset + to_send >= buffered_size)
        {vecs, fin}
      elsif @fin_sent
        # No data but FIN needs to be sent
        {[] of Ngtcp2::LibNgtcp2::Vec, true}
      else
        {[] of Ngtcp2::LibNgtcp2::Vec, false}
      end
    end

    # :nodoc:
    # Commits sent data, advancing the send offset.
    #
    # Called internally after ngtcp2 accepts stream data for transmission.
    # Once all buffered data has been sent, the write buffer is cleared.
    #
    # - *amount*: Number of bytes that were successfully sent
    #
    # ```
    # stream.commit_send_data(data_written)
    # ```
    def commit_send_data(amount : Int64)
      @send_offset += amount.to_i

      buffered_size = @write_buffer.tell
      # If all data sent, reset buffer to free memory
      if @send_offset >= buffered_size
        @write_buffer.clear
        @write_buffer.rewind
        @send_offset = 0
      end
    end

    # :nodoc:
    # Appends received data from the remote peer into the stream's read buffer.
    #
    # Called internally when `Session` receives a `STREAM` frame for this stream.
    #
    # - *data*: The received data bytes
    # - *fin*: Whether the peer set the FIN flag (end of stream)
    #
    # ```
    # stream.receive_data("hello".to_slice, fin: true)
    # ```
    def receive_data(data : Bytes, fin : Bool)
      unless data.empty?
        # Seek to end to append data (don't overwrite existing data)
        @read_buffer.seek(0, IO::Seek::End)
        @read_buffer.write(data)
      end
      @fin_received = fin
    end

    # Reads received data from the stream into *slice*.
    #
    # Implements Crystal's `IO#read`. Copies up to `slice.size` bytes from the
    # read buffer and returns the number of bytes read, or `0` if no data is
    # currently buffered.
    #
    # ```
    # buf = Bytes.new(1024)
    # bytes_read = stream.read(buf)
    # puts String.new(buf[0, bytes_read]) if bytes_read > 0
    # ```
    def read(slice : Bytes) : Int32
      available = available_to_read
      return 0 if available == 0

      to_read = Math.min(available, slice.size)
      all_data = @read_buffer.to_slice
      slice.copy_from(all_data[@read_pos, to_read])
      @read_pos += to_read

      # Compact buffer once fully consumed so long-lived streams don't grow unboundedly
      if @read_pos >= @read_buffer.size
        @read_buffer.clear
        @read_pos = 0_i64
      end

      to_read
    end

    # Returns the number of unread bytes currently buffered on this stream.
    #
    # ```
    # if stream.available_to_read > 0
    #   buf = Bytes.new(stream.available_to_read)
    #   stream.read(buf)
    # end
    # ```
    def available_to_read : Int32
      (@read_buffer.size - @read_pos).to_i
    end

    # Returns `true` if the peer has sent FIN and all buffered data has been read.
    #
    # ```
    # until stream.finished_reading?
    #   # read more data
    # end
    # ```
    def finished_reading? : Bool
      @fin_received && available_to_read == 0
    end

    # Returns `true` if `#finish` has been called and all buffered write data has been sent.
    #
    # ```
    # stream.finish
    # stream.flush
    # puts "All sent!" if stream.finished_writing?
    # ```
    def finished_writing? : Bool
      @fin_sent && @send_offset >= @write_buffer.tell
    end

    # Closes the stream (`IO` interface).
    #
    # If *error_code* is `0` (default), gracefully marks the write side finished
    # by sending a FIN frame. If *error_code* is non-zero, aborts the stream by
    # sending a `RESET_STREAM` frame with the specified application error code.
    #
    # Common HTTP/3 error codes:
    # - `0x0100_u64`: `H3_NO_ERROR` (graceful shutdown)
    # - `0x010B_u64`: `H3_REQUEST_CANCELLED`
    # - `0x0102_u64`: `H3_INTERNAL_ERROR`
    #
    # ```
    # # Graceful close (sends FIN)
    # stream.close
    #
    # # Abort stream with an application error code (sends RESET_STREAM)
    # stream.close(error_code: 0x010B_u64)
    # ```
    def close(error_code : UInt64 = 0) : Nil
      return if @closed

      if error_code > 0
        # Send RESET_STREAM with application error code
        @session.shutdown_stream_with_error(@id, error_code)
      else
        # Normal FIN closure
        finish unless @fin_sent
      end

      @closed = true
      nil
    end

    # Returns `true` if the stream has been closed or both sides have exchanged FIN.
    #
    # ```
    # stream.close
    # stream.closed? # => true
    # ```
    def closed? : Bool
      @closed || (@fin_sent && @fin_received)
    end
  end
end
