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
  # stream.close(error_code: 0x010B) # HTTP/3 REQUEST_CANCELLED
  # ```
  class Stream < IO
    # The type of stream: bidirectional or unidirectional.
    #
    # In QUIC, stream types determine data flow direction:
    # - **Bidirectional**: Both peers can send and receive on the stream
    # - **Unidirectional**: Only the stream initiator can send data
    #
    # The stream type is determined when the stream is created and cannot change.
    enum Kind
      # Both peers can send and receive data on this stream.
      Bidirectional
      # Only the stream initiator can send data.
      Unidirectional
    end

    # The session this stream belongs to.
    getter session : Session

    # The unique stream ID assigned by QUIC.
    getter id : UInt64

    # The type of this stream (bidirectional or unidirectional).
    getter kind : Kind

    # Creates a new stream.
    #
    # Streams are typically created through `Session#open_stream` rather than
    # constructed directly.
    #
    # - *session*: The parent session
    # - *id*: The QUIC stream ID
    # - *kind*: The stream type
    def initialize(@session : Session, @id : UInt64, @kind : Kind)
      @write_buffer = IO::Memory.new # Buffer for data to be sent
      @read_buffer = IO::Memory.new  # Buffer for received data
      @send_offset = 0               # Tracks how much of write buffer has been sent
      @read_pos = 0                  # Tracks read position in read buffer
      @fin_received = false          # Whether peer sent FIN (end of stream)
      @fin_sent = false              # Whether we sent FIN
      @closed = false                # Whether stream is closed
    end

    # Returns true if this is a bidirectional stream.
    #
    # Bidirectional streams allow both peers to send and receive data.
    def bidirectional? : Bool
      @kind == Kind::Bidirectional
    end

    # Returns true if this is a unidirectional stream.
    #
    # Unidirectional streams only allow the initiator to send data.
    def unidirectional? : Bool
      @kind == Kind::Unidirectional
    end

    # Writes data to the stream's send buffer.
    #
    # Data is buffered until `#flush` is called or the buffer is full.
    # This implements the `IO` interface.
    #
    # - *slice*: The data to write
    #
    # Raises an error if the stream has already been finished with `#finish`.
    def write(slice : Bytes) : Nil
      raise "Stream write finished" if @fin_sent
      @write_buffer.write(slice)
      nil
    end

    # Flushes buffered write data, forcing it to be sent immediately.
    #
    # Triggers the session's send loop to transmit any pending data.
    # This implements the `IO` interface.
    def flush : Nil
      @session.send_stream_data
      nil
    end

    # Marks the stream as finished for writing (sends FIN flag).
    #
    # After calling this, no more data can be written to the stream.
    # For the standard IO interface, use `#close` instead.
    def finish
      @fin_sent = true
    end

    # Returns true if there is data pending to be sent.
    #
    # Used internally by the session to determine which streams need processing.
    def has_pending_data? : Bool
      buffered_size = @write_buffer.tell
      (@send_offset < buffered_size) || @fin_sent
    end

    # Gets pending data to be sent to ngtcp2.
    #
    # Returns an array of data vectors and whether the FIN flag should be set.
    # Used internally by the session to retrieve data for transmission.
    #
    # - *max_size*: Maximum amount of data to retrieve (default: 16384 bytes)
    #
    # Returns a tuple of `{Array(Ngtcp2::LibNgtcp2::Vec), Bool}` where the
    # second element indicates if this is the final chunk (FIN flag).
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

    # Commits sent data, advancing the send offset.
    #
    # Called internally after data has been successfully sent to update
    # buffer tracking. If all buffered data has been sent, the buffer is reset.
    #
    # - *amount*: Number of bytes that were successfully sent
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

    # Processes received data from the peer.
    #
    # Appends data to the read buffer and updates the FIN status.
    # Used internally when the session receives stream data.
    #
    # - *data*: The received data bytes
    # - *fin*: Whether the peer sent the FIN flag (end of stream)
    def receive_data(data : Bytes, fin : Bool)
      unless data.empty?
        # Seek to end to append data (don't overwrite existing data)
        @read_buffer.seek(0, IO::Seek::End)
        @read_buffer.write(data)
      end
      @fin_received = fin
    end

    # Reads data from the stream into the provided buffer.
    #
    # This implements the `IO` interface. Reads up to `slice.size` bytes
    # from the read buffer.
    #
    # - *slice*: Buffer to read data into
    #
    # Returns the number of bytes read (may be less than `slice.size`).
    # Returns 0 if no data is available.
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

    # Returns the number of bytes available to read.
    def available_to_read : Int32
      (@read_buffer.size - @read_pos).to_i
    end

    # Returns true if the peer has finished sending data and all data has been read.
    #
    # This indicates the stream can be safely closed from the read side.
    def finished_reading? : Bool
      @fin_received && available_to_read == 0
    end

    # Returns true if we have finished writing and all data has been sent.
    #
    # This indicates all local data has been transmitted to the peer.
    def finished_writing? : Bool
      @fin_sent && @send_offset >= @write_buffer.tell
    end

    # Close the stream (IO interface)
    # Marks the stream as finished for writing
    #
    # If error_code is provided and non-zero, sends RESET_STREAM to abort the stream
    # with the specified application error code. Otherwise, sends FIN for graceful closure.
    #
    # HTTP/3 error codes example:
    # - 0x0100: H3_NO_ERROR (graceful shutdown)
    # - 0x010B: H3_REQUEST_CANCELLED
    # - 0x0102: H3_INTERNAL_ERROR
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

    # Check if stream is closed (IO interface)
    def closed? : Bool
      @closed || (@fin_sent && @fin_received)
    end
  end
end
