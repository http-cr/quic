module QUIC
  class Session
    # Opens a new stream on this session.
    #
    # Creates a locally-initiated stream that can be used to send data to the
    # remote peer. The stream type (bidirectional or unidirectional) determines
    # whether both peers can send data or only the initiator.
    #
    # - *kind*: The stream type (`:bidirectional` or `:unidirectional`)
    #
    # Returns the newly created `Stream` object.
    #
    # Raises `StreamLimitExceeded` if the peer's stream limit has been reached.
    # Raises an error if the connection is not established or is shutting down.
    #
    # ```
    # # Open a bidirectional stream
    # stream = session.open_stream
    # stream.write("Hello".to_slice)
    #
    # # Open a unidirectional stream
    # one_way = session.open_stream(:unidirectional)
    # one_way.write("Data".to_slice)
    # one_way.finish
    # ```
    def open_stream(kind : Stream::Kind | Symbol = Stream::Kind::Bidirectional) : Stream
      stream_kind = normalize_kind(kind)
      connection = @connection
      raise "Connection not established" unless connection

      # Check if session is shutting down
      raise "Connection shutting down" unless accepting_streams?

      # Check stream limit before attempting to open
      validate_stream_limit!(stream_kind, connection)

      # Call ngtcp2 to open the stream (bidirectional or unidirectional)
      stream_id = if stream_kind == Stream::Kind::Bidirectional
                    connection.open_bidi_stream.to_unsafe.to_u64
                  else
                    connection.open_uni_stream.to_unsafe.to_u64
                  end

      stream = Stream.new(self, stream_id, stream_kind)
      @streams[stream.id] = stream
      stream
    end

    # Returns the stream with the given *id*, or `nil` if not found.
    #
    # ```
    # if stream = session.stream?(0_u64)
    #   puts "Found stream #{stream.id}"
    # end
    # ```
    def stream?(id : UInt64) : Stream?
      @streams[id]?
    end

    # Removes the stream with *id* from this session's active stream table.
    #
    # Applications should typically call `Stream#close` rather than calling
    # this method directly.
    #
    # ```
    # session.close_stream(stream.id)
    # ```
    def close_stream(id : UInt64)
      @streams.delete(id)
    end

    # Shutdown a stream with an application error code
    # Internal method called by Stream#close when error_code is provided
    protected def shutdown_stream_with_error(stream_id : UInt64, error_code : UInt64) : Nil
      return unless conn = @connection

      # Call ngtcp2 to shutdown stream with error code
      # ngtcp2 will automatically queue the RESET_STREAM frame
      result = conn.shutdown_stream(stream_id.to_i64, error_code)
      if result != 0
        Log.warn { "Failed to shutdown stream #{stream_id} with error #{error_code}: #{result}" }
      end
    end

    # :nodoc:
    # Callback invoked by ngtcp2 when stream data arrives from the remote peer.
    #
    # Lazily creates a `Stream` for remote-initiated streams, dispatches it to
    # `#on_stream_opened` and any attached `SessionHandler`, appends *data* to
    # the stream's read buffer, and extends stream/connection flow-control windows.
    #
    # ```
    # session.on_recv_stream_data(0_i64, "hello".to_slice, fin: true)
    # ```
    def on_recv_stream_data(stream_id : Int64, data : Bytes, fin : Bool)
      Log.debug { "Received #{data.size} bytes on stream #{stream_id}, fin=#{fin}" }

      # Get or create stream
      stream = @streams[stream_id.to_u64]?
      unless stream
        # New remote-initiated stream
        kind = (stream_id & 0x02) == 0 ? Stream::Kind::Bidirectional : Stream::Kind::Unidirectional
        stream = Stream.new(self, stream_id.to_u64, kind)
        @streams[stream.id] = stream

        # Dispatch to handler (spawns fiber for concurrent handling)
        @on_stream_opened.try(&.call(stream))
        @handler.try &.dispatch_stream(stream, self)
      end

      # Deliver data to stream's read buffer
      stream.receive_data(data, fin)

      # Extend stream and connection flow control windows (prevents 10 MB MAX_DATA stall)
      if data.size > 0
        extend_stream_offset(stream_id, data.size.to_u64)
        @connection.try(&.extend_max_offset(data.size.to_u64))
      end
    end

    # :nodoc:
    # Callback invoked when a stream *stream_id* is opened.
    #
    # ```
    # session.on_stream_open(0_i64)
    # ```
    def on_stream_open(stream_id : Int64)
      Log.debug { "Stream #{stream_id} opened" }
    end

    # :nodoc:
    # Callback invoked by ngtcp2 when a stream *stream_id* is closed.
    #
    # Removes the stream from `#streams` and marks its read side finished.
    #
    # ```
    # session.on_stream_close(0_i64, 0_u64)
    # ```
    def on_stream_close(stream_id : Int64, app_error_code : UInt64)
      Log.debug { "Stream #{stream_id} closed with error code #{app_error_code}" }
      if stream = @streams.delete(stream_id.to_u64)
        stream.receive_data(Bytes.empty, true)
      end
    end

    # :nodoc:
    # Callback invoked by ngtcp2 when the peer resets *stream_id* with *app_error_code*.
    #
    # Marks the stream's read side finished so readers observe EOF.
    #
    # ```
    # session.on_stream_reset(0_i64, 0x010B_u64)
    # ```
    def on_stream_reset(stream_id : Int64, app_error_code : UInt64)
      Log.debug { "Stream #{stream_id} reset with error code #{app_error_code}" }
      if stream = @streams[stream_id.to_u64]?
        stream.receive_data(Bytes.empty, true)
      end
    end

    # :nodoc:
    # Callback invoked by ngtcp2 when sent stream data is acknowledged by the peer.
    #
    # - *stream_id*: Stream identifier
    # - *offset*: Starting byte offset of the acknowledged range
    # - *datalen*: Length in bytes of the acknowledged range
    #
    # ```
    # session.on_acked_stream_data_offset(0_i64, 0_u64, 1024_u64)
    # ```
    def on_acked_stream_data_offset(stream_id : Int64, offset : UInt64, datalen : UInt64)
      Log.debug { "Stream #{stream_id} data acknowledged: offset=#{offset}, len=#{datalen}" }
      # For now, we don't need to do anything here since we're not tracking unacknowledged data
      # In a more sophisticated implementation, this would free buffers
    end

    # :nodoc:
    # Extends the receive flow-control window for *stream_id* by *datalen* bytes.
    #
    # ```
    # session.extend_stream_offset(stream.id.to_i64, 4096_u64)
    # ```
    def extend_stream_offset(stream_id : Int64, datalen : UInt64)
      extend_stream_offset_internal(stream_id, datalen)
    end

    # :nodoc:
    # Returns all active streams that currently have buffered outbound data or FIN pending.
    #
    # ```
    # pending = session.streams_with_pending_data
    # puts "#{pending.size} streams ready to transmit"
    # ```
    def streams_with_pending_data : Array(Stream)
      @streams.each_value.select(&.has_pending_data?).to_a
    end

    # :nodoc:
    # Generates and queues QUIC packets for all streams with pending outbound data.
    #
    # Called automatically by `Stream#flush` and `TransportLoop#tick`.
    #
    # ```
    # session.send_stream_data
    # ```
    def send_stream_data
      send_stream_data_internal
    end

    private def normalize_kind(kind : Stream::Kind) : Stream::Kind
      kind
    end

    private def normalize_kind(kind : Symbol) : Stream::Kind
      case kind
      when :bidirectional
        Stream::Kind::Bidirectional
      when :unidirectional
        Stream::Kind::Unidirectional
      else
        raise ArgumentError.new("unknown stream kind: #{kind}")
      end
    end

    # Validate that we can open a new stream of the specified kind
    private def validate_stream_limit!(kind : Stream::Kind, connection : Ngtcp2::Connection) : Nil
      streams_left = if kind == Stream::Kind::Bidirectional
                       connection.streams_bidi_left
                     else
                       connection.streams_uni_left
                     end

      if streams_left == 0
        # Calculate the total limit for error message
        # The limit is the sum of streams already open + streams_left (which is 0)
        current_count = @streams.each_value.count { |stream| stream.kind == kind }
        kind_name = kind == Stream::Kind::Bidirectional ? "bidirectional" : "unidirectional"
        raise StreamLimitExceeded.new(kind_name, current_count.to_u64)
      end
    end

    private def next_stream_id(kind : Stream::Kind) : UInt64
      initiator_bit = role == Role::Client ? 0_u64 : 1_u64
      direction_bit = kind == Stream::Kind::Bidirectional ? 0_u64 : 1_u64

      stream_num =
        case kind
        when Stream::Kind::Bidirectional
          value = @next_local_bidi
          @next_local_bidi += 1
          value
        when Stream::Kind::Unidirectional
          value = @next_local_uni
          @next_local_uni += 1
          value
        else
          raise ArgumentError.new("unsupported stream kind: #{kind}")
        end

      (stream_num << 2) | (direction_bit << 1) | initiator_bit
    end

    private def extend_stream_offset_internal(stream_id : Int64, datalen : UInt64) : Nil
      return unless connection = @connection
      Ngtcp2::LibNgtcp2.ngtcp2_conn_extend_max_stream_offset(connection.to_unsafe, stream_id, datalen)
    end

    private def send_stream_data_internal : Nil
      # Try to send data from all streams with pending data
      streams_with_pending_data.each do |stream|
        send_stream(stream)
      end
    end

    private def handle_stream_write_error(stream : Stream, error_code : Int64)
      case error_code
      when -230 # NGTCP2_ERR_WRITE_MORE
        Log.trace &.emit("WRITE_MORE signal received, could pack more data", stream_id: stream.id)
      when -208 # NGTCP2_ERR_STREAM_DATA_BLOCKED
        Log.debug { "Stream #{stream.id} blocked by flow control" }
      when -219 # NGTCP2_ERR_STREAM_SHUT_WR
        Log.debug { "Stream #{stream.id} shut down for writing" }
      else
        Log.warn { "conn_writev_stream returned error: #{error_code}" }
      end
    end

    private def send_stream(stream : Stream)
      connection = @connection
      result = @connection_result
      return unless connection && result

      vecs, fin = stream.get_send_data
      return if vecs.empty? && !fin

      buffer = tx_packet_buffer
      flags = 0_u32
      flags |= QUIC::WRITE_STREAM_FLAG_FIN if fin

      written, data_written = connection.write_stream(
        result.path_storage,
        buffer,
        stream.id.to_i64,
        vecs,
        flags,
        timestamp
      )

      if written > 0
        handle_stream_write_success_wrapper(stream, written, data_written, buffer)
      else
        handle_stream_write_error(stream, written.to_i64)
      end
    end

    private def handle_stream_write_success_wrapper(stream : Stream, written : Int32, data_written : Int64, buffer : Bytes)
      queue_datagram(buffer[0, written.to_i].dup)

      if data_written > 0
        Log.trace &.emit("Stream data sent in packet", stream_id: stream.id, data_sent: data_written.to_i, packet_size: written.to_i)
        stream.commit_send_data(data_written)
      else
        Log.trace &.emit("Packet created without stream data", stream_id: stream.id, packet_size: written.to_i)
      end
    end
  end
end
