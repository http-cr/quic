module QUIC
  class Session
    # Send an unreliable QUIC DATAGRAM frame (RFC 9221).
    # Returns `true` if the datagram was accepted and queued for transmission, `false` otherwise.
    def send_datagram(data : Bytes) : Bool
      connection = @connection
      result = @connection_result
      return false unless connection && result
      return false if @closing

      dgram_id = @next_dgram_id
      @next_dgram_id += 1
      buf = tx_packet_buffer
      written, accepted = connection.write_datagram(
        result.path_storage,
        buf,
        dgram_id,
        data,
        0_u32,
        timestamp
      )

      if written > 0
        queue_datagram(buf[0, written].dup)
        return accepted != 0
      end
      false
    end

    # Maximum datagram payload size supported by the remote peer (0 if disabled).
    def max_datagram_size : UInt64
      return 0_u64 unless conn = @connection
      params = conn.remote_transport_params
      return 0_u64 if params.null?
      params.value.max_datagram_frame_size
    end

    def on_recv_datagram(data : Bytes) : Nil
      Log.trace { "Received QUIC datagram (#{data.size} bytes)" }
      @on_datagram.try(&.call(data))
    end

    def on_ack_datagram(dgram_id : UInt64)
      Log.trace { "Datagram #{dgram_id} acknowledged" }
      # User applications can override this to track datagram delivery
    end

    def on_lost_datagram(dgram_id : UInt64)
      Log.debug { "Datagram #{dgram_id} lost" }
      # User applications can override this to handle datagram loss
    end
  end
end
