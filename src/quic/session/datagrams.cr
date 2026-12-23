module QUIC
  class Session
    # Sends an unreliable QUIC `DATAGRAM` frame (RFC 9221).
    #
    # Returns `true` if the datagram was accepted and queued for transmission,
    # or `false` if the connection is closed, not established, or rejected the frame.
    #
    # ```
    # if session.send_datagram("heartbeat".to_slice)
    #   puts "Datagram queued"
    # end
    # ```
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

    # Returns the maximum QUIC datagram payload size supported by the remote peer.
    #
    # Returns `0_u64` if the connection is not established or the peer disabled
    # RFC 9221 datagrams.
    #
    # ```
    # max_size = session.max_datagram_size
    # puts "Peer accepts datagrams up to #{max_size} bytes" if max_size > 0
    # ```
    def max_datagram_size : UInt64
      return 0_u64 unless conn = @connection
      params = conn.remote_transport_params
      return 0_u64 if params.null?
      params.value.max_datagram_frame_size
    end

    # :nodoc:
    # Invoked by ngtcp2 when a QUIC `DATAGRAM` frame is received from the peer.
    #
    # Dispatches *data* to the `#on_datagram` callback if configured.
    #
    # ```
    # session.on_datagram = ->(payload : Bytes) { puts payload.size }
    # session.on_recv_datagram("ping".to_slice)
    # ```
    def on_recv_datagram(data : Bytes) : Nil
      Log.trace { "Received QUIC datagram (#{data.size} bytes)" }
      @on_datagram.try(&.call(data))
    end

    # :nodoc:
    # Invoked by ngtcp2 when a previously sent datagram *dgram_id* is acknowledged.
    #
    # Subclasses can override this hook to track datagram delivery.
    #
    # ```
    # class TrackingSession < QUIC::Session
    #   def on_ack_datagram(dgram_id : UInt64)
    #     puts "Datagram #{dgram_id} delivered"
    #   end
    # end
    # ```
    def on_ack_datagram(dgram_id : UInt64)
      Log.trace { "Datagram #{dgram_id} acknowledged" }
      # User applications can override this to track datagram delivery
    end

    # :nodoc:
    # Invoked by ngtcp2 when a previously sent datagram *dgram_id* is declared lost.
    #
    # Subclasses can override this hook to handle datagram loss.
    #
    # ```
    # class TrackingSession < QUIC::Session
    #   def on_lost_datagram(dgram_id : UInt64)
    #     puts "Datagram #{dgram_id} lost"
    #   end
    # end
    # ```
    def on_lost_datagram(dgram_id : UInt64)
      Log.debug { "Datagram #{dgram_id} lost" }
      # User applications can override this to handle datagram loss
    end
  end
end
