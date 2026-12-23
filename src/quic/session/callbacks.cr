module QUIC
  class Session
    # Create FFI callbacks with proc/block-based API
    # Uses WeakRef to avoid finalization cycles with Connection
    private def create_callbacks : Ngtcp2::Callbacks
      weak_self = WeakRef.new(self)
      callbacks = Ngtcp2::Callbacks.new(@role == Role::Client ? :client : :server)

      setup_stream_callbacks(callbacks, weak_self)
      setup_path_callbacks(callbacks, weak_self)
      setup_datagram_callbacks(callbacks, weak_self)
      setup_connection_id_callbacks(callbacks, weak_self)

      callbacks
    end

    private def setup_stream_callbacks(callbacks : Ngtcp2::Callbacks, weak_self : WeakRef(Session))
      callbacks
        .on_recv_stream_data do |_, flags, stream_id, _, data, _|
          if session = weak_self.value
            fin = (flags & 0x01) != 0
            session.on_recv_stream_data(stream_id, data, fin)
          end
        end
        .on_stream_close do |_, _, stream_id, app_error_code, _|
          if session = weak_self.value
            session.on_stream_close(stream_id, app_error_code)
          end
        end
        .on_stream_reset do |_, stream_id, _final_size, _stream_user_data, app_error_code|
          if session = weak_self.value
            session.on_stream_reset(stream_id, app_error_code)
          end
        end
        .on_acked_stream_data do |_, stream_id, offset, datalen, _|
          if session = weak_self.value
            session.on_acked_stream_data_offset(stream_id, offset, datalen)
          end
        end
        .on_handshake_completed do |_|
          if session = weak_self.value
            session.on_handshake_completed
          end
        end
        .on_tls_early_data_rejected do |_|
          if session = weak_self.value
            session.on_tls_early_data_rejected
          end
        end
    end

    private def setup_path_callbacks(callbacks : Ngtcp2::Callbacks, weak_self : WeakRef(Session))
      callbacks
        .on_begin_path_validation do |_, path, old_path|
          if session = weak_self.value
            session.on_begin_path_validation(path, old_path)
          end
        end
        .on_path_validation do |_, flags, path, old_path, result|
          if session = weak_self.value
            session.on_path_validation(flags, path, old_path, result)
          end
        end
    end

    private def setup_datagram_callbacks(callbacks : Ngtcp2::Callbacks, weak_self : WeakRef(Session))
      callbacks
        .on_recv_datagram do |_, _flags, data|
          if session = weak_self.value
            session.on_recv_datagram(data)
          end
        end
        .on_ack_datagram do |_, dgram_id|
          if session = weak_self.value
            session.on_ack_datagram(dgram_id)
          end
        end
        .on_lost_datagram do |_, dgram_id|
          if session = weak_self.value
            session.on_lost_datagram(dgram_id)
          end
        end
    end

    private def setup_connection_id_callbacks(callbacks : Ngtcp2::Callbacks, weak_self : WeakRef(Session))
      callbacks
        .on_get_new_connection_id do |_, cid, token, cidlen|
          if session = weak_self.value
            session.on_get_new_connection_id(cid, token, cidlen)
          end
          0 # Success
        end
        .on_remove_connection_id do |_, cid|
          if session = weak_self.value
            session.on_remove_connection_id(cid)
          end
          0 # Success
        end
    end
  end
end
