require "../spec_helper"

describe "QUIC RFC 9221 Datagrams Integration" do
  it "sends and receives unreliable QUIC datagrams between client and server" do
    next unless QUICIntegrationHelpers.certificates_available?

    server_ssl = QUICIntegrationHelpers.new_server_ssl_context(alpn: ["h3"])

    server_endpoint = QUIC::Endpoint.new(host: "127.0.0.1", port: 0)
    server_endpoint.start
    server_port = server_endpoint.bound_address.port

    received_on_server = Channel(Bytes).new(4)
    received_on_client = Channel(Bytes).new(4)
    server_done = Channel(Nil).new

    spawn do
      begin
        # Wait for Initial packet and run a single server session
        server_session : QUIC::Session? = nil
        deadline = Time.instant + 5.seconds
        while Time.instant < deadline
          if dgram = server_endpoint.receive_datagram
            unless server_session
              vc = Ngtcp2::LibNgtcp2::VersionCID.new
              Ngtcp2::LibNgtcp2.ngtcp2_pkt_decode_version_cid(
                pointerof(vc), dgram.payload.to_unsafe, dgram.payload.size.to_u64, 0
              )
              scid = Slice.new(vc.scid, vc.scidlen.to_i).dup
              dcid = Slice.new(vc.dcid, vc.dcidlen.to_i).dup
              cfg = QUIC::Config.new(
                role: QUIC::Session::Role::Server,
                datagram_enabled: true,
                max_datagram_frame_size: 1200_u64
              )
              cfg.original_dcid = dcid
              cfg.server_dcid = scid
              cfg.server_scid = Random::Secure.random_bytes(8)
              cfg.client_chosen_version = vc.version

              new_sess = QUIC::Session.new(
                endpoint: server_endpoint,
                remote_address: dgram.remote,
                config: cfg,
                ssl_context: server_ssl,
                auto_start_transport: false
              )
              new_sess.on_datagram = ->(data : Bytes) {
                received_on_server.send(data.dup)
                new_sess.send_datagram("echo:".to_slice + data)
                nil
              }
              server_session = new_sess
            end

            if sess = server_session
              sess.receive_datagram(dgram.payload, dgram.remote)
              sess.dequeue_datagrams.each { |pkt| server_endpoint.send_datagram(pkt, dgram.remote) }
            end
          elsif sess = server_session
            sess.dequeue_datagrams.each { |pkt| server_endpoint.send_datagram(pkt, sess.remote_address) }
          end
          break if server_done.closed?
          Fiber.yield
        end
        server_session.try(&.close)
      rescue
      end
    end

    client_ssl = OpenSSL::SSL::Context::Client.new
    client_ssl.verify_mode = OpenSSL::SSL::VerifyMode::NONE
    client_ssl.alpn_protocols = ["h3"]

    client_endpoint = QUIC::Endpoint.new(host: "127.0.0.1", port: 0)
    client_endpoint.start

    client_config = QUIC::Config.new(
      role: QUIC::Session::Role::Client,
      datagram_enabled: true,
      max_datagram_frame_size: 1200_u64
    )

    client_session = QUIC::Session.new(
      endpoint: client_endpoint,
      remote_address: Socket::IPAddress.new("127.0.0.1", server_port),
      config: client_config,
      ssl_context: client_ssl,
      timeout: 5.seconds,
      auto_start_transport: true
    )

    client_session.on_datagram = ->(data : Bytes) {
      received_on_client.send(data.dup)
      nil
    }

    client_session.max_datagram_size.should eq(1200_u64)
    client_session.send_datagram("hello-dgram".to_slice).should be_true

    server_got = select
    when data = received_on_server.receive
      String.new(data)
    when timeout(3.seconds)
      nil
    end
    server_got.should eq("hello-dgram")

    client_got = select
    when data = received_on_client.receive
      String.new(data)
    when timeout(3.seconds)
      nil
    end
    client_got.should eq("echo:hello-dgram")

    server_done.close
    client_session.close
    client_endpoint.close
    server_endpoint.close
  end
end
