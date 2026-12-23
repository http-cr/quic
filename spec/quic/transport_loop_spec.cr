require "spec"
require "../spec_helper"
require "socket"
require "./support/endpoint_helpers_spec"

private def build_loop_fixture(port : Int32 = 4433)
  fake_socket = QUICSpec::FakeUDPSocket.new("127.0.0.1", 55000)
  endpoint = QUIC::Endpoint.new(host: "127.0.0.1", port: 0, socket: fake_socket)
  endpoint.start

  ssl_ctx = OpenSSL::SSL::Context::Client.new
  ssl_ctx.verify_mode = OpenSSL::SSL::VerifyMode::NONE
  ssl_ctx.alpn_protocols = ["h3"]

  remote = Socket::IPAddress.new("127.0.0.1", port)
  config = QUIC::Config.new(role: QUIC::Session::Role::Client)
  session = QUIC::Session.new(
    endpoint: endpoint,
    remote_address: remote,
    config: config,
    ssl_context: ssl_ctx,
    auto_start_transport: false
  )

  transport_loop = QUIC::TransportLoop.new(endpoint, session)
  {fake_socket, endpoint, session, transport_loop, remote}
end

describe QUIC::TransportLoop do
  describe "#initialize" do
    it "stores the endpoint and session" do
      _socket, endpoint, session, transport_loop, _remote = build_loop_fixture

      transport_loop.endpoint.should eq(endpoint)
      transport_loop.session.should eq(session)

      session.close
      endpoint.close
    end
  end

  describe "#tick" do
    it "flushes pending outbound datagrams to the remote address" do
      fake_socket, endpoint, session, transport_loop, remote = build_loop_fixture

      fake_socket.sent_packets.should be_empty

      transport_loop.tick(QUIC.now_ns)

      fake_socket.sent_packets.should_not be_empty
      fake_socket.sent_packets.each do |payload, destination|
        payload.size.should be > 0
        destination.should eq(remote)
      end

      # Subsequent dequeue should be empty once flushed
      session.dequeue_datagrams.should be_empty

      session.close
      endpoint.close
    end

    it "drains all queued inbound datagrams when max_receive is 0" do
      fake_socket, endpoint, session, transport_loop, remote = build_loop_fixture

      # Flush initial outbound packets first
      transport_loop.tick(QUIC.now_ns)

      3.times do |i|
        fake_socket.enqueue_receive("invalid-quic-packet-#{i}", remote)
      end

      transport_loop.tick(QUIC.now_ns, max_receive: 0)

      # All queued datagrams should have been drained from the endpoint
      endpoint.receive_datagram.should be_nil

      session.close
      endpoint.close
    end

    it "respects max_receive to cap inbound datagrams processed per tick" do
      fake_socket, endpoint, session, transport_loop, remote = build_loop_fixture

      # Flush initial outbound packets first
      transport_loop.tick(QUIC.now_ns)

      4.times do |i|
        fake_socket.enqueue_receive("packet-#{i}", remote)
      end

      # Only process 2 datagrams on the first tick
      transport_loop.tick(QUIC.now_ns, max_receive: 2)

      # Two datagrams should still remain in the endpoint queue
      remaining = 0
      while endpoint.receive_datagram
        remaining += 1
      end
      remaining.should eq(2)

      session.close
      endpoint.close
    end

    it "processes expired session timers" do
      _socket, endpoint, session, transport_loop, _remote = build_loop_fixture

      now = QUIC.now_ns
      expired_deadline = now - 1_000_000_u64
      session.schedule_timeout(expired_deadline)
      session.next_timeout.should eq(expired_deadline)

      transport_loop.tick(now)

      # Expired timer must have been handled (cleared or rescheduled to a future deadline)
      if next_deadline = session.next_timeout
        next_deadline.should be > expired_deadline
      end

      session.close
      endpoint.close
    end

    it "drives a client-server handshake and flushes stream data" do
      next unless QUICIntegrationHelpers.certificates_available?

      ctx = QUICIntegrationHelpers::TestContext.new
      stream : QUIC::Stream? = nil
      received : String? = nil

      begin
        ctx.run_loop(iterations: 200, timeout: 3.seconds) do |context, _|
          if context.client_session.handshake_completed? && stream.nil?
            s = context.client_session.open_stream(:bidirectional)
            s.write("ping-via-loop".to_slice)
            stream = s
          end

          if srv = context.server_session
            srv.streams.each_value do |srv_stream|
              if srv_stream.available_to_read > 0
                buf = Bytes.new(256)
                n = srv_stream.read(buf)
                if n > 0
                  received = String.new(buf[0, n])
                  :break
                end
              end
            end
          end
        end

        ctx.client_session.connected?.should be_true
        received.should eq("ping-via-loop")
      ensure
        ctx.close
      end
    end
  end
end
