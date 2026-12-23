require "socket"

module QUICSpec
  class FakeUDPSocket < UDPSocket
    getter sent_packets : Array({Bytes, Socket::IPAddress})
    @receive_queue : Array({String, Socket::IPAddress})
    @fake_local_address : Socket::IPAddress

    def initialize(host : String = "127.0.0.1", port : Int32 = 55555)
      super(Socket::Family::INET)
      @sent_packets = [] of {Bytes, Socket::IPAddress}
      @receive_queue = [] of {String, Socket::IPAddress}
      @fake_local_address = Socket::IPAddress.new(host, port)
    end

    def bind(host : String, port : Int32)
      @fake_local_address = Socket::IPAddress.new(host, port == 0 ? 55555 : port)
    end

    def local_address : Socket::IPAddress
      @fake_local_address
    end

    def send(message : Bytes, to addr : Socket::IPAddress) : Int32
      @sent_packets << {message.dup, addr}
      message.size
    end

    def receive(max_message_size = 512) : {String, Socket::IPAddress}
      if item = @receive_queue.shift?
        item
      else
        raise IO::TimeoutError.new("No data")
      end
    end

    def enqueue_receive(data : String, from : Socket::IPAddress)
      @receive_queue << {data, from}
    end

    def close
      # No-op for fake - don't call super as we don't have a real socket
    end
  end

  class RecordingEndpoint < QUIC::Endpoint
    getter build_path_calls : Int32
    getter last_remote : Socket::IPAddress?

    def initialize(socket : UDPSocket? = nil)
      @build_path_calls = 0
      @last_remote = nil
      super(host: "127.0.0.1", port: 0, socket: socket)
    end

    def build_path(remote : Socket::IPAddress) : Ngtcp2::PathStorage
      @build_path_calls += 1
      @last_remote = remote
      super
    end
  end
end
