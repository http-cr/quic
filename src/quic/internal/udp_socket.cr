module QUIC
  # :nodoc:
  #
  # A UDP socket set up for QUIC, that sends without allocating or raising.
  class UDPSocket < ::UDPSocket
    {% if flag?(:darwin) %}
      private IP_DONTFRAG   = 28
      private IPV6_DONTFRAG = 62
    {% elsif flag?(:linux) %}
      private IP_MTU_DISCOVER   = 10
      private IPV6_MTU_DISCOVER = 23
      # Sets the DF bit, and ignores what the kernel thinks the path MTU is.
      private PMTUDISC_PROBE = 3
    {% end %}
    private IPV6_V6ONLY = {% if flag?(:linux) %} 26 {% else %} 27 {% end %}

    @connected = false

    def initialize(family : Socket::Family, buffer_size : Int32)
      super(family)
      setsockopt(IPV6_V6ONLY, 1, LibC::IPPROTO_IPV6) if family.inet6?
      forbid_fragmentation(family)
      grow_buffers(buffer_size)
    end

    # Path MTU discovery is about packets that are not fragmented.
    private def forbid_fragmentation(family) : Nil
      level = family.inet6? ? LibC::IPPROTO_IPV6 : LibC::IPPROTO_IP
      {% if flag?(:darwin) %}
        setsockopt(family.inet6? ? IPV6_DONTFRAG : IP_DONTFRAG, 1, level)
      {% elsif flag?(:linux) %}
        setsockopt(family.inet6? ? IPV6_MTU_DISCOVER : IP_MTU_DISCOVER, PMTUDISC_PROBE, level)
      {% end %}
    end

    # Some kernels refuse too large sizes, others use the largest they allow.
    private def grow_buffers(size : Int32) : Nil
      while size > 65_536
        begin
          self.recv_buffer_size = size
          self.send_buffer_size = size
          return
        rescue Socket::Error
          size //= 2
        end
      end
    end

    # Fixes the remote address, so that the kernel drops packets of others, and
    # reports if nobody is there.
    def connect(remote : Socket::IPAddress) : Nil
      super(remote)
      @connected = true
    end

    # Sends one datagram. Returns the error, if any.
    def transmit(data : Bytes, path : Ngtcp2::Path) : Errno
      @fd_lock.write do
        loop do
          sent =
            if @connected
              LibC.send(fd, data, data.size, 0)
            else
              remote = path.to_unsafe.value.remote
              LibC.sendto(fd, data, data.size, 0, remote.addr, remote.addrlen)
            end
          return Errno::NONE if sent >= 0
          case error = Errno.value
          when .eagain? then Crystal::EventLoop.current.wait_writable(self)
          when .eintr?  then next
          else               return error
          end
          return Errno::EBADF if closed?
        end
      end
    rescue IO::Error
      # Closed in the meantime.
      Errno::EBADF
    end
  end
end
