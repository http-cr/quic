module QUIC
  # :nodoc:
  #
  # A UDP socket set up for QUIC, that sends without allocating or raising, and
  # notices when the event loop is of no use any more.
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
    private F_DUPFD_CLOEXEC = {% if flag?(:linux) %} 1030 {% else %} 67 {% end %}
    private IPV6_V6ONLY     = {% if flag?(:linux) %} 26 {% else %} 27 {% end %}

    # The event loop may say once in a while that there are packets when they were
    # received already.
    private MAX_VAIN_WAITS = 3

    @connected = false

    # Adopts a file descriptor of a socket that is set up.
    protected def initialize(fd : Int32, family : Socket::Family, @connected)
      initialize(handle: fd, family: family, type: Socket::Type::DGRAM, protocol: Socket::Protocol::UDP)
    end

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

    # Another file descriptor of the same socket, which the event loop does not know
    # yet.
    def duplicate : UDPSocket
      copy = @fd_lock.reference { LibC.fcntl(fd, F_DUPFD_CLOEXEC, 0) }
      raise Socket::Error.from_errno("Cannot duplicate the socket") if copy == -1
      UDPSocket.new(copy, @family, @connected)
    end

    # Waits for a packet, and returns its size and origin. Raises `IO::Error` if the
    # socket is closed, and for errors that earlier packets have caused.
    #
    # Returns nil if waiting is not possible any more: the event loop of Linux takes
    # a socket that had any error for readable forever. With `#receive` this would be
    # an endless loop that keeps the thread from doing anything else.
    def receive?(slice : Bytes) : {Int32, Socket::IPAddress}?
      storage = uninitialized LibC::SockaddrStorage
      sockaddr = pointerof(storage).as(LibC::Sockaddr*)
      waits = 0
      @fd_lock.read do
        loop do
          addrlen = LibC::SocklenT.new(sizeof(LibC::SockaddrStorage))
          size = LibC.recvfrom(fd, slice, slice.size, 0, sockaddr, pointerof(addrlen))
          return {size.to_i32, Socket::IPAddress.from(sockaddr, addrlen)} if size >= 0
          case Errno.value
          when .eagain?
            return if waits == MAX_VAIN_WAITS
            waits += 1
            Crystal::EventLoop.current.wait_readable(self)
            raise IO::Error.new("Closed stream") if closed?
          when .eintr?
          else
            raise IO::Error.from_errno("recvfrom", target: self)
          end
        end
      end
    end

    # Sends one datagram. Returns the error, if any.
    def transmit(data : Bytes, path : Ngtcp2::Path) : Errno
      error = @fd_lock.reference { try_send(data, path) }
      return error unless error.eagain?
      waits = 0
      @fd_lock.write do
        loop do
          error = try_send(data, path)
          return error unless error.eagain?
          Crystal::EventLoop.current.wait_writable(self)
          return Errno::EBADF if closed?
          # See `#receive?`. The kernel has to send others before.
          Fiber.yield if (waits += 1) > MAX_VAIN_WAITS
        end
      end
    rescue IO::Error
      # Closed in the meantime.
      Errno::EBADF
    end

    private def try_send(data : Bytes, path : Ngtcp2::Path) : Errno
      loop do
        sent =
          if @connected
            LibC.send(fd, data, data.size, 0)
          else
            remote = path.to_unsafe.value.remote
            LibC.sendto(fd, data, data.size, 0, remote.addr, remote.addrlen)
          end
        return Errno::NONE if sent >= 0
        error = Errno.value
        return error unless error.eintr?
      end
    end
  end
end
