require "./socket_ext"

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

    # Maximum packets per `sendmmsg` / `recvmmsg` syscall on Linux.
    BATCH_LIMIT        =   64
    BATCH_CONTROL_SIZE = 4096 # BATCH_LIMIT * SocketExt::CONTROL_SIZE
    ADDR_CACHE_SIZE    =   16

    private struct CachedAddr
      getter raw : StaticArray(UInt8, 28)
      getter len : Int32
      getter addr : Socket::IPAddress

      def initialize(@raw, @len, @addr)
      end
    end

    @connected = false
    @remote_address : Socket::IPAddress? = nil
    @addr_cache = Array(CachedAddr).new(ADDR_CACHE_SIZE)
    @addr_cache_next = 0
    getter? pktinfo = false
    @interrupted = Atomic(Bool).new(false)

    # Adopts a file descriptor of a socket that is set up.
    protected def initialize(fd : Int32, family : Socket::Family, @connected, @pktinfo = false)
      initialize(handle: fd, family: family, type: Socket::Type::DGRAM, protocol: Socket::Protocol::UDP)
    end

    def initialize(family : Socket::Family, buffer_size : Int32)
      super(family)
      setsockopt(IPV6_V6ONLY, 1, LibC::IPPROTO_IPV6) if family.inet6?
      forbid_fragmentation(family)
      grow_buffers(buffer_size)
    end

    def bind(address : Socket::IPAddress) : Nil
      super(address)
      enable_pktinfo if wildcard?(address)
    end

    private def wildcard?(address : Socket::IPAddress) : Bool
      address.address == "0.0.0.0" || address.address == "::"
    end

    private def enable_pktinfo : Nil
      {% if flag?(:darwin) || flag?(:linux) %}
        if @family.inet6?
          setsockopt(SocketExt::IPV6_RECVPKTINFO, 1, LibC::IPPROTO_IPV6)
        else
          setsockopt(SocketExt::IP_RECVPKTINFO, 1, LibC::IPPROTO_IP)
        end
        @pktinfo = true
      {% end %}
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
      @remote_address = remote
    end

    # Another file descriptor of the same socket, which the event loop does not know
    # yet.
    def duplicate : UDPSocket
      copy = @fd_lock.reference { LibC.fcntl(fd, F_DUPFD_CLOEXEC, 0) }
      raise Socket::Error.from_errno("Cannot duplicate the socket") if copy == -1
      dup_sock = UDPSocket.new(copy, @family, @connected, @pktinfo)
      dup_sock.remote_address = @remote_address
      dup_sock
    end

    protected def remote_address=(addr : Socket::IPAddress?) : Nil
      @remote_address = addr
    end

    private def cached_ip_address(sockaddr : LibC::Sockaddr*, addrlen : LibC::SocklenT) : Socket::IPAddress
      len = addrlen.to_i32
      if len > 0 && len <= 28
        raw_ptr = sockaddr.as(UInt8*)
        @addr_cache.each do |entry|
          if entry.len == len && LibC.memcmp(entry.raw.to_unsafe, raw_ptr, len) == 0
            return entry.addr
          end
        end
        addr = Socket::IPAddress.from(sockaddr, addrlen)
        raw = uninitialized UInt8[28]
        raw.to_slice[0, len].copy_from(Slice.new(raw_ptr, len))
        entry = CachedAddr.new(raw, len, addr)
        if @addr_cache.size < ADDR_CACHE_SIZE
          @addr_cache << entry
        else
          @addr_cache[@addr_cache_next] = entry
          @addr_cache_next = (@addr_cache_next + 1) % ADDR_CACHE_SIZE
        end
        return addr
      end
      Socket::IPAddress.from(sockaddr, addrlen)
    end

    # Makes the kernel report that there is something to read, for good. Whoever is
    # in, or about to begin, `#receive?` or `#receive_batch` raises `IO::Error`. Call
    # it before `#close`, unless another file descriptor of the socket stays in use.
    #
    # Without this, `#close` may never return: a fiber that finds no packets, and
    # only then waits for this file descriptor for the first time, is not seen by
    # the event loop when that wakes all who wait.
    def interrupt : Nil
      @interrupted.set(true)
      @fd_lock.reference do
        {% unless flag?(:linux) %}
          # Others than Linux only do this for sockets that are connected.
          connect_to_itself unless @connected
        {% end %}
        LibC.shutdown(fd, LibC::SHUT_RD)
      end
    rescue IO::Error
      # Closed already.
    end

    {% unless flag?(:linux) %}
      private def connect_to_itself : Nil
        address = local_address
        if address.unspecified?
          address = Socket::IPAddress.new(address.family.inet6? ? "::1" : "127.0.0.1", address.port)
        end
        LibC.connect(fd, address, address.size)
      end
    {% end %}

    private def check_interrupted : Nil
      raise IO::Error.new("Closed stream") if @interrupted.get
    end

    # Waits for a packet, and returns its size, origin, and (for wildcard sockets)
    # the destination local address. Raises `IO::Error` if the socket is closed,
    # and for errors that earlier packets have caused.
    #
    # Returns nil if waiting is not possible any more: the event loop of Linux takes
    # a socket that had any error for readable forever. With `#receive` this would be
    # an endless loop that keeps the thread from doing anything else.
    def receive?(slice : Bytes, local_port : Int32 = 0) : {Int32, Socket::IPAddress, Socket::IPAddress?}?
      return receive_pktinfo?(slice, local_port) if @pktinfo
      if @connected
        if remote_addr = @remote_address
          return receive_connected?(slice, remote_addr)
        end
      end
      receive_unconnected?(slice)
    end

    private def receive_unconnected?(slice : Bytes) : {Int32, Socket::IPAddress, Socket::IPAddress?}?
      storage = uninitialized LibC::SockaddrStorage
      sockaddr = pointerof(storage).as(LibC::Sockaddr*)
      waits = 0
      result : {Int32, Socket::IPAddress, Socket::IPAddress?}? = nil
      @fd_lock.read do
        loop do
          addrlen = LibC::SocklenT.new(sizeof(LibC::SockaddrStorage))
          size = LibC.recvfrom(fd, slice, slice.size, 0, sockaddr, pointerof(addrlen))
          check_interrupted
          if size >= 0
            result = {size.to_i32, cached_ip_address(sockaddr, addrlen), nil.as(Socket::IPAddress?)}
            break
          end
          case Errno.value
          when .eagain?
            break if waits == MAX_VAIN_WAITS
            waits += 1
            Crystal::EventLoop.current.wait_readable(self)
            raise IO::Error.new("Closed stream") if closed?
          when .eintr?
          else
            raise IO::Error.from_errno("recvfrom", target: self)
          end
        end
      end
      result
    end

    private def receive_connected?(slice : Bytes, remote_addr : Socket::IPAddress) : {Int32, Socket::IPAddress, Socket::IPAddress?}?
      waits = 0
      result : {Int32, Socket::IPAddress, Socket::IPAddress?}? = nil
      @fd_lock.read do
        loop do
          size = LibC.recv(fd, slice, slice.size, 0)
          check_interrupted
          if size >= 0
            result = {size.to_i32, remote_addr, nil.as(Socket::IPAddress?)}
            break
          end
          case Errno.value
          when .eagain?
            break if waits == MAX_VAIN_WAITS
            waits += 1
            Crystal::EventLoop.current.wait_readable(self)
            raise IO::Error.new("Closed stream") if closed?
          when .eintr?
          else
            raise IO::Error.from_errno("recv", target: self)
          end
        end
      end
      result
    end

    private def receive_pktinfo?(slice : Bytes, local_port : Int32) : {Int32, Socket::IPAddress, Socket::IPAddress?}?
      {% if flag?(:darwin) || flag?(:linux) %}
        storage = uninitialized LibC::SockaddrStorage
        iov = LibSocketExt::Iovec.new
        iov.iov_base = slice.to_unsafe.as(Void*)
        iov.iov_len = LibC::SizeT.new(slice.size)
        control = uninitialized UInt8[SocketExt::CONTROL_SIZE]
        msg = LibSocketExt::Msghdr.new
        msg.msg_name = pointerof(storage).as(Void*)
        msg.msg_iov = pointerof(iov)
        msg.msg_iovlen = typeof(msg.msg_iovlen).new(1)
        msg.msg_control = control.to_unsafe.as(Void*)
        waits = 0
        @fd_lock.read do
          loop do
            msg.msg_namelen = LibC::SocklenT.new(sizeof(LibC::SockaddrStorage))
            msg.msg_controllen = typeof(msg.msg_controllen).new(SocketExt::CONTROL_SIZE)
            msg.msg_flags = 0
            size = LibSocketExt.recvmsg(fd, pointerof(msg), 0)
            check_interrupted
            if size >= 0
              remote = cached_ip_address(pointerof(storage).as(LibC::Sockaddr*), msg.msg_namelen)
              local = SocketExt.parse_pktinfo(control.to_unsafe, msg.msg_controllen.to_i32, local_port)
              return {size.to_i32, remote, local}
            end
            case Errno.value
            when .eagain?
              return if waits == MAX_VAIN_WAITS
              waits += 1
              Crystal::EventLoop.current.wait_readable(self)
              raise IO::Error.new("Closed stream") if closed?
            when .eintr?
            else
              raise IO::Error.from_errno("recvmsg", target: self)
            end
          end
        end
      {% else %}
        nil
      {% end %}
    end

    {% if flag?(:linux) %}
      # Receives up to `buffers.size` packets in a single `recvmmsg` syscall on Linux,
      # yielding each `(data, remote, local)`. Returns false if the reader fd needs
      # renewal (see `#receive?`).
      def receive_batch(buffers : Array(Bytes), local_port : Int32, & : Bytes, Socket::IPAddress, Socket::IPAddress? ->) : Bool
        count = Math.min(buffers.size, BATCH_LIMIT)
        msgs = uninitialized LibSocketExt::Mmsghdr[BATCH_LIMIT]
        iovs = uninitialized LibSocketExt::Iovec[BATCH_LIMIT]
        addrs = uninitialized LibC::SockaddrStorage[BATCH_LIMIT]
        cmsgs = uninitialized UInt8[BATCH_CONTROL_SIZE]

        waits = 0
        received = @fd_lock.read do
          loop do
            count.times do |idx|
              iov = LibSocketExt::Iovec.new
              iov.iov_base = buffers[idx].to_unsafe.as(Void*)
              iov.iov_len = LibC::SizeT.new(buffers[idx].size)
              iovs[idx] = iov
              hdr = LibC::Msghdr.new
              hdr.msg_name = (addrs.to_unsafe + idx).as(Void*)
              hdr.msg_namelen = LibC::SocklenT.new(sizeof(LibC::SockaddrStorage))
              hdr.msg_iov = iovs.to_unsafe + idx
              hdr.msg_iovlen = typeof(hdr.msg_iovlen).new(1)
              if @pktinfo
                hdr.msg_control = (cmsgs.to_unsafe + idx * SocketExt::CONTROL_SIZE).as(Void*)
                hdr.msg_controllen = typeof(hdr.msg_controllen).new(SocketExt::CONTROL_SIZE)
              end
              msgs[idx] = LibSocketExt::Mmsghdr.new(msg_hdr: hdr, msg_len: 0_u32)
            end
            n = LibSocketExt.recvmmsg(fd, msgs.to_unsafe, count.to_u32, SocketExt::MSG_DONTWAIT, nil)
            check_interrupted
            break n if n >= 0
            case Errno.value
            when .eagain?
              return false if waits == MAX_VAIN_WAITS
              waits += 1
              Crystal::EventLoop.current.wait_readable(self)
              raise IO::Error.new("Closed stream") if closed?
            when .eintr?
            else
              raise IO::Error.from_errno("recvmmsg", target: self)
            end
          end
        end

        received.times do |idx|
          hdr = msgs[idx].msg_hdr
          size = msgs[idx].msg_len.to_i32
          remote = cached_ip_address((addrs.to_unsafe + idx).as(LibC::Sockaddr*), hdr.msg_namelen)
          local = @pktinfo ? SocketExt.parse_pktinfo(cmsgs.to_unsafe + idx * SocketExt::CONTROL_SIZE, hdr.msg_controllen.to_i32, local_port) : nil
          yield buffers[idx][0, size], remote, local
        end
        true
      end
    {% end %}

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

    # Sends a batch of datagrams. Uses `sendmmsg` on Linux to amortize syscalls.
    # A failing packet (such as an oversized PMTUD probe failing with EMSGSIZE)
    # is skipped so later packets in the batch are still sent; only EBADF stops
    # the batch early.
    def transmit_batch(packets : Array({Bytes, Ngtcp2::Path})) : Errno
      return Errno::NONE if packets.empty?
      return transmit(packets[0][0], packets[0][1]) if packets.size == 1
      {% if flag?(:linux) %}
        transmit_mmsg(packets)
      {% else %}
        first_error = Errno::NONE
        packets.each do |data, path|
          error = transmit(data, path)
          unless error.none?
            return error if error.ebadf?
            first_error = record_batch_error(first_error, error)
          end
        end
        first_error
      {% end %}
    end

    private def record_batch_error(current : Errno, error : Errno) : Errno
      return error if current.none?
      return error if (current.emsgsize? || current.enobufs?) && !(error.emsgsize? || error.enobufs?)
      current
    end

    {% if flag?(:linux) %}
      private def transmit_mmsg(packets : Array({Bytes, Ngtcp2::Path})) : Errno
        first_error = Errno::NONE
        index = 0
        while index < packets.size
          chunk = Math.min(packets.size - index, BATCH_LIMIT)
          error = send_mmsg_chunk(packets, index, chunk)
          unless error.none?
            return error if error.ebadf?
            first_error = record_batch_error(first_error, error)
          end
          index += chunk
        end
        first_error
      rescue IO::Error
        Errno::EBADF
      end

      private def send_mmsg_chunk(packets : Array({Bytes, Ngtcp2::Path}), start : Int32, count : Int32) : Errno
        msgs = uninitialized LibSocketExt::Mmsghdr[BATCH_LIMIT]
        iovs = uninitialized LibSocketExt::Iovec[BATCH_LIMIT]
        cmsgs = uninitialized UInt8[BATCH_CONTROL_SIZE]

        count.times do |idx|
          data, path = packets[start + idx]
          iov = LibSocketExt::Iovec.new
          iov.iov_base = data.to_unsafe.as(Void*)
          iov.iov_len = LibC::SizeT.new(data.size)
          iovs[idx] = iov
          hdr = LibC::Msghdr.new
          hdr.msg_iov = iovs.to_unsafe + idx
          hdr.msg_iovlen = typeof(hdr.msg_iovlen).new(1)
          unless @connected
            remote = path.to_unsafe.value.remote
            hdr.msg_name = remote.addr.as(Void*)
            hdr.msg_namelen = remote.addrlen
          end
          if @pktinfo
            ctrl = cmsgs.to_unsafe + idx * SocketExt::CONTROL_SIZE
            clen = SocketExt.write_pktinfo(ctrl, path.to_unsafe.value.local)
            if clen > 0
              hdr.msg_control = ctrl.as(Void*)
              hdr.msg_controllen = typeof(hdr.msg_controllen).new(clen)
            end
          end
          msgs[idx] = LibSocketExt::Mmsghdr.new(msg_hdr: hdr, msg_len: 0_u32)
        end

        first_error = Errno::NONE
        sent = 0
        while sent < count
          n, err = @fd_lock.reference { try_sendmmsg(msgs.to_unsafe + sent, count - sent) }
          if n > 0
            sent += n
            next
          end
          unless err.eagain?
            return err if err.ebadf?
            first_error = record_batch_error(first_error, err)
            sent += 1
            next
          end
          waits = 0
          @fd_lock.write do
            loop do
              n, err = try_sendmmsg(msgs.to_unsafe + sent, count - sent)
              if n > 0
                sent += n
                break
              end
              unless err.eagain?
                return err if err.ebadf?
                first_error = record_batch_error(first_error, err)
                sent += 1
                break
              end
              Crystal::EventLoop.current.wait_writable(self)
              return Errno::EBADF if closed?
              Fiber.yield if (waits += 1) > MAX_VAIN_WAITS
            end
          end
        end
        first_error
      end

      private def try_sendmmsg(msgs : LibSocketExt::Mmsghdr*, count : Int32) : {Int32, Errno}
        loop do
          n = LibSocketExt.sendmmsg(fd, msgs, count.to_u32, 0)
          return {n, Errno::NONE} if n >= 0
          error = Errno.value
          return {0, error} unless error.eintr?
        end
      end
    {% end %}

    private def try_send(data : Bytes, path : Ngtcp2::Path) : Errno
      return try_send_pktinfo(data, path) if @pktinfo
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

    private def try_send_pktinfo(data : Bytes, path : Ngtcp2::Path) : Errno
      {% if flag?(:darwin) || flag?(:linux) %}
        iov = LibSocketExt::Iovec.new
        iov.iov_base = data.to_unsafe.as(Void*)
        iov.iov_len = LibC::SizeT.new(data.size)
        control = uninitialized UInt8[SocketExt::CONTROL_SIZE]
        msg = LibSocketExt::Msghdr.new
        msg.msg_iov = pointerof(iov)
        msg.msg_iovlen = typeof(msg.msg_iovlen).new(1)
        unless @connected
          remote = path.to_unsafe.value.remote
          msg.msg_name = remote.addr.as(Void*)
          msg.msg_namelen = remote.addrlen
        end
        clen = SocketExt.write_pktinfo(control.to_unsafe, path.to_unsafe.value.local)
        if clen > 0
          msg.msg_control = control.to_unsafe.as(Void*)
          msg.msg_controllen = typeof(msg.msg_controllen).new(clen)
        end
        loop do
          sent = LibSocketExt.sendmsg(fd, pointerof(msg), 0)
          return Errno::NONE if sent >= 0
          error = Errno.value
          return error unless error.eintr?
        end
      {% else %}
        Errno::ENOSYS
      {% end %}
    end
  end
end
