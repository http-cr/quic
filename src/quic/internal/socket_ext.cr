module QUIC
  # :nodoc:
  #
  # Low-level socket bindings for `IP_PKTINFO` / `IPV6_PKTINFO` (wildcard binds)
  # and Linux `sendmmsg` / `recvmmsg` batching.
  lib LibSocketExt
    struct InPktinfo
      ipi_ifindex : LibC::UInt
      ipi_spec_dst : LibC::InAddr
      ipi_addr : LibC::InAddr
    end

    struct In6Pktinfo
      ipi6_addr : LibC::In6Addr
      ipi6_ifindex : LibC::UInt
    end

    {% if flag?(:darwin) %}
      struct Iovec
        iov_base : Void*
        iov_len : LibC::SizeT
      end

      struct Msghdr
        msg_name : Void*
        msg_namelen : LibC::SocklenT
        msg_iov : Iovec*
        msg_iovlen : LibC::Int
        msg_control : Void*
        msg_controllen : LibC::SocklenT
        msg_flags : LibC::Int
      end

      struct Cmsghdr
        cmsg_len : LibC::SocklenT
        cmsg_level : LibC::Int
        cmsg_type : LibC::Int
      end

      fun recvmsg(fd : LibC::Int, msg : Msghdr*, flags : LibC::Int) : LibC::SSizeT
      fun sendmsg(fd : LibC::Int, msg : Msghdr*, flags : LibC::Int) : LibC::SSizeT
    {% elsif flag?(:linux) %}
      alias Iovec = LibC::Iovec
      alias Msghdr = LibC::Msghdr
      alias Cmsghdr = LibC::Cmsghdr

      struct Mmsghdr
        msg_hdr : LibC::Msghdr
        msg_len : LibC::UInt
      end

      fun recvmsg(fd : LibC::Int, msg : LibC::Msghdr*, flags : LibC::Int) : LibC::Int
      fun sendmsg(fd : LibC::Int, msg : LibC::Msghdr*, flags : LibC::Int) : LibC::Int
      fun sendmmsg(fd : LibC::Int, msgvec : Mmsghdr*, vlen : LibC::UInt, flags : LibC::Int) : LibC::Int
      fun recvmmsg(fd : LibC::Int, msgvec : Mmsghdr*, vlen : LibC::UInt, flags : LibC::Int, timeout : LibC::Timespec*) : LibC::Int
    {% end %}
  end

  # :nodoc:
  module SocketExt
    {% if flag?(:darwin) %}
      IP_PKTINFO       = 26
      IP_RECVPKTINFO   = 26
      IPV6_PKTINFO     = 46
      IPV6_RECVPKTINFO = 61
      CMSG_ALIGN_SIZE  =  4
    {% elsif flag?(:linux) %}
      IP_PKTINFO       =    8
      IP_RECVPKTINFO   =    8
      IPV6_RECVPKTINFO =   49
      IPV6_PKTINFO     =   50
      MSG_DONTWAIT     = 0x40
      CMSG_ALIGN_SIZE  = sizeof(LibC::SizeT)
    {% else %}
      CMSG_ALIGN_SIZE = sizeof(LibC::SizeT)
    {% end %}

    # Generous control buffer size for a single IP_PKTINFO or IPV6_PKTINFO cmsg.
    CONTROL_SIZE = 64

    def self.cmsg_align(len : Int32) : Int32
      (len + CMSG_ALIGN_SIZE - 1) & ~(CMSG_ALIGN_SIZE - 1)
    end

    def self.cmsg_header_size : Int32
      {% if flag?(:darwin) %}
        cmsg_align(sizeof(LibSocketExt::Cmsghdr))
      {% else %}
        cmsg_align(sizeof(LibC::Cmsghdr))
      {% end %}
    end

    def self.cmsg_len(data_len : Int32) : Int32
      cmsg_header_size + data_len
    end

    def self.cmsg_space(data_len : Int32) : Int32
      cmsg_header_size + cmsg_align(data_len)
    end

    def self.host_to_net_u16(port : Int32) : UInt16
      {% if flag?(:big_endian) %}
        port.to_u16
      {% else %}
        (((port & 0xff) << 8) | ((port >> 8) & 0xff)).to_u16
      {% end %}
    end

    # Extracts the destination local IP address from `IP_PKTINFO` or `IPV6_PKTINFO`
    # ancillary data, paired with *port*. Returns nil if not present.
    def self.parse_pktinfo(control : Pointer(UInt8), controllen : Int32, port : Int32) : Socket::IPAddress?
      {% if flag?(:darwin) || flag?(:linux) %}
        hdr_size = cmsg_header_size
        offset = 0
        while offset + hdr_size <= controllen
          hdr = (control + offset).as(LibSocketExt::Cmsghdr*).value
          len = hdr.cmsg_len.to_i32
          break if len < hdr_size || offset + len > controllen
          data = control + offset + hdr_size
          data_len = len - hdr_size
          if hdr.cmsg_level == LibC::IPPROTO_IP && hdr.cmsg_type == IP_PKTINFO && data_len >= sizeof(LibSocketExt::InPktinfo)
            pktinfo = data.as(LibSocketExt::InPktinfo*).value
            sin = LibC::SockaddrIn.new
            {% if flag?(:darwin) %}
              sin.sin_len = sizeof(LibC::SockaddrIn).to_u8
            {% end %}
            sin.sin_family = LibC::SaFamilyT.new(LibC::AF_INET)
            sin.sin_port = host_to_net_u16(port)
            sin.sin_addr = pktinfo.ipi_addr
            return Socket::IPAddress.from(pointerof(sin).as(LibC::Sockaddr*), sizeof(LibC::SockaddrIn))
          elsif hdr.cmsg_level == LibC::IPPROTO_IPV6 && hdr.cmsg_type == IPV6_PKTINFO && data_len >= sizeof(LibSocketExt::In6Pktinfo)
            pktinfo6 = data.as(LibSocketExt::In6Pktinfo*).value
            sin6 = LibC::SockaddrIn6.new
            {% if flag?(:darwin) %}
              sin6.sin6_len = sizeof(LibC::SockaddrIn6).to_u8
            {% end %}
            sin6.sin6_family = LibC::SaFamilyT.new(LibC::AF_INET6)
            sin6.sin6_port = host_to_net_u16(port)
            sin6.sin6_addr = pktinfo6.ipi6_addr
            addr = pktinfo6.ipi6_addr
            bytes = pointerof(addr).as(UInt8*).to_slice(16)
            if bytes[0] == 0xfe_u8 && (bytes[1] & 0xc0_u8) == 0x80_u8
              sin6.sin6_scope_id = pktinfo6.ipi6_ifindex
            end
            return Socket::IPAddress.from(pointerof(sin6).as(LibC::Sockaddr*), sizeof(LibC::SockaddrIn6))
          end
          step = cmsg_align(len)
          break if step <= 0
          offset += step
        end
      {% end %}
      nil
    end

    # Writes an `IP_PKTINFO` or `IPV6_PKTINFO` control message into *control*
    # specifying *local* as the source address. Returns the `msg_controllen`
    # (0 if *local* is an unspecified wildcard address).
    def self.write_pktinfo(control : Pointer(UInt8), local : Ngtcp2::LibNgtcp2::Addr) : Int32
      {% if flag?(:darwin) || flag?(:linux) %}
        family = local.addr.value.sa_family
        if family == LibC::AF_INET
          sin = local.addr.as(LibC::SockaddrIn*).value
          return 0 if sin.sin_addr.s_addr == 0_u32
          space = cmsg_space(sizeof(LibSocketExt::InPktinfo))
          control.clear(space)
          hdr = control.as(LibSocketExt::Cmsghdr*)
          {% if flag?(:darwin) %}
            hdr.value.cmsg_len = LibC::SocklenT.new(cmsg_len(sizeof(LibSocketExt::InPktinfo)))
          {% else %}
            hdr.value.cmsg_len = typeof(hdr.value.cmsg_len).new(cmsg_len(sizeof(LibSocketExt::InPktinfo)))
          {% end %}
          hdr.value.cmsg_level = LibC::IPPROTO_IP
          hdr.value.cmsg_type = IP_PKTINFO
          info = (control + cmsg_header_size).as(LibSocketExt::InPktinfo*)
          info.value.ipi_ifindex = 0_u32
          info.value.ipi_spec_dst = sin.sin_addr
          return space
        elsif family == LibC::AF_INET6
          sin6 = local.addr.as(LibC::SockaddrIn6*).value
          addr = sin6.sin6_addr
          bytes = pointerof(addr).as(UInt8*).to_slice(16)
          return 0 if bytes.all?(&.==(0_u8))
          space = cmsg_space(sizeof(LibSocketExt::In6Pktinfo))
          control.clear(space)
          hdr = control.as(LibSocketExt::Cmsghdr*)
          {% if flag?(:darwin) %}
            hdr.value.cmsg_len = LibC::SocklenT.new(cmsg_len(sizeof(LibSocketExt::In6Pktinfo)))
          {% else %}
            hdr.value.cmsg_len = typeof(hdr.value.cmsg_len).new(cmsg_len(sizeof(LibSocketExt::In6Pktinfo)))
          {% end %}
          hdr.value.cmsg_level = LibC::IPPROTO_IPV6
          hdr.value.cmsg_type = IPV6_PKTINFO
          info = (control + cmsg_header_size).as(LibSocketExt::In6Pktinfo*)
          info.value.ipi6_addr = sin6.sin6_addr
          info.value.ipi6_ifindex = sin6.sin6_scope_id
          return space
        end
      {% end %}
      0
    end
  end
end
