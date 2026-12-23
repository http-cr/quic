require "spec"
require "../spec_helper"
require "socket"

describe "QUIC path bindings" do
  it "zeroes path storage" do
    storage = Ngtcp2::LibNgtcp2::PathStorage.new

    Ngtcp2::LibNgtcp2.ngtcp2_path_storage_zero(pointerof(storage))

    storage.path.local.addrlen.should eq 0
    storage.path.remote.addrlen.should eq 0
  end

  it "initializes path storage with addresses" do
    storage = Ngtcp2::LibNgtcp2::PathStorage.new
    local_sock = LibC::SockaddrIn.new
    remote_sock = LibC::SockaddrIn.new

    local_sock.sin_family = LibC::AF_INET.to_u16
    local_sock.sin_port = 4433.to_u16
    local_sock.sin_addr.s_addr = 0x0100007f

    remote_sock.sin_family = LibC::AF_INET.to_u16
    remote_sock.sin_port = 4434.to_u16
    remote_sock.sin_addr.s_addr = 0x0100007f

    local_union = Ngtcp2::LibNgtcp2::SockaddrUnion.new
    remote_union = Ngtcp2::LibNgtcp2::SockaddrUnion.new
    local_union.in = local_sock
    remote_union.in = remote_sock

    len = LibC::SocklenT.new(sizeof(LibC::SockaddrIn))
    local_ptr = pointerof(local_union).as(LibC::Sockaddr*)
    remote_ptr = pointerof(remote_union).as(LibC::Sockaddr*)

    Ngtcp2::LibNgtcp2.ngtcp2_path_storage_init(pointerof(storage), local_ptr, len, remote_ptr, len, Pointer(Void).null)

    storage.path.local.addrlen.should eq len
    storage.path.remote.addrlen.should eq len
  end
end
