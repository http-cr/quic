module QUIC
  # :nodoc:
  #
  # Takes what a `Link` reads. Called on the fiber of the link, so it must neither
  # block nor raise. *data* is valid only during the call.
  module Receiver
    abstract def receive(link : Link, data : Bytes, remote : Socket::IPAddress, local : Socket::IPAddress) : Nil
    abstract def receive_error(link : Link, error : IO::Error) : Nil
  end
end
