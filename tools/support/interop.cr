require "../../src/quic"

# The protocol of the interoperability tests. The first byte of a stream is a
# command to the server:
#
# * `E` send back the rest
# * `R` reset the stream with the code `RESET_CODE`
# * `S` stop reading with the code `STOP_CODE`
# * `T` send until told to stop, and then the code on a new unidirectional stream
# * `W` send a `w`, wait for a reset, and send the code on a new unidirectional
#   stream
# * `C` close the connection with the code `CLOSE_CODE`
#
# Datagrams are sent back.
module Interop
  ALPN         = "quic-interop"
  RESET_CODE   =  7
  STOP_CODE    =  9
  CLOSE_CODE   = 42
  CLOSE_REASON = "told to"
  STREAMS      =       4
  STREAM_SIZE  = 500_000

  # Data that is different at every position and for every *seed*.
  def self.payload(size : Int32, seed : Int32) : Bytes
    Bytes.new(size) { |i| ((i &* 31) ^ (i >> 8) ^ (i >> 16) ^ seed).to_u8! }
  end
end
