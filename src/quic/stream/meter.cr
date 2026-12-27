module QUIC
  class Stream < IO
    # Follows how much data goes through a `Stream`, for protocols with a flow control of
    # their own on top of that of QUIC. See `Stream#meter=`.
    #
    # The methods are called while the session is locked, often on the fiber that drives it.
    # So they must not wait for anything, nor use the session or its streams, but take note,
    # and maybe wake somebody.
    module Meter
      # The peer has sent *arrived* bytes on the stream so far, of which *taken* do not wait
      # for the application any more: it has read them, or they were dropped. Both never
      # decrease.
      #
      # If the peer resets the stream, or this side stops reading, *arrived* includes what
      # the peer has sent and this side did not see, and is right at the latest when the
      # stream is over. This takes an ngtcp2 with `Ngtcp2.reset_stream_at?`.
      def received(arrived : Int64, taken : Int64) : Nil
      end

      # The stream was reset, by either side. Of *from* bytes holding send credit,
      # only *to* were or will be sent (with `from == to` when no credited bytes were
      # discarded, which still lets the meter wake blocked writers).
      def discarded(from : Int64, to : Int64) : Nil
      end

      # Bytes in *to...from* remain unsent while the stream is blocked on its QUIC
      # stream window or has earlier uncredited bytes buffered. Return true if the
      # meter released send credit for those bytes and expects `#claim` to re-acquire
      # credit before they are sent.
      def release(from : Int64, to : Int64) : Bool
        false
      end

      # Requests send credit for up to *size* previously released bytes starting
      # at stream offset *offset*. Returns how many bytes may be sent now
      # (`0..size`).
      def claim(offset : Int64, size : Int32) : Int32
        size
      end

      # A stream of the peer is over, and the application is done with it, so that the peer may
      # open another one.
      def released : Nil
      end
    end
  end
end
