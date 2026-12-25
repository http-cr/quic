module QUIC
  class Session
    @received_datagrams = Deque(Bytes).new
    @datagram_receivers = Waiters.new
    @dropped_datagrams = 0_u64
    @queued_datagrams = Deque(Bytes).new
    @datagram_senders = Waiters.new

    # The size of the largest datagram that can be sent. It changes with the
    # path. Nil if the peer does not support datagrams, and before the handshake
    # and after the end of the connection.
    def max_datagram_size : Int32?
      synchronize { connection?.try(&.max_datagram_size) }
    end

    # Queues a datagram, which may arrive or not, and in any order (RFC 9221).
    # Waits while `Config#datagram_send_queue` others were not sent yet, but not
    # longer than *timeout*, after which it raises `IO::TimeoutError`, or until *cancel*
    # is closed, when it raises `Cancelled`. A peer that acknowledges nothing can make it
    # wait as long as the connection lasts.
    #
    # Raises `DatagramError` if *data* is larger than `#max_datagram_size` or the
    # peer does not support datagrams, and `ConnectionError` if the connection is
    # over. A datagram that is queued is dropped if it turns out to be too large
    # when its turn comes, because the path changed.
    def send_datagram(data : Bytes, *, timeout : Time::Span? = nil, cancel : Channel(Nil)? = nil) : Nil
      deadline = deadline(timeout)
      synchronize do
        until queue_datagram(data)
          wait(@datagram_senders, deadline, cancel) || raise IO::TimeoutError.new("Too many datagrams are waiting to be sent")
        end
      end
      wake
    end

    # Same as `#send_datagram`, but returns false instead of waiting.
    def send_datagram?(data : Bytes) : Bool
      queued = synchronize { queue_datagram(data) }
      wake if queued
      queued
    end

    private def queue_datagram(data : Bytes) : Bool
      check_open
      limit = connection.max_datagram_size
      raise DatagramError.new("The peer does not support datagrams") unless limit
      raise DatagramError.new("Datagram too large: #{data.size} instead of #{limit} bytes") if data.size > limit
      return false if @queued_datagrams.size >= @config.datagram_send_queue
      @queued_datagrams.push(data.dup)
      true
    end

    # Waits for a datagram. Returns nil when the connection is over, after all
    # datagrams received before were taken.
    #
    # If the application is too slow, the oldest are dropped, see
    # `Config#datagram_receive_queue` and `#dropped_datagrams`.
    #
    # Raises `IO::TimeoutError` if nothing arrives within *timeout*.
    def receive_datagram(timeout : Time::Span? = nil) : Bytes?
      deadline = deadline(timeout)
      synchronize do
        while @verifying || @received_datagrams.empty?
          return if @close_reason
          wait(@datagram_receivers, deadline) || raise IO::TimeoutError.new("No datagram arrived")
        end
        @received_datagrams.shift
      end
    end

    # How many datagrams were received, but dropped because the application did
    # not take them in time.
    def dropped_datagrams : UInt64
      synchronize { @dropped_datagrams }
    end

    private def store_datagram(data : Bytes) : Nil
      if @received_datagrams.size >= @config.datagram_receive_queue
        @received_datagrams.shift
        @dropped_datagrams += 1
      end
      @received_datagrams.push(data.dup)
      @datagram_receivers.wake
      @arrival_waiters.wake
    end
  end
end
