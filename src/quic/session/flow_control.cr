module QUIC
  # The memory for data on its way between the peer and the application.
  #
  # What the peer may send is limited twice. A stream gets credit when the
  # application reads it. The connection gets it as soon as data arrives, so that
  # streams nobody reads do not hold up the others. What they can hold is limited by
  # their number and windows, and all sessions together by a `MemoryBudget`. If that
  # has nothing left, the connection gets credit when the application reads, too.
  class Session
    # What a stream may always hold for sending, even if there is no memory left.
    GUARANTEED_SEND_BUFFER = 4096_i64

    @account : MemoryAccount

    # Bytes that arrived, and wait in streams for the application.
    @unread = 0_i64
    # Bytes that the peer may still send.
    @promised : Int64
    # How many it should be allowed to.
    @window : Int64
    @window_extended_at : UInt64?
    # The part of *account* for *unread* and *promised* beyond the first
    # `Config#connection_window`.
    @receive_share = 0_i64
    # Whether the peer has less credit than it should, for lack of memory.
    @withheld = false
    # By how much the windows of streams may still grow, together.
    @stream_growth_left : Int64

    # Bytes that ngtcp2 keeps until they are acknowledged.
    @in_flight = 0_i64
    # Streams whose writers wait for memory.
    @starved = [] of Stream

    # How many bytes the session holds: received, but not read yet, and written, but
    # not acknowledged by the peer.
    def buffered_bytes : Int64
      synchronize { @unread + @in_flight + @streams.each_value.sum(0_i64, &.unsent) }
    end

    # The rest is called with the lock held.

    # :nodoc:
    #
    # *size* bytes arrived. They are *kept* for the application, or dropped.
    def arrived(size : Int32, *, kept : Bool) : Nil
      @promised -= size
      @unread += size if kept
    end

    # :nodoc:
    #
    # *size* bytes were taken from a stream. Returns whether the session has something
    # to send because of this.
    def taken(size : Int) : Bool
      @unread -= size
      excess = @receive_share - Math.max(@unread + @promised - @config.connection_window, 0_i64)
      if excess > 0
        @receive_share -= excess
        give_back(excess)
      end
      @withheld && @window - @promised > @window // 4
    end

    # :nodoc:
    #
    # By how much to extend the window of a stream, beyond what the application read.
    # It is *window* now, and was extended last at *extended_at*.
    def window_growth(window : Int64, extended_at : UInt64?, now : UInt64) : Int64
      return 0_i64 unless too_small?(extended_at, now)
      growth = Math.min(window, @config.max_stream_window.to_i64 - window).clamp(0_i64, @stream_growth_left)
      @stream_growth_left -= growth
      growth
    end

    # :nodoc:
    #
    # A stream whose window had grown by *growth* needs it no more.
    def return_growth(growth : Int64) : Nil
      @stream_growth_left += growth
    end

    # Whether a window was used up so fast that it limits the throughput.
    private def too_small?(extended_at : UInt64?, now : UInt64) : Bool
      return false unless extended_at && (connection = connection?)
      (now - extended_at).nanoseconds < connection.stats.smoothed_rtt * 2
    end

    # Lets the peer send more. Small amounts are not worth a packet.
    private def extend_window(connection) : Nil
      return unless @window - @promised > @window // 4
      now = Ngtcp2.timestamp
      if !@withheld && too_small?(@window_extended_at, now)
        @window = Math.max(@window, Math.min(@window * 2, @config.max_connection_window.to_i64))
      end
      size = affordable(@window - @promised)
      @withheld = size < @window - @promised
      return unless size > 0
      connection.extend_max_offset(size)
      @promised += size
      @window_extended_at = now
    end

    # Reserves memory for *size* more bytes from the peer, and returns for how many
    # there is some.
    private def affordable(size : Int64) : Int64
      covered = @receive_share + @config.connection_window - @unread - @promised
      return size if covered >= size
      missing = size - covered
      granted = @account.take(missing)
      if granted < missing
        @endpoint.budget.wait(self)
        granted += @account.take(missing - granted)
      end
      @receive_share += granted
      covered + granted
    end

    # :nodoc:
    #
    # Reserves memory for up to *size* more bytes that *stream* wants to send, and
    # returns for how many there is some. If there is none, wakes the writers of the
    # stream when this may have changed.
    def reserve(stream : Stream, size : Int64) : Int64
      granted = @account.take(size)
      return granted if granted > 0
      @endpoint.budget.wait(self)
      granted = @account.take(size)
      @starved << stream if granted == 0 && !@starved.includes?(stream)
      granted
    end

    # :nodoc:
    def give_back(size : Int64) : Nil
      @budget_wake_pending = true if @account.give_back(size, defer_wake: @in_ngtcp2)
      feed_writers
    end

    private def feed_writers : Nil
      return if @starved.empty? || !@account.available?(GUARANTEED_SEND_BUFFER)
      @starved.each(&.wake_writers)
      @starved.clear
    end

    # :nodoc:
    #
    # ngtcp2 got *size* bytes to send, or gave them back if negative.
    def add_in_flight(size : Int64) : Nil
      @in_flight += size
    end

    # Whether data can be sent, as far as the whole connection is concerned.
    private def data_allowed?(connection) : Bool
      @in_flight < @config.send_window && connection.max_data_left > 0
    end

    # The connection is over: keeps only what the application may still read.
    private def close_account : Nil
      @endpoint.budget.stop_waiting(self)
      @starved.clear
      @in_flight = 0_i64
      @promised = 0_i64
      @receive_share = Math.max(@unread - @config.connection_window, 0_i64)
      @account.give_back(@account.held - @receive_share)
    end
  end
end
