require "./stream/*"

module QUIC
  # A stream of a `Session`: an ordered, reliable sequence of bytes in one or
  # both directions. From `Session#open_stream` and `Session#accept_stream`.
  #
  # ```
  # session = QUIC::Client.new(alpn: {"echo"}).connect("localhost", 4433)
  # stream = session.open_stream
  # stream << "Hello"
  # stream.close_write
  # stream.gets_to_end # => "Hello"
  # stream.close
  # ```
  #
  # Written data is sent as soon as possible, without `#flush`. Both directions
  # are independent, so one fiber can read while another writes. If several fibers
  # read or write, the order of what they get or send is undefined.
  #
  # **Every stream has to be closed**, or else read to its end and, if it can be
  # written, ended with `#close_write` or `#reset`. Until then it counts against
  # the number of streams that the peer may open.
  #
  # Reading raises
  #
  # * `StreamReset` if the peer gave up. Data that was not read yet is lost, unless
  #   `Config#reliable_resets?`.
  # * `ConnectionError` if the connection ended before the stream did. Data that
  #   was received can still be read before.
  #
  # Writing raises
  #
  # * `StopSending` if the peer does not want to know any more.
  # * `ConnectionError` if the connection is over.
  #
  # and both raise `IO::TimeoutError` after `#read_timeout` or `#write_timeout`.
  # That does no harm to the stream, except that part of the data may have been
  # written.
  class Stream < IO
    # The ID, which is unique in the session, and the same for both sides.
    getter id : Int64
    getter session : Session

    # How long to wait for data. Nil, the default, means forever.
    property read_timeout : Time::Span?

    # How long to wait until some of the data to write fits into the buffer. Nil,
    # the default, means forever.
    property write_timeout : Time::Span?

    # How this stream shares the connection with others.
    getter priority = Priority.new

    # Whether something of the stream arrived before the handshake was complete
    # (0-RTT), and so might be a replay. See `Config#early_data?`.
    getter? early_data = false

    # :nodoc:
    #
    # Everything below, and all instance variables, are guarded by the lock of the
    # session.
    property queue : Scheduler::Queue = Scheduler::Queue::None

    @incoming = ByteQueue.new
    @readers = Waiters.new
    @read_state = ReadState::Open
    @end_received = false
    @reset_code : UInt64?
    # Bytes read for which the peer got no new credit yet.
    @credit = 0
    # How many bytes the peer may send before the application reads them.
    @window : Int64
    @window_extended_at : UInt64?

    # What was not given to ngtcp2 yet.
    @outgoing = ByteQueue.new
    @writers = Waiters.new
    @write_state = WriteState::Open
    @stop_code : UInt64?
    # Bytes that were sent and not acknowledged, also if the stream was reset.
    @in_flight = 0_i64
    # Memory reserved for *outgoing* and *in_flight*, beyond what is guaranteed.
    @reserved = 0_i64
    @written = 0_i64
    # Highest stream byte offset currently holding upper-layer send credit.
    @credited = 0_i64
    @end_sent = false
    # Whether the end was in a frame of its own.
    @end_sent_alone = false
    # How many packets of the stream had been lost before it.
    @losses_before_end = 0_u64
    # Whether such a frame was acknowledged.
    @end_alone_acknowledged = false
    @end_acknowledged = false
    @blocked = false
    @credit_blocked = false
    # How much the peer still gets after a reset, and the code of that.
    @reliable_size = 0_i64
    @own_reset_code = 0_u64
    # How much it has.
    @acknowledged = 0_i64

    # How much the peer has sent, how much of it does not wait any more, and how
    # much was actually returned by `#read`.
    @arrived = 0_i64
    @taken = 0_i64
    @read_offset = 0_i64
    @meter : Meter?

    @closed = false
    # Whether the stream ended in both directions, while the connection lasted.
    @over = false
    # Fibers in `#wait_closed`. Few streams have any.
    @watchers : Waiters?
    # Whether ngtcp2 knows the stream. If not, there may be another one by now
    # that has the same ID, after early data was rejected.
    @attached = true
    # Whether the peer waits for this stream to end to open another.
    @counted : Bool
    @accepted : Bool
    # Whether it waits for `#release`, too.
    @held = false
    # Whether the server rejected the early data that the stream was.
    @rejected = false

    private enum ReadState
      Open
      # All data was received, but maybe not read.
      Received
      # Read to the end, reset, or not wanted.
      Done
    end

    private enum WriteState
      Open
      # The end was requested. There may be data left to send.
      Ending
      # To be reset by this side when `@reliable_size` bytes were sent.
      Resetting
      # Reset by either side.
      Reset

      # Whether nothing more can be written, nor ended.
      def given_up? : Bool
        resetting? || reset?
      end
    end

    # :nodoc:
    def initialize(@session : Session, @id : Int64)
      @counted = !local?
      @accepted = local?
      @window = @session.config.stream_window.to_i64
      @read_state = ReadState::Done unless readable?
      @write_state = WriteState::Reset unless writable?
    end

    # Whether this side opened the stream.
    def local? : Bool
      (@id & 1 == 1) == @session.server?
    end

    # Whether both sides can send.
    def bidirectional? : Bool
      kind.bidirectional?
    end

    def kind : StreamKind
      @id & 2 == 0 ? StreamKind::Bidirectional : StreamKind::Unidirectional
    end

    # Whether the stream has a direction from the peer to this side.
    def readable? : Bool
      bidirectional? || !local?
    end

    # Whether the stream has a direction from this side to the peer.
    def writable? : Bool
      bidirectional? || local?
    end

    # Whether the stream was opened to send early data, which the server rejected. It cannot
    # be used any more, and raises `EarlyDataRejected`.
    def rejected? : Bool
      @session.synchronize { @rejected }
    end

    # The code with which the peer reset its side of the stream, if it did.
    def reset_code : UInt64?
      @session.synchronize { @reset_code }
    end

    # The code with which the peer asked this side to stop sending, if it did.
    def stop_code : UInt64?
      @session.synchronize { @stop_code }
    end

    # Whether nothing is left to do: the stream is over in both directions, all data was
    # read, and `#hold` is not in effect. Closing or resetting it has no effect any more,
    # so whoever keeps a list of streams can forget it.
    def finished? : Bool
      @session.synchronize { @over && @incoming.empty? && !@held }
    end

    # Makes the stream count against the limit of the peer until `#release` or `#close`,
    # even if it is over before.
    #
    # This is for those who accept a stream, look at its beginning, and queue it for
    # somebody else. Otherwise the peer could open another stream for each that is over in
    # the queue, which would grow without limit. Call it before reading anything.
    def hold : Nil
      @session.synchronize { @held = true unless @closed }
    end

    # Ends the effect of `#hold`.
    def release : Nil
      returned = @session.synchronize do
        @held = false
        return_credit
      end
      @session.wake if returned
    end

    # Whether `#close` was called.
    def closed? : Bool
      @session.synchronize { @closed }
    end

    # Changes how this stream shares the connection with others. Takes effect
    # with the next packet.
    def priority=(priority : Priority) : Priority
      @session.synchronize { @session.reprioritize(self) { @priority = priority } }
      priority
    end

    # Makes *meter* follow how much data goes through the stream. It gets the numbers so far
    # at once.
    def meter=(meter : Meter) : Meter
      @session.synchronize do
        @meter = meter
        meter.received(@arrived, @taken)
      end
      meter
    end

    # Waits for data, and reads as much as there is and fits into *slice*. Returns
    # 0 at the end of the stream.
    def read(slice : Bytes) : Int32
      return 0 if slice.empty?
      size = 0
      wake = @session.synchronize do
        next false unless wait_readable
        size = @incoming.read(slice)
        consumed(size)
      end
      @session.wake if wake
      size
    end

    # Waits for data, and returns some of it without removing it from the stream.
    # Empty at the end of the stream.
    def peek : Bytes
      @session.synchronize { wait_readable ? @incoming.first : Bytes.empty }
    end

    # Whether it is already known without waiting that the peer has ended the
    # stream cleanly and no unread bytes remain.
    def eof_now? : Bool
      @session.synchronize do
        return false if !@incoming.empty? || @closed || @reset_code
        @read_state.received? || (@read_state.done? && @end_received)
      end
    end

    # Returns false at the end of the stream.
    private def wait_readable : Bool
      raise IO::Error.new("Stream cannot be read") unless readable?
      deadline = nil
      while @incoming.empty?
        raise IO::Error.new("Closed stream") if @closed
        @reset_code.try { |code| raise StreamReset.new(code) }
        return false if @read_state.received?
        raise IO::Error.new("Reading was stopped") if @read_state.done? && !@end_received
        return false if @read_state.done?
        check_connection
        deadline ||= @read_timeout.try { |timeout| Time.instant + timeout }
        @session.wait(@readers, deadline) || raise IO::TimeoutError.new("Read timed out")
      end
      true
    end

    # Accounts for *size* bytes that were read. Returns whether the session has
    # something to send because of this.
    private def consumed(size : Int32) : Bool
      @read_offset += size
      take(size)
      released = @incoming.empty? && @read_state.received? && finish_reading
      @credit += size
      # Smaller amounts are not worth a packet.
      extended = @credit > @window // 4 && @attached && @read_state.open?
      extend_window if extended
      @session.taken(size) || extended || released
    end

    private def take(size : Int) : Nil
      @taken += size
      @meter.try(&.received(@arrived, @taken))
    end

    # The peer has sent *total* bytes. Those that did not arrive never will.
    private def arrive(total : UInt64) : Nil
      missing = total.to_i64 - @arrived
      return unless missing > 0
      @arrived += missing
      take(missing)
    end

    private def extend_window : Nil
      now = Ngtcp2.timestamp
      growth = @session.window_growth(@window, @window_extended_at, now)
      @session.extend_stream_window(self, @credit + growth)
      @window += growth
      @window_extended_at = now
      @credit = 0
    end

    # Copies *slice*, to be sent as soon as possible. Waits while
    # `Config#send_buffer_size` bytes could not be sent yet, because the peer does not
    # take them, or not as fast. See also `Config#memory_limit`.
    def write(slice : Bytes) : Nil
      raise IO::Error.new("Stream cannot be written") unless writable?
      until slice.empty?
        slice += write_some(slice)
      end
    end

    # Same as `#write`, but takes only as much of *slice* as there is room for, and waits
    # only if there is none. Returns how much that was.
    def write_some(slice : Bytes) : Int32
      write_some(slice, &.itself)
    end

    # Same, but the block is given for how much there is room, and returns how much of that
    # to write, maybe 0.
    #
    # It is called while the session is locked, like the methods of `Meter`, and not at all
    # if the stream cannot be written any more.
    def write_some(slice : Bytes, & : Int32 -> Int32) : Int32
      raise IO::Error.new("Stream cannot be written") unless writable?
      return 0 if slice.empty?
      size = @session.synchronize do
        room = wait_writable(slice.size)
        begin
          chosen = yield room
          if chosen > 0
            @outgoing.push(slice[0, chosen])
            previous = @written
            @written += chosen
            if @credited == previous
              @credited = @written
              if @blocked
                release_unsent_credit
              else
                @session.schedule(self)
              end
            elsif @meter.try(&.release(@written, previous))
              @session.resume_credit_blocked
              @session.schedule(self) unless @blocked
            else
              @credited += chosen
              self.credit_blocked = false if @credit_blocked
              @session.schedule(self) unless @blocked
            end
          end
          chosen
        ensure
          give_back_memory
        end
      end
      @session.wake if size > 0
      size
    end

    # Returns how many of *size* bytes can be written.
    private def wait_writable(size : Int32) : Int32
      deadline = nil
      timed_out = false
      loop do
        @stop_code.try { |code| raise StopSending.new(code) }
        raise IO::Error.new("Closed stream") if @closed || @write_state.ending?
        check_connection
        raise IO::Error.new("Stream was reset") if @write_state.given_up?
        room = room_for(size)
        return room if room > 0
        raise IO::TimeoutError.new("Write timed out") if timed_out
        deadline ||= @write_timeout.try { |timeout| Time.instant + timeout }
        # Writers are not woken for small amounts of room, so look again.
        timed_out = !@session.wait(@writers, deadline)
      end
    end

    # Returns how many of *size* bytes there is room for, and reserves memory for them.
    private def room_for(size : Int32) : Int32
      size = Math.min(size.to_i64, @session.config.send_buffer_size.to_i64 - @outgoing.bytesize)
      return 0 unless size > 0
      covered = Session::GUARANTEED_SEND_BUFFER + @reserved - unacknowledged
      if covered < size
        reserved = @session.reserve(self, size - Math.max(covered, 0_i64))
        @reserved += reserved
        size = Math.max(covered, 0_i64) + reserved
      end
      size.to_i32
    end

    private def unacknowledged : Int64
      @outgoing.bytesize + @in_flight
    end

    # Gives back the memory that is not needed any more.
    private def give_back_memory : Nil
      excess = @reserved - Math.max(unacknowledged - Session::GUARANTEED_SEND_BUFFER, 0_i64)
      return unless excess > 0
      @reserved -= excess
      @session.give_back(excess)
    end

    # How many bytes `#write` has taken so far. If it raises, for example after
    # `#write_timeout`, this tells how much of the data was written nevertheless. After the
    # stream was reset, by either side, only what was sent counts.
    def bytes_written : Int64
      @session.synchronize { @written }
    end

    # How many bytes the application has read so far, or given up reading.
    def bytes_read : Int64
      @session.synchronize { @taken }
    end

    # How many bytes `#read` has returned to the application so far, excluding
    # bytes discarded by `#stop_sending` or lost before a reset.
    def read_offset : Int64
      @session.synchronize { @read_offset }
    end

    private def check_connection : Nil
      raise EarlyDataRejected.new if @rejected
      @session.check_open
    end

    # Does nothing: written data is sent without it.
    def flush : Nil
    end

    # Ends this side of the stream (FIN) after the data written so far. The other
    # side can still be read. Does nothing if this side has ended already.
    def close_write : Nil
      raise IO::Error.new("Stream cannot be written") unless writable?
      @session.synchronize { finish_writing }
      @session.wake
    end

    # Closes the stream in both directions. Data written before is still
    # delivered, unless the session ends; see `Session#drain`. If the peer has not
    # sent everything yet, it is asked to stop, with the code 0. To use another
    # code, call `#stop_sending` before.
    #
    # Never blocks nor raises, and does nothing the second time.
    def close : Nil
      @session.synchronize do
        return if @closed
        @closed = true
        @held = false
        finish_writing if writable?
        abandon_reading(0_u64)
        return_credit
        @session.forget_watched(self)
        @readers.wake
        @writers.wake
      end
      @session.wake
    end

    # Waits until the stream is over in both directions: until the peer has received
    # everything that was written, including the end, and this side everything of the
    # peer. This tells a handler that does nothing with a stream for a while when
    # there is no point in going on:
    #
    # * Raises `StreamReset` if the peer gives up sending, and `StopSending` if it
    #   does not want to receive any more. Data that was received before is not
    #   needed to notice this, and does not have to be read.
    # * Raises `ConnectionError` if the connection ends before.
    # * Raises `IO::TimeoutError` if nothing of this happens within *timeout*.
    #
    # After `#close`, it returns when the peer has what was written.
    def wait_closed(timeout : Time::Span? = nil) : Nil
      deadline = timeout.try { |span| Time.instant + span }
      @session.synchronize do
        loop do
          @reset_code.try { |code| raise StreamReset.new(code) }
          @stop_code.try { |code| raise StopSending.new(code) }
          return if @over
          check_connection
          watchers = @watchers ||= Waiters.new
          @session.wait(watchers, deadline) || raise IO::TimeoutError.new("The stream is not over")
        end
      end
    end

    # Gives up sending (RESET_STREAM), and forgets data that was not sent yet. The
    # peer gets *code*, whose meaning depends on the application protocol. Does
    # not affect the other direction, and nothing at all if the peer has received
    # everything, or asked to stop.
    #
    # The first *reliable_size* bytes that were written still arrive, if the peer supports
    # that (`Session#reliable_resets?`). If not, or if it asks to stop, there is no such
    # promise. This lets the peer know what the stream was for:
    #
    # ```
    # session = QUIC::Client.new(alpn: {"upload"}).connect("localhost", 4433)
    # stream = session.open_stream(:unidirectional)
    # stream << "file.txt\n" << "The beginning of the content"
    # stream.reset(1, reliable_size: "file.txt\n".bytesize)
    # ```
    #
    # Raises `ArgumentError` if less was written (`#bytes_written`). Does nothing if this
    # side was reset before.
    def reset(code : Int, *, reliable_size : Int = 0) : Nil
      code = Session.check_code(code)
      raise IO::Error.new("Stream cannot be written") unless writable?
      @session.synchronize do
        # Then what was written may count less already.
        return if @write_state.given_up? || @end_acknowledged
        raise ArgumentError.new("reliable_size out of range: #{reliable_size}") unless 0 <= reliable_size <= @written
        @own_reset_code = code
        @reliable_size = reliable_size.to_i64 if @session.can_reset_reliably?
        @write_state = WriteState::Resetting
        # What was sent already is before that.
        discard_outgoing(keep: Math.max(@reliable_size - (@written - @outgoing.bytesize), 0_i64))
        @outgoing.empty? ? complete_reset : @session.schedule(self)
      end
      @session.wake
    end

    # Resets the stream after everything was sent that the peer shall have.
    private def complete_reset : Nil
      forget_writing
      return unless @attached
      if connection = @session.connection?
        connection.shutdown_stream_write(@id, @own_reset_code, reliable_size: @reliable_size)
        @session.note_reset(@id)
      end
    end

    # Asks the peer to stop sending (STOP_SENDING), and forgets data that was not
    # read yet. The peer gets *code*, whose meaning depends on the application
    # protocol. Does not affect the other direction, and nothing at all if
    # everything was received already.
    def stop_sending(code : Int) : Nil
      code = Session.check_code(code)
      raise IO::Error.new("Stream cannot be read") unless readable?
      @session.synchronize do
        abandon_reading(code)
        @readers.wake
      end
      @session.wake
    end

    private def finish_writing : Nil
      return unless @write_state.open?
      @write_state = WriteState::Ending
      # Writers of other fibers cannot go on.
      @writers.wake
      @session.schedule(self)
    end

    private def abandon_reading(code : UInt64) : Nil
      return if @read_state.done?
      if @read_state.open? && @attached
        if connection = @session.connection?
          connection.shutdown_stream_read(@id, code)
          @session.note_stop(@id)
        end
      end
      drop_incoming
      finish_reading(abandoned: true)
    end

    private def drop_incoming : Nil
      size = @incoming.bytesize
      @incoming.clear
      take(size)
      @session.taken(size)
    end

    # Returns whether the session has something to send because of this.
    private def finish_reading(*, abandoned : Bool = false) : Bool
      @end_received = true if @read_state.received? && !abandoned
      @read_state = ReadState::Done
      @session.return_growth(@window - @session.config.stream_window)
      return_credit
    end

    # Lets the peer open another stream if nobody needs this one any more, and
    # returns whether it does.
    private def return_credit : Bool
      return false if !@counted || !@accepted || @held || @attached || !@read_state.done?
      @counted = false
      @session.allow_stream(kind)
      @meter.try(&.released)
      true
    end

    # Forgets what was not sent, except for the first *keep* bytes.
    private def discard_outgoing(*, keep : Int64 = 0_i64) : Nil
      unsent = @outgoing.bytesize
      @outgoing.truncate(keep)
      @written -= unsent - @outgoing.bytesize
      give_back_memory
      @writers.wake
      credited = Math.max(@credited, @written)
      @credited = Math.min(@credited, @written)
      @meter.try(&.discarded(credited, @written))
      @session.resume_credit_blocked if credited > @written
    end

    private def release_unsent_credit : Nil
      sent = @written - @outgoing.bytesize
      return unless @credited > sent
      return unless @meter.try(&.release(@credited, sent))
      @credited = sent
      @session.resume_credit_blocked
    end

    private def forget_writing : Nil
      @write_state = WriteState::Reset
      clear_credit_blocked
      @session.unschedule(self)
    end

    private def clear_credit_blocked : Nil
      return unless @credit_blocked
      @credit_blocked = false
      @session.track_credit_blocked(self, false)
    end

    def inspect(io : IO) : Nil
      io << "#<QUIC::Stream " << @id << '>'
    end

    # The rest is for `Session`, which calls it with the lock held.

    # :nodoc:
    #
    # Returns whether the session has something to send because of this.
    def accept(*, hold : Bool = false) : Bool
      @accepted = true
      @held = true if hold && !@closed
      return_credit
    end

    # :nodoc:
    #
    # Whether reading would not wait. After the end of the connection, only data counts.
    def readable_now? : Bool
      return true unless @incoming.empty?
      !@read_state.open? && @session.connection? != nil
    end

    # :nodoc:
    #
    # Returns whether the data is kept.
    def receive(data : Bytes, fin : Bool, early : Bool) : Bool
      @early_data ||= early
      @arrived += data.size
      unless @read_state.open?
        take(data.size)
        return false
      end
      @meter.try(&.received(@arrived, @taken))
      @incoming.push(data)
      @read_state = ReadState::Received if fin
      finish_reading if fin && @incoming.empty?
      wake_readers
      true
    end

    # :nodoc:
    def receive_reset(code : UInt64, final_size : UInt64) : Nil
      arrive(final_size)
      @session.clear_stop(@id)
      return unless @read_state.open?
      @reset_code = code
      # The peer may have promised that what arrived so far can be read.
      if @incoming.empty? || !@session.config.reliable_resets?
        drop_incoming
        finish_reading
      else
        @read_state = ReadState::Received
      end
      wake_all
    end

    private def wake_readers : Nil
      @readers.wake
      @session.readable(self)
    end

    private def wake_all : Nil
      wake_readers
      @writers.wake
      @watchers.try(&.wake)
    end

    # :nodoc:
    def receive_stop(code : UInt64) : Nil
      return if @write_state.reset? || @end_acknowledged
      @reliable_size = 0_i64
      @stop_code = code
      discard_outgoing
      forget_writing
      wake_all
    end

    # :nodoc:
    def wanted_queue : Scheduler::Queue
      if !@attached || @write_state.reset?
        Scheduler::Queue::None
      elsif !@outgoing.empty?
        (@blocked || @credit_blocked) ? Scheduler::Queue::None : Scheduler::Queue::Data
      elsif @write_state.ending? && !@end_sent
        Scheduler::Queue::Ending
      else
        Scheduler::Queue::None
      end
    end

    # :nodoc:
    #
    # The data to send next, and whether the stream ends after it. Returns nil
    # if the stream needs upper-layer send credit that is not available yet.
    def next_send_data : {Bytes, Bool}?
      data = @outgoing.first
      sent = @written - @outgoing.bytesize
      available = Math.max(@credited - sent, 0_i64)
      if available < data.size
        need = (data.size - available).to_i32
        granted = (meter = @meter) ? meter.claim(sent + available, need) : need
        @credited += granted
        available += granted
      end
      if available == 0 && !data.empty?
        self.credit_blocked = true
        return nil
      end
      chunk = available < data.size ? data[0, available] : data
      {chunk, @write_state.ending? && chunk.size == @outgoing.bytesize}
    end

    # :nodoc:
    #
    # *size* bytes were given to ngtcp2, and the end of the stream if *fin*. So far,
    # *losses* packets of the stream were lost.
    def sent(size : Int32, fin : Bool, losses : UInt64) : Nil
      @outgoing.skip(size)
      add_in_flight(size.to_i64)
      # Not for every packet, but early enough to always have something to send.
      @writers.wake if @outgoing.bytesize <= @session.config.send_buffer_size // 2
      return complete_reset if @write_state.resetting? && @outgoing.empty?
      return unless fin
      @end_sent = true
      @end_sent_alone = size == 0
      @losses_before_end = losses
    end

    private def add_in_flight(size : Int64) : Nil
      @in_flight += size
      @session.add_in_flight(size)
    end

    # :nodoc:
    #
    # How many bytes wait to be sent.
    def unsent : Int64
      @outgoing.bytesize
    end

    # :nodoc:
    #
    # There may be memory for more data.
    def wake_writers : Nil
      @writers.wake
    end

    # :nodoc:
    def blocked=(@blocked : Bool)
      release_unsent_credit if @blocked
      @session.schedule(self)
    end

    # :nodoc:
    getter? credit_blocked : Bool

    # :nodoc:
    def credit_blocked=(@credit_blocked : Bool)
      @session.track_credit_blocked(self, @credit_blocked)
      @session.schedule(self)
    end

    # :nodoc:
    #
    # The peer has *size* more bytes, which end at *offset*. If there are none, it
    # has the end, but maybe not yet everything before it.
    def acknowledge(offset : UInt64, size : UInt64) : Nil
      @acknowledged = offset.to_i64
      add_in_flight(-size.to_i64)
      give_back_memory
      # Nobody else tells writers that have to make do with what is guaranteed.
      @writers.wake if unacknowledged <= Session::GUARANTEED_SEND_BUFFER // 2
      return if @write_state.reset?
      @end_alone_acknowledged = true if size == 0
      if @end_sent && offset == @written
        @end_acknowledged = true if @end_alone_acknowledged || !@end_sent_alone
      end
    end

    # :nodoc:
    #
    # Whether the peer has not acknowledged everything that was written.
    #
    # If the end was lost together with the data before it, both are sent again in
    # one frame, and ngtcp2 does not tell that the acknowledgement was for both. When
    # only this is in doubt, the block decides whether the end was delivered. It gets
    # the number of packets of the stream that were lost before the end was sent.
    def undelivered?(& : UInt64 -> Bool) : Bool
      return false unless @attached
      return @acknowledged < @reliable_size if @write_state.given_up?
      return true if unacknowledged > 0
      return false if !@write_state.ending? || @end_acknowledged
      !@end_sent || !yield(@losses_before_end)
    end

    # :nodoc:
    #
    # ngtcp2 forgot the stream, because it is over in both directions, or because
    # it was early data that the server *rejected*. The peer has sent *received* bytes, if
    # that is known.
    def detach(*, received : UInt64? = nil, rejected : Bool = false) : Nil
      arrive(received) if received
      clear_credit_blocked
      @session.unschedule(self)
      @session.clear_controls(@id)
      @attached = false
      @rejected = rejected
      @over = !rejected
      @end_acknowledged = !rejected && !@write_state.reset?
      @outgoing.clear
      add_in_flight(-@in_flight)
      give_back_memory
      return_credit
      wake_all
    end

    # :nodoc:
    #
    # The connection is over. Data received can still be read.
    def disconnect : Nil
      clear_credit_blocked
      @attached = false
      @outgoing.clear
      # The session gives back the memory of all streams at once.
      @in_flight = @reserved = 0_i64
      wake_all
    end
  end
end
