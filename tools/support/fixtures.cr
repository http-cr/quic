require "../../src/quic"
require "../../spec/support/fixtures"
require "../../spec/support/native_heap"

module Tools
  # Lets connections use *count* threads.
  def self.use_threads(count : Int32) : Nil
    return if count == 1
    {% if Fiber.has_constant?(:ExecutionContext) %}
      Fiber::ExecutionContext.default.as(Fiber::ExecutionContext::Parallel).resize(count)
    {% elsif flag?(:preview_mt) %}
      abort "Set CRYSTAL_WORKERS=#{count} for this build" unless ENV["CRYSTAL_WORKERS"]?.try(&.to_i?) == count
    {% else %}
      abort "This build has one thread only: compile with -Dpreview_mt -Dexecution_context"
    {% end %}
  end

  # The CPU time this process has used.
  def self.cpu_time : Time::Span
    times = Process.times
    (times.utime + times.stime).seconds
  end

  # The memory in use on the C heap and on the garbage collected heap.
  def self.memory : {Int64, Int64}
    4.times { GC.collect }
    stats = GC.stats
    {NativeHeap.used, (stats.heap_size - stats.free_bytes).to_i64}
  end

  # The resident memory of this process.
  def self.resident : Int64
    `ps -o rss= -p #{Process.pid}`.strip.to_i64 * 1024
  end

  # How many sockets are open. These are the only file descriptors of this shard;
  # others belong to the runtime and the system, which open some when they need them.
  def self.sockets : Int32
    Dir.children("/dev/fd").count do |name|
      LibC.fstat(name.to_i, out stat) == 0 && stat.st_mode & LibC::S_IFMT == LibC::S_IFSOCK
    end
  end

  # The fibers of sessions, clients and servers.
  def self.fibers : Int32
    count = 0
    Fiber.each { |fiber| count += 1 if fiber.name.try(&.starts_with?("QUIC::")) }
    count
  end

  # Waits until the block is true, or fails.
  #
  # That a connection is over is noticed after `QUIC::Config#idle_timeout`, 30 seconds, if
  # the last packet is lost.
  def self.wait_until(what : String, limit = 1.minute, & : -> Bool) : Nil
    deadline = Time.instant + limit
    until yield
      abort "FAILED: #{what}" if Time.instant > deadline
      sleep 10.milliseconds
    end
  end
end
