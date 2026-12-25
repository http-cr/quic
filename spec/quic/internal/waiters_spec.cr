require "../../spec_helper"

describe QUIC::Waiters do
  it "wakes everyone" do
    mutex = Sync::Mutex.new
    waiters = QUIC::Waiters.new
    condition = false
    fibers = Array.new(3) do
      in_fiber { mutex.synchronize { until condition
        waiters.wait(mutex)
      end } }
    end
    eventually { mutex.synchronize { waiters.@waiting.size } == 3 }
    mutex.synchronize do
      condition = true
      waiters.wake
      waiters.empty?.should be_true
    end
    fibers.each { |fiber| receive(fiber).should be_nil }
  end

  it "gives up after the timeout, and can be used again" do
    mutex = Sync::Mutex.new
    waiters = QUIC::Waiters.new
    mutex.synchronize do
      waiters.wait(mutex, 1.millisecond).should be_false
      waiters.empty?.should be_true
      waiters.wake
      # A value left over would end this at once.
      waiters.wait(mutex, 1.millisecond).should be_false
    end
  end

  it "holds the lock again after waiting" do
    mutex = Sync::Mutex.new
    waiters = QUIC::Waiters.new
    mutex.synchronize do
      waiters.wait(mutex, 1.millisecond)
      expect_raises(Sync::Error::Deadlock) { mutex.lock }
    end
  end
end

describe QUIC::Wakeup do
  it "remembers a wakeup that came before" do
    wakeup = QUIC::Wakeup.new
    3.times { wakeup.wake }
    wakeup.wait(nil)
    started = Time.instant
    wakeup.wait(5.milliseconds)
    (Time.instant - started).should be >= 5.milliseconds
  end

  it "keeps a wakeup that comes with the timeout" do
    wakeup = QUIC::Wakeup.new
    wakeup.wait(1.millisecond)
    wakeup.wake
    receive(in_fiber { wakeup.wait(nil) }).should be_nil
  end
end
