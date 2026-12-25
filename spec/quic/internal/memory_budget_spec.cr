require "../../spec_helper"

describe QUIC::MemoryBudget do
  it "never gives anybody more than is left for the others" do
    budget = QUIC::MemoryBudget.new(1000)
    first, second, third = Array.new(3) { QUIC::MemoryAccount.new(budget) }
    first.take(200).should eq 200
    first.take(2000).should eq 300
    first.take(1).should eq 0
    second.take(2000).should eq 250
    third.take(2000).should eq 125
    second.take(1).should eq 0
    first.give_back(400)
    first.available?(112).should be_true
    first.available?(263).should be_false
    second.take(2000).should eq 137
    budget.used.should eq 612
  end

  it "wakes who waits when a good part was given back" do
    budget = QUIC::MemoryBudget.new(1600)
    account = QUIC::MemoryAccount.new(budget)
    account.take(700)
    session = Fixtures.idle_session
    wakeup = session.@wakeup
    budget.wait(session)
    account.give_back(99)
    wakeup.@pending.get.should be_false
    account.give_back(1)
    wakeup.@pending.get.should be_true
    # Only once.
    wakeup.wait(nil)
    account.give_back(500)
    wakeup.@pending.get.should be_false
  end

  it "forgets who does not wait any more" do
    budget = QUIC::MemoryBudget.new(1600)
    account = QUIC::MemoryAccount.new(budget)
    account.take(700)
    session = Fixtures.idle_session
    budget.wait(session)
    budget.stop_waiting(session)
    account.give_back(700)
    session.@wakeup.@pending.get.should be_false
  end

  it "gets back what the owner of an account forgot" do
    budget = QUIC::MemoryBudget.new(1000)
    # Memory that is freed for sure, whatever lies around on the stack.
    account = QUIC::MemoryAccount.new(budget)
    account.take(300)
    account.finalize
    budget.used.should eq 0
  end
end
