require "../../spec_helper"

# Runs the block with streams that all have data, in a session that sends
# nothing, and returns the IDs in the order in which *count* packets are filled.
private def order(priorities : Array(QUIC::Priority), count : Int32, sizes = Array.new(priorities.size, 100)) : Array(Int32)
  session = Fixtures.idle_session
  scheduler = session.@scheduler
  streams = priorities.map_with_index do |priority, index|
    stream = QUIC::Stream.new(session, index.to_i64 * 4)
    stream.priority = priority
    stream.write(Bytes.new(sizes[index]))
    stream
  end
  Array.new(count) do
    stream = scheduler.next?(data: true)
    next -1 unless stream
    stream.sent(1, fin: false, losses: 0)
    scheduler.sent(stream)
    streams.index!(stream)
  end
end

private def fair(urgency = 3)
  QUIC::Priority.new(urgency)
end

private def sequential(urgency = 3)
  QUIC::Priority.new(urgency, incremental: false)
end

describe QUIC::Scheduler do
  it "lets incremental streams take turns" do
    order([fair, fair, fair], 6).should eq [0, 1, 2, 0, 1, 2]
  end

  it "sends other streams one after the other, in the order of their IDs" do
    order([sequential, sequential], 6, sizes: [3, 2]).should eq [0, 0, 0, 1, 1, -1]
  end

  it "prefers urgent streams" do
    order([fair(5), fair(1), sequential(0)], 6, sizes: [9, 2, 2]).should eq [2, 2, 1, 1, 0, 0]
  end

  it "gives both kinds of the same urgency half" do
    order([sequential, fair, fair], 8).tally[0].should eq 4
  end

  it "applies a new priority to data that waits already" do
    session = Fixtures.idle_session
    first, second = Array.new(2) { |index| QUIC::Stream.new(session, index.to_i64 * 4).tap(&.write(Bytes[1])) }
    session.@scheduler.next?(data: true).should be first
    second.priority = QUIC::Priority.new(0)
    session.@scheduler.next?(data: true).should be second
  end

  it "ends streams even if there is no credit for data" do
    session = Fixtures.idle_session
    data = QUIC::Stream.new(session, 0)
    data.write(Bytes[1])
    session.@scheduler.next?(data: false).should be_nil
    ending = QUIC::Stream.new(session, 4)
    ending.close_write
    session.@scheduler.next?(data: false).should be ending
  end

  it "forgets streams without anything to send" do
    session = Fixtures.idle_session
    stream = QUIC::Stream.new(session, 0)
    stream.write(Bytes[1])
    stream.reset(0)
    session.@scheduler.empty?.should be_true
    stream = QUIC::Stream.new(session, 4)
    stream.write(Bytes[1])
    stream.blocked = true
    session.@scheduler.empty?.should be_true
    stream.blocked = false
    session.@scheduler.empty?.should be_false
    session.@scheduler.clear
    session.@scheduler.empty?.should be_true
  end
end
