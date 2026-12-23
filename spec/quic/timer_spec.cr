require "spec"
require "../spec_helper"

describe QUIC::Timer do
  it "is unset by default" do
    timer = QUIC::Timer.new
    timer.deadline?.should be_nil
    timer.expired?(0_u64).should be_false
  end

  it "tracks expiration based on provided deadline" do
    timer = QUIC::Timer.new
    timer.set(150_u64)

    timer.expired?(149_u64).should be_false
    timer.expired?(150_u64).should be_true
  end

  it "returns remaining duration when active" do
    timer = QUIC::Timer.new
    timer.set(200_u64)

    timer.remaining(190_u64).should eq 10_u64
    timer.remaining(210_u64).should eq 0_u64
  end

  it "can be cleared" do
    timer = QUIC::Timer.new
    timer.set(200_u64)
    timer.clear

    timer.deadline?.should be_nil
    timer.expired?(1_u64).should be_false
  end
end
