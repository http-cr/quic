require "../spec_helper"

describe QUIC::Priority do
  it "shares fairly by default" do
    priority = QUIC::Priority.new
    priority.urgency.should eq 3
    priority.incremental?.should be_true
    priority.should eq QUIC::Priority.new(3, incremental: true)
  end

  it "has eight levels" do
    QUIC::Priority.new(0, incremental: false).incremental?.should be_false
    QUIC::Priority.new(7).urgency.should eq 7
    expect_raises(ArgumentError) { QUIC::Priority.new(8) }
    expect_raises(ArgumentError) { QUIC::Priority.new(-1) }
  end
end
