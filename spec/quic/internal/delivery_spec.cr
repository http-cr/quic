require "../../spec_helper"

# A stream that sent one byte, and its end in a frame of its own. Its session does
# nothing by itself.
private def sent_stream : QUIC::Stream
  session = Fixtures.idle_session
  stream = QUIC::Stream.new(session, 0)
  stream << "x"
  stream.close_write
  stream.sent(1, fin: false, losses: 3)
  stream.sent(0, fin: true, losses: 4)
  stream
end

describe "QUIC::Stream#undelivered?" do
  it "is over when data and end are acknowledged, in either order" do
    { { {1, 1}, {1, 0} }, { {0, 0}, {1, 1} } }.each do |first, second|
      stream = sent_stream
      stream.undelivered? { false }.should be_true
      stream.acknowledge(*first.map(&.to_u64))
      stream.undelivered? { false }.should be_true
      stream.acknowledge(*second.map(&.to_u64))
      stream.undelivered? { false }.should be_false
    end
  end

  it "asks only when nothing else can tell about the end" do
    stream = sent_stream
    stream.undelivered? { fail "The data is not acknowledged" }.should be_true
    # Both were lost and sent again in one frame, which nobody tells.
    stream.acknowledge(1, 1)
    asked = [] of UInt64
    stream.undelivered? { |losses| asked << losses; false }.should be_true
    stream.undelivered? { |losses| asked << losses; true }.should be_false
    asked.should eq [4, 4]
  end
end
