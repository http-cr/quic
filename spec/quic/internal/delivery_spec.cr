require "../../spec_helper"

# A stream that sent one byte, and its end in a frame of its own. Its session does
# nothing by itself.
private def sent_stream : QUIC::Stream
  session = Fixtures.idle_session
  stream = QUIC::Stream.new(session, 0)
  stream << "x"
  stream.close_write
  stream.sent(1, fin: false)
  stream.sent(0, fin: true)
  stream
end

describe "QUIC::Stream#undelivered?" do
  it "is over when data and end are acknowledged, in either order" do
    { { {1, 1}, {1, 0} }, { {0, 0}, {1, 1} } }.each do |first, second|
      stream = sent_stream
      stream.undelivered?(any: true).should be_true
      stream.acknowledge(*first.map(&.to_u64))
      stream.undelivered?(any: true).should be_true
      stream.acknowledge(*second.map(&.to_u64))
      stream.undelivered?(any: true).should be_false
    end
  end

  it "is over when nothing is left that could tell about the end" do
    # Both were lost and sent again in one frame, which nobody tells.
    stream = sent_stream
    stream.acknowledge(1, 1)
    stream.undelivered?(any: true).should be_true
    stream.undelivered?(any: false).should be_false
  end
end
