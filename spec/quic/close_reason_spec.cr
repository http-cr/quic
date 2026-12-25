require "../spec_helper"

describe QUIC::CloseReason do
  it "is graceful if one side wanted to end without a QUIC error" do
    application = Ngtcp2::CloseInfo.application(7, "done")
    QUIC::CloseReason.new(:local, application).graceful?.should be_true
    QUIC::CloseReason.new(:remote, application).graceful?.should be_true
    QUIC::CloseReason.new(:remote, Ngtcp2::CloseInfo.transport(:no_error)).graceful?.should be_true
    QUIC::CloseReason.new(:remote, Ngtcp2::CloseInfo.transport(:internal_error)).graceful?.should be_false
    QUIC::CloseReason.new(:idle_timeout).graceful?.should be_false
  end

  it "describes itself" do
    QUIC::CloseReason.new(:idle_timeout).to_s.should eq "The connection timed out"
    QUIC::CloseReason.new(:remote, Ngtcp2::CloseInfo.application(7, "done")).to_s
      .should eq "The peer closed the connection: Application error 0x7: done"
    QUIC::CloseReason.new(:unreachable, cause: IO::Error.new("refused")).to_s
      .should eq "Nobody answers at the address: refused"
  end
end
