require "./spec_helper"

describe QUIC do
  it "exposes a semantic version" do
    QUIC::VERSION.should match(/\A\d+\.\d+\.\d+\z/)
  end
end
