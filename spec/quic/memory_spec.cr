require "spec"
require "../spec_helper"

private class FakeBoxed
  getter value

  def initialize(@value : Int32)
  end
end

describe Ngtcp2::Memory do
  it "boxes and unboxes objects via pointer storage" do
    object = FakeBoxed.new(42)

    ptr = Ngtcp2::Memory.box(object)
    ptr.null?.should be_false

    retrieved = Ngtcp2::Memory.unbox(FakeBoxed, ptr)
    retrieved.should be object
  end

  it "returns nil when unboxing null pointer" do
    Ngtcp2::Memory.unbox(FakeBoxed, Pointer(Void).null).should be_nil
  end

  it "guards callbacks against exceptions and returns fallback" do
    guarded = Ngtcp2::Memory.callback_guard(12) do |ptr, len|
      ptr.should eq Pointer(Void).null
      len.should eq 0_u64
      raise "boom"
    end

    result = guarded.call(Pointer(Void).null, 0_u64)
    result.should eq 12
  end
end
