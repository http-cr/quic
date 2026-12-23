require "spec"
require "../spec_helper"

# Mock objects for testing handlers
module HandlerSpecHelpers
  @@mock_session : QUIC::Session? = nil

  def self.mock_session : QUIC::Session
    @@mock_session ||= begin
      endpoint = QUIC::Endpoint.new(host: "0.0.0.0", port: 0)
      remote = Socket::IPAddress.new("127.0.0.1", 1234)
      QUIC::Session.new(
        endpoint: endpoint,
        remote_address: remote,
        defer_start: true
      )
    end
  end

  class MockStream < QUIC::Stream
    def initialize
      super(HandlerSpecHelpers.mock_session, 0_u64, QUIC::Stream::Kind::Bidirectional)
    end
  end

  class MockSession < QUIC::Session
    def initialize
      endpoint = QUIC::Endpoint.new(host: "0.0.0.0", port: 0)
      remote = Socket::IPAddress.new("127.0.0.1", 1234)
      super(
        endpoint: endpoint,
        remote_address: remote,
        defer_start: true
      )
    end
  end

  # Test handlers
  class TestHandler1
    include QUIC::Handler

    property calls : Array(String)

    def initialize(@calls : Array(String))
    end

    def call(context : QUIC::Context) : Nil
      @calls << "handler1"
      call_next(context)
    end
  end

  class TestHandler2
    include QUIC::Handler

    property calls : Array(String)

    def initialize(@calls : Array(String))
    end

    def call(context : QUIC::Context) : Nil
      @calls << "handler2"
      call_next(context)
    end
  end
end

describe QUIC::Handler do
  describe "Handler module" do
    it "provides call_next method" do
      calls = [] of String

      # Create handlers
      h1 = HandlerSpecHelpers::TestHandler1.new(calls)
      h2 = HandlerSpecHelpers::TestHandler2.new(calls)

      # Link them
      h1.next_handler = h2

      # Create context (using mocks - context creation doesn't require real objects)
      stream = HandlerSpecHelpers::MockStream.new
      session = HandlerSpecHelpers::MockSession.new
      context = QUIC::Context.new(stream, session)

      # Call handler chain
      h1.call(context)

      calls.should eq(["handler1", "handler2"])

      # Cleanup
      session.close if session
    end
  end

  describe "Context" do
    it "provides access to stream and session" do
      stream = HandlerSpecHelpers::MockStream.new
      session = HandlerSpecHelpers::MockSession.new
      context = QUIC::Context.new(stream, session)

      context.stream.should eq(stream)
      context.session.should eq(session)

      session.close if session
    end
  end

  describe "ProcHandler" do
    it "wraps a proc as a handler" do
      called = false

      proc = ->(_context : QUIC::Context) { called = true }
      handler = QUIC::ProcHandler.new(proc)

      stream = HandlerSpecHelpers::MockStream.new
      session = HandlerSpecHelpers::MockSession.new
      context = QUIC::Context.new(stream, session)

      handler.call(context)

      called.should be_true

      session.close if session
    end
  end
end
