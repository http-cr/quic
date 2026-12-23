require "spec"
require "../spec_helper"

# Mock objects for testing session handlers
module SessionHandlerSpecHelpers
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
      super(SessionHandlerSpecHelpers.mock_session, 0_u64, QUIC::Stream::Kind::Bidirectional)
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

  class ChainHandler1
    include QUIC::Handler

    property calls : Array(String)

    def initialize(@calls : Array(String))
    end

    def call(context : QUIC::Context) : Nil
      @calls << "handler1"
      call_next(context)
    end
  end

  class ChainHandler2
    include QUIC::Handler

    property calls : Array(String)

    def initialize(@calls : Array(String))
    end

    def call(context : QUIC::Context) : Nil
      @calls << "handler2"
    end
  end

  class LifecycleHandler < QUIC::SessionHandler
    property events : Array(String)

    def initialize(@events : Array(String))
      super([] of QUIC::Handler)
    end

    def on_session(session : QUIC::Session) : Nil
      @events << "on_session"
    end

    def on_session_close(session : QUIC::Session) : Nil
      @events << "on_session_close"
    end
  end
end

describe QUIC::SessionHandler do
  describe "SessionHandler" do
    it "builds handler chain from array" do
      calls = [] of String

      h1 = SessionHandlerSpecHelpers::ChainHandler1.new(calls)
      h2 = SessionHandlerSpecHelpers::ChainHandler2.new(calls)

      # Create session handler to build the chain
      QUIC::SessionHandler.new([h1, h2])

      stream = SessionHandlerSpecHelpers::MockStream.new
      session = SessionHandlerSpecHelpers::MockSession.new

      # Manually call the first handler (normally called by dispatch_stream)
      context = QUIC::Context.new(stream, session)
      h1.call(context)

      calls.should eq(["handler1", "handler2"])

      session.close if session
    end

    it "supports proc-based handler" do
      called = false

      proc = ->(_context : QUIC::Context) { called = true }
      session_handler = QUIC::SessionHandler.new(proc)

      stream = SessionHandlerSpecHelpers::MockStream.new
      session = SessionHandlerSpecHelpers::MockSession.new

      # Dispatch stream will spawn fiber, so we need to yield
      session_handler.dispatch_stream(stream, session)
      Fiber.yield
      sleep 1.millisecond

      called.should be_true

      session.close if session
    end

    it "provides lifecycle hooks" do
      events = [] of String

      handler = SessionHandlerSpecHelpers::LifecycleHandler.new(events)
      session = SessionHandlerSpecHelpers::MockSession.new

      # Trigger lifecycle events
      handler.on_session(session)
      handler.on_session_close(session)

      events.should eq(["on_session", "on_session_close"])

      session.close if session
    end
  end
end
