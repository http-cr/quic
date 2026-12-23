module QUIC
  # Bridges `QUIC::Server` sessions and the `QUIC::Handler` stream middleware chain.
  #
  # Provides optional lifecycle hooks (`#on_session` and `#on_session_close`)
  # for session establishment and teardown, while dispatching each incoming
  # stream concurrently through the configured handler chain.
  #
  # ```
  # class MyApp < QUIC::SessionHandler
  #   def on_session(session : QUIC::Session) : Nil
  #     puts "Connected: #{session.remote_address}"
  #   end
  #
  #   def on_session_close(session : QUIC::Session) : Nil
  #     puts "Disconnected: #{session.remote_address}"
  #   end
  # end
  #
  # # With handler chain
  # server = QUIC::Server.new(MyApp.new([
  #   QUIC::LogHandler.new,
  #   EchoHandler.new,
  # ]))
  # ```
  #
  # You can also use `SessionHandler` directly without subclassing:
  #
  # ```
  # handler = QUIC::SessionHandler.new([
  #   QUIC::LogHandler.new,
  #   EchoHandler.new,
  # ])
  # server = QUIC::Server.new(handler)
  # ```
  class SessionHandler
    @handlers : Array(Handler)
    @first_handler : Handler?

    # Creates a `SessionHandler` with an array of *handlers*.
    #
    # The handlers are chained together in the order provided. When a stream
    # arrives, it is passed through each handler in sequence via `Handler#call_next`.
    #
    # ```
    # handler = QUIC::SessionHandler.new([
    #   QUIC::LogHandler.new,
    #   EchoHandler.new,
    # ])
    # ```
    def initialize(handlers : Array(Handler) = [] of Handler)
      @handlers = [] of Handler
      @handlers.concat(handlers)
      build_chain
    end

    # Creates a `SessionHandler` backed by a single *proc*.
    #
    # Used internally to support block-based handlers in `Server.new(&block)`.
    # The proc receives a `Context` for each incoming stream.
    #
    # ```
    # handler = QUIC::SessionHandler.new(->(ctx : QUIC::Context) {
    #   ctx.stream.puts "Hello!"
    #   nil
    # })
    # ```
    def initialize(proc : Context ->)
      @handlers = [ProcHandler.new(proc)] of Handler
      build_chain
    end

    # Called when a session is established.
    #
    # Override this method in subclasses to perform per-session setup such as
    # logging, authentication, or resource allocation. Called by `Session#handler=`
    # after the session is created and before streams are dispatched.
    #
    # ```
    # class MetricsSessionHandler < QUIC::SessionHandler
    #   def on_session(session : QUIC::Session) : Nil
    #     puts "Session opened from #{session.remote_address}"
    #   end
    # end
    # ```
    def on_session(session : Session) : Nil
      # Default implementation does nothing
    end

    # Called when a session closes.
    #
    # Override this method in subclasses to perform cleanup such as logging
    # or releasing per-session resources. Called by `Session#close`.
    #
    # ```
    # class MetricsSessionHandler < QUIC::SessionHandler
    #   def on_session_close(session : QUIC::Session) : Nil
    #     puts "Session closed for #{session.remote_address}"
    #   end
    # end
    # ```
    def on_session_close(session : Session) : Nil
      # Default implementation does nothing
    end

    # Dispatches an incoming *stream* from *session* to the handler chain.
    #
    # Spawns a new fiber to process the stream concurrently, wrapping *stream*
    # and *session* in a `Context` and passing it to the first handler.
    #
    # ```
    # session_handler.dispatch_stream(stream, session)
    # ```
    def dispatch_stream(stream : Stream, session : Session) : Nil
      spawn do
        context = Context.new(stream, session)
        @first_handler.try &.call(context)
      end
    end

    # Build the handler chain by linking handlers together
    #
    # This method connects each handler to the next one in the array
    # by setting the `next_handler` property. The first handler in
    # the array becomes the entry point for the chain.
    private def build_chain
      @handlers.each_cons(2) do |(current, next_handler)|
        current.next_handler = next_handler
      end
      @first_handler = @handlers.first?
    end
  end
end
