module QUIC
  # SessionHandler wraps stream handlers and provides session lifecycle hooks
  #
  # This class serves as the bridge between the server (which receives sessions)
  # and the handler chain (which processes individual streams). It provides
  # optional lifecycle hooks for session establishment and closure.
  #
  # Example:
  # ```
  # class MyApp < QUIC::SessionHandler
  #   def on_session(session)
  #     puts "Connected: #{session.remote_address}"
  #   end
  #
  #   def on_session_close(session)
  #     puts "Disconnected"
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
  # You can also use SessionHandler directly without subclassing:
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

    # Create a SessionHandler with an array of handlers
    #
    # The handlers will be chained together in the order provided.
    # When a stream arrives, it will be passed through each handler
    # in sequence via `call_next`.
    def initialize(handlers : Array(Handler) = [] of Handler)
      @handlers = [] of Handler
      @handlers.concat(handlers)
      build_chain
    end

    # Create a SessionHandler with a proc
    #
    # This is used internally to support block-based handlers.
    # The proc receives a Context and is called for each stream.
    def initialize(proc : Context ->)
      @handlers = [ProcHandler.new(proc)] of Handler
      build_chain
    end

    # Called when a session is established
    #
    # Override this method in subclasses to perform session setup,
    # such as authentication, logging, or resource allocation.
    #
    # This method is called by Session when the handler is set,
    # which happens after the session is created but before any
    # streams are processed.
    def on_session(session : Session) : Nil
      # Default implementation does nothing
    end

    # Called when a session closes
    #
    # Override this method in subclasses to perform cleanup,
    # such as logging, resource deallocation, or closing related
    # connections.
    #
    # This method is called by Session when the session is being
    # closed, after all streams have been processed.
    def on_session_close(session : Session) : Nil
      # Default implementation does nothing
    end

    # Dispatch a stream to the handler chain
    #
    # This method is called by Session when a new stream arrives.
    # It spawns a new fiber to handle the stream concurrently,
    # allowing multiple streams to be processed in parallel.
    #
    # The stream is wrapped in a Context along with the session,
    # and passed to the first handler in the chain.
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
