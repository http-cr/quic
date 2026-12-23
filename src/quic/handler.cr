module QUIC
  # Handler interface for processing QUIC streams
  #
  # Handlers implement the `call` method to process streams.
  # Multiple handlers can be chained together using the `call_next`
  # method, creating a middleware pattern similar to HTTP::Handler.
  #
  # Example:
  # ```
  # class EchoHandler
  #   include QUIC::Handler
  #
  #   def call(context : QUIC::Context) : Nil
  #     context.stream.each_line do |line|
  #       context.stream.puts line
  #     end
  #   end
  # end
  #
  # class LogHandler
  #   include QUIC::Handler
  #
  #   def call(context : QUIC::Context) : Nil
  #     Log.info { "Stream #{context.stream.id} opened" }
  #     call_next(context)
  #   end
  # end
  #
  # # Chain handlers together
  # server = QUIC::Server.new([
  #   LogHandler.new,
  #   EchoHandler.new,
  # ])
  # ```
  module Handler
    property next_handler : Handler?

    abstract def call(context : Context) : Nil

    # Call the next handler in the chain
    #
    # If there is a next handler, this method invokes its `call` method
    # with the given context. If there is no next handler, this method
    # does nothing.
    def call_next(context : Context) : Nil
      if handler = @next_handler
        handler.call(context)
      end
    end
  end

  # Internal: Wraps a proc as a handler
  #
  # This class is used internally to support block-based handlers.
  # When you pass a block to `QUIC::Server.new`, it gets wrapped
  # in a ProcHandler.
  class ProcHandler
    include Handler

    def initialize(@proc : Context ->)
    end

    def call(context : Context) : Nil
      @proc.call(context)
    end
  end
end
