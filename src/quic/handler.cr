module QUIC
  # Handler interface for processing QUIC streams.
  #
  # Handlers implement the `#call` method to process incoming streams.
  # Multiple handlers can be chained together using `#call_next`, creating
  # a middleware pipeline similar to Crystal's `HTTP::Handler`.
  #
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
  # class LoggingHandler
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
  #   LoggingHandler.new,
  #   EchoHandler.new,
  # ])
  # ```
  module Handler
    # The next handler in the middleware chain, or `nil` if this is the last handler.
    #
    # Managed automatically by `SessionHandler` when chaining handlers.
    #
    # ```
    # logger = QUIC::LogHandler.new
    # logger.next_handler = echo_handler
    # ```
    property next_handler : Handler?

    # Processes a QUIC stream wrapped in *context*.
    #
    # Implementing classes must define this method and may invoke `#call_next`
    # to pass control to the next handler in the chain.
    #
    # ```
    # class MyHandler
    #   include QUIC::Handler
    #
    #   def call(context : QUIC::Context) : Nil
    #     context.stream.puts "OK"
    #     call_next(context)
    #   end
    # end
    # ```
    abstract def call(context : Context) : Nil

    # Invokes the next handler in the chain, if one is set.
    #
    # If `next_handler` is `nil`, this method does nothing.
    #
    # ```
    # def call(context : QUIC::Context) : Nil
    #   # Pre-processing
    #   call_next(context)
    #   # Post-processing
    # end
    # ```
    def call_next(context : Context) : Nil
      if handler = @next_handler
        handler.call(context)
      end
    end
  end

  # Wraps a `Proc` as a `QUIC::Handler`.
  #
  # Used internally by `SessionHandler` and `Server.new(&block)` to adapt
  # block-based stream handlers into the `Handler` middleware interface.
  #
  # ```
  # handler = QUIC::ProcHandler.new(->(ctx : QUIC::Context) {
  #   ctx.stream.puts "Hello!"
  #   nil
  # })
  # server = QUIC::Server.new(handler)
  # ```
  class ProcHandler
    include Handler

    # Creates a new `ProcHandler` wrapping *proc*.
    #
    # ```
    # handler = QUIC::ProcHandler.new(->(ctx : QUIC::Context) {
    #   ctx.stream.close
    # })
    # ```
    def initialize(@proc : Context ->)
    end

    # Invokes the wrapped proc with *context*.
    #
    # ```
    # handler.call(QUIC::Context.new(stream, session))
    # ```
    def call(context : Context) : Nil
      @proc.call(context)
    end
  end
end
