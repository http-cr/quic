module QUIC
  # Context passed through the handler chain for each incoming stream.
  #
  # The context provides access to both the `Stream` being handled
  # and the `Session` it belongs to, allowing `Handler` middleware to inspect
  # session-level information while processing individual streams.
  #
  # ```
  # class MyHandler
  #   include QUIC::Handler
  #
  #   def call(context : QUIC::Context) : Nil
  #     stream = context.stream
  #     session = context.session
  #     Log.info { "Handling stream #{stream.id} from #{session.remote_address}" }
  #     call_next(context)
  #   end
  # end
  # ```
  class Context
    # Returns the `Stream` being processed by the handler chain.
    #
    # ```
    # stream = context.stream
    # stream.puts "Hello!"
    # ```
    getter stream : Stream

    # Returns the `Session` that owns `stream`.
    #
    # ```
    # peer = context.session.remote_address
    # ```
    getter session : Session

    # Creates a new `Context` for *stream* belonging to *session*.
    #
    # ```
    # context = QUIC::Context.new(stream, session)
    # ```
    def initialize(@stream : Stream, @session : Session)
    end
  end
end
