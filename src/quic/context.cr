module QUIC
  # Context passed through handler chain for each stream
  #
  # The context provides access to both the stream being handled
  # and the session it belongs to, allowing handlers to access
  # session-level information while processing individual streams.
  #
  # Example:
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
    getter stream : Stream
    getter session : Session

    def initialize(@stream : Stream, @session : Session)
    end
  end
end
