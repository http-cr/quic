module QUIC
  # LogHandler logs stream events and passes to next handler
  #
  # This handler logs when streams are opened and any errors that occur,
  # then passes control to the next handler in the chain.
  #
  # Example:
  # ```
  # server = QUIC::Server.new([
  #   QUIC::LogHandler.new,
  #   EchoHandler.new,
  # ])
  # ```
  #
  # You can also provide a custom logger:
  # ```
  # custom_log = Log.for("my_app")
  # server = QUIC::Server.new([
  #   QUIC::LogHandler.new(custom_log),
  #   EchoHandler.new,
  # ])
  # ```
  class LogHandler
    include Handler

    def initialize(@log : Log = Log.for(self))
    end

    def call(context : Context) : Nil
      @log.info { "Stream #{context.stream.id} opened from #{context.session.remote_address}" }
      call_next(context)
    rescue ex
      @log.error(exception: ex) { "Stream #{context.stream.id} error" }
      raise ex
    end
  end
end
