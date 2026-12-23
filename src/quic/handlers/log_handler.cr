module QUIC
  # Middleware handler that logs stream open events and unhandled exceptions.
  #
  # Logs when each stream is opened and any exception raised by downstream
  # handlers, then re-raises the exception after logging.
  #
  # ```
  # server = QUIC::Server.new([
  #   QUIC::LogHandler.new,
  #   EchoHandler.new,
  # ])
  # ```
  #
  # You can also provide a custom logger:
  #
  # ```
  # custom_log = Log.for("my_app")
  # server = QUIC::Server.new([
  #   QUIC::LogHandler.new(custom_log),
  #   EchoHandler.new,
  # ])
  # ```
  class LogHandler
    include Handler

    # Creates a new `LogHandler` using *log* (defaults to `Log.for(self)`).
    #
    # ```
    # handler = QUIC::LogHandler.new(Log.for("quic.app"))
    # ```
    def initialize(@log : Log = Log.for(self))
    end

    # Logs stream opening, delegates to `#call_next`, and logs any raised exception.
    #
    # ```
    # handler = QUIC::LogHandler.new
    # handler.call(QUIC::Context.new(stream, session))
    # ```
    def call(context : Context) : Nil
      @log.info { "Stream #{context.stream.id} opened from #{context.session.remote_address}" }
      call_next(context)
    rescue ex
      @log.error(exception: ex) { "Stream #{context.stream.id} error" }
      raise ex
    end
  end
end
