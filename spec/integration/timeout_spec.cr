require "spec"

# Integration test: Timeout scenarios
# Tests idle timeout and keepalive behavior

describe "QUIC Timeouts" do
  it "connection survives with periodic activity" do
    next unless QUICIntegrationHelpers.certificates_available?

    ctx = QUICIntegrationHelpers::TestContext.new

    messages_sent = 0
    target_messages = 5

    # Send messages periodically to keep connection alive
    ctx.run_loop(iterations: 500, timeout: 5.seconds) do |context, _|
      if context.client_session.handshake_completed? && messages_sent < target_messages
        stream = context.client_session.open_stream(:bidirectional)
        stream.write("keepalive #{messages_sent}".to_slice)
        messages_sent += 1
        sleep 200.milliseconds
      end

      if messages_sent >= target_messages
        :break
      end
    end

    ctx.close

    # Verify all messages were sent
    messages_sent.should eq(target_messages)
  end

  it "handles timeout with pending stream data" do
    next unless QUICIntegrationHelpers.certificates_available?

    ctx = QUICIntegrationHelpers::TestContext.new

    stream : QUIC::Stream? = nil
    data_written = false

    ctx.run_loop(iterations: 300, timeout: 3.seconds) do |context, _|
      if context.client_session.handshake_completed? && !data_written
        stream = context.client_session.open_stream(:bidirectional)
        # Write data but don't process server response
        stream.write("pending data".to_slice)
        data_written = true
        :break
      end
    end

    # Verify stream was created and data written
    data_written.should be_true
    stream.should_not be_nil

    ctx.close
  end

  it "processes timeout events correctly" do
    next unless QUICIntegrationHelpers.certificates_available?

    ctx = QUICIntegrationHelpers::TestContext.new

    timeout_checked = false

    ctx.run_loop(iterations: 200, timeout: 3.seconds) do |context, now|
      if context.client_session.handshake_completed? && !timeout_checked
        # Check if timeout is set (call should not crash)
        context.client_session.next_timeout
        timeout_checked = true

        # Handle timeout with current time
        context.client_session.handle_timeout(now)
        :break
      end
    end

    ctx.close

    timeout_checked.should be_true
  end

  it "clears timeout after handling" do
    next unless QUICIntegrationHelpers.certificates_available?

    ctx = QUICIntegrationHelpers::TestContext.new

    timeout_handled = false

    ctx.run_loop(iterations: 200, timeout: 3.seconds) do |context, now|
      if context.client_session.handshake_completed? && !timeout_handled
        # Set a timeout
        future_time = now + 1_000_000_000_u64 # 1 second in nanoseconds
        context.client_session.schedule_timeout(future_time)

        # Verify timeout is set
        next_timeout = context.client_session.next_timeout
        next_timeout.should_not be_nil

        # Clear it
        context.client_session.clear_timeout

        # Verify it's cleared
        cleared_timeout = context.client_session.next_timeout
        cleared_timeout.should be_nil

        timeout_handled = true
        :break
      end
    end

    ctx.close

    timeout_handled.should be_true
  end
end
