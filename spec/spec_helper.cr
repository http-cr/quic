require "spec"
require "digest/sha256"
require "wait_group"
require "../src/quic"
require "./support/*"

# Failures that a spec provokes are not worth reading.
Log.setup(:none)

# Specs also have to pass when everything runs in parallel.
{% if Fiber.has_constant?(:ExecutionContext) %}
  if threads = ENV["SPEC_THREADS"]?.try(&.to_i)
    Fiber::ExecutionContext.default.as(Fiber::ExecutionContext::Parallel).resize(threads)
  end
{% end %}
