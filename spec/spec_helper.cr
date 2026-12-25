require "spec"
require "digest/sha256"
require "wait_group"
require "../src/quic"
require "./support/*"

# Failures that a spec provokes are not worth reading.
Log.setup(:none)
