require "../../spec_helper"

describe QUIC::Inbox do
  it "drops packets when it is full" do
    link = QUIC::Link.bind(Socket::IPAddress.new("127.0.0.1", 0), 65_536)
    packet = QUIC::Inbox::Packet.new(Bytes[1], link, link.local_address)
    inbox = QUIC::Inbox.new(2)
    Array.new(3) { inbox.push(packet) }.should eq [true, true, false]
    inbox.swap([] of QUIC::Inbox::Packet).size.should eq 2
    inbox.empty?.should be_true
    link.close
  end

  {% if Fiber.has_constant?(:ExecutionContext) && Fiber::ExecutionContext.has_constant?(:Parallel) %}
    it "loses nothing when several threads use it" do
      link = QUIC::Link.bind(Socket::IPAddress.new("127.0.0.1", 0), 65_536)
      packet = QUIC::Inbox::Packet.new(Bytes[1], link, link.local_address)
      inbox = QUIC::Inbox.new(1000)
      threads = Fiber::ExecutionContext::Parallel.new("inbox", 4)
      done = WaitGroup.new(4)
      4.times do
        threads.spawn do
          50_000.times do
            until inbox.push(packet)
              Fiber.yield
            end
          end
        ensure
          done.done
        end
      end
      finished = in_fiber { done.wait }
      received = 0
      packets = [] of QUIC::Inbox::Packet
      over = false
      until over
        select
        when finished.receive
          over = true
        else
          Fiber.yield
        end
        packets = inbox.swap(packets)
        received += packets.size
        packets.clear
      end
      received.should eq 200_000
      link.close
    end
  {% end %}
end

describe QUIC::TokenBucket do
  it "has a limit" do
    bucket = QUIC::TokenBucket.new(5)
    Array.new(100) { bucket.take? }.count(true).should be_close(5, 1)
  end
end

describe QUIC::BatchPool do
  it "uses buffers again, and empties them" do
    pool = QUIC::BatchPool.new(1200)
    address = Socket::IPAddress.new("127.0.0.1", 1)
    first = nil
    pool.use { |batch| batch.add(10, Ngtcp2::Path.new(address, address)); first = batch }
    pool.use do |batch|
      batch.should be first
      batch.empty?.should be_true
    end
  end
end

describe QUIC::ResumptionCache do
  address = Socket::IPAddress.new("127.0.0.1", 1)
  ticket = Ngtcp2::SessionTicket.new("a", "spec", 1_u32, true, true, Bytes.empty, Bytes.empty)

  it "gives everything out once, but remembers the address" do
    cache = QUIC::ResumptionCache.new
    cache.take("a").should be_nil
    cache.store("a", address, ticket, nil)
    cache.store("a", address, nil, Bytes[1])
    entry = cache.take("a").should_not be_nil
    entry.ticket.should be ticket
    entry.token.should eq Bytes[1]
    entry = cache.take("a").should_not be_nil
    entry.ticket.should be_nil
    entry.token.should be_nil
    entry.address.should eq address
  end

  it "is limited" do
    cache = QUIC::ResumptionCache.new
    10.times { cache.store("0", address, ticket, nil) }
    cache.@servers["0"].tickets.size.should eq QUIC::ResumptionCache::MAX_TICKETS
    QUIC::ResumptionCache::MAX_SERVERS.times { |index| cache.store("#{index + 1}", address, ticket, nil) }
    cache.@servers.size.should eq QUIC::ResumptionCache::MAX_SERVERS
    cache.take("0").should be_nil
  end
end
