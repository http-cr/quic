require "../../spec_helper"

describe QUIC::ByteQueue do
  it "returns what was pushed, however it is cut" do
    data = random_bytes(200_000)
    random = Random.new(2)
    queue = QUIC::ByteQueue.new
    result = IO::Memory.new
    rest = data
    until rest.empty? && queue.empty?
      size = Math.min(random.rand(40_000), rest.size)
      queue.push(rest[0, size])
      rest += size
      buffer = Bytes.new(random.rand(50_000))
      result.write(buffer[0, queue.read(buffer)])
      queue.bytesize.should eq data.size - rest.size - result.size
    end
    result.to_slice.should eq data
  end

  it "does not move or change bytes when others are pushed or removed" do
    queue = QUIC::ByteQueue.new
    queue.push("abc".to_slice)
    chunk = queue.first
    queue.skip(3)
    queue.push("def".to_slice)
    queue.first.should eq "def".to_slice
    chunk.should eq "abc".to_slice
  end

  it "puts small pieces together" do
    queue = QUIC::ByteQueue.new
    100.times { queue.push(Bytes[1]) }
    queue.first.size.should eq 100
  end

  it "copies what is pushed" do
    queue = QUIC::ByteQueue.new
    data = Bytes[1, 2]
    queue.push(data)
    data[0] = 9
    queue.first.should eq Bytes[1, 2]
  end

  it "forgets the end" do
    queue = QUIC::ByteQueue.new
    queue.push(Bytes.new(QUIC::ByteQueue::MAX_CHUNK, 1_u8))
    chunk = queue.first
    queue.push(Bytes.new(QUIC::ByteQueue::MAX_CHUNK, 2_u8))
    queue.truncate(1_000_000_i64)
    queue.bytesize.should eq 2 * QUIC::ByteQueue::MAX_CHUNK
    queue.truncate(3_i64)
    queue.bytesize.should eq 3
    queue.push(Bytes[4, 5])
    result = Bytes.new(10)
    result[0, queue.read(result)].should eq Bytes[1, 1, 1, 4, 5]
    chunk[3].should eq 1
    queue.push(Bytes[6])
    queue.truncate(0_i64)
    queue.empty?.should be_true
    queue.first.should be_empty
  end

  it "can be cleared" do
    queue = QUIC::ByteQueue.new
    queue.push(Bytes[1, 2])
    queue.clear
    queue.empty?.should be_true
    queue.first.should be_empty
    queue.push(Bytes[3])
    queue.first.should eq Bytes[3]
  end
end
