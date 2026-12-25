require "../../spec_helper"

private def ids(count) : Array(Ngtcp2::ConnectionID)
  Array.new(count) { Ngtcp2::ConnectionID.random(16) }
end

describe QUIC::Router do
  it "finds sessions by all of their connection IDs" do
    router = QUIC::Router.new
    session = Fixtures.idle_session
    first, second, third = ids(3)
    router.add?(session, [first, second]).should be_nil
    router.update(session, [third], [first])
    router[first]?.should be_nil
    router[second]?.should be session
    router[third]?.should be session
    router.sessions.should eq [session]
    router.remove(session)
    router.size.should eq 0
    router.sessions.should be_empty
  end

  it "does not replace a session" do
    router = QUIC::Router.new
    session, other = Fixtures.idle_session, Fixtures.idle_session
    id, another = ids(2)
    router.add?(session, [id])
    router.add?(other, [id, another]).should be session
    router[id]?.should be session
    router[another]?.should be_nil
  end

  it "does not remove the ID of another session" do
    router = QUIC::Router.new
    session, other = Fixtures.idle_session, Fixtures.idle_session
    id, another = ids(2)
    router.add?(session, [id])
    router.add?(other, [another])
    router.update(other, [] of Ngtcp2::ConnectionID, [id])
    router[id]?.should be session
  end

  it "ignores IDs of a session that was removed" do
    router = QUIC::Router.new
    router.update(Fixtures.idle_session, ids(1), [] of Ngtcp2::ConnectionID)
    router.size.should eq 0
  end
end
