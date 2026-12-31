#include <actor_test_util.hpp>
#include <llarp_test.hpp>
#include <test_router_harness.hpp>

#include <llarp/crypto/crypto.hpp>
#include <llarp/dht/context.hpp>
#include <llarp/dht/message.hpp>
#include <llarp/dht/messages/findhopstats.hpp>
#include <llarp/dht/messages/findname.hpp>
#include <llarp/dht/messages/findrouter.hpp>
#include <llarp/dht/messages/gothopstats.hpp>
#include <llarp/dht/messages/gotrouter.hpp>
#include <llarp/dht/recursiverouterlookup.hpp>
#include <llarp/dht/relayedrouterlookup.hpp>
#include <llarp/handlers/null.hpp>
#include <llarp/service/endpoint_path_builder.hpp>
#include <llarp/messages/dht_immediate.hpp>
#include <llarp/messages/relay.hpp>
#include <llarp/messages/relay_commit.hpp>
#include <llarp/path/transit_hop.hpp>
#include <llarp/routing/dht_message.hpp>
#include <llarp/serialize.hpp>
#include <llarp/util/buffer.hpp>

#include <catch2/catch.hpp>

#include <array>
#include <atomic>
#include <future>
#include <memory>
#include <optional>
#include <thread>
#include <vector>

namespace
{
  llarp::RouterID
  MakeRouter(const char name)
  {
    llarp::RouterID id{};
    id.Fill(name);
    return id;
  }

  llarp::HopStatsRecord
  MakeRecord(
      const llarp::RouterID& from,
      const llarp::RouterID& to,
      uint64_t success,
      uint64_t fail,
      uint64_t timeout,
      llarp_time_t updated = 11s)
  {
    llarp::HopStatsRecord record;
    record.from = from;
    record.to = to;
    record.successCount = success;
    record.failCount = fail;
    record.timeoutCount = timeout;
    record.lastUpdated = updated;
    return record;
  }

  llarp::dht::GotHopStatsMessage
  MakeSignedGot(
      const llarp::dht::Key_t& from,
      uint64_t txid,
      const llarp::test::KeyedRC& answerer,
      std::vector<llarp::HopStatsRecord> records,
      const llarp::PathID_t& pathID = llarp::PathID_t{})
  {
    llarp::dht::GotHopStatsMessage got{from, txid, answerer.id(), std::move(records)};
    got.pathID = pathID;
    REQUIRE(got.Sign(answerer.identity));
    return got;
  }

  std::future<std::vector<llarp::HopStatsRecord>>
  LaunchLookupHopStats(
      llarp::test::TestRouter& router,
      llarp::RouterID target,
      std::optional<llarp::RouterID> peer = std::nullopt)
  {
    auto promise = std::make_shared<std::promise<std::vector<llarp::HopStatsRecord>>>();
    auto future = promise->get_future();
    auto& logicActor = router.logicActor();
    logicActor.dispatch(
        [&router, target, peer, promise = std::move(promise)]() mutable
            -> llarp::runtime::Task<void> {
          try
          {
            auto res = co_await router.dht()->impl->LookupHopStats(target, peer);
            promise->set_value(std::move(res));
          }
          catch (...)
          {
            promise->set_exception(std::current_exception());
          }
        });
    return future;
  }
}  // namespace

TEST_CASE("FindHopStats and GotHopStats round trip", "[dht][hopstats]")
{
  const auto target = MakeRouter('t');
  const auto peer = MakeRouter('p');
  llarp::dht::FindHopStatsMessage find{9, target, peer};

  std::array<byte_t, llarp::dht::MAX_MSG_SIZE> buf{};
  auto storage = std::span<byte_t>{buf};
  auto out = storage;
  llarp::serialize::Encode(out, static_cast<const llarp::dht::IMessage&>(find));

  auto decoded = llarp::dht::DecodeMesssage(
      llarp::dht::Key_t{},
      std::span<const byte_t>{storage.data(), llarp::span_consumed(storage, out).size()});
  REQUIRE(decoded);
  auto* findDecoded = dynamic_cast<llarp::dht::FindHopStatsMessage*>(decoded.get());
  REQUIRE(findDecoded);
  REQUIRE(findDecoded->txid == 9);
  REQUIRE(findDecoded->targetKey == target);
  REQUIRE(findDecoded->peer == peer);

  const auto record = MakeRecord(MakeRouter('a'), MakeRouter('b'), 3, 1, 2);
  llarp::dht::GotHopStatsMessage got{llarp::dht::Key_t{}, 9, target, {record}};

  storage = std::span<byte_t>{buf};
  out = storage;
  llarp::serialize::Encode(out, static_cast<const llarp::dht::IMessage&>(got));
  decoded = llarp::dht::DecodeMesssage(
      llarp::dht::Key_t{},
      std::span<const byte_t>{storage.data(), llarp::span_consumed(storage, out).size()});
  REQUIRE(decoded);
  auto* gotDecoded = dynamic_cast<llarp::dht::GotHopStatsMessage*>(decoded.get());
  REQUIRE(gotDecoded);
  REQUIRE(gotDecoded->txid == 9);
  REQUIRE(gotDecoded->answerer == target);
  REQUIRE(gotDecoded->records.size() == 1);
  REQUIRE(gotDecoded->records.front().from == record.from);
  REQUIRE(gotDecoded->records.front().to == record.to);
  REQUIRE(gotDecoded->records.front().successCount == 3);
  REQUIRE(gotDecoded->records.front().failCount == 1);
  REQUIRE(gotDecoded->records.front().timeoutCount == 2);
  REQUIRE(gotDecoded->Z == got.Z);
}

TEST_CASE_METHOD(
    llarp::test::LlarpTest<>,
    "GotHopStats is signed by the answerer identity",
    "[dht][hopstats]")
{
  const auto answerer = llarp::test::MakeKeyedRC();
  const auto to = llarp::test::MakeKeyedRC();

  const auto record = MakeRecord(answerer.id(), to.id(), 3, 1, 2);
  llarp::dht::GotHopStatsMessage got{llarp::dht::Key_t{}, 9, answerer.id(), {record}};

  REQUIRE(not got.Verify());
  REQUIRE(got.Sign(answerer.identity));
  REQUIRE(not got.Z.IsZero());
  REQUIRE(got.Verify());

  got.records.front().failCount = 99;
  REQUIRE(not got.Verify());

  REQUIRE(got.Sign(answerer.identity));
  got.Z.Zero();
  REQUIRE(not got.Verify());
}

TEST_CASE_METHOD(
    llarp::test::LlarpTest<>,
    "GotHopStatsMessage::Verify rejects self-loops and third-party records",
    "[dht][hopstats]")
{
  const auto answerer = llarp::test::MakeKeyedRC();
  const auto peerA = llarp::test::MakeKeyedRC();
  const auto peerB = llarp::test::MakeKeyedRC();

  // Valid when answerer is `to`
  {
    auto got = MakeSignedGot(
        llarp::dht::Key_t{}, 1, answerer, {MakeRecord(peerA.id(), answerer.id(), 1, 0, 0)});
    REQUIRE(got.Verify());
  }
  // Reject self-loop where from == to == answerer
  {
    auto got = MakeSignedGot(
        llarp::dht::Key_t{}, 2, answerer, {MakeRecord(answerer.id(), answerer.id(), 1, 0, 0)});
    REQUIRE_FALSE(got.Verify());
  }
  // Reject self-loop where from == to != answerer
  {
    auto got = MakeSignedGot(
        llarp::dht::Key_t{}, 3, answerer, {MakeRecord(peerA.id(), peerA.id(), 1, 0, 0)});
    REQUIRE_FALSE(got.Verify());
  }
  // Reject third-party record where neither endpoint is answerer
  {
    auto got = MakeSignedGot(
        llarp::dht::Key_t{}, 4, answerer, {MakeRecord(peerA.id(), peerB.id(), 1, 0, 0)});
    REQUIRE_FALSE(got.Verify());
  }
}

TEST_CASE_METHOD(
    llarp::test::LlarpTest<>,
    "FindHopStatsMessage rejects when transit is disallowed and serves signed records on relays",
    "[dht][hopstats]")
{
  // Client (allowTransit == false) rejects FindHopStatsMessage
  {
    llarp::test::TestRouter client{std::make_shared<llarp::test::FakeEventLoop>(), false};
    auto& clientLogic = client.logicActor();
    llarp::dht::FindHopStatsMessage find{42, client.PublicKey(), std::nullopt};
    std::vector<std::unique_ptr<llarp::dht::IMessage>> replies;
    REQUIRE_FALSE(llarp::test::run_on(clientLogic, find.HandleMessage(client.dht(), replies)));
    REQUIRE(replies.empty());
  }

  // Relay (allowTransit == true) serves signed peer-filtered records
  {
    llarp::test::TestRouter relay{std::make_shared<llarp::test::FakeEventLoop>(), true};
    auto& relayLogic = relay.logicActor();
    const auto peerA = llarp::test::MakeKeyedRC();
    const auto peerB = llarp::test::MakeKeyedRC();
    const auto other = llarp::test::MakeKeyedRC();

    llarp::test::run_on(
        relayLogic, relay.routerProfiling().MarkPairSuccess(relay.PublicKey(), peerA.id()));
    llarp::test::run_on(
        relayLogic, relay.routerProfiling().MarkPairFail(relay.PublicKey(), peerB.id()));

    // Query with peer filter
    {
      llarp::dht::FindHopStatsMessage find{77, relay.PublicKey(), peerA.id()};
      std::vector<std::unique_ptr<llarp::dht::IMessage>> replies;
      REQUIRE(llarp::test::run_on(relayLogic, find.HandleMessage(relay.dht(), replies)));
      REQUIRE(replies.size() == 1);
      auto* got = dynamic_cast<llarp::dht::GotHopStatsMessage*>(replies.front().get());
      REQUIRE(got != nullptr);
      REQUIRE(got->txid == 77);
      REQUIRE(got->answerer == relay.PublicKey());
      REQUIRE(got->Verify());
      REQUIRE(got->records.size() == 1);
      REQUIRE(got->records.front().from == relay.PublicKey());
      REQUIRE(got->records.front().to == peerA.id());
      REQUIRE(got->records.front().successCount == 1);
    }

    // Query with no targetKey returns all matching records
    {
      llarp::dht::FindHopStatsMessage find{78, std::nullopt, std::nullopt};
      std::vector<std::unique_ptr<llarp::dht::IMessage>> replies;
      REQUIRE(llarp::test::run_on(relayLogic, find.HandleMessage(relay.dht(), replies)));
      REQUIRE(replies.size() == 1);
      auto* got = dynamic_cast<llarp::dht::GotHopStatsMessage*>(replies.front().get());
      REQUIRE(got != nullptr);
      REQUIRE(got->Verify());
      REQUIRE(got->records.size() == 2);
    }

    // Query targeting another router returns a signed empty reply
    {
      llarp::dht::FindHopStatsMessage find{79, other.id(), std::nullopt};
      std::vector<std::unique_ptr<llarp::dht::IMessage>> replies;
      REQUIRE(llarp::test::run_on(relayLogic, find.HandleMessage(relay.dht(), replies)));
      REQUIRE(replies.size() == 1);
      auto* got = dynamic_cast<llarp::dht::GotHopStatsMessage*>(replies.front().get());
      REQUIRE(got != nullptr);
      REQUIRE(got->txid == 79);
      REQUIRE(got->answerer == relay.PublicKey());
      REQUIRE(got->Verify());
      REQUIRE(got->records.empty());
    }
  }
}

TEST_CASE_METHOD(
    llarp::test::LlarpTest<>,
    "GotHopStatsMessage enforces service-node rejection, signature, delivery binding, and TX matching",
    "[dht][hopstats]")
{
  const auto target = llarp::test::MakeKeyedRC();
  const auto other = llarp::test::MakeKeyedRC();
  const auto peer = llarp::test::MakeKeyedRC();
  const auto sample = MakeRecord(target.id(), peer.id(), 4, 2, 1);

  // Service nodes reject GotHopStatsMessage
  {
    llarp::test::TestRouter relay{std::make_shared<llarp::test::FakeEventLoop>(), true};
    auto& relayLogic = relay.logicActor();
    auto got = MakeSignedGot(llarp::dht::Key_t{target.id()}, 1, target, {sample});
    std::vector<std::unique_ptr<llarp::dht::IMessage>> replies;
    REQUIRE_FALSE(llarp::test::run_on(relayLogic, got.HandleMessage(relay.dht(), replies)));
  }

  // Client with a pending direct lookup rejects forged/mismatched replies and accepts only valid bound reply
  {
    llarp::test::TestRouter client;
    auto& clientLogic = client.logicActor();
    client.AddRC(target.rc);
    client.sessions.insert(target.id());

    // Register a path ending at `other` to test spoofed path delivery
    auto ep = std::make_shared<llarp::handlers::NullEndpoint>(&client, &client.hiddenServiceContext());
    auto& epActor = ep->actor();
    epActor.start("test-ep");
    const auto firstHop = llarp::test::MakeKeyedRC();
    auto wrongPath = std::make_shared<llarp::path::Path>(
        std::vector<llarp::RouterContact>{firstHop.rc, other.rc},
        ep->GetWeak(),
        llarp::path::ePathRoleDHT,
        "wrong-path",
        epActor);
    wrongPath->buildStarted = client.Now();
    wrongPath->intro.latency = 10ms;
    wrongPath->EnterState(llarp::path::ePathEstablished, client.Now());
    llarp::test::run_fn(
        epActor, [&] { client.pathContext().AddOwnPath(ep->GetSelf(), wrongPath); });

    std::promise<uint64_t> txidPromise;
    auto txidFuture = txidPromise.get_future();
    client.onQueue = [&](const llarp::RouterID& remote, const llarp::ILinkMessage& msg) {
      REQUIRE(remote == target.id());
      const auto* imm = dynamic_cast<const llarp::DHTImmediateMessage*>(&msg);
      REQUIRE(imm != nullptr);
      REQUIRE(imm->msgs.size() == 1);
      const auto* find = dynamic_cast<const llarp::dht::FindHopStatsMessage*>(imm->msgs[0].get());
      REQUIRE(find != nullptr);
      txidPromise.set_value(find->txid);
      return true;
    };

    auto lookupFuture = LaunchLookupHopStats(client, target.id(), peer.id());
    const uint64_t txid = txidFuture.get();
    const llarp::dht::TXOwner owner{llarp::dht::Key_t{target.id()}, txid};

    auto stillPending = [&]() {
      return llarp::test::run_fn(clientLogic, [&] {
        return client.dht()->impl->pendingHopStatsLookups().HasPendingLookupFrom(owner);
      });
    };
    REQUIRE(stillPending());

    auto sendGot = [&](const llarp::dht::GotHopStatsMessage& msg) {
      std::vector<std::unique_ptr<llarp::dht::IMessage>> replies;
      REQUIRE(llarp::test::run_on(clientLogic, msg.HandleMessage(client.dht(), replies)));
    };

    // Bad signature
    {
      auto badSig = MakeSignedGot(llarp::dht::Key_t{target.id()}, txid, target, {sample});
      badSig.records[0].failCount = 999;
      sendGot(badSig);
      REQUIRE(stillPending());
    }
    // Zero signature
    {
      auto zeroSig = MakeSignedGot(llarp::dht::Key_t{target.id()}, txid, target, {sample});
      zeroSig.Z.Zero();
      sendGot(zeroSig);
      REQUIRE(stillPending());
    }
    // Spoofed direct delivery (From != answerer)
    {
      auto spoofedDirect = MakeSignedGot(llarp::dht::Key_t{other.id()}, txid, target, {sample});
      sendGot(spoofedDirect);
      REQUIRE(stillPending());
    }
    // Unknown pathID
    {
      llarp::PathID_t unknownPathID{};
      unknownPathID.Fill(0x5a);
      auto unknownPath =
          MakeSignedGot(llarp::dht::Key_t{target.id()}, txid, target, {sample}, unknownPathID);
      sendGot(unknownPath);
      REQUIRE(stillPending());
    }
    // Spoofed path delivery (path endpoint is `other`, not `target`)
    {
      auto spoofedPath = MakeSignedGot(
          llarp::dht::Key_t{target.id()}, txid, target, {sample}, wrongPath->RXID());
      sendGot(spoofedPath);
      REQUIRE(stillPending());
    }
    // Unsolicited txid
    {
      auto wrongTx = MakeSignedGot(llarp::dht::Key_t{target.id()}, txid + 99, target, {sample});
      sendGot(wrongTx);
      REQUIRE(stillPending());
    }

    // Valid direct reply completes the lookup
    {
      auto valid = MakeSignedGot(llarp::dht::Key_t{target.id()}, txid, target, {sample});
      sendGot(valid);
    }

    const auto result = lookupFuture.get();
    REQUIRE(result.size() == 1);
    REQUIRE(result[0].from == sample.from);
    REQUIRE(result[0].to == sample.to);
    REQUIRE(result[0].successCount == sample.successCount);
    REQUIRE(result[0].failCount == sample.failCount);
    REQUIRE(result[0].timeoutCount == sample.timeoutCount);

    epActor.stop();
  }
}

TEST_CASE_METHOD(
    llarp::test::LlarpTest<>,
    "LookupHopStats guards service node, missing/old RC, and fresh profiling cache",
    "[dht][hopstats]")
{
  const auto target = llarp::test::MakeKeyedRC();
  const auto peer = llarp::test::MakeKeyedRC();

  // Service node returns empty immediately
  {
    llarp::test::TestRouter relay{std::make_shared<llarp::test::FakeEventLoop>(), true};
    auto& relayLogic = relay.logicActor();
    relay.AddRC(target.rc);
    relay.sessions.insert(target.id());
    std::atomic<int> sent{0};
    relay.onQueue = [&](const llarp::RouterID&, const llarp::ILinkMessage&) {
      ++sent;
      return true;
    };
    const auto res = llarp::test::run_on(
        relayLogic, relay.dht()->impl->LookupHopStats(target.id(), peer.id()));
    REQUIRE(res.empty());
    REQUIRE(sent.load() == 0);
  }

  // Missing RC and pre-0.13.0 RC return empty without sending
  {
    llarp::test::TestRouter client;
    auto& clientLogic = client.logicActor();
    std::atomic<int> sent{0};
    client.onQueue = [&](const llarp::RouterID&, const llarp::ILinkMessage&) {
      ++sent;
      return true;
    };

    const auto missing = llarp::test::MakeKeyedRC();
    REQUIRE(llarp::test::run_on(
                clientLogic, client.dht()->impl->LookupHopStats(missing.id(), peer.id()))
                .empty());

    const auto oldRelay = llarp::test::MakeKeyedRC(
        llarp::RouterVersion{{0, 12, 9}, llarp::constants::proto_version});
    client.AddRC(oldRelay.rc);
    client.sessions.insert(oldRelay.id());
    REQUIRE(llarp::test::run_on(
                clientLogic, client.dht()->impl->LookupHopStats(oldRelay.id(), peer.id()))
                .empty());
    REQUIRE(sent.load() == 0);
  }

  // Fresh cached remote stats cause ShouldQueryHopStats == false -> no query sent
  {
    llarp::test::TestRouter client;
    auto& clientLogic = client.logicActor();
    client.AddRC(target.rc);
    client.sessions.insert(target.id());
    const auto cached = MakeRecord(target.id(), peer.id(), 5, 0, 0);
    llarp::test::run_on(
        clientLogic, client.routerProfiling().ApplyRemoteHopStats(target.id(), {cached}));

    std::atomic<int> sent{0};
    client.onQueue = [&](const llarp::RouterID&, const llarp::ILinkMessage&) {
      ++sent;
      return true;
    };
    REQUIRE(llarp::test::run_on(
                clientLogic, client.dht()->impl->LookupHopStats(target.id(), peer.id()))
                .empty());
    REQUIRE(sent.load() == 0);
  }
}

TEST_CASE_METHOD(
    llarp::test::LlarpTest<>,
    "LookupHopStats direct session returns records without mutating profiling and deduplicates concurrent lookups",
    "[dht][hopstats]")
{
  llarp::test::TestRouter client;
  auto& clientLogic = client.logicActor();
  const auto target = llarp::test::MakeKeyedRC();
  const auto peer = llarp::test::MakeKeyedRC();
  const auto sample = MakeRecord(target.id(), peer.id(), 2, 7, 1);

  client.AddRC(target.rc);
  client.sessions.insert(target.id());

  std::atomic<int> sendCount{0};
  std::promise<uint64_t> txidPromise;
  auto txidFuture = txidPromise.get_future();

  client.onQueue = [&](const llarp::RouterID& remote, const llarp::ILinkMessage& msg) {
    REQUIRE(remote == target.id());
    const auto* imm = dynamic_cast<const llarp::DHTImmediateMessage*>(&msg);
    REQUIRE(imm != nullptr);
    REQUIRE(imm->msgs.size() == 1);
    const auto* find = dynamic_cast<const llarp::dht::FindHopStatsMessage*>(imm->msgs[0].get());
    REQUIRE(find != nullptr);
    REQUIRE(find->targetKey == target.id());
    REQUIRE(find->peer == peer.id());
    if (sendCount.fetch_add(1) == 0)
      txidPromise.set_value(find->txid);
    return true;
  };

  auto firstFuture = LaunchLookupHopStats(client, target.id(), peer.id());
  const uint64_t txid = txidFuture.get();

  // Second concurrent lookup for the same target deduplicates and does not send another message
  const auto dupResult = llarp::test::run_on(
      clientLogic, client.dht()->impl->LookupHopStats(target.id(), peer.id()));
  REQUIRE(dupResult.empty());
  REQUIRE(sendCount.load() == 1);

  // Deliver signed reply for the first lookup
  auto reply = MakeSignedGot(llarp::dht::Key_t{target.id()}, txid, target, {sample});
  std::vector<std::unique_ptr<llarp::dht::IMessage>> replies;
  REQUIRE(llarp::test::run_on(clientLogic, reply.HandleMessage(client.dht(), replies)));

  const auto firstResult = firstFuture.get();
  REQUIRE(firstResult.size() == 1);
  REQUIRE(firstResult[0].failCount == 7);

  // LookupHopStats itself must NOT apply records into routerProfiling (Router::QueryHopStats does)
  REQUIRE(llarp::test::run_on(
      clientLogic, client.routerProfiling().ShouldQueryHopStats(target.id(), peer.id())));
}

TEST_CASE_METHOD(
    llarp::test::LlarpTest<>,
    "LookupHopStats uses existing path across non-default service endpoints",
    "[dht][hopstats]")
{
  llarp::test::TestRouter client;
  auto& clientLogic = client.logicActor();
  const auto firstHop = llarp::test::MakeKeyedRC();
  const auto target = llarp::test::MakeKeyedRC();
  const auto peer = llarp::test::MakeKeyedRC();
  const auto sample = MakeRecord(target.id(), peer.id(), 1, 5, 0);

  client.AddRC(firstHop.rc);
  client.AddRC(target.rc);

  // Inject two endpoints: first has no matching path, second (non-default) has an existing DHT path
  auto ep1 = std::make_shared<llarp::handlers::NullEndpoint>(&client, &client.hiddenServiceContext());
  auto ep2 = std::make_shared<llarp::handlers::NullEndpoint>(&client, &client.hiddenServiceContext());
  auto& ep1Actor = ep1->actor();
  auto& ep2Actor = ep2->actor();
  ep1Actor.start("test-ep1");
  ep2Actor.start("test-ep2");
  client.hiddenServiceContext().InjectEndpoint("default", ep1);
  client.hiddenServiceContext().InjectEndpoint("custom", ep2);

  auto existingPath = std::make_shared<llarp::path::Path>(
      std::vector<llarp::RouterContact>{firstHop.rc, target.rc},
      ep2->GetWeak(),
      llarp::path::ePathRoleDHT,
      "existing-dht",
      ep2Actor);
  existingPath->buildStarted = client.Now();
  existingPath->intro.latency = 10ms;
  existingPath->EnterState(llarp::path::ePathEstablished, client.Now());
  llarp::test::run_fn(
      ep2Actor, [&] { client.pathContext().AddOwnPath(ep2->GetSelf(), existingPath); });

  std::atomic<bool> sawPathSend{false};
  client.onQueue = [&](const llarp::RouterID& remote, const llarp::ILinkMessage& msg) {
    REQUIRE(remote == firstHop.id());
    const auto* upstream = dynamic_cast<const llarp::RelayUpstreamMessage*>(&msg);
    REQUIRE(upstream != nullptr);
    REQUIRE(upstream->pathid == existingPath->TXID());
    sawPathSend.store(true);

    clientLogic.dispatch(
        [&client, target, sample, rxid = existingPath->RXID()]() -> llarp::runtime::Task<void> {
          uint64_t txid = 0;
          for (const auto& [owner, tx] : client.dht()->impl->pendingHopStatsLookups().tx)
          {
            if (owner.node.Router() == target.id())
            {
              txid = owner.txid;
              break;
            }
          }
          REQUIRE(txid != 0);
          auto got = MakeSignedGot(llarp::dht::Key_t{target.id()}, txid, target, {sample}, rxid);
          std::vector<std::unique_ptr<llarp::dht::IMessage>> replies;
          co_await got.HandleMessage(client.dht(), replies);
        });
    return true;
  };

  const auto result = llarp::test::run_on(
      clientLogic, client.dht()->impl->LookupHopStats(target.id(), peer.id()));

  REQUIRE(sawPathSend.load());
  REQUIRE(result.size() == 1);
  REQUIRE(result[0].from == target.id());
  REQUIRE(result[0].to == peer.id());
  REQUIRE(result[0].failCount == 5);

  ep1Actor.stop();
  ep2Actor.stop();
}

TEST_CASE_METHOD(
    llarp::test::LlarpTest<>,
    "LookupHopStats builds an on-demand probe path when no direct session or existing path exists",
    "[dht][hopstats]")
{
  llarp::test::TestRouter client;
  auto& clientLogic = client.logicActor();
  const auto firstHop = llarp::test::MakeKeyedRC();
  const auto target = llarp::test::MakeKeyedRC();
  const auto peer = llarp::test::MakeKeyedRC();
  const auto sample = MakeRecord(target.id(), peer.id(), 3, 4, 2);

  client.AddPeer(firstHop.rc);
  client.AddRC(firstHop.rc);
  client.AddRC(target.rc);

  auto ep = std::make_shared<llarp::handlers::NullEndpoint>(&client, &client.hiddenServiceContext());
  auto& epActor = ep->actor();
  ep->Paths().numHops = 2;
  epActor.start("test-ep");
  client.hiddenServiceContext().InjectEndpoint("default", ep);

  std::atomic<bool> sawLRCM{false};
  std::atomic<bool> sawRelayUpstream{false};
  llarp::PathID_t builtRXID{};

  client.onSend = [&](const llarp::RouterID& remote, const llarp::ILinkMessage& msg) {
    REQUIRE(remote == firstHop.id());
    if (dynamic_cast<const llarp::LR_CommitMessage*>(&msg) != nullptr)
    {
      sawLRCM.store(true);
      ep->Paths().ForEachPath([&](const llarp::path::Path_ptr& p) {
        if (p->Endpoint() == target.id() and p->Status() == llarp::path::ePathBuilding)
        {
          builtRXID = p->RXID();
          p->intro.latency = 12ms;
          p->EnterState(llarp::path::ePathEstablished, client.Now());
        }
      });
    }
    return llarp::SendStatus::Success;
  };

  client.onQueue = [&](const llarp::RouterID& remote, const llarp::ILinkMessage& msg) {
    REQUIRE(remote == firstHop.id());
    if (dynamic_cast<const llarp::RelayUpstreamMessage*>(&msg) != nullptr)
    {
      sawRelayUpstream.store(true);
      clientLogic.dispatch(
          [&client, target, sample, rxid = builtRXID]() -> llarp::runtime::Task<void> {
            uint64_t txid = 0;
            for (const auto& [owner, tx] : client.dht()->impl->pendingHopStatsLookups().tx)
            {
              if (owner.node.Router() == target.id())
              {
                txid = owner.txid;
                break;
              }
            }
            REQUIRE(txid != 0);
            auto got = MakeSignedGot(llarp::dht::Key_t{target.id()}, txid, target, {sample}, rxid);
            std::vector<std::unique_ptr<llarp::dht::IMessage>> replies;
            co_await got.HandleMessage(client.dht(), replies);
          });
    }
    return true;
  };

  const auto result = llarp::test::run_on(
      clientLogic, client.dht()->impl->LookupHopStats(target.id(), peer.id()));

  REQUIRE(sawLRCM.load());
  REQUIRE(sawRelayUpstream.load());
  REQUIRE(result.size() == 1);
  REQUIRE(result[0].from == target.id());
  REQUIRE(result[0].to == peer.id());
  REQUIRE(result[0].successCount == 3);
  REQUIRE(result[0].failCount == 4);
  REQUIRE(result[0].timeoutCount == 2);

  epActor.stop();
}

TEST_CASE_METHOD(
    llarp::test::LlarpTest<>,
    "Router::QueryHopStats applies non-empty results to profiling and ignores empty results",
    "[dht][hopstats]")
{
  llarp::test::TestRouter client;
  auto& clientLogic = client.logicActor();
  const auto target = llarp::test::MakeKeyedRC();
  const auto peer = llarp::test::MakeKeyedRC();
  const auto badRecord = MakeRecord(target.id(), peer.id(), 0, 10, 5);

  client.AddRC(target.rc);
  client.sessions.insert(target.id());

  // First query returns an empty reply: profiling should remain unpopulated (still queryable)
  client.onQueue = [&](const llarp::RouterID&, const llarp::ILinkMessage& msg) {
    const auto* imm = dynamic_cast<const llarp::DHTImmediateMessage*>(&msg);
    REQUIRE(imm != nullptr);
    const auto* find = dynamic_cast<const llarp::dht::FindHopStatsMessage*>(imm->msgs[0].get());
    REQUIRE(find != nullptr);
    const uint64_t txid = find->txid;
    clientLogic.dispatch([&client, txid, target]() -> llarp::runtime::Task<void> {
      auto got = MakeSignedGot(llarp::dht::Key_t{target.id()}, txid, target, {});
      std::vector<std::unique_ptr<llarp::dht::IMessage>> replies;
      co_await got.HandleMessage(client.dht(), replies);
    });
    return true;
  };

  llarp::test::run_on(clientLogic, client.QueryHopStats(target.id(), peer.id()));
  REQUIRE(llarp::test::run_on(
      clientLogic, client.routerProfiling().ShouldQueryHopStats(target.id(), peer.id())));

  // Second query returns failure records: Router::QueryHopStats applies them to profiling
  client.onQueue = [&](const llarp::RouterID&, const llarp::ILinkMessage& msg) {
    const auto* imm = dynamic_cast<const llarp::DHTImmediateMessage*>(&msg);
    REQUIRE(imm != nullptr);
    const auto* find = dynamic_cast<const llarp::dht::FindHopStatsMessage*>(imm->msgs[0].get());
    REQUIRE(find != nullptr);
    const uint64_t txid = find->txid;
    clientLogic.dispatch(
        [&client, txid, target, badRecord]() -> llarp::runtime::Task<void> {
          auto got = MakeSignedGot(llarp::dht::Key_t{target.id()}, txid, target, {badRecord});
          std::vector<std::unique_ptr<llarp::dht::IMessage>> replies;
          co_await got.HandleMessage(client.dht(), replies);
        });
    return true;
  };

  llarp::test::run_on(clientLogic, client.QueryHopStats(target.id(), peer.id()));

  // Remote stats are now cached on routerProfiling()
  REQUIRE_FALSE(llarp::test::run_on(
      clientLogic, client.routerProfiling().ShouldQueryHopStats(target.id(), peer.id())));
  // With one local failure corroborating the remote failure stats, the pair is flagged bad
  llarp::test::run_on(
      clientLogic, client.routerProfiling().MarkPairFail(target.id(), peer.id()));
  REQUIRE(llarp::test::run_on(
      clientLogic, client.routerProfiling().IsBadForPathAfter(target.id(), peer.id())));
}

TEST_CASE_METHOD(
    llarp::test::LlarpTest<>,
    "RelayedRouterLookup::SendReply selects the newest valid RC",
    "[dht]")
{
  llarp::test::TestRouter relay{std::make_shared<llarp::test::FakeEventLoop>(), true};
  relay.transitWorker().Start(1, 1);
  auto& relayLogic = relay.logicActor();
  const auto target = llarp::test::MakeKeyedRC();
  const auto downstream = llarp::test::MakeKeyedRC();

  auto older = target.rc;
  REQUIRE(older.Sign(target.identity));

  // RouterContact::Sign() sets last_updated = time_now_ms(), so ensure newer gets a strictly later
  // timestamp while keeping both signatures valid.
  auto newer = target.rc;
  while (llarp::time_now_ms() <= older.last_updated)
    std::this_thread::yield();
  REQUIRE(newer.Sign(target.identity));
  REQUIRE(older.last_updated < newer.last_updated);

  llarp::PathID_t pathID{};
  pathID.Fill(0x33);
  auto hop = std::make_shared<llarp::path::TransitHop>(relayLogic);
  hop->info.txID = pathID;
  hop->info.rxID = pathID;
  hop->info.upstream = relay.PublicKey();
  hop->info.downstream = downstream.id();
  hop->started = relay.Now();
  hop->lifetime = 10min;
  llarp::Randomize(hop->pathKey);
  llarp::test::run_fn(relayLogic, [&] { relay.pathContext().PutTransitHop(hop); });

  std::promise<void> sentPromise;
  auto sentFuture = sentPromise.get_future();
  std::atomic<bool> sent{false};
  relay.onQueue = [&](const llarp::RouterID&, const llarp::ILinkMessage&) {
    if (not sent.exchange(true, std::memory_order_acq_rel))
      sentPromise.set_value();
    return true;
  };

  llarp::dht::RelayedRouterLookup lookup{pathID, 123, target.id(), relay.dht()->impl.get()};
  lookup.valuesFound = {older, newer};
  llarp::test::run_on(relayLogic, lookup.SendReply());

  // TransitHop::SendRoutingMessage dispatches asynchronously through TransitWorker.
  REQUIRE(sentFuture.wait_for(std::chrono::seconds{2}) == std::future_status::ready);
  REQUIRE(sent.load());
  REQUIRE(lookup.valuesFound.size() == 1);
  REQUIRE(lookup.valuesFound[0].pubkey == target.id());
  REQUIRE(lookup.valuesFound[0].last_updated == newer.last_updated);
}

TEST_CASE_METHOD(
    llarp::test::LlarpTest<>,
    "GotRouterMessage keys pending router lookup by target and RecursiveRouterLookup rejects mismatched RC",
    "[dht]")
{
  llarp::test::TestRouter client;
  auto& clientLogic = client.logicActor();
  const auto askpeer = llarp::test::MakeKeyedRC();
  const auto target = llarp::test::MakeKeyedRC();
  const auto wrong = llarp::test::MakeKeyedRC();

  auto targetRC = target.rc;
  targetRC.last_updated = client.Now();
  REQUIRE(targetRC.Sign(target.identity));

  auto wrongRC = wrong.rc;
  wrongRC.last_updated = client.Now();
  REQUIRE(wrongRC.Sign(wrong.identity));

  const llarp::dht::TXOwner asker{client.dht()->impl->OurKey(), 0};
  const llarp::dht::TXOwner owner{llarp::dht::Key_t{askpeer.id()}, 42};
  auto lookup =
      std::make_shared<llarp::dht::RecursiveRouterLookup>(
          asker, target.id(), client.dht()->impl.get());
  REQUIRE_FALSE(lookup->Validate(wrongRC));
  REQUIRE(lookup->Validate(targetRC));

  llarp::test::run_fn(clientLogic, [&] {
    auto& holder = client.dht()->impl->pendingRouterLookups();
    holder.tx.emplace(owner, lookup);
    holder.waiting.emplace(target.id(), owner);
    holder.timeouts.emplace(target.id(), client.Now() + 15s);
  });

  // Reply containing only an RC for a different router must still complete the pending lookup
  // (keyed by lookup->target) and reject the mismatched RC.
  llarp::dht::GotRouterMessage grm{llarp::dht::Key_t{askpeer.id()}, 42, {wrongRC}, false};
  std::vector<std::unique_ptr<llarp::dht::IMessage>> replies;
  REQUIRE(llarp::test::run_on(clientLogic, grm.HandleMessage(client.dht(), replies)));
  REQUIRE_FALSE(llarp::test::run_fn(clientLogic, [&] {
    return client.dht()->impl->pendingRouterLookups().HasPendingLookupFrom(owner);
  }));
  REQUIRE(lookup->valuesFound.empty());
}

TEST_CASE_METHOD(
    llarp::test::LlarpTest<>,
    "RecursiveRouterLookup::SendReply omits zero-pubkey RC when all candidates fail CheckRC",
    "[dht]")
{
  llarp::test::TestRouter client;
  auto& clientLogic = client.logicActor();
  const auto askerPeer = llarp::test::MakeKeyedRC();
  const auto target = llarp::test::MakeKeyedRC();

  // Corrupt signature after Sign() (Sign() resets last_updated to now) so CheckRC() rejects it.
  auto invalidRC = target.rc;
  REQUIRE(invalidRC.Sign(target.identity));
  invalidRC.signature.data()[0] ^= 0xff;
  REQUIRE_FALSE(invalidRC.Verify(client.Now()));

  std::optional<size_t> sentCount;
  client.onQueue = [&](const llarp::RouterID& remote, const llarp::ILinkMessage& msg) {
    REQUIRE(remote == askerPeer.id());
    const auto* imm = dynamic_cast<const llarp::DHTImmediateMessage*>(&msg);
    REQUIRE(imm != nullptr);
    REQUIRE(imm->msgs.size() == 1);
    const auto* got = dynamic_cast<const llarp::dht::GotRouterMessage*>(imm->msgs[0].get());
    REQUIRE(got != nullptr);
    sentCount = got->foundRCs.size();
    return true;
  };

  llarp::dht::RecursiveRouterLookup lookup{
      llarp::dht::TXOwner{llarp::dht::Key_t{askerPeer.id()}, 77},
      target.id(),
      client.dht()->impl.get()};
  lookup.valuesFound = {invalidRC};
  llarp::test::run_on(clientLogic, lookup.SendReply());

  REQUIRE(lookup.valuesFound.empty());
  REQUIRE(sentCount.has_value());
  REQUIRE(*sentCount == 0);
}

TEST_CASE_METHOD(
    llarp::test::LlarpTest<>,
    "RelayedFindRouterMessage rejects exploratory lookups and invalid target keys",
    "[dht]")
{
  llarp::test::TestRouter relay{std::make_shared<llarp::test::FakeEventLoop>(), true};
  auto& relayLogic = relay.logicActor();
  const auto validTarget = llarp::test::MakeKeyedRC();

  // Exploratory flag must be rejected even with a valid targetKey
  {
    llarp::dht::RelayedFindRouterMessage frm{llarp::dht::Key_t{}};
    frm.exploritory = true;
    frm.targetKey = validTarget.id();
    frm.txid = 1;
    std::vector<std::unique_ptr<llarp::dht::IMessage>> replies;
    REQUIRE_FALSE(llarp::test::run_on(relayLogic, frm.HandleMessage(relay.dht(), replies)));
    REQUIRE(replies.empty());
  }

  // Invalid (zero) targetKey must also be rejected
  {
    llarp::dht::RelayedFindRouterMessage frm{llarp::dht::Key_t{}};
    frm.exploritory = false;
    frm.targetKey.Zero();
    frm.txid = 2;
    std::vector<std::unique_ptr<llarp::dht::IMessage>> replies;
    REQUIRE_FALSE(llarp::test::run_on(relayLogic, frm.HandleMessage(relay.dht(), replies)));
    REQUIRE(replies.empty());
  }
}

TEST_CASE("DHT DecodeMesssage and DecodeMesssageList require type tag A and closing terminators", "[dht]")
{
  using namespace std::string_view_literals;

  // Missing type tag "A"
  REQUIRE(llarp::dht::DecodeMesssage({}, llarp::to_const_span("d1:Ti1ee"sv)) == nullptr);
  // Missing closing 'e'
  REQUIRE(llarp::dht::DecodeMesssage({}, llarp::to_const_span("d1:A1:N1:Ti1e"sv)) == nullptr);
  // Trailing malformed entry after known fields
  REQUIRE(llarp::dht::DecodeMesssage({}, llarp::to_const_span("d1:A1:N1:Ti1e1:Zxx"sv)) == nullptr);

  // Valid message list round-trips
  llarp::dht::FindNameMessage fnm{llarp::dht::Key_t{}, llarp::dht::Key_t{}, 5};
  std::array<byte_t, llarp::dht::MAX_MSG_SIZE> buf{};
  auto storage = std::span<byte_t>{buf};
  auto out = storage;
  llarp::serialize::Encode(out, static_cast<const llarp::dht::IMessage&>(fnm));
  const auto encoded_msg = llarp::span_consumed(storage, out);

  std::vector<byte_t> list_buf;
  list_buf.push_back(static_cast<byte_t>('l'));
  list_buf.insert(list_buf.end(), encoded_msg.begin(), encoded_msg.end());
  list_buf.push_back(static_cast<byte_t>('e'));

  std::vector<llarp::dht::IMessage::Ptr_t> list;
  REQUIRE(llarp::dht::DecodeMesssageList({}, list_buf, list));
  REQUIRE(list.size() == 1);

  // List missing closing 'e' must fail
  list.clear();
  list_buf.pop_back();
  REQUIRE_FALSE(llarp::dht::DecodeMesssageList({}, list_buf, list));

  // List element missing "A" must fail
  list.clear();
  REQUIRE_FALSE(llarp::dht::DecodeMesssageList({}, llarp::to_const_span("ld1:Ti1eee"sv), list));
}
