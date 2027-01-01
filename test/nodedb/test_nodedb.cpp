#include <catch2/catch.hpp>

#include <actor_test_util.hpp>

#include <llarp/config/config.hpp>
#include <llarp/crypto/crypto_libsodium.hpp>
#include <llarp/router_contact.hpp>
#include <llarp/nodedb.hpp>
#include <llarp/runtime/actor.hpp>

#include <fstream>
#include <unistd.h>

using llarp_nodedb = llarp::NodeDB;

namespace
{
  struct TempDirGuard
  {
    fs::path dir;

    explicit TempDirGuard(std::string_view prefix)
    {
      dir = fs::temp_directory_path()
          / (std::string{prefix} + "-" + std::to_string(::getpid()) + "-"
             + std::to_string(llarp::time_now_ms().count()));
      fs::create_directories(dir);
    }

    ~TempDirGuard()
    {
      std::error_code ec;
      fs::remove_all(dir, ec);
    }
  };

  llarp::RouterContact
  MakeSignedRC(llarp::sodium::CryptoLibSodium& crypto, uint16_t port, llarp_time_t last_updated)
  {
    llarp::SecretKey id_sk;
    llarp::SecretKey enc_sk;
    crypto.identity_keygen(id_sk);
    crypto.encryption_keygen(enc_sk);

    llarp::RouterContact rc;
    rc.pubkey = id_sk.toPublic();
    rc.enckey = enc_sk.toPublic();
    rc.last_updated = last_updated;
    llarp::AddressInfo ai;
    ai.pubkey = enc_sk.toPublic();
    ai.ip = llarp::net::ExpandV4(llarp::net::ipaddr_ipv4_bits(1, 2, 3, 4));
    ai.port = port;
    ai.dialect = "iwp";
    rc.addrs.push_back(ai);
    REQUIRE(rc.Sign(id_sk));
    return rc;
  }
}  // namespace

TEST_CASE("FindClosestTo returns correct number of elements", "[nodedb][dht]")
{
  llarp::runtime::Actor actor;
  llarp_nodedb nodeDB{fs::current_path(), actor};

  constexpr uint64_t numRCs = 3;
  for (uint64_t i = 0; i < numRCs; ++i)
  {
    llarp::RouterContact rc;
    rc.pubkey.data()[0] = i;
    llarp::test::run_on(actor, nodeDB.Put(rc));
  }

  REQUIRE(numRCs == llarp::test::run_on(actor, nodeDB.NumLoaded()));

  llarp::dht::Key_t key;

  std::vector<llarp::RouterContact> results =
      llarp::test::run_on(actor, nodeDB.FindManyClosestTo(key, 4));

  // we asked for more entries than nodedb had
  REQUIRE(numRCs == results.size());
}

TEST_CASE("FindClosestTo returns properly ordered set", "[nodedb][dht]")
{
  llarp::runtime::Actor actor;
  llarp_nodedb nodeDB{fs::current_path(), actor};

  // insert some RCs: a < b < c
  llarp::RouterContact a;
  a.pubkey.data()[0] = 1;
  llarp::test::run_on(actor, nodeDB.Put(a));

  llarp::RouterContact b;
  b.pubkey.data()[0] = 2;
  llarp::test::run_on(actor, nodeDB.Put(b));

  llarp::RouterContact c;
  c.pubkey.data()[0] = 3;
  llarp::test::run_on(actor, nodeDB.Put(c));

  REQUIRE(3 == llarp::test::run_on(actor, nodeDB.NumLoaded()));

  llarp::dht::Key_t key;

  std::vector<llarp::RouterContact> results =
      llarp::test::run_on(actor, nodeDB.FindManyClosestTo(key, 2));
  REQUIRE(2 == results.size());

  // we xor'ed with 0x0, so order should be a,b,c
  REQUIRE(a.pubkey == results[0].pubkey);
  REQUIRE(b.pubkey == results[1].pubkey);

  llarp::dht::Key_t compKey;
  compKey.Fill(0xFF);

  results = llarp::test::run_on(actor, nodeDB.FindManyClosestTo(compKey, 2));

  // we xor'ed with 0xF...F, so order should be inverted (c,b,a)
  REQUIRE(c.pubkey == results[0].pubkey);
  REQUIRE(b.pubkey == results[1].pubkey);
}

TEST_CASE("NodeDB SaveToDisk and LoadFromDisk round-trip valid RCs and skip corrupt files",
          "[nodedb]")
{
  llarp::sodium::CryptoLibSodium crypto;
  llarp::CryptoManager crypto_mgr{&crypto};
  TempDirGuard tmp{"llarp-nodedb-test"};
  const auto now = llarp::time_now_ms();
  const auto rc1 = MakeSignedRC(crypto, 1090, now);
  const auto rc2 = MakeSignedRC(crypto, 1091, now);

  {
    llarp::runtime::Actor actor;
    llarp_nodedb db{tmp.dir, actor};
    llarp::test::run_on(actor, db.Put(rc1));
    llarp::test::run_on(actor, db.Put(rc2));
    CHECK(llarp::test::run_on(actor, db.NumLoaded()) == 2);
    CHECK(db.NumLoadedApprox() == 2);
    llarp::test::run_on(actor, db.SaveToDisk());
  }

  // Write a corrupt .signed file alongside the saved RCs.
  {
    std::ofstream corrupt{tmp.dir / "corrupt.signed", std::ios::binary};
    corrupt << "d1:k3:bad";
  }

  {
    llarp::runtime::Actor actor;
    llarp_nodedb reloaded{tmp.dir, actor};
    llarp::test::run_on(actor, reloaded.LoadFromDisk());
    CHECK(llarp::test::run_on(actor, reloaded.NumLoaded()) == 2);
    CHECK(llarp::test::run_on(actor, reloaded.Has(rc1.pubkey)));
    CHECK(llarp::test::run_on(actor, reloaded.Has(rc2.pubkey)));
    const auto got1 = llarp::test::run_on(actor, reloaded.Get(rc1.pubkey));
    REQUIRE(got1.has_value());
    CHECK(got1->pubkey == rc1.pubkey);
  }
}

TEST_CASE("NodeDB PutIfNewer, Remove, RemoveStaleRCs, and GetRandom filters", "[nodedb]")
{
  llarp::sodium::CryptoLibSodium crypto;
  llarp::CryptoManager crypto_mgr{&crypto};
  const auto now = llarp::time_now_ms();
  auto rc1 = MakeSignedRC(crypto, 1090, now);
  const auto rc2 = MakeSignedRC(crypto, 1091, now);
  const auto orig_ts = rc1.last_updated;

  llarp::runtime::Actor actor;
  llarp_nodedb db{actor};
  llarp::test::run_on(actor, db.PutIfNewer(rc1));
  llarp::test::run_on(actor, db.PutIfNewer(rc2));
  REQUIRE(llarp::test::run_on(actor, db.NumLoaded()) == 2);

  // Older timestamp must not overwrite existing RC.
  auto older_rc1 = rc1;
  older_rc1.last_updated = orig_ts - 60s;
  llarp::test::run_on(actor, db.PutIfNewer(older_rc1));
  auto cur1 = llarp::test::run_on(actor, db.Get(rc1.pubkey));
  REQUIRE(cur1.has_value());
  CHECK(cur1->last_updated == orig_ts);

  // Newer timestamp must replace existing RC.
  auto newer_rc1 = rc1;
  newer_rc1.last_updated = orig_ts + 60s;
  llarp::test::run_on(actor, db.PutIfNewer(newer_rc1));
  cur1 = llarp::test::run_on(actor, db.Get(rc1.pubkey));
  REQUIRE(cur1.has_value());
  CHECK(cur1->last_updated == orig_ts + 60s);

  // Sync GetRandom filter selects matching RC or returns nullopt.
  const auto match_sync = llarp::test::run_on(
      actor, db.GetRandom([&rc2](const llarp::RouterContact& rc) { return rc.pubkey == rc2.pubkey; }));
  REQUIRE(match_sync.has_value());
  CHECK(match_sync->pubkey == rc2.pubkey);

  const auto none_sync =
      llarp::test::run_on(actor, db.GetRandom([](const llarp::RouterContact&) { return false; }));
  CHECK_FALSE(none_sync.has_value());

  // Coroutine GetRandom filter selects matching RC.
  const auto match_coro = llarp::test::run_on(
      actor,
      db.GetRandom([&rc1](const llarp::RouterContact& rc) -> llarp::runtime::Task<bool> {
        co_return rc.pubkey == rc1.pubkey;
      }));
  REQUIRE(match_coro.has_value());
  CHECK(match_coro->pubkey == rc1.pubkey);

  // RemoveStaleRCs removes non-kept entries inserted before cutoff.
  std::unordered_set<llarp::RouterID> keep{rc2.pubkey};
  llarp::test::run_on(actor, db.RemoveStaleRCs(keep, llarp::time_now_ms() + 1h));
  CHECK_FALSE(llarp::test::run_on(actor, db.Has(rc1.pubkey)));
  CHECK(llarp::test::run_on(actor, db.Has(rc2.pubkey)));

  // Explicit Remove drops remaining RC.
  llarp::test::run_on(actor, db.Remove(rc2.pubkey));
  CHECK(llarp::test::run_on(actor, db.NumLoaded()) == 0);
}
