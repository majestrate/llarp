#include <catch2/catch.hpp>

#include <llarp/crypto/crypto.hpp>
#include <llarp/crypto/crypto_libsodium.hpp>
#include <llarp/bootstrap.hpp>
#include <llarp/router_contact.hpp>
#include <llarp/serialize.hpp>
#include <llarp/net/ip.hpp>
#include <llarp/net/net_int.hpp>
#include <llarp/net/sock_addr.hpp>
#include <llarp/util/time.hpp>

#include <fstream>

namespace
{
  llarp::sodium::CryptoLibSodium crypto;
  llarp::CryptoManager cmanager(&crypto);
}  // namespace

namespace llarp
{

  TEST_CASE("RouterContact Sign and Verify", "[RC][RouterContact][signature][sign][verify]")
  {
    RouterContact rc;

    SecretKey sign;
    cmanager.instance()->identity_keygen(sign);

    SecretKey encr;
    cmanager.instance()->encryption_keygen(encr);

    rc.enckey = encr.toPublic();
    rc.pubkey = sign.toPublic();

    REQUIRE(rc.Sign(sign));
    REQUIRE(rc.Verify(time_now_ms()));
  }

  TEST_CASE("RouterContact rejects zero keys and signatures", "[RC][RouterContact][zero]")
  {
    RouterContact rc;

    SecretKey sign;
    cmanager.instance()->identity_keygen(sign);

    SecretKey encr;
    cmanager.instance()->encryption_keygen(encr);

    rc.enckey = encr.toPublic();
    rc.pubkey = sign.toPublic();

    REQUIRE(rc.Sign(sign));
    REQUIRE(rc.Verify(time_now_ms()));

    RouterContact zeroPub = rc;
    zeroPub.pubkey.Zero();
    REQUIRE_FALSE(zeroPub.Verify(time_now_ms()));

    RouterContact smallOrderPub = rc;
    smallOrderPub.pubkey.Zero();
    smallOrderPub.pubkey.data()[0] = 1;
    REQUIRE_FALSE(smallOrderPub.Verify(time_now_ms()));

    RouterContact zeroEnc = rc;
    zeroEnc.enckey.Zero();
    REQUIRE_FALSE(zeroEnc.Sign(sign));
    REQUIRE_FALSE(zeroEnc.Verify(time_now_ms()));

    RouterContact zeroSig = rc;
    zeroSig.signature.Zero();
    REQUIRE_FALSE(zeroSig.Verify(time_now_ms()));

    RouterContact zeroAddr = rc;
    AddressInfo addr;
    addr.dialect = "iwp";
    addr.fromSockAddr(SockAddr{1, 1, 1, 1, huint16_t{1090}});
    addr.rank = 1;
    addr.pubkey.Zero();
    zeroAddr.addrs.push_back(addr);
    REQUIRE_FALSE(zeroAddr.Sign(sign));
    REQUIRE_FALSE(zeroAddr.Verify(time_now_ms()));
  }

  TEST_CASE("RouterContact Decode Version 1", "[RC][RouterContact][V1]")
  {
    RouterContact rc;

    SecretKey sign;
    cmanager.instance()->identity_keygen(sign);

    SecretKey encr;
    cmanager.instance()->encryption_keygen(encr);

    rc.version = 1;

    rc.enckey = encr.toPublic();
    rc.pubkey = sign.toPublic();

    REQUIRE(rc.Sign(sign));

    std::array<byte_t, 5000> encoded_buffer;
    auto encoded_llarp_storage = std::span<byte_t>(encoded_buffer);
    auto encoded_llarp = encoded_llarp_storage;

    REQUIRE_NOTHROW(serialize::Encode(encoded_llarp, rc));

    encoded_llarp = llarp::span_consumed(encoded_llarp_storage, encoded_llarp);

    RouterContact decoded_rc;

    auto encoded_view = span_const_cast(encoded_llarp);
    REQUIRE_NOTHROW(serialize::Decode(encoded_view, decoded_rc));

    REQUIRE(decoded_rc.Verify(time_now_ms()));

    REQUIRE(decoded_rc == rc);
  }

  TEST_CASE("RouterContact Decode Mixed Versions", "[RC][RouterContact]")
  {
    RouterContact rc1, rc2, rc3, rc4;

    rc1.version = 0;
    rc2.version = 1;
    rc3.version = 0;
    rc4.version = 1;

    SecretKey sign1, sign2, sign3, sign4;
    cmanager.instance()->identity_keygen(sign1);
    cmanager.instance()->identity_keygen(sign2);
    cmanager.instance()->identity_keygen(sign3);
    cmanager.instance()->identity_keygen(sign4);

    SecretKey encr1, encr2, encr3, encr4;
    cmanager.instance()->encryption_keygen(encr1);
    cmanager.instance()->encryption_keygen(encr2);
    cmanager.instance()->encryption_keygen(encr3);
    cmanager.instance()->encryption_keygen(encr4);

    rc1.enckey = encr1.toPublic();
    rc2.enckey = encr2.toPublic();
    rc3.enckey = encr3.toPublic();
    rc4.enckey = encr4.toPublic();
    rc1.pubkey = sign1.toPublic();
    rc2.pubkey = sign2.toPublic();
    rc3.pubkey = sign3.toPublic();
    rc4.pubkey = sign4.toPublic();

    REQUIRE(rc1.Sign(sign1));
    REQUIRE(rc2.Sign(sign2));
    REQUIRE(rc3.Sign(sign3));
    REQUIRE(rc4.Sign(sign4));

    BootstrapList rc_list;
    rc_list.insert(rc1);
    rc_list.insert(rc2);
    rc_list.insert(rc3);
    rc_list.insert(rc4);

    std::array<byte_t, 20000> encoded_buffer;
    auto encoded_llarp_storage = std::span<byte_t>(encoded_buffer);
    auto encoded_llarp = encoded_llarp_storage;

    REQUIRE_NOTHROW(serialize::Encode(encoded_llarp, rc_list));
    encoded_llarp = llarp::span_consumed(encoded_llarp_storage, encoded_llarp);

    BootstrapList rc_list_out;

    auto encoded_view = span_const_cast(encoded_llarp);
    REQUIRE_NOTHROW(serialize::Decode(encoded_view, rc_list_out));

    REQUIRE(rc_list == rc_list_out);
  }

  TEST_CASE("RouterContact and BootstrapList reject empty spans safely", "[RC][RouterContact]")
  {
    std::span<const byte_t> empty{};
    RouterContact rc;
    CHECK_THROWS(serialize::Decode(empty, rc));

    BootstrapList bl;
    CHECK_THROWS(serialize::Decode(empty, bl));
  }

  TEST_CASE("RouterContact::Clear clears signed_bt_dict", "[RC][RouterContact]")
  {
    RouterContact rc;
    SecretKey sign;
    cmanager.instance()->identity_keygen(sign);
    SecretKey encr;
    cmanager.instance()->encryption_keygen(encr);
    rc.enckey = encr.toPublic();
    rc.pubkey = sign.toPublic();
    REQUIRE(rc.Sign(sign));
    rc.signed_bt_dict = "d4:testi1ee";
    rc.netID = NetID(reinterpret_cast<const byte_t*>("custom01"));
    REQUIRE_FALSE(rc.signed_bt_dict.empty());
    REQUIRE_FALSE(rc.FromOurNetwork());

    rc.Clear();
    REQUIRE(rc.signed_bt_dict.empty());
    REQUIRE(rc.FromOurNetwork());
  }

  TEST_CASE("BootstrapList AddFromFile loads valid files and rejects missing or corrupt files",
            "[RC][Bootstrap]")
  {
    const auto tmp_dir = fs::temp_directory_path()
        / ("llarp-bootstrap-test-" + std::to_string(time_now_ms().count()));
    fs::create_directories(tmp_dir);
    struct Cleanup
    {
      fs::path p;
      ~Cleanup()
      {
        std::error_code ec;
        fs::remove_all(p, ec);
      }
    } cleanup{tmp_dir};

    RouterContact rc;
    SecretKey sign;
    SecretKey encr;
    cmanager.instance()->identity_keygen(sign);
    cmanager.instance()->encryption_keygen(encr);
    rc.enckey = encr.toPublic();
    rc.pubkey = sign.toPublic();
    REQUIRE(rc.Sign(sign));

    BootstrapList orig;
    orig.insert(rc);

    std::array<byte_t, 4096> raw{};
    auto buf = std::span<byte_t>{raw};
    serialize::Encode(buf, orig);
    const auto encoded = span_consumed(std::span<byte_t>{raw}, buf);

    const auto valid_path = tmp_dir / "bootstrap.signed";
    {
      std::ofstream out{valid_path, std::ios::binary};
      out.write(
          reinterpret_cast<const char*>(encoded.data()),
          static_cast<std::streamsize>(encoded.size()));
    }

    BootstrapList loaded;
    REQUIRE_NOTHROW(loaded.AddFromFile(valid_path));
    CHECK(loaded.size() == 1);
    CHECK(loaded.count(rc) == 1);

    const auto corrupt_path = tmp_dir / "corrupt.signed";
    {
      std::ofstream out{corrupt_path, std::ios::binary};
      out << "d1:k3:bad";
    }
    BootstrapList bad_loaded;
    CHECK_THROWS(bad_loaded.AddFromFile(corrupt_path));
    CHECK_THROWS(bad_loaded.AddFromFile(tmp_dir / "does-not-exist.signed"));

    const auto fallbacks = load_bootstrap_fallbacks();
    CHECK(fallbacks.count("lokinet") == 1);
    CHECK(fallbacks.count("testnet") == 1);
  }

  TEST_CASE("RouterContact expiry, OtherIsNewer, IsPublicRouter, and Verify tamper checks",
            "[RC][RouterContact]")
  {
    RouterContact rc;
    SecretKey sign;
    SecretKey encr;
    cmanager.instance()->identity_keygen(sign);
    cmanager.instance()->encryption_keygen(encr);
    rc.enckey = encr.toPublic();
    rc.pubkey = sign.toPublic();
    REQUIRE(rc.Sign(sign));

    // Without public AddressInfo, IsPublicRouter is false.
    CHECK_FALSE(rc.IsPublicRouter());

    AddressInfo ai;
    ai.pubkey = encr.toPublic();
    ai.ip = SockAddr{1, 2, 3, 4, huint16_t{1090}}.getIPv6();
    ai.port = 1090;
    ai.dialect = "iwp";
    rc.addrs.push_back(ai);
    rc.routerVersion = RouterVersion{VERSION, constants::proto_version};
    REQUIRE(rc.Sign(sign));
    CHECK(rc.IsPublicRouter());

    const auto now = rc.last_updated;
    CHECK(rc.Verify(now));
    CHECK_FALSE(rc.IsExpired(now));
    CHECK(rc.IsExpired(now + RouterContact::Lifetime * 10));
    CHECK(rc.TimeUntilExpires(now) > 0s);
    CHECK(rc.TimeUntilExpires(now + RouterContact::Lifetime + 1s) == 0s);

    // OtherIsNewer compares last_updated timestamps.
    RouterContact newer = rc;
    newer.last_updated = rc.last_updated + 10s;
    CHECK(rc.OtherIsNewer(newer));
    CHECK_FALSE(newer.OtherIsNewer(rc));

    // Wrong NetID fails Verify.
    RouterContact wrong_net = rc;
    wrong_net.netID = NetID(reinterpret_cast<const byte_t*>("wrongnet"));
    CHECK_FALSE(wrong_net.Verify(now));

    // Tampering with signed AddressInfo port invalidates signature.
    RouterContact tampered = rc;
    tampered.addrs[0].port = 1091;
    CHECK_FALSE(tampered.Verify(now));
  }

}  // namespace llarp
