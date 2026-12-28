#include <catch2/catch.hpp>

#include <llarp/crypto/crypto.hpp>
#include <llarp/crypto/crypto_libsodium.hpp>
#include <llarp/bootstrap.hpp>
#include <llarp/router_contact.hpp>
#include <llarp/serialize.hpp>
#include <llarp/net/net_int.hpp>
#include <llarp/net/sock_addr.hpp>
#include <llarp/util/time.hpp>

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

  TEST_CASE("RouterContact rejects expired and future-dated RCs", "[RC][RouterContact][expiry]")
  {
    RouterContact rc;

    SecretKey sign;
    cmanager.instance()->identity_keygen(sign);

    SecretKey encr;
    cmanager.instance()->encryption_keygen(encr);

    rc.enckey = encr.toPublic();
    rc.pubkey = sign.toPublic();

    REQUIRE(rc.Sign(sign));
    const auto now = time_now_ms();
    REQUIRE(rc.Verify(now, false));

    const auto expired_now = now + (RouterContact::Lifetime * 10) + 1s;
    REQUIRE(rc.IsExpired(expired_now));
    REQUIRE(rc.Verify(expired_now, true));
    REQUIRE_FALSE(rc.Verify(expired_now, false));

    const auto skewed_now = now - (RouterContact::ClockSkew / 2);
    REQUIRE(rc.Verify(skewed_now, false));

    const auto future_now = now - RouterContact::ClockSkew - 1s;
    REQUIRE(rc.IsExpired(future_now));
    REQUIRE_FALSE(rc.Verify(future_now, true));
    REQUIRE_FALSE(rc.Verify(future_now, false));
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

}  // namespace llarp
