#include <llarp/crypto/crypto_libsodium.hpp>
#include <llarp/service/address.hpp>
#include <llarp/service/info.hpp>

#include <catch2/catch.hpp>

TEST_CASE("Address", "[Address]")
{
  const std::string snode = "8zfiwpgonsu5zpddpxwdurxyb19x6r96xy4qbikff99jwsziws9y.snode";
  const std::string loki = "7okic5x5do3uh3usttnqz9ek3uuoemdrwzto1hciwim9f947or6y.loki";
  const std::string sub = "lokinet.test";
  const std::string invalid = "7okic5x5do3uh3usttnqz9ek3uuoemdrwzto1hciwim9f947or6y.net";
  llarp::service::Address addr;

  SECTION("Parse bad TLD")
  {
    REQUIRE_FALSE(addr.FromString(snode, ".net"));
    REQUIRE_FALSE(addr.FromString(invalid, ".net"));
  }

  SECTION("Parse bad TLD appened on end")
  {
    const std::string bad = loki + ".net";
    REQUIRE_FALSE(addr.FromString(bad, ".net"));
  }

  SECTION("Parse bad TLD appened on end with subdomain")
  {
    const std::string bad = sub + "." + loki + ".net";
    REQUIRE_FALSE(addr.FromString(bad, ".net"));
  }

  SECTION("Parse SNode not Loki")
  {
    REQUIRE(addr.FromString(snode, ".snode"));
    REQUIRE_FALSE(addr.FromString(snode, ".loki"));
  }

  SECTION("Parse Loki not SNode")
  {
    REQUIRE_FALSE(addr.FromString(loki, ".snode"));
    REQUIRE(addr.FromString(loki, ".loki"));
  }

  SECTION("Parse Loki with subdomain")
  {
    const std::string addr_str = sub + "." + loki;
    REQUIRE(addr.FromString(addr_str, ".loki"));
    REQUIRE(addr.subdomain == sub);
    REQUIRE(addr.ToString() == addr_str);
  };

  SECTION("Parse SNode with subdomain")
  {
    const std::string addr_str = sub + "." + snode;
    REQUIRE(addr.FromString(addr_str, ".snode"));
    REQUIRE(addr.subdomain == sub);
    REQUIRE(addr.ToString(".snode") == addr_str);
  }

  SECTION("Reject empty, malformed base32, and wrong-length addresses")
  {
    CHECK_FALSE(addr.FromString("", ".loki"));
    CHECK_FALSE(addr.FromString(".loki", ".loki"));
    CHECK_FALSE(addr.FromString("short.loki", ".loki"));
    CHECK_FALSE(addr.FromString(std::string(60, 'a') + ".loki", ".loki"));
    // 'l' and 'v' are invalid in z-base32 (and uppercase/punctuation too)
    CHECK_FALSE(addr.FromString(std::string(52, '!') + ".loki", ".loki"));

    llarp::service::Address zero_addr;
    CHECK(zero_addr.IsZero());
  }
}

TEST_CASE("ServiceInfo Update, VanityNonce, CalculateAddress, and Verify", "[service][info]")
{
  llarp::sodium::CryptoLibSodium crypto;
  llarp::CryptoManager crypto_mgr{&crypto};

  llarp::SecretKey sign_sk;
  llarp::SecretKey enc_sk;
  crypto.identity_keygen(sign_sk);
  crypto.encryption_keygen(enc_sk);

  llarp::service::ServiceInfo info;
  REQUIRE(info.Update(sign_sk.toPublic(), enc_sk.toPublic()));
  CHECK(info.EncryptionPublicKey() == enc_sk.toPublic());
  CHECK(info.Name().ends_with(".loki"));

  std::array<byte_t, 32> calc{};
  REQUIRE(info.CalculateAddress(calc));
  CHECK(calc == info.Addr().as_array());

  // Updating with a VanityNonce distinguishes ServiceInfo equality while keeping the same signkey
  // address.
  llarp::service::VanityNonce vanity{};
  vanity.fill(0x42);
  llarp::service::ServiceInfo vanity_info;
  REQUIRE(vanity_info.Update(sign_sk.toPublic(), enc_sk.toPublic(), vanity));
  CHECK(vanity_info != info);
  CHECK(vanity_info.Addr() == info.Addr());

  // Verify accepts valid signature, rejects tampered payload, and rejects zero signing key.
  const std::array<byte_t, 4> payload{byte_t{'t'}, byte_t{'e'}, byte_t{'s'}, byte_t{'t'}};
  llarp::Signature sig{};
  REQUIRE(crypto.sign(sig, sign_sk, payload));
  CHECK(info.Verify(payload, sig));

  auto tampered = payload;
  tampered[0] ^= byte_t{0x01};
  CHECK_FALSE(info.Verify(tampered, sig));

  llarp::PubKey zero_pk{};
  zero_pk.Zero();
  llarp::service::ServiceInfo zero_info;
  REQUIRE(zero_info.Update(zero_pk, enc_sk.toPublic()));
  CHECK_FALSE(zero_info.Verify(payload, sig));
}
