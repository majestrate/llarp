#include <llarp/crypto/crypto_libsodium.hpp>

#include <iostream>
#include <set>

#include <catch2/catch.hpp>
#include <algorithm>

using namespace llarp;

TEST_CASE("Identity key")
{
  llarp::sodium::CryptoLibSodium crypto;
  SecretKey secret;
  crypto.identity_keygen(secret);

  SECTION("Keygen")
  {
    REQUIRE_FALSE(secret.IsZero());
    REQUIRE(secret.toPublic().IsValidIdentity());
  }

  SECTION("Reject zero and small-order identity keys")
  {
    PubKey zero;
    REQUIRE_FALSE(zero.IsValidIdentity());

    PubKey identityPoint;
    identityPoint.data()[0] = 1;
    REQUIRE_FALSE(identityPoint.IsValidIdentity());

    RouterID zeroRouter;
    REQUIRE(zeroRouter.ToString() == "yyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyy.snode");
    REQUIRE_FALSE(zeroRouter.IsValidIdentity());
    REQUIRE(RouterID{secret.toPublic()}.IsValidIdentity());
  }

  SECTION("Sign-verify")
  {
    AlignedBuffer<32> random;
    Randomize(random);
    Signature sig;
    const PubKey pk = secret.toPublic();

    const std::span<byte_t> buf(random.data(), random.size());
    REQUIRE(crypto.sign(sig, secret, buf));
    REQUIRE(crypto.verify(pk, buf, sig));
    Randomize(random);
    // mangle body
    REQUIRE_FALSE(crypto.verify(pk, buf, sig));
  }
}

TEST_CASE("PQ crypto")
{
  llarp::sodium::CryptoLibSodium crypto;
  PQKeyPair keys;
  crypto.pqe_keygen(keys);
  PQCipherBlock block;
  SharedSecret shared, otherShared;
  auto c = &crypto;

  REQUIRE(keys.size() == PQ_KEYPAIRSIZE);
  PQPubKey pk{};
  std::ranges::copy(std::span{pq_keypair_to_public(keys), pk.size()}, pk.begin());
  REQUIRE(c->pqe_encrypt(block, shared, pk));
  REQUIRE(c->pqe_decrypt(block, otherShared, pq_keypair_to_secret(keys)));
  REQUIRE(otherShared == shared);
}

#ifdef HAVE_CRYPT

TEST_CASE("passwd hash valid")
{
  llarp::sodium::CryptoLibSodium crypto;

  // poggers password hashes
  std::set<std::string> valid_hashes;
  // UNIX DES
  valid_hashes.emplace("CVu85Ms694POo");
  // sha256 salted
  valid_hashes.emplace(
      "$5$cIghotiBGjfPC7Fu$"
      "TXXxPhpUcEiF9tMnjhEVJFi9AlNDSkNRQFTrXPQTKS9");
  // sha512 salted
  valid_hashes.emplace(
      "$6$qB77ms3wCIo.xVKP$Hl0RLuDgWNmIW4s."
      "5KUbFmnauoTfrWSPJzDCD8ZTSSfwRbMgqgG6F9y3K.YEYVij8g/"
      "Js0DRT2RhgXoX0sHGb.");

  for (const auto& hash : valid_hashes)
  {
    // make sure it is poggers ...
    REQUIRE(crypto.check_passwd_hash(hash, "poggers"));
    // ... and not inscrutible
    REQUIRE(not crypto.check_passwd_hash(hash, "inscrutible"));
  }
}

TEST_CASE("passwd hash malformed")
{
  llarp::sodium::CryptoLibSodium crypto;

  std::set<std::string> invalid_hashes = {
      "",
      "$",
      "*0",
      "*1",
      "stevejobs",
      "$JKEDbzgzym1N6",  // crypt() for "stevejobs" with a $ at the begining
      "$0$zero$AAAAAAAAAAA",
      "$$$AAAAAAAAAAAA",
      "$LIGMA$BALLS$LMAOOOOOOOOOOOOOOOOOOOOOOOOOOOOOO."};
  for (const auto& hash : invalid_hashes)
    REQUIRE(not crypto.check_passwd_hash(hash, "stevejobs"));

  // Valid salt with altered digest (same length, different content) must fail.
  REQUIRE(not crypto.check_passwd_hash(
      "$5$cIghotiBGjfPC7Fu$TXXxPhpUcEiF9tMnjhEVJFi9AlNDSkNRQFTrXPQTKS8", "poggers"));
  // Valid hash with trailing extra character must fail.
  REQUIRE(not crypto.check_passwd_hash(
      "$5$cIghotiBGjfPC7Fu$TXXxPhpUcEiF9tMnjhEVJFi9AlNDSkNRQFTrXPQTKS9x", "poggers"));
  // Legacy DES hash with altered digest must fail.
  REQUIRE(not crypto.check_passwd_hash("CVu85Ms694POx", "poggers"));
}

#endif
