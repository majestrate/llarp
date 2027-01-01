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

TEST_CASE("CryptoLibSodium DH, transport DH, subkey derivation, XChaCha20, and PQ failure paths",
          "[crypto]")
{
  llarp::sodium::CryptoLibSodium crypto;

  // Path DH client/server symmetry and nonce sensitivity.
  llarp::SecretKey alice_sk;
  llarp::SecretKey bob_sk;
  crypto.encryption_keygen(alice_sk);
  crypto.encryption_keygen(bob_sk);
  llarp::KeyExchangeNonce kex_nonce;
  crypto.randomize(kex_nonce);

  llarp::SharedSecret alice_ss{};
  llarp::SharedSecret bob_ss{};
  REQUIRE(crypto.dh_client(alice_ss, bob_sk.toPublic(), alice_sk, kex_nonce));
  REQUIRE(crypto.dh_server(bob_ss, alice_sk.toPublic(), bob_sk, kex_nonce));
  CHECK(alice_ss == bob_ss);

  auto bad_nonce = kex_nonce;
  bad_nonce.data()[0] ^= byte_t{0x01};
  llarp::SharedSecret mismatch_ss{};
  REQUIRE(crypto.dh_server(mismatch_ss, alice_sk.toPublic(), bob_sk, bad_nonce));
  CHECK(mismatch_ss != alice_ss);

  // Zero peer pubkey must be rejected by DH.
  llarp::PubKey zero_pk{};
  zero_pk.Zero();
  CHECK_FALSE(crypto.dh_client(mismatch_ss, zero_pk, alice_sk, kex_nonce));

  // Transport DH client/server symmetry.
  llarp::TunnelNonce t_nonce{};
  crypto.randomize(t_nonce);
  llarp::SharedSecret t_alice{};
  llarp::SharedSecret t_bob{};
  REQUIRE(crypto.transport_dh_client(t_alice, bob_sk.toPublic(), alice_sk, t_nonce));
  REQUIRE(crypto.transport_dh_server(t_bob, alice_sk.toPublic(), bob_sk, t_nonce));
  CHECK(t_alice == t_bob);

  // Subkey derivation: derived private key signs, derived public key verifies.
  llarp::SecretKey root_sk;
  crypto.identity_keygen(root_sk);
  llarp::PrivateKey sub_sk{};
  llarp::PubKey sub_pk{};
  llarp::PubKey other_sub_pk{};
  REQUIRE(crypto.derive_subkey_private(sub_sk, root_sk, 7));
  REQUIRE(crypto.derive_subkey(sub_pk, root_sk.toPublic(), 7));
  REQUIRE(crypto.derive_subkey(other_sub_pk, root_sk.toPublic(), 8));

  const std::array<byte_t, 5> msg{byte_t{'h'}, byte_t{'e'}, byte_t{'l'}, byte_t{'l'}, byte_t{'o'}};
  llarp::Signature sig{};
  REQUIRE(crypto.sign(sig, sub_sk, msg));
  CHECK(crypto.verify(sub_pk, msg, sig));
  CHECK_FALSE(crypto.verify(other_sub_pk, msg, sig));

  // XChaCha20 stream cipher round-trip and wrong-nonce mismatch.
  std::vector<byte_t> plain{byte_t{1}, byte_t{2}, byte_t{3}, byte_t{4}, byte_t{5}, byte_t{6}};
  auto buf = plain;
  REQUIRE(crypto.xchacha20(buf, alice_ss, t_nonce));
  CHECK(buf != plain);
  REQUIRE(crypto.xchacha20(buf, alice_ss, t_nonce));
  CHECK(buf == plain);

  // PQ decrypt with wrong secret key is explicitly rejected.
  llarp::PQKeyPair pq1;
  llarp::PQKeyPair pq2;
  crypto.pqe_keygen(pq1);
  crypto.pqe_keygen(pq2);
  llarp::PQCipherBlock ctext{};
  llarp::SharedSecret pq_enc_ss{};
  llarp::SharedSecret pq_wrong_ss{};
  llarp::PQPubKey pq1_pub{};
  std::ranges::copy(
      std::span{llarp::pq_keypair_to_public(pq1), pq1_pub.size()}, pq1_pub.begin());
  REQUIRE(crypto.pqe_encrypt(ctext, pq_enc_ss, pq1_pub));
  CHECK_FALSE(crypto.pqe_decrypt(ctext, pq_wrong_ss, llarp::pq_keypair_to_secret(pq2)));
}
