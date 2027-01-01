#include <llarp/crypto/crypto.hpp>
#include <llarp/crypto/crypto_libsodium.hpp>
#include <llarp/serialize.hpp>
#include <llarp/service/identity.hpp>
#include <llarp/service/protocol.hpp>
#include <llarp/util/aligned.hpp>

#include <catch2/catch.hpp>
#include <deque>

using namespace llarp;

TEST_CASE("protocol messages must match the verified session sender")
{
  sodium::CryptoLibSodium crypto_impl;
  CryptoManager manager(&crypto_impl);

  service::Identity alice;
  service::Identity mallory;
  alice.RegenerateKeys();
  mallory.RegenerateKeys();

  service::ProtocolMessage honest;
  honest.sender = alice.pub;
  honest.proto = service::ProtocolType::TrafficV4;

  service::ProtocolMessage spoofed = honest;
  spoofed.sender = mallory.pub;

  CHECK(service::ProtocolMessage::MessagesFromSender(
      std::span<const service::ProtocolMessage>{&honest, 1}, alice.pub));
  CHECK(not service::ProtocolMessage::MessagesFromSender(
      std::span<const service::ProtocolMessage>{&spoofed, 1}, alice.pub));

  std::array<service::ProtocolMessage, 2> mixed{honest, spoofed};
  CHECK(not service::ProtocolMessage::MessagesFromSender(mixed, alice.pub));
}

TEST_CASE("established session decrypt still accepts same-sender lists")
{
  sodium::CryptoLibSodium crypto_impl;
  CryptoManager manager(&crypto_impl);

  service::Identity alice;
  alice.RegenerateKeys();

  SharedSecret sessionKey{};
  Randomize(sessionKey);

  service::ProtocolMessage first;
  first.sender = alice.pub;
  first.proto = service::ProtocolType::Control;
  first.PutBuffer(std::span<const byte_t>{reinterpret_cast<const byte_t*>("one"), 3});

  service::ProtocolMessage second = first;
  second.PutBuffer(std::span<const byte_t>{reinterpret_cast<const byte_t*>("two"), 3});

  std::deque<service::ProtocolMessage> msgs{first, second};
  service::ProtocolFrame frame;
  Randomize(frame.N);
  REQUIRE(frame.EncryptAndSign(msgs, sessionKey, alice));
  REQUIRE(frame.Verify(alice.pub));

  std::vector<service::ProtocolMessage> decoded;
  REQUIRE(frame.DecryptPayloadInto(sessionKey, decoded));
  REQUIRE(decoded.size() == 2);
  CHECK(service::ProtocolMessage::MessagesFromSender(decoded, alice.pub));
}

TEST_CASE("ProtocolFrame::EncryptAndSign rejects empty message batches", "[service][protocol]")
{
  sodium::CryptoLibSodium crypto_impl;
  CryptoManager manager(&crypto_impl);

  service::Identity alice;
  alice.RegenerateKeys();

  SharedSecret sessionKey{};
  Randomize(sessionKey);

  std::deque<service::ProtocolMessage> empty;
  service::ProtocolFrame frame;
  Randomize(frame.N);
  CHECK_FALSE(frame.EncryptAndSign(empty, sessionKey, alice));
}

TEST_CASE("ProtocolFrame Verify and Decrypt reject wrong keys and tampered fields",
          "[service][protocol]")
{
  sodium::CryptoLibSodium crypto_impl;
  CryptoManager manager(&crypto_impl);

  service::Identity alice;
  service::Identity bob;
  alice.RegenerateKeys();
  bob.RegenerateKeys();

  SharedSecret sessionKey{};
  SharedSecret wrongKey{};
  Randomize(sessionKey);
  Randomize(wrongKey);

  service::ProtocolMessage msg;
  msg.sender = alice.pub;
  msg.proto = service::ProtocolType::TrafficV4;
  msg.PutBuffer(std::span<const byte_t>{reinterpret_cast<const byte_t*>("hello"), 5});

  std::deque<service::ProtocolMessage> msgs{msg};
  service::ProtocolFrame frame;
  Randomize(frame.N);
  REQUIRE(frame.EncryptAndSign(msgs, sessionKey, alice));
  REQUIRE(frame.Verify(alice.pub));

  // Wrong sender pubkey fails signature verification.
  CHECK_FALSE(frame.Verify(bob.pub));

  // Tampered nonce fails signature verification.
  auto bad_nonce = frame;
  bad_nonce.N.data()[0] ^= byte_t{0x01};
  CHECK_FALSE(bad_nonce.Verify(alice.pub));

  // Tampered ciphertext fails signature verification.
  auto bad_ct = frame;
  REQUIRE_FALSE(bad_ct.D.empty());
  bad_ct.D.data()[0] ^= byte_t{0x80};
  CHECK_FALSE(bad_ct.Verify(alice.pub));

  // Wrong session key fails decryption cleanly.
  std::vector<service::ProtocolMessage> out;
  CHECK_FALSE(frame.DecryptPayloadInto(wrongKey, out));
  CHECK(out.empty());

  // Corrupted ciphertext fails decryption cleanly.
  CHECK_FALSE(bad_ct.DecryptPayloadInto(sessionKey, out));
}

TEST_CASE("IntroSet and EncryptedIntroSet enforce expiry, non-empty intros, and key binding",
          "[service][introset]")
{
  sodium::CryptoLibSodium crypto_impl;
  CryptoManager manager(&crypto_impl);

  service::Identity alice;
  service::Identity bob;
  alice.RegenerateKeys();
  bob.RegenerateKeys();

  const auto now = time_now_ms();
  service::IntroSet iset;
  iset.addressKeys = alice.pub;
  iset.timestampSignedAt = now;

  // Empty intro list fails verification.
  CHECK_FALSE(iset.Verify(now));

  service::Introduction intro;
  intro.router.Fill(0xA1);
  intro.pathID.Fill(0xB2);
  intro.expiresAt = now + 5min;
  iset.intros.push_back(intro);
  std::ranges::copy(
      std::span{pq_keypair_to_public(alice.pq), iset.sntrupKey.size()}, iset.sntrupKey.begin());

  // Sign the inner IntroSet before encrypting and signing the outer EncryptedIntroSet.
  {
    std::array<byte_t, service::MAX_INTROSET_SIZE> tmp{};
    auto storage = std::span<byte_t>{tmp};
    auto buf = storage;
    iset.signature.Zero();
    serialize::Encode(buf, iset);
    REQUIRE(alice.Sign(iset.signature, llarp::span_consumed(storage, buf)));
  }
  REQUIRE(iset.Verify(now));

  const auto enc = alice.EncryptAndSignIntroSet(iset, now);
  REQUIRE(enc.has_value());
  CHECK(enc->Verify(now));
  CHECK_FALSE(enc->IsExpired(now));

  // Decrypting with the rightful root pubkey succeeds and preserves intros.
  const PubKey alice_root{alice.pub.Addr().as_array()};
  const PubKey bob_root{bob.pub.Addr().as_array()};
  const auto dec = enc->MaybeDecrypt(alice_root);
  REQUIRE(dec.has_value());
  CHECK(dec->Verify(now));
  REQUIRE(dec->intros.size() == 1);
  CHECK(dec->intros[0].router == intro.router);

  // Decrypting with a different identity's root pubkey fails.
  CHECK_FALSE(enc->MaybeDecrypt(bob_root).has_value());

  // Tampering with EncryptedIntroSet payload invalidates its signature.
  auto tampered = *enc;
  REQUIRE_FALSE(tampered.introsetPayload.empty());
  tampered.introsetPayload[0] ^= byte_t{0x01};
  CHECK_FALSE(tampered.Verify(now));

  // Far-future check sees the IntroSet as expired.
  CHECK(dec->IsExpired(now + 20min));
  CHECK_FALSE(dec->Verify(now + 20min));
}
