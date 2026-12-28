#include <llarp/crypto/crypto.hpp>
#include <llarp/crypto/crypto_libsodium.hpp>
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
