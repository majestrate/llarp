#include <llarp_test.hpp>
#include <test_util.hpp>
#include <llarp/crypto/encrypted_frame.hpp>
#include <llarp/crypto/crypto.hpp>
#include <llarp/crypto/crypto_libsodium.hpp>
#include <llarp/messages/relay_commit.hpp>
#include <llarp/serialize.hpp>
#include <catch2/catch.hpp>

using namespace ::llarp;

using EncryptedFrame = EncryptedFrame;
using SecretKey = SecretKey;
using PubKey = PubKey;
using LRCR = LR_CommitRecord;

class FrameTest : public test::LlarpTest<>
{
 public:
  FrameTest() : test::LlarpTest<>{}
  {
    auto crypto = CryptoManager::instance();
    crypto->encryption_keygen(alice);
    crypto->encryption_keygen(bob);
  }

  SecretKey alice, bob;
};

TEST_CASE_METHOD(FrameTest, "Frame crypto")
{
  EncryptedFrame f{256};
  f.Fill(0);
  LRCR record{};
  record.nextHop.Fill(1);
  record.tunnelNonce.fill(2);
  record.rxid.Fill(3);
  record.txid.Fill(4);

  auto payload = f.Buffer().subspan(EncryptedFrameOverheadSize);
  auto buf = payload;

  REQUIRE_NOTHROW(serialize::Encode(buf, record));
  // encrypt to alice
  REQUIRE(f.EncryptInPlace(alice, bob.toPublic()));

  // decrypt from alice
  REQUIRE(f.DecryptInPlace(bob));

  LRCR otherRecord;
  // Decode from the start of the payload. Encode advanced `buf` past the record.
  auto read = span_const_cast(payload);
  REQUIRE_NOTHROW(serialize::Decode(read, otherRecord));
  REQUIRE(otherRecord == record);
}
