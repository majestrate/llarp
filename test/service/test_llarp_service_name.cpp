#include <catch2/catch.hpp>
#include <llarp/crypto/crypto_libsodium.hpp>
#include <llarp/service/name.hpp>
#include <llarp/encoding/hex.hpp>
#include <algorithm>

using namespace std::literals;

TEST_CASE("Test LNS name decrypt", "[lns]")
{
  llarp::sodium::CryptoLibSodium crypto;
  constexpr auto recordhex = "0ba76cbfdb6dc8f950da57ae781912f31c8ad0c55dbf86b88cb0391f563261a9656571a817be4092969f8a78ee0fcee260424acb4a1f4bbdd27348b71de006b6152dd04ed11bf3c4"sv;
  const auto recordbin = llarp::from_hex(llarp::to_const_span(recordhex));
  CHECK(not recordbin.empty());
  llarp::SymmNonce n{};
  std::vector<byte_t> ciphertext{};
  const auto len = recordbin.size() - n.size();
  std::ranges::copy(std::span{recordbin.data() + len, n.size()}, n.data());
  std::ranges::copy(std::span{recordbin.data(), len}, std::back_inserter(ciphertext));
  const auto maybe = crypto.maybe_decrypt_name(std::string_view{reinterpret_cast<const char *>(ciphertext.data()), ciphertext.size()}, n, "jason.loki");
  CHECK(maybe.has_value());
  const llarp::service::Address addr{*maybe};
  CHECK(addr.ToString() == "azfoj73snr9f3neh5c6sf7rtbaeabyxhr1m4un5aydsmsrxo964o.loki");
}


TEST_CASE("Test LNS validity", "[lns]")
{
  CHECK(not llarp::service::NameIsValid("loki.loki"));
  CHECK(not llarp::service::NameIsValid("snode.loki"));
  CHECK(not llarp::service::NameIsValid("localhost.loki"));
  CHECK(not llarp::service::NameIsValid("gayballs22.loki.loki"));
  CHECK(not llarp::service::NameIsValid("-loki.loki"));
  CHECK(not llarp::service::NameIsValid("super-mario-gayballs-.loki"));
  CHECK(not llarp::service::NameIsValid("bn--lolexdeeeeee.loki"));
  CHECK(not llarp::service::NameIsValid("2222222222a-.loki"));
  CHECK(not llarp::service::NameIsValid("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.loki"));
  
  CHECK(llarp::service::NameIsValid("xn--animewasindeedamistake.loki"));
  CHECK(llarp::service::NameIsValid("memerionos.loki"));
  CHECK(llarp::service::NameIsValid("whyis.xn--animehorrible.loki"));
  CHECK(llarp::service::NameIsValid("the.goog.loki"));
  CHECK(llarp::service::NameIsValid("420.loki"));
}

TEST_CASE("LNS name decryption rejects wrong name, wrong nonce, and truncated ciphertext", "[lns]")
{
  llarp::sodium::CryptoLibSodium crypto;
  constexpr auto recordhex =
      "0ba76cbfdb6dc8f950da57ae781912f31c8ad0c55dbf86b88cb0391f563261a9656571a817be4092969f8a78ee0fcee260424acb4a1f4bbdd27348b71de006b6152dd04ed11bf3c4"sv;
  const auto recordbin = llarp::from_hex(llarp::to_const_span(recordhex));
  llarp::SymmNonce nonce{};
  REQUIRE(recordbin.size() > nonce.size());
  const auto ct_len = recordbin.size() - nonce.size();
  std::ranges::copy(std::span{recordbin.data() + ct_len, nonce.size()}, nonce.data());
  const std::string_view ct{reinterpret_cast<const char*>(recordbin.data()), ct_len};

  // Wrong name fails decryption.
  CHECK_FALSE(crypto.maybe_decrypt_name(ct, nonce, "other.loki").has_value());

  // Wrong nonce fails decryption.
  auto bad_nonce = nonce;
  bad_nonce.data()[0] ^= byte_t{0x01};
  CHECK_FALSE(crypto.maybe_decrypt_name(ct, bad_nonce, "jason.loki").has_value());

  // Empty and truncated ciphertext fail safely.
  CHECK_FALSE(crypto.maybe_decrypt_name("", nonce, "jason.loki").has_value());
  CHECK_FALSE(crypto.maybe_decrypt_name(ct.substr(0, 8), nonce, "jason.loki").has_value());
}
