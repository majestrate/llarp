#include <llarp/dht/messages/gotrouter.hpp>
#include <llarp/serialize.hpp>
#include <llarp/util/buffer.hpp>

#include <catch2/catch.hpp>

#include <algorithm>
#include <array>
#include <vector>

namespace
{
  llarp::RouterID
  makeRouterID(uint8_t fill)
  {
    llarp::RouterID id{};
    std::fill(id.begin(), id.end(), fill);
    return id;
  }
}  // namespace

TEST_CASE("GotRouterMessage caps explore nearKeys", "[dht]")
{
  SECTION("decode accepts the sender cap of 4 near keys")
  {
    std::vector<llarp::RouterID> keys;
    for (uint8_t i = 1; i <= llarp::dht::GotRouterMessage::MaxNearKeys; ++i)
      keys.push_back(makeRouterID(i));

    llarp::dht::GotRouterMessage msg{7, keys, false};
    std::array<byte_t, 2048> storage{};
    std::span<byte_t> buf{storage};
    llarp::serialize::BEncode::encode_buffer(buf, msg);
    auto encoded = llarp::span_consumed(std::span<byte_t>{storage}, buf);

    llarp::dht::GotRouterMessage decoded{{}, false};
    std::span<const byte_t> view{encoded};
    REQUIRE_NOTHROW(llarp::serialize::BEncode::decode_buffer(view, decoded));
    CHECK(decoded.nearKeys.size() == llarp::dht::GotRouterMessage::MaxNearKeys);
  }

  SECTION("decode rejects more than 4 near keys")
  {
    std::vector<llarp::RouterID> keys;
    for (uint8_t i = 1; i <= llarp::dht::GotRouterMessage::MaxNearKeys + 1; ++i)
      keys.push_back(makeRouterID(i));

    llarp::dht::GotRouterMessage msg{7, keys, false};
    std::array<byte_t, 2048> storage{};
    std::span<byte_t> buf{storage};
    llarp::serialize::BEncode::encode_buffer(buf, msg);
    auto encoded = llarp::span_consumed(std::span<byte_t>{storage}, buf);

    llarp::dht::GotRouterMessage decoded{{}, false};
    std::span<const byte_t> view{encoded};
    CHECK_THROWS_AS(
        llarp::serialize::BEncode::decode_buffer(view, decoded), llarp::bt_deserialize_invalid);
  }
}
