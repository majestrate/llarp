#include <llarp/constants/proto.hpp>
#include <llarp/crypto/crypto.hpp>
#include <llarp/crypto/crypto_libsodium.hpp>
#include <llarp/dht/messages/findhopstats.hpp>
#include <llarp/dht/messages/findrouter.hpp>
#include <llarp/dht/messages/gothopstats.hpp>
#include <llarp/dht/messages/gotrouter.hpp>
#include <llarp/dns/srv_data.hpp>
#include <llarp/encoding/base32z.hpp>
#include <llarp/encoding/bt.hpp>
#include <llarp/encoding/endian.hpp>
#include <llarp/encoding/hex.hpp>
#include <llarp/exit/exit_messages.hpp>
#include <llarp/messages/discard.hpp>
#include <llarp/router_contact.hpp>
#include <llarp/router_version.hpp>
#include <llarp/serialize.hpp>
#include <llarp/service/intro_set.hpp>
#include <llarp/service/protocol.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <span>
#include <string>
#include <string_view>
#include <variant>
#include <vector>

#include <catch2/catch.hpp>

TEST_CASE("bt_producer accepts spans and byte containers", "[encoding][bt]")
{
  std::array<byte_t, 4> bytes{
      byte_t{'a'}, byte_t{'b'}, byte_t{'c'}, byte_t{'d'}};
  std::array<uint8_t, 3> u8s{'x', 'y', 'z'};
  std::array<char, 2> chars{'h', 'i'};

  llarp::bt_list_producer list;
  list.append(std::span<const byte_t>{bytes});
  list.append(std::span<byte_t>{bytes});
  list.append(std::span<const uint8_t, 3>{u8s});
  list += std::span<char, 2>{chars};
  list += std::string_view{"ok"};
  list += 42;
  list.append_encoded(std::span<const char>{"i7e", 3});

  const auto list_view = list.view();
  static_assert(std::is_same_v<decltype(list_view), const std::span<const char>>);
  const auto list_bytes = list.view<byte_t>();
  static_assert(std::is_same_v<decltype(list_bytes), const std::span<const byte_t>>);
  REQUIRE(list_view.size() == list_bytes.size());

  const auto encoded = std::move(list).str();
  REQUIRE(encoded == "l4:abcd4:abcd3:xyz2:hi2:oki42ei7ee");

  llarp::bt_dict_producer dict;
  dict.append("a", std::span<const byte_t>{bytes});
  dict.append("b", std::span<byte_t, 4>{bytes});
  dict.append("c", std::span<const uint8_t, 3>{u8s});
  dict.append("d", chars);
  dict.append("e", 99);
  dict.append_encoded("f", std::span<const char>{"3:raw", 5});
  const auto dict_signing = dict.view_for_signing<byte_t>();
  static_assert(std::is_same_v<decltype(dict_signing), const std::span<const byte_t>>);
  REQUIRE(dict_signing.size() + 1 == dict.view().size());

  const auto dict_encoded = std::move(dict).str();
  REQUIRE(dict_encoded == "d1:a4:abcd1:b4:abcd1:c3:xyz1:d2:hi1:ei99e1:f3:rawe");
}

TEST_CASE("bt_serialize and bt_deserialize support spans", "[encoding][bt]")
{
  std::array<uint8_t, 4> raw{'t', 'e', 's', 't'};
  const auto enc_static = llarp::bt_serialize(std::span<const uint8_t, 4>{raw});
  const auto enc_mut = llarp::bt_serialize(std::span<uint8_t>{raw});
  REQUIRE(enc_static == "4:test");
  REQUIRE(enc_mut == "4:test");

  const std::span<const char> wire_span{enc_static.data(), enc_static.size()};
  const auto dec_bytes = llarp::bt_deserialize<std::span<const byte_t>>(wire_span);
  REQUIRE(dec_bytes.size() == 4);
  REQUIRE(dec_bytes[0] == byte_t{'t'});
  REQUIRE(dec_bytes[3] == byte_t{'t'});

  const auto dec_u8 = llarp::bt_deserialize<std::span<const uint8_t>>(wire_span);
  REQUIRE(dec_u8.size() == 4);
  REQUIRE(dec_u8[1] == static_cast<uint8_t>('e'));

  using Var = std::variant<int64_t, std::span<const byte_t>>;
  const auto v = llarp::bt_deserialize<Var>(wire_span);
  REQUIRE(std::holds_alternative<std::span<const byte_t>>(v));
  REQUIRE(std::get<std::span<const byte_t>>(v).size() == 4);

  const auto bv = llarp::bt_get(wire_span);
  REQUIRE(std::get<std::string>(bv) == "test");

  const llarp::bt_value span_val{std::span<const uint8_t, 4>{raw}};
  REQUIRE(llarp::bt_serialize(span_val) == "4:test");
}

TEST_CASE("bt consumers accept static and dynamic spans and consume spans", "[encoding][bt]")
{
  constexpr std::array<char, 19> list_buf{
      'l', '3', ':', 'f', 'o', 'o', '3', ':', 'b', 'a', 'r', 'i', '-', '5', 'e', 'e', 0, 0, 0};
  llarp::bt_list_consumer lc{std::span<const char, 16>{list_buf.data(), 16}};
  const auto first = lc.consume<std::span<const byte_t>>();
  const auto second = lc.consume<std::span<const uint8_t>>();
  const auto num = lc.consume<int64_t>();
  REQUIRE(first.size() == 3);
  REQUIRE(first[0] == byte_t{'f'});
  REQUIRE(second.size() == 3);
  REQUIRE(second[2] == static_cast<uint8_t>('r'));
  REQUIRE(num == -5);
  REQUIRE(lc.is_finished());

  const std::string dict_buf = "d1:k4:data1:ni12ee";
  llarp::bt_dict_consumer dc{std::span<const char>{dict_buf.data(), dict_buf.size()}};
  const auto k = dc.require<std::span<const byte_t>>("k");
  REQUIRE(k.size() == 4);
  REQUIRE(k[0] == byte_t{'d'});
  REQUIRE(dc.require<uint64_t>("n") == 12);
  REQUIRE(dc.is_finished());
}

TEST_CASE("encoding endian and byte_type helpers", "[encoding]")
{
  const uint32_t v = 0x12345678U;
  REQUIRE(llarp::big_to_host(llarp::host_to_big(v)) == v);
  REQUIRE(llarp::little_to_host(llarp::host_to_little(v)) == v);

  const std::string hex = llarp::to_hex(llarp::to_const_span(std::string_view{"\x01\xab", 2}));
  REQUIRE(hex == "01ab");
  std::array<uint8_t, 2> out{};
  llarp::from_hex(hex.begin(), hex.end(), out.data());
  REQUIRE(out[0] == 0x01);
  REQUIRE(out[1] == 0xab);

  const auto b32 = llarp::to_base32z(llarp::to_const_span(std::string_view{"hello"}));
  REQUIRE(llarp::from_base32z(b32) == "hello");
}

TEST_CASE("bt_list_consumer rejects short input, guards empty is_* checks, and throws on missing terminator", "[encoding][bt]")
{
  using namespace std::string_view_literals;

  REQUIRE_THROWS_AS(llarp::bt_list_consumer{std::span<const byte_t>{}}, std::runtime_error);
  REQUIRE_THROWS_AS(
      llarp::bt_list_consumer{llarp::to_const_span("l"sv)}, std::runtime_error);

  llarp::bt_list_consumer c1{llarp::to_const_span("l1:a"sv)};
  REQUIRE(c1.consume_string() == "a");
  REQUIRE_FALSE(c1.is_finished());
  REQUIRE_FALSE(c1.is_string());
  REQUIRE_FALSE(c1.is_integer());
  REQUIRE_FALSE(c1.is_negative_integer());
  REQUIRE_FALSE(c1.is_unsigned_integer());
  REQUIRE_FALSE(c1.is_list());
  REQUIRE_FALSE(c1.is_dict());
  REQUIRE_THROWS_AS(c1.consume_end(), llarp::bt_deserialize_invalid);

  llarp::bt_list_consumer c2{llarp::to_const_span("l1:a"sv)};
  REQUIRE(c2.consume_string() == "a");
  REQUIRE_THROWS_AS(c2.finish(), llarp::bt_deserialize_invalid);
}

TEST_CASE("bt integer deserialization rejects uint64 overflow", "[encoding][bt]")
{
  using namespace std::string_view_literals;

  REQUIRE(
      llarp::bt_deserialize<uint64_t>(llarp::to_const_span("i18446744073709551615e"sv))
      == std::numeric_limits<uint64_t>::max());
  REQUIRE_THROWS_AS(
      llarp::bt_deserialize<uint64_t>(llarp::to_const_span("i18446744073709551616e"sv)),
      llarp::bt_deserialize_invalid);
  // Specifically catches wrap-around where (uval * 10 + digit) mod 2^64 >= uval
  REQUIRE_THROWS_AS(
      llarp::bt_deserialize<uint64_t>(llarp::to_const_span("i20496382304121724020e"sv)),
      llarp::bt_deserialize_invalid);
  REQUIRE_THROWS_AS(
      llarp::bt_deserialize<uint64_t>(llarp::to_const_span("i99999999999999999999e"sv)),
      llarp::bt_deserialize_invalid);
  REQUIRE(
      llarp::bt_deserialize<int64_t>(llarp::to_const_span("i-9223372036854775808e"sv))
      == std::numeric_limits<int64_t>::min());
  REQUIRE_THROWS_AS(
      llarp::bt_deserialize<int64_t>(llarp::to_const_span("i-9223372036854775809e"sv)),
      llarp::bt_deserialize_invalid);
}

TEST_CASE("bt integer and string length deserialization reject leading zeros and negative zero", "[encoding][bt]")
{
  using namespace std::string_view_literals;

  REQUIRE(llarp::bt_deserialize<std::string>(llarp::to_const_span("0:"sv)).empty());
  REQUIRE(llarp::bt_deserialize<uint64_t>(llarp::to_const_span("i0e"sv)) == 0);
  REQUIRE(llarp::bt_deserialize<uint64_t>(llarp::to_const_span("i10e"sv)) == 10);
  REQUIRE(llarp::bt_deserialize<int64_t>(llarp::to_const_span("i-1e"sv)) == -1);

  REQUIRE_THROWS_AS(
      llarp::bt_deserialize<std::string>(llarp::to_const_span("00:"sv)),
      llarp::bt_deserialize_invalid);
  REQUIRE_THROWS_AS(
      llarp::bt_deserialize<std::string>(llarp::to_const_span("003:abc"sv)),
      llarp::bt_deserialize_invalid);
  REQUIRE_THROWS_AS(
      llarp::bt_deserialize<std::string>(llarp::to_const_span("01:a"sv)),
      llarp::bt_deserialize_invalid);
  REQUIRE_THROWS_AS(
      llarp::bt_deserialize<uint64_t>(llarp::to_const_span("i00e"sv)),
      llarp::bt_deserialize_invalid);
  REQUIRE_THROWS_AS(
      llarp::bt_deserialize<uint64_t>(llarp::to_const_span("i01e"sv)),
      llarp::bt_deserialize_invalid);
  REQUIRE_THROWS_AS(
      llarp::bt_deserialize<int64_t>(llarp::to_const_span("i-0e"sv)),
      llarp::bt_deserialize_invalid);
  REQUIRE_THROWS_AS(
      llarp::bt_deserialize<int64_t>(llarp::to_const_span("i-01e"sv)),
      llarp::bt_deserialize_invalid);
}

TEST_CASE("bt deserialization and consumer skipping enforce recursion depth limit", "[encoding][bt]")
{
  const auto make_nested_lists = [](size_t depth) {
    return std::string(depth, 'l') + std::string(depth, 'e');
  };
  const auto make_nested_dicts = [](size_t depth) {
    std::string out;
    out.reserve(depth * 5 + 3);
    for (size_t i = 0; i < depth; ++i)
      out += "d1:a";
    out += "i1e";
    out.append(depth, 'e');
    return out;
  };

  REQUIRE_NOTHROW(llarp::bt_get(llarp::to_const_span(make_nested_lists(llarp::bt_max_recursion_depth))));
  REQUIRE_THROWS_AS(
      llarp::bt_get(llarp::to_const_span(make_nested_lists(llarp::bt_max_recursion_depth + 1))),
      llarp::bt_deserialize_invalid);

  REQUIRE_NOTHROW(llarp::bt_get(llarp::to_const_span(make_nested_dicts(llarp::bt_max_recursion_depth))));
  REQUIRE_THROWS_AS(
      llarp::bt_get(llarp::to_const_span(make_nested_dicts(llarp::bt_max_recursion_depth + 1))),
      llarp::bt_deserialize_invalid);

  const auto deep_list = "l" + make_nested_lists(llarp::bt_max_recursion_depth + 1) + "e";
  {
    llarp::bt_list_consumer c{llarp::to_const_span(deep_list)};
    REQUIRE_THROWS_AS(c.consume_list_data(), llarp::bt_deserialize_invalid);
  }
  {
    llarp::bt_list_consumer c{llarp::to_const_span(deep_list)};
    REQUIRE_THROWS_AS(c.skip_value(), llarp::bt_deserialize_invalid);
  }

  const auto deep_dict = "l" + make_nested_dicts(llarp::bt_max_recursion_depth + 1) + "e";
  {
    llarp::bt_list_consumer c{llarp::to_const_span(deep_dict)};
    REQUIRE_THROWS_AS(c.consume_dict_data(), llarp::bt_deserialize_invalid);
  }
  {
    llarp::bt_list_consumer c{llarp::to_const_span(deep_dict)};
    REQUIRE_THROWS_AS(c.skip_value(), llarp::bt_deserialize_invalid);
  }
}

TEST_CASE("get_tuple converts nested tuples and rejects non-list sub-tuples", "[encoding][bt]")
{
  llarp::bt_list inner;
  inner.emplace_back(std::string{"hi"});
  inner.emplace_back(int64_t{7});
  llarp::bt_list outer;
  outer.emplace_back(int64_t{3});
  outer.emplace_back(std::move(inner));

  using Nested = std::tuple<int, std::pair<std::string, int>>;
  const auto parsed = llarp::get_tuple<Nested>(outer);
  REQUIRE(std::get<0>(parsed) == 3);
  REQUIRE(std::get<1>(parsed).first == "hi");
  REQUIRE(std::get<1>(parsed).second == 7);

  llarp::bt_list bad;
  bad.emplace_back(int64_t{3});
  bad.emplace_back(int64_t{99});
  REQUIRE_THROWS_AS(llarp::get_tuple<Nested>(bad), std::invalid_argument);
}

TEST_CASE("bt_deserialize into std::variant throws bt_deserialize_invalid on empty input", "[encoding][bt]")
{
  using Var = std::variant<int64_t, std::string>;
  REQUIRE_THROWS_AS(
      llarp::bt_deserialize<Var>(std::span<const byte_t>{}), llarp::bt_deserialize_invalid);
}

TEST_CASE("SRVData BEncode decode rejects invalid target", "[encoding][serialize]")
{
  llarp::dns::SRVData valid;
  valid.service_proto = "_http._tcp";
  valid.priority = 10;
  valid.weight = 5;
  valid.port = 80;
  valid.target = "example.loki";

  std::array<char, 256> buf{};
  llarp::bt_list_producer out{buf.data(), buf.size()};
  llarp::serialize::BEncode::encode(out, valid);
  llarp::bt_list_consumer in{out.view<byte_t>()};
  llarp::dns::SRVData decoded;
  REQUIRE_NOTHROW(llarp::serialize::BEncode::decode(in, decoded));
  REQUIRE(decoded == valid);

  llarp::dns::SRVData invalid = valid;
  invalid.target = "evil.com";
  llarp::bt_list_producer bad_out{buf.data(), buf.size()};
  llarp::serialize::BEncode::encode(bad_out, invalid);
  llarp::bt_list_consumer bad_in{bad_out.view<byte_t>()};
  REQUIRE_THROWS_AS(
      llarp::serialize::BEncode::decode(bad_in, decoded), llarp::bt_deserialize_invalid);
}

TEST_CASE("RouterContact v1 decode rejects inner version mismatch", "[encoding][serialize]")
{
  llarp::sodium::CryptoLibSodium crypto_impl;
  llarp::CryptoManager manager(&crypto_impl);

  llarp::RouterContact rc;
  rc.version = 0;  // inner dict has v=0 while outer list claims v=1
  llarp::SecretKey sk;
  llarp::SecretKey ek;
  manager.instance()->identity_keygen(sk);
  manager.instance()->encryption_keygen(ek);
  rc.pubkey = sk.toPublic();
  rc.enckey = ek.toPublic();

  std::array<char, 1024> inner_buf{};
  llarp::bt_dict_producer inner_out{inner_buf.data(), inner_buf.size()};
  llarp::serialize::BEncode::encode(inner_out, rc);

  std::array<char, 2048> outer_buf{};
  llarp::bt_list_producer outer_out{outer_buf.data(), outer_buf.size()};
  outer_out.append(1);
  llarp::Signature sig{};
  outer_out.append(std::span<const byte_t>{sig});
  outer_out.append_encoded(inner_out.view());

  llarp::RouterContact decoded;
  auto view = outer_out.view<byte_t>();
  REQUIRE_THROWS_AS(llarp::serialize::Decode(view, decoded), llarp::bt_deserialize_invalid);
}

TEST_CASE("RouterVersion BEncode decode rejects out-of-range uint16 components", "[encoding][serialize]")
{
  using namespace std::string_view_literals;

  llarp::RouterVersion rv;
  {
    llarp::bt_list_consumer ok{llarp::to_const_span("li0ei0ei13ei0ee"sv)};
    REQUIRE_NOTHROW(llarp::serialize::BEncode::decode(ok, rv));
  }
  {
    llarp::bt_list_consumer bad{llarp::to_const_span("li0ei65536ei0ei0ee"sv)};
    REQUIRE_THROWS_AS(
        llarp::serialize::BEncode::decode(bad, rv), llarp::bt_deserialize_invalid);
  }
}

TEST_CASE("Routing decode rejects bad ProtocolFrame version and wrong UpdateExit type tags", "[encoding][serialize]")
{
  using namespace std::string_view_literals;

  {
    llarp::service::ProtocolFrame frame;
    llarp::bt_dict_consumer bad_ver{llarp::to_const_span("d1:A1:H1:Vi1ee"sv)};
    REQUIRE_THROWS_AS(
        llarp::serialize::BEncode::decode(bad_ver, frame), llarp::bt_deserialize_invalid);
    llarp::bt_dict_consumer ok_ver{llarp::to_const_span("d1:A1:H1:Vi0ee"sv)};
    REQUIRE_NOTHROW(llarp::serialize::BEncode::decode(ok_ver, frame));
  }

  {
    llarp::routing::UpdateExitMessage msg;
    llarp::bt_dict_consumer bad_type{llarp::to_const_span("d1:A1:V1:Si1ee"sv)};
    REQUIRE_THROWS_AS(
        llarp::serialize::BEncode::decode(bad_type, msg), llarp::bt_deserialize_invalid);
    llarp::bt_dict_consumer ok_type{llarp::to_const_span("d1:A1:U1:Si1ee"sv)};
    REQUIRE_NOTHROW(llarp::serialize::BEncode::decode(ok_type, msg));
  }

  {
    llarp::routing::UpdateExitVerifyMessage msg;
    llarp::bt_dict_consumer bad_type{llarp::to_const_span("d1:A1:X1:Si1ee"sv)};
    REQUIRE_THROWS_AS(
        llarp::serialize::BEncode::decode(bad_type, msg), llarp::bt_deserialize_invalid);
    llarp::bt_dict_consumer ok_type{llarp::to_const_span("d1:A1:V1:Si1ee"sv)};
    REQUIRE_NOTHROW(llarp::serialize::BEncode::decode(ok_type, msg));
  }
}

TEST_CASE("DHT and routing BEncode::decode require type tag A", "[encoding][serialize]")
{
  using namespace std::string_view_literals;
  const auto no_type = llarp::to_const_span("d1:Ti1ee"sv);

  {
    llarp::dht::FindRouterMessage msg{llarp::dht::Key_t{}};
    llarp::bt_dict_consumer in{no_type};
    REQUIRE_THROWS_AS(llarp::serialize::BEncode::decode(in, msg), llarp::bt_deserialize_invalid);
  }
  {
    llarp::dht::GotRouterMessage msg{llarp::dht::Key_t{}, false};
    llarp::bt_dict_consumer in{no_type};
    REQUIRE_THROWS_AS(llarp::serialize::BEncode::decode(in, msg), llarp::bt_deserialize_invalid);
  }
  {
    llarp::dht::FindHopStatsMessage msg{llarp::dht::Key_t{}};
    llarp::bt_dict_consumer in{no_type};
    REQUIRE_THROWS_AS(llarp::serialize::BEncode::decode(in, msg), llarp::bt_deserialize_invalid);
  }
  {
    llarp::dht::GotHopStatsMessage msg{llarp::dht::Key_t{}};
    llarp::bt_dict_consumer in{no_type};
    REQUIRE_THROWS_AS(llarp::serialize::BEncode::decode(in, msg), llarp::bt_deserialize_invalid);
  }
  {
    llarp::routing::DataDiscardMessage msg{};
    llarp::bt_dict_consumer in{no_type};
    REQUIRE_THROWS_AS(llarp::serialize::BEncode::decode(in, msg), llarp::bt_deserialize_invalid);
  }
  {
    llarp::routing::UpdateExitMessage msg{};
    llarp::bt_dict_consumer in{no_type};
    REQUIRE_THROWS_AS(llarp::serialize::BEncode::decode(in, msg), llarp::bt_deserialize_invalid);
  }
  {
    llarp::routing::UpdateExitVerifyMessage msg{};
    llarp::bt_dict_consumer in{no_type};
    REQUIRE_THROWS_AS(llarp::serialize::BEncode::decode(in, msg), llarp::bt_deserialize_invalid);
  }
  {
    llarp::service::ProtocolFrame frame{};
    llarp::bt_dict_consumer in{no_type};
    REQUIRE_THROWS_AS(llarp::serialize::BEncode::decode(in, frame), llarp::bt_deserialize_invalid);
  }
}

TEST_CASE("IntroSet ignores unknown capabilities while direct Capability decode rejects them")
{
  auto to_bytes = [](std::string_view s) {
    return std::span<const byte_t>{reinterpret_cast<const byte_t*>(s.data()), s.size()};
  };
  const auto encoded_intro = to_bytes("d1:cl8:poly130511:future_cap1ee");
  llarp::service::IntroSet intro{};
  llarp::bt_dict_consumer dict_in{encoded_intro};
  REQUIRE_NOTHROW(llarp::serialize::BEncode::decode(dict_in, intro));
  REQUIRE(intro.capabilities.size() == 1);
  REQUIRE(intro.capabilities[0] == llarp::service::Capability::eCapPoly1305);

  const auto encoded_cap = to_bytes("l11:future_cap1e");
  llarp::service::Capability cap = llarp::service::Capability::eCapPoly1305;
  llarp::bt_list_consumer list_in{encoded_cap};
  REQUIRE_THROWS_AS(llarp::serialize::BEncode::decode(list_in, cap), llarp::bt_deserialize_invalid);
}

TEST_CASE("get_int enforces signed/unsigned bounds on int64_t bt_value", "[encoding][bt]")
{
  const llarp::bt_value zero_signed{int64_t{0}};
  const llarp::bt_value pos_signed{int64_t{42}};
  const llarp::bt_value max_signed{std::numeric_limits<int64_t>::max()};
  const llarp::bt_value neg_signed{int64_t{-1}};
  const llarp::bt_value big_neg{int64_t{-70000}};
  const llarp::bt_value big_pos{int64_t{70000}};

  CHECK(llarp::get_int<uint64_t>(zero_signed) == 0);
  CHECK(llarp::get_int<uint64_t>(pos_signed) == 42);
  CHECK(
      llarp::get_int<uint64_t>(max_signed)
      == static_cast<uint64_t>(std::numeric_limits<int64_t>::max()));
  CHECK(llarp::get_int<uint32_t>(pos_signed) == 42);

  CHECK_THROWS_AS(llarp::get_int<uint64_t>(neg_signed), std::underflow_error);
  CHECK_THROWS_AS(llarp::get_int<uint32_t>(neg_signed), std::underflow_error);
  CHECK_THROWS_AS(llarp::get_int<uint16_t>(neg_signed), std::underflow_error);
  CHECK_THROWS_AS(llarp::get_int<int16_t>(big_neg), std::underflow_error);
  CHECK_THROWS_AS(llarp::get_int<uint16_t>(big_pos), std::overflow_error);
  CHECK_THROWS_AS(llarp::get_int<int16_t>(big_pos), std::overflow_error);
}

TEST_CASE("bt_dict_consumer::skip_until handles empty key and end-of-dict", "[encoding][bt]")
{
  auto to_bytes = [](std::string_view s) {
    return std::span<const byte_t>{reinterpret_cast<const byte_t*>(s.data()), s.size()};
  };

  {
    const auto empty_dict = to_bytes("de");
    llarp::bt_dict_consumer in{empty_dict};
    CHECK_FALSE(in.skip_until(""));
  }
  {
    const auto dict = to_bytes("d1:ai1ee");
    llarp::bt_dict_consumer in{dict};
    CHECK_FALSE(in.skip_until(""));
    CHECK(in.skip_until("a"));
    CHECK(in.consume_integer<int64_t>() == 1);
    CHECK_FALSE(in.skip_until(""));
  }
  {
    const auto dict_with_empty_key = to_bytes("d0:i7e1:ai1ee");
    llarp::bt_dict_consumer in{dict_with_empty_key};
    CHECK(in.skip_until(""));
    CHECK(in.consume_integer<int64_t>() == 7);
    CHECK(in.skip_until("a"));
    CHECK(in.consume_integer<int64_t>() == 1);
    CHECK_FALSE(in.skip_until(""));
  }
}
