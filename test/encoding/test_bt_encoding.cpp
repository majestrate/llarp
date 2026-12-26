#include <llarp/encoding/base32z.hpp>
#include <llarp/encoding/bt.hpp>
#include <llarp/encoding/endian.hpp>
#include <llarp/encoding/hex.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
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
