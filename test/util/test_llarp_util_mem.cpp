#include <llarp/util/mem.hpp>
#include <llarp/crypto/types.hpp>
#include <llarp/path/path_types.hpp>

#include <catch2/catch.hpp>

#include <algorithm>
#include <array>
#include <cstdint>
#include <list>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace
{
  template <typename A, typename B = A>
  concept HasConstTimeEq =
      requires(const A& a, const B& b) { llarp::ConstTimeEq(a, b); };

  static_assert(HasConstTimeEq<std::array<byte_t, 32>>);
  static_assert(HasConstTimeEq<std::array<byte_t, 32>, std::span<const byte_t, 32>>);
  static_assert(HasConstTimeEq<llarp::SharedSecret>);
  static_assert(HasConstTimeEq<llarp::SharedSecret, std::array<byte_t, SHAREDKEYSIZE>>);
  static_assert(HasConstTimeEq<llarp::PathID_t, std::array<byte_t, llarp::PathID_t::SIZE>>);
  static_assert(HasConstTimeEq<std::array<uint32_t, 4>>);

  // Dynamic-size, non-contiguous, mismatched-type, and non-uniquely-represented types are rejected
  static_assert(not HasConstTimeEq<std::vector<byte_t>>);
  static_assert(not HasConstTimeEq<std::span<const byte_t>>);
  static_assert(not HasConstTimeEq<std::string, std::string_view>);
  static_assert(not HasConstTimeEq<std::list<byte_t>>);
  static_assert(not HasConstTimeEq<std::array<uint8_t, 4>, std::array<uint16_t, 4>>);
  static_assert(not HasConstTimeEq<std::array<double, 4>>);
}  // namespace

TEST_CASE("ConstTimeEq compares fixed-size contiguous containers accurately", "[mem]")
{
  SECTION("arrays and single-byte differences")
  {
    std::array<byte_t, 32> a{};
    a.fill(0x5a);
    auto b = a;

    REQUIRE(llarp::ConstTimeEq(a, b));

    b[0] ^= 0x01U;
    REQUIRE_FALSE(llarp::ConstTimeEq(a, b));

    b = a;
    b[15] ^= 0x80U;
    REQUIRE_FALSE(llarp::ConstTimeEq(a, b));

    b = a;
    b[31] ^= 0x01U;
    REQUIRE_FALSE(llarp::ConstTimeEq(a, b));
  }

  SECTION("mixed fixed-size contiguous types and crypto buffers")
  {
    const std::array<byte_t, 4> arr{0xde, 0xad, 0xbe, 0xef};
    const std::span<const byte_t, 4> sp{arr};
    std::array<byte_t, 4> diff = arr;
    diff[2] = 0xbf;

    REQUIRE(llarp::ConstTimeEq(arr, sp));
    REQUIRE_FALSE(llarp::ConstTimeEq(diff, sp));

    llarp::SharedSecret k1{};
    k1.Fill(0xab);
    llarp::SharedSecret k2{};
    k2.Fill(0xab);
    REQUIRE(llarp::ConstTimeEq(k1, k2));

    std::array<byte_t, SHAREDKEYSIZE> raw{};
    raw.fill(0xab);
    REQUIRE(llarp::ConstTimeEq(k1, raw));

    k2.data()[31] = 0xac;
    REQUIRE_FALSE(llarp::ConstTimeEq(k1, k2));

    llarp::PathID_t pid{};
    pid.Fill(0x33);
    std::array<byte_t, llarp::PathID_t::SIZE> pid_arr{};
    pid_arr.fill(0x33);
    REQUIRE(llarp::ConstTimeEq(pid, pid_arr));
    pid_arr[0] = 0x34;
    REQUIRE_FALSE(llarp::ConstTimeEq(pid, pid_arr));
  }

  SECTION("multi-byte integral element types")
  {
    const std::array<uint64_t, 4> a{1, 2, 3, 0x0123456789abcdefULL};
    auto b = a;
    REQUIRE(llarp::ConstTimeEq(a, b));
    b[3] ^= 1ULL << 63U;
    REQUIRE_FALSE(llarp::ConstTimeEq(a, b));
  }
}

TEST_CASE("Zero wipes a buffer", "[mem]")
{
  std::array<byte_t, 16> buf{};
  buf.fill(0x5a);
  llarp::Zero(buf.data(), buf.size());
  CHECK(std::ranges::all_of(buf, [](byte_t b) { return b == 0; }));
}
