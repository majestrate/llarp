#include <llarp/encoding/bt_serialize.hpp>
#include <llarp/encoding/bt_value.hpp>

#include <catch2/catch.hpp>
#include <string>

namespace
{
  std::string
  nested_lists(size_t depth)
  {
    std::string encoded(depth, 'l');
    encoded.append(depth, 'e');
    return encoded;
  }
}  // namespace

TEST_CASE("bencode consumer rejects excessive nesting while skipping")
{
  std::string encoded = "d1:x";
  encoded += nested_lists(40);
  encoded += "e";

  llarp::bt_dict_consumer dict{encoded};
  REQUIRE_THROWS_AS(dict.finish(), llarp::bt_deserialize_invalid);
}

TEST_CASE("bencode consumer accepts modest nesting")
{
  std::string encoded = "d1:x";
  encoded += nested_lists(4);
  encoded += "e";

  llarp::bt_dict_consumer dict{encoded};
  REQUIRE_NOTHROW(dict.finish());
}

TEST_CASE("bt_deserialize rejects excessive nesting")
{
  const auto encoded = nested_lists(40);
  REQUIRE_THROWS_AS(llarp::bt_deserialize<llarp::bt_list>(encoded), llarp::bt_deserialize_invalid);
}
