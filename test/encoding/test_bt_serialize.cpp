#include <llarp/encoding/bt_serialize.hpp>

#include <catch2/catch.hpp>

TEST_CASE("bt_list_consumer is_finished is safe on truncated input")
{
  llarp::bt_list_consumer list{"l4:spam"};
  REQUIRE(not list.is_finished());
  REQUIRE(list.is_string());
  const auto bytes = list.consume_bytespan();
  REQUIRE(bytes.size() == 4);
  REQUIRE(not list.is_finished());
  REQUIRE(not list.is_string());
  REQUIRE(not list.is_integer());
  REQUIRE(not list.is_list());
  REQUIRE(not list.is_dict());
  REQUIRE_THROWS(list.finish());
}

TEST_CASE("bt_list_consumer still accepts a terminated list")
{
  llarp::bt_list_consumer list{"l4:spame"};
  REQUIRE(list.is_string());
  list.consume_bytespan();
  REQUIRE(list.is_finished());
  REQUIRE_NOTHROW(list.finish());
}

TEST_CASE("bt_dict_consumer finish rejects truncated input")
{
  llarp::bt_dict_consumer dict{"d1:a4:spam"};
  REQUIRE(not dict.is_finished());
  REQUIRE_THROWS(dict.finish());
}
