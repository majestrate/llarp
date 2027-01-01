#include <llarp/util/time.hpp>

#include <catch2/catch.hpp>

TEST_CASE("util::time ToString formats positive, zero, and negative durations", "[util][time]")
{
  CHECK(llarp::ToString(0ms) == "0.000s");
  CHECK(llarp::ToString(123ms) == "0.123s");
  CHECK(llarp::ToString(5s + 42ms) == "5.042s");
  CHECK(llarp::ToString(2min + 3s + 4ms) == "2m03.004s");
  CHECK(llarp::ToString(4h + 4min + 12s + 123ms) == "4h04m12.123s");
  CHECK(llarp::ToString(-(4h + 4min + 12s + 123ms)) == "-4h04m12.123s");
}

TEST_CASE("util::time short_time_from_now formats now, past, and future intervals", "[util][time]")
{
  const auto now = llarp::TimePoint_t::clock::now();

  CHECK(llarp::short_time_from_now(now) == "now");
  CHECK(llarp::short_time_from_now(now + 200ms, 1s) == "now");
  CHECK(llarp::short_time_from_now(now - 200ms, 1s) == "now");

  const auto past_min = llarp::short_time_from_now(now - 5min);
  CHECK(past_min.find("ago") != std::string::npos);

  const auto future_hr = llarp::short_time_from_now(now + 2h + 15min);
  CHECK(future_hr.starts_with("in "));
}

TEST_CASE("util::time as_timespec, to_timespec, and ToMS preserve precision", "[util][time]")
{
  const auto dur = 12s + 345ms;
  CHECK(llarp::ToMS(dur) == 12345);

  const auto ts = llarp::to_timespec(dur);
  CHECK(ts.tv_sec == 12);
  CHECK(ts.tv_nsec == 345'000'000);

  const auto kts = llarp::as_timespec(dur);
  CHECK(kts.tv_sec == 12);
  CHECK(kts.tv_nsec == 345'000'000);

  CHECK(llarp::time_now_ms() > 0ms);
}
