#pragma once

#include <llarp/runtime/task.hpp>
#include <llarp/util/types.hpp>

#include <concepts>
#include <ranges>
#include <span>
#include <type_traits>
#include <vector>

namespace llarp::vpn
{
  class IPacketSink
  {
   public:
    virtual ~IPacketSink() = default;

    /// asynchronously write a batch of raw packets to this sink
    virtual runtime::Task<bool>
    WritePackets(std::span<const std::span<const byte_t>> packets) = 0;

    /// asynchronously write any range of packet spans to this sink
    template <std::ranges::input_range Range>
      requires std::convertible_to<std::ranges::range_reference_t<Range>, std::span<const byte_t>>
    runtime::Task<bool>
    WritePacketsRange(Range&& packets)
    {
      if constexpr (
          std::ranges::contiguous_range<Range>
          and std::
              same_as<std::remove_cv_t<std::ranges::range_value_t<Range>>, std::span<const byte_t>>)
      {
        co_return co_await WritePackets(std::span<const std::span<const byte_t>>{packets});
      }
      else
      {
        std::vector<std::span<const byte_t>> batch;
        if constexpr (std::ranges::sized_range<Range>)
          batch.reserve(std::ranges::size(packets));
        for (auto&& pkt : packets)
          batch.emplace_back(pkt);
        co_return co_await WritePackets(batch);
      }
    }
  };
}  // namespace llarp::vpn
