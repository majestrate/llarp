#pragma once

#include <llarp/service/address.hpp>
#include <llarp/service/intro_set.hpp>
#include <llarp/util/time.hpp>

#include <array>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <string_view>

namespace llarp::service
{
  /// How aggressively to retry publishing an IntroSet on failure.
  inline constexpr auto IntrosetPublishRetryCooldown = 1s;

  /// Owns an Endpoint's local IntroSet, publish cooldown/confirmation state,
  /// and salted per-Address round-robin cursors for outbound intro selection.
  struct IntroSetManager
  {
    static constexpr size_t IntroSelectionBuckets = 64;

    IntroSet introSet;
    llarp_time_t lastPublish = 0s;
    llarp_time_t lastPublishAttempt = 0s;
    bool publishEnabled = true;
    uint64_t selectionSalt = 0;
    mutable std::array<std::atomic<size_t>, IntroSelectionBuckets> selectionCursors{};

    IntroSetManager();

    bool
    ShouldPublish(llarp_time_t now, bool hasPendingIntroBuilds) const;

    void
    RecordPublishAttempt(llarp_time_t now) noexcept;

    void
    OnPublished(llarp_time_t now, std::string_view endpointName);

    size_t
    NextSelectionIndex(const Address& addr, size_t count) const noexcept;
  };

}  // namespace llarp::service
