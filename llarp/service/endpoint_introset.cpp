#include <llarp/service/endpoint_introset.hpp>

#include <llarp/constants/path.hpp>
#include <llarp/crypto/crypto.hpp>
#include <llarp/util/logging.hpp>
#include <llarp/util/splitmix64.hpp>
#include <llarp/util/str.hpp>

#include <functional>
#include <span>

namespace llarp::service
{
  static auto logcat = log::Cat("endpoint");

  namespace
  {
    uint64_t
    IntroSelectionHash(const Address& addr, uint64_t salt) noexcept
    {
      return util::SplitMix64(static_cast<uint64_t>(std::hash<Address>{}(addr)) ^ salt);
    }

    std::atomic<size_t>&
    GetIntroSelectionCursorBucket(
        std::span<std::atomic<size_t>> buckets, const Address& addr, uint64_t salt) noexcept
    {
      return buckets[static_cast<size_t>(IntroSelectionHash(addr, salt) % buckets.size())];
    }
  }  // namespace

  IntroSetManager::IntroSetManager()
  {
    selectionSalt = randint();
    for (auto& cursor : selectionCursors)
      cursor.store(static_cast<size_t>(randint()), std::memory_order_relaxed);
  }

  bool
  IntroSetManager::ShouldPublish(llarp_time_t now, bool hasPendingIntroBuilds) const
  {
    if (not publishEnabled)
      return false;

    // Wait for all pending builds to settle before republishing introset.
    if (hasPendingIntroBuilds)
      return false;

    const auto next_pub = lastPublishAttempt
        + (introSet.HasStaleIntros(now, path::intro_stale_threshold) ? IntrosetPublishRetryCooldown
                                                                     : 60s);

    return now >= next_pub;
  }

  void
  IntroSetManager::RecordPublishAttempt(llarp_time_t now) noexcept
  {
    lastPublishAttempt = now;
  }

  void
  IntroSetManager::OnPublished(llarp_time_t now, std::string_view endpointName)
  {
    // We usually get 4 confirmations back (one for each DHT location), which
    // is noisy: suppress this log message if we already had a confirmation in
    // the last second.
    if (lastPublish < now - 1s)
      log::info(logcat, "{} IntroSet publish confirmed", endpointName);
    else
      log::debug(logcat, "{} Additional IntroSet publish confirmed", endpointName);

    lastPublish = now;
  }

  size_t
  IntroSetManager::NextSelectionIndex(const Address& addr, size_t count) const noexcept
  {
    if (count <= 1)
      return 0;
    auto& bucket = GetIntroSelectionCursorBucket(selectionCursors, addr, selectionSalt);
    return bucket.fetch_add(1, std::memory_order_relaxed) % count;
  }

}  // namespace llarp::service
