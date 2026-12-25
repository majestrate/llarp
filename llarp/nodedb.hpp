#pragma once

#include <llarp/router_contact.hpp>
#include <llarp/router_id.hpp>
#include <llarp/util/common.hpp>
#include <llarp/util/fs.hpp>
#include <llarp/util/thread/threading.hpp>
#include <llarp/util/thread/annotations.hpp>
#include <llarp/crypto/crypto.hpp>
#include <llarp/dht/key.hpp>
#include <llarp/runtime/actor.hpp>
#include <llarp/runtime/task.hpp>

#include <atomic>
#include <optional>
#include <unordered_map>
#include <unordered_set>
#include <vector>

namespace llarp
{
  class NodeDB
  {
    struct Entry
    {
      const RouterContact rc;
      llarp_time_t insertedAt;
      explicit Entry(RouterContact rc);
    };
    using NodeMap = std::unordered_map<RouterID, Entry>;

    NodeMap m_Entries;

    const fs::path m_Root;

    runtime::Actor& m_DiskActor;

    llarp_time_t m_NextFlushAt;

    mutable util::NullMutex m_Access;
    std::atomic<size_t> m_NumLoaded{0};

    /// remove the files for a set of rcs on disk given their public ident key (runs on m_DiskActor)
    void
    RemoveManyFromDisk(const std::unordered_set<RouterID>& idents) const;

    /// get filename of an RC file given its public ident key
    fs::path
    GetPathForPubkey(RouterID pk) const;

   public:
    explicit NodeDB(fs::path rootdir, runtime::Actor& diskActor);

    /// in memory nodedb
    explicit NodeDB(runtime::Actor& diskActor);

    runtime::Actor&
    actor() const noexcept
    {
      return m_DiskActor;
    }

    /// lock-free approximate count of loaded RCs (for synchronous telemetry/watchdog reads)
    size_t
    NumLoadedApprox() const noexcept
    {
      return m_NumLoaded.load(std::memory_order_relaxed);
    }

    /// load all entries from disk on the disk actor
    runtime::Task<void>
    LoadFromDisk();

    /// explicit save all RCs to disk on the disk actor
    runtime::Task<void>
    SaveToDisk() const;

    /// the number of RCs that are loaded from disk
    runtime::Task<size_t>
    NumLoaded() const;

    /// do periodic tasks like flush to disk and expiration
    runtime::Task<void>
    Tick(llarp_time_t now);

    /// find the absolute closest router to a dht location
    runtime::Task<RouterContact>
    FindClosestTo(dht::Key_t location) const;

    /// find many routers closest to dht key
    runtime::Task<std::vector<RouterContact>>
    FindManyClosestTo(dht::Key_t location, uint32_t numRouters) const;

    /// return true if we have an rc by its ident pubkey
    runtime::Task<bool>
    Has(RouterID pk) const;

    /// maybe get an rc by its ident pubkey
    runtime::Task<std::optional<RouterContact>>
    Get(RouterID pk) const;

    template <typename Filter>
    runtime::Task<std::optional<RouterContact>>
    GetRandom(Filter visit) const
    {
      if (not co_await m_DiskActor.schedule())
        co_return std::nullopt;
      using R = std::invoke_result_t<Filter, const RouterContact&>;
      if constexpr (runtime::is_task_v<R>)
      {
        std::vector<RouterContact> entries;
        {
          util::NullLock lock{m_Access};
          entries.reserve(m_Entries.size());
          for (const auto& entry : m_Entries)
            entries.push_back(entry.second.rc);
        }

        std::shuffle(entries.begin(), entries.end(), llarp::CSRNG{});

        for (const auto& rc : entries)
        {
          const bool accepted = co_await visit(rc);
          if (not co_await m_DiskActor.schedule())
            co_return std::nullopt;
          if (accepted)
            co_return rc;
        }

        co_return std::nullopt;
      }
      else
      {
        util::NullLock lock{m_Access};

        std::vector<const decltype(m_Entries)::value_type*> entries;
        entries.reserve(m_Entries.size());
        for (const auto& entry : m_Entries)
          entries.push_back(&entry);

        std::shuffle(entries.begin(), entries.end(), llarp::CSRNG{});

        for (const auto entry : entries)
        {
          if (visit(entry->second.rc))
            co_return entry->second.rc;
        }

        co_return std::nullopt;
      }
    }

    /// visit all entries
    template <typename Visit>
    runtime::Task<void>
    VisitAll(Visit visit) const
    {
      if (not co_await m_DiskActor.schedule())
        co_return;
      using R = std::invoke_result_t<Visit, const RouterContact&>;
      if constexpr (runtime::is_task_v<R>)
      {
        std::vector<RouterContact> entries;
        {
          util::NullLock lock{m_Access};
          entries.reserve(m_Entries.size());
          for (const auto& item : m_Entries)
            entries.push_back(item.second.rc);
        }
        for (const auto& rc : entries)
        {
          co_await visit(rc);
          if (not co_await m_DiskActor.schedule())
            co_return;
        }
      }
      else
      {
        util::NullLock lock{m_Access};
        for (const auto& item : m_Entries)
        {
          visit(item.second.rc);
        }
      }
    }

    /// visit all entries inserted before a timestamp
    template <typename Visit>
    runtime::Task<void>
    VisitInsertedBefore(Visit visit, llarp_time_t insertedBefore)
    {
      if (not co_await m_DiskActor.schedule())
        co_return;
      using R = std::invoke_result_t<Visit, const RouterContact&>;
      if constexpr (runtime::is_task_v<R>)
      {
        std::vector<RouterContact> entries;
        {
          util::NullLock lock{m_Access};
          for (const auto& item : m_Entries)
          {
            if (item.second.insertedAt < insertedBefore)
              entries.push_back(item.second.rc);
          }
        }
        for (const auto& rc : entries)
        {
          co_await visit(rc);
          if (not co_await m_DiskActor.schedule())
            co_return;
        }
      }
      else
      {
        util::NullLock lock{m_Access};
        for (const auto& item : m_Entries)
        {
          if (item.second.insertedAt < insertedBefore)
            visit(item.second.rc);
        }
      }
    }

    /// remove an entry via its ident pubkey
    runtime::Task<void>
    Remove(RouterID pk);

    /// remove an entry given a filter that inspects the rc
    template <typename Filter>
    runtime::Task<void>
    RemoveIf(Filter visit)
    {
      if (not co_await m_DiskActor.schedule())
        co_return;
      using R = std::invoke_result_t<Filter, const RouterContact&>;
      if constexpr (runtime::is_task_v<R>)
      {
        std::vector<RouterContact> entries;
        {
          util::NullLock lock{m_Access};
          entries.reserve(m_Entries.size());
          for (const auto& item : m_Entries)
            entries.push_back(item.second.rc);
        }
        std::unordered_set<RouterID> removed;
        for (const auto& rc : entries)
        {
          const bool remove = co_await visit(rc);
          if (not co_await m_DiskActor.schedule())
            co_return;
          if (remove)
            removed.insert(rc.pubkey);
        }
        if (removed.empty())
          co_return;
        if (not co_await m_DiskActor.schedule())
          co_return;
        util::NullLock lock{m_Access};
        for (const auto& id : removed)
          m_Entries.erase(id);
        m_NumLoaded.store(m_Entries.size(), std::memory_order_relaxed);
        RemoveManyFromDisk(removed);
      }
      else
      {
        util::NullLock lock{m_Access};
        std::unordered_set<RouterID> removed;
        auto itr = m_Entries.begin();
        while (itr != m_Entries.end())
        {
          if (visit(itr->second.rc))
          {
            removed.insert(itr->second.rc.pubkey);
            itr = m_Entries.erase(itr);
          }
          else
            ++itr;
        }
        m_NumLoaded.store(m_Entries.size(), std::memory_order_relaxed);
        if (not removed.empty())
          RemoveManyFromDisk(removed);
      }
    }

    /// remove rcs that are not in keep and have been inserted before cutoff
    runtime::Task<void>
    RemoveStaleRCs(std::unordered_set<RouterID> keep, llarp_time_t cutoff);

    /// put this rc into the cache if it is not there or newer than the one there already
    runtime::Task<void>
    PutIfNewer(RouterContact rc);

    /// unconditional put of rc into cache
    runtime::Task<void>
    Put(RouterContact rc);
  };
}  // namespace llarp
