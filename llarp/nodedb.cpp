#include <llarp/util/alloc.h>
#include <llarp/nodedb.hpp>

#include <llarp/crypto/crypto.hpp>
#include <llarp/crypto/types.hpp>
#include <llarp/router_contact.hpp>
#include <llarp/util/buffer.hpp>
#include <llarp/util/file.hpp>
#include <llarp/util/fs.hpp>
#include <llarp/util/logging.hpp>
#include <llarp/util/time.hpp>
#include <llarp/util/mem.hpp>
#include <llarp/util/str.hpp>
#include <llarp/dht/kademlia.hpp>

#include <algorithm>
#include <cstddef>
#include <unordered_map>
#include <utility>

static const char skiplist_subdirs[] = "0123456789abcdef";
static const std::string RC_FILE_EXT = ".signed";

namespace llarp
{
  static auto logcat = log::Cat("nodedb");

  NodeDB::Entry::Entry(RouterContact value) : rc(std::move(value)), insertedAt(llarp::time_now_ms())
  {}

  static void
  EnsureSkiplist(fs::path nodedbDir)
  {
    if (not fs::exists(nodedbDir))
    {
      // if the old 'netdb' directory exists, move it to this one
      fs::path parent = nodedbDir.parent_path();
      fs::path old = parent / "netdb";
      if (fs::exists(old))
        fs::rename(old, nodedbDir);
      else
        fs::create_directory(nodedbDir);
    }

    if (not fs::is_directory(nodedbDir))
      throw std::runtime_error{fmt::format("nodedb {} is not a directory", nodedbDir)};

    for (const char& ch : skiplist_subdirs)
    {
      // this seems to be a problem on all targets
      // perhaps cpp17::fs is just as screwed-up
      // attempting to create a folder with no name
      // what does this mean...?
      if (!ch)
        continue;

      fs::path sub = nodedbDir / std::string(&ch, 1);
      fs::create_directory(sub);
    }
  }

  constexpr auto FlushInterval = 5min;

  NodeDB::NodeDB(fs::path root, runtime::Actor& diskActor)
      : m_Root{std::move(root)}
      , m_DiskActor{diskActor}
      , m_NextFlushAt{time_now_ms() + FlushInterval}
  {
    EnsureSkiplist(m_Root);
  }

  NodeDB::NodeDB(fs::path root) : NodeDB{std::move(root), m_DefaultActor}
  {}

  NodeDB::NodeDB(runtime::Actor& diskActor) : m_Root{}, m_DiskActor{diskActor}, m_NextFlushAt{0s}
  {}

  NodeDB::NodeDB() : NodeDB{m_DefaultActor}
  {}

  void
  NodeDB::RemoveManyFromDisk(const std::unordered_set<RouterID>& remove) const
  {
    if (m_Root.empty())
      return;
    for (const auto& id : remove)
      fs::remove(GetPathForPubkey(id));
  }

  runtime::Task<void>
  NodeDB::Tick(llarp_time_t now)
  {
    if (not co_await m_DiskActor.schedule())
      co_return;
    util::NullLock lock{m_Access};
    if (m_NextFlushAt == 0s)
      co_return;

    if (now > m_NextFlushAt)
    {
      m_NextFlushAt += FlushInterval;
      if (not m_Root.empty())
      {
        for (const auto& item : m_Entries)
          item.second.rc.Write(GetPathForPubkey(item.first));
      }
    }
  }

  fs::path
  NodeDB::GetPathForPubkey(RouterID pubkey) const
  {
    std::string hexString = llarp::to_hex(pubkey.begin(), pubkey.end());
    std::string skiplistDir;

    const llarp::RouterID r{pubkey};
    std::string fname = r.ToString();

    skiplistDir += hexString[0];
    fname += RC_FILE_EXT;
    return m_Root / skiplistDir / fname;
  }

  runtime::Task<void>
  NodeDB::LoadFromDisk()
  {
    if (not co_await m_DiskActor.schedule())
      co_return;
    util::NullLock lock{m_Access};
    if (m_Root.empty())
      co_return;
    std::set<fs::path> purge;

    for (const char& ch : skiplist_subdirs)
    {
      if (!ch)
        continue;
      std::string p;
      p += ch;
      fs::path sub = m_Root / p;
      const auto now = llarp::time_now_ms();
      llarp::util::IterDir(sub, [&](const fs::path& f) -> bool {
        // skip files that are not suffixed with .signed
        if (not(fs::is_regular_file(f) and f.extension() == RC_FILE_EXT))
          return true;

        RouterContact rc{};

        if (not rc.Read(f))
        {
          // try loading it, purge it if it is junk
          purge.emplace(f);
          return true;
        }

        if (not rc.FromOurNetwork())
        {
          // skip entries that are not from our network
          return true;
        }
        // validate signature and purge entries with invalid signatures
        // load ones with valid signatures
        if (rc.Verify(now))
          m_Entries.emplace(rc.pubkey, rc);
        else
          purge.emplace(f);

        return true;
      });
    }

    m_NumLoaded.store(m_Entries.size(), std::memory_order_relaxed);

    if (not purge.empty())
    {
      log::warning(logcat, "removing {} invalid RCs from disk", purge.size());

      for (const auto& fpath : purge)
        fs::remove(fpath);
    }
  }

  runtime::Task<void>
  NodeDB::SaveToDisk() const
  {
    if (not co_await m_DiskActor.schedule())
      co_return;
    util::NullLock lock{m_Access};
    if (m_Root.empty())
      co_return;

    for (const auto& item : m_Entries)
    {
      item.second.rc.Write(GetPathForPubkey(item.first));
    }
  }

  runtime::Task<bool>
  NodeDB::Has(RouterID pk) const
  {
    if (not co_await m_DiskActor.schedule())
      co_return false;
    util::NullLock lock{m_Access};
    co_return m_Entries.find(pk) != m_Entries.end();
  }

  runtime::Task<std::optional<RouterContact>>
  NodeDB::Get(RouterID pk) const
  {
    if (not co_await m_DiskActor.schedule())
      co_return std::nullopt;
    util::NullLock lock{m_Access};
    const auto itr = m_Entries.find(pk);
    if (itr == m_Entries.end())
      co_return std::nullopt;
    co_return itr->second.rc;
  }

  runtime::Task<void>
  NodeDB::Remove(RouterID pk)
  {
    if (not co_await m_DiskActor.schedule())
      co_return;
    util::NullLock lock{m_Access};
    m_Entries.erase(pk);
    m_NumLoaded.store(m_Entries.size(), std::memory_order_relaxed);
    RemoveManyFromDisk({pk});
  }

  runtime::Task<void>
  NodeDB::RemoveStaleRCs(std::unordered_set<RouterID> keep, llarp_time_t cutoff)
  {
    if (not co_await m_DiskActor.schedule())
      co_return;
    util::NullLock lock{m_Access};
    std::unordered_set<RouterID> removed;
    auto itr = m_Entries.begin();
    while (itr != m_Entries.end())
    {
      if (itr->second.insertedAt < cutoff and keep.count(itr->second.rc.pubkey) == 0)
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

  runtime::Task<void>
  NodeDB::Put(RouterContact rc)
  {
    if (not co_await m_DiskActor.schedule())
      co_return;
    util::NullLock lock{m_Access};
    m_Entries.erase(rc.pubkey);
    m_Entries.emplace(rc.pubkey, std::move(rc));
    m_NumLoaded.store(m_Entries.size(), std::memory_order_relaxed);
  }

  runtime::Task<size_t>
  NodeDB::NumLoaded() const
  {
    if (not co_await m_DiskActor.schedule())
      co_return 0;
    util::NullLock lock{m_Access};
    co_return m_Entries.size();
  }

  runtime::Task<void>
  NodeDB::PutIfNewer(RouterContact rc)
  {
    if (not co_await m_DiskActor.schedule())
      co_return;
    util::NullLock lock{m_Access};
    auto itr = m_Entries.find(rc.pubkey);
    if (itr == m_Entries.end() or itr->second.rc.OtherIsNewer(rc))
    {
      // delete if existing
      if (itr != m_Entries.end())
        m_Entries.erase(itr);
      // add new entry
      m_Entries.emplace(rc.pubkey, std::move(rc));
      m_NumLoaded.store(m_Entries.size(), std::memory_order_relaxed);
    }
  }

  runtime::Task<llarp::RouterContact>
  NodeDB::FindClosestTo(llarp::dht::Key_t location) const
  {
    if (not co_await m_DiskActor.schedule())
      co_return llarp::RouterContact{};
    util::NullLock lock{m_Access};
    llarp::RouterContact rc;
    const llarp::dht::XorMetric compare(location);
    for (const auto& item : m_Entries)
    {
      const auto& otherRC = item.second.rc;
      if (rc.pubkey.IsZero())
      {
        rc = otherRC;
        continue;
      }
      if (compare(
              llarp::dht::Key_t{otherRC.pubkey.as_array()},
              llarp::dht::Key_t{rc.pubkey.as_array()}))
        rc = otherRC;
    }
    co_return rc;
  }

  runtime::Task<std::vector<RouterContact>>
  NodeDB::FindManyClosestTo(llarp::dht::Key_t location, uint32_t numRouters) const
  {
    if (not co_await m_DiskActor.schedule())
      co_return {};
    util::NullLock lock{m_Access};
    std::vector<const RouterContact*> all;

    const auto& entries = m_Entries;

    all.reserve(entries.size());
    for (const auto& entry : entries)
    {
      all.push_back(&entry.second.rc);
    }

    auto it_mid = numRouters < all.size() ? all.begin() + numRouters : all.end();
    std::ranges::partial_sort(all, it_mid, [compare = dht::XorMetric{location}](auto* a, auto* b) {
      return compare(*a, *b);
    });

    std::vector<RouterContact> closest;
    closest.reserve(numRouters);
    for (auto it = all.begin(); it != it_mid; ++it)
      closest.push_back(**it);

    co_return closest;
  }
}  // namespace llarp
