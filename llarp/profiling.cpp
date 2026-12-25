#include <llarp/util/alloc.h>
#include <llarp/profiling.hpp>
#include <llarp/serialize.hpp>
#include <llarp/util/file.hpp>
#include <llarp/util/logging.hpp>

namespace llarp
{
  static auto logcat = log::Cat("profiling");

  void
  RouterProfile::Decay(llarp_time_t now)
  {
    connectGoodCount /= 2;
    connectTimeoutCount /= 2;
    pathSuccessCount /= 2;
    pathFailCount /= 2;
    pathTimeoutCount /= 2;
    lastDecay = now;
  }

  void
  RouterProfile::Tick(llarp_time_t now)
  {
    static constexpr auto updateInterval = 30s;
    if (lastDecay < now && now - lastDecay > updateInterval)
      Decay(now);
  }

  bool
  RouterProfile::Empty() const
  {
    return connectTimeoutCount == 0 and connectGoodCount == 0 and pathSuccessCount == 0
        and pathFailCount == 0 and pathTimeoutCount == 0;
  }

  bool
  RouterProfile::IsGood(uint64_t chances) const
  {
    if (connectTimeoutCount > chances)
      return connectTimeoutCount < connectGoodCount && (pathSuccessCount * chances) > pathFailCount;
    return (pathSuccessCount * chances) > pathFailCount;
  }

  static bool constexpr checkIsGood(uint64_t fails, uint64_t success, uint64_t chances)
  {
    if (fails > 0 && (fails + success) >= chances)
      return (success / fails) > 1;
    if (success == 0)
      return fails < chances;
    return true;
  }

  bool
  RouterProfile::IsGoodForConnect(uint64_t chances) const
  {
    return checkIsGood(connectTimeoutCount, connectGoodCount, chances);
  }

  bool
  RouterProfile::IsGoodForPath(uint64_t chances) const
  {
    if (pathTimeoutCount > chances)
      return false;
    return checkIsGood(pathFailCount, pathSuccessCount, chances);
  }

  Profiling::Profiling(runtime::Actor& actor) : m_Actor{actor}, m_DisableProfiling(true)
  {}

  void
  Profiling::Disable()
  {
    m_DisableProfiling.store(true);
  }

  void
  Profiling::Enable()
  {
    m_DisableProfiling.store(false);
  }

  runtime::Actor&
  Profiling::Actor() noexcept
  {
    return m_Actor;
  }

  const runtime::Actor&
  Profiling::Actor() const noexcept
  {
    return m_Actor;
  }

  runtime::Task<bool>
  Profiling::IsBadForConnect(const RouterID& r, uint64_t chances)
  {
    if (m_DisableProfiling.load())
      co_return false;
    if (m_Actor.running() and not co_await m_Actor.schedule())
      co_return false;
    auto itr = m_Profiles.find(r);
    if (itr == m_Profiles.end())
      co_return false;
    co_return not itr->second.IsGoodForConnect(chances);
  }

  runtime::Task<bool>
  Profiling::IsBadForPath(const RouterID& r, uint64_t chances)
  {
    if (m_DisableProfiling.load())
      co_return false;
    if (m_Actor.running() and not co_await m_Actor.schedule())
      co_return false;
    auto itr = m_Profiles.find(r);
    if (itr == m_Profiles.end())
      co_return false;
    co_return not itr->second.IsGoodForPath(chances);
  }

  runtime::Task<bool>
  Profiling::IsBad(const RouterID& r, uint64_t chances)
  {
    if (m_DisableProfiling.load())
      co_return false;
    if (m_Actor.running() and not co_await m_Actor.schedule())
      co_return false;
    auto itr = m_Profiles.find(r);
    if (itr == m_Profiles.end())
      co_return false;
    co_return not itr->second.IsGood(chances);
  }

  runtime::Task<bool>
  Profiling::ShouldPurge(const RouterID& r)
  {
    if (m_DisableProfiling.load())
      co_return false;
    if (m_Actor.running() and not co_await m_Actor.schedule())
      co_return false;
    auto itr = m_Profiles.find(r);
    if (itr == m_Profiles.end())
      co_return false;
    co_return not itr->second.IsGoodForPath(profiling_chances)
        or not itr->second.IsGoodForConnect(profiling_chances);
  }

  runtime::Task<void>
  Profiling::Tick()
  {
    co_await Tick(llarp::time_now_ms());
  }

  runtime::Task<void>
  Profiling::Tick(llarp_time_t now)
  {
    if (m_Actor.running() and not co_await m_Actor.schedule())
      co_return;
    for (auto itr = m_Profiles.begin(); itr != m_Profiles.end();)
    {
      itr->second.Tick(now);
      if (itr->second.Empty())
        itr = m_Profiles.erase(itr);
      else
        ++itr;
    }
  }

  runtime::Task<size_t>
  Profiling::NumProfiles()
  {
    if (m_Actor.running() and not co_await m_Actor.schedule())
      co_return 0;
    co_return m_Profiles.size();
  }

  runtime::Task<void>
  Profiling::MarkConnectTimeout(const RouterID& r)
  {
    if (m_DisableProfiling.load())
      co_return;
    if (m_Actor.running() and not co_await m_Actor.schedule())
      co_return;
    auto& profile = m_Profiles[r];
    profile.connectTimeoutCount += 1;
    profile.lastUpdated = llarp::time_now_ms();
  }

  runtime::Task<void>
  Profiling::MarkConnectSuccess(const RouterID& r)
  {
    if (m_Actor.running() and not co_await m_Actor.schedule())
      co_return;
    auto& profile = m_Profiles[r];
    profile.connectGoodCount += 1;
    profile.lastUpdated = llarp::time_now_ms();
  }

  runtime::Task<void>
  Profiling::ClearProfile(const RouterID& r)
  {
    if (m_Actor.running() and not co_await m_Actor.schedule())
      co_return;
    m_Profiles.erase(r);
  }

  runtime::Task<void>
  Profiling::MarkHopFail(const RouterID& r)
  {
    if (m_DisableProfiling.load())
      co_return;
    if (m_Actor.running() and not co_await m_Actor.schedule())
      co_return;
    auto& profile = m_Profiles[r];
    profile.pathFailCount += 1;
    profile.lastUpdated = llarp::time_now_ms();
  }

  runtime::Task<void>
  Profiling::MarkPathFail(path::Path* p)
  {
    if (m_DisableProfiling.load())
      co_return;
    if (m_Actor.running() and not co_await m_Actor.schedule())
      co_return;
    bool first = true;
    for (const auto& hop : p->hops)
    {
      // don't mark first hop as failure because we are connected to it directly
      if (first)
        first = false;
      else
      {
        auto& profile = m_Profiles[hop.rc.pubkey];
        profile.pathFailCount += 1;
        profile.lastUpdated = llarp::time_now_ms();
      }
    }
  }

  runtime::Task<void>
  Profiling::MarkPathTimeout(path::Path* p)
  {
    if (m_DisableProfiling.load())
      co_return;
    if (m_Actor.running() and not co_await m_Actor.schedule())
      co_return;
    for (const auto& hop : p->hops)
    {
      auto& profile = m_Profiles[hop.rc.pubkey];
      profile.pathTimeoutCount += 1;
      profile.lastUpdated = llarp::time_now_ms();
    }
  }

  runtime::Task<void>
  Profiling::MarkPathSuccess(path::Path* p)
  {
    if (m_Actor.running() and not co_await m_Actor.schedule())
      co_return;
    const auto sz = p->hops.size();
    for (const auto& hop : p->hops)
    {
      auto& profile = m_Profiles[hop.rc.pubkey];
      // redeem previous fails by halfing the fail count and setting timeout to zero
      profile.pathFailCount /= 2;
      profile.pathTimeoutCount = 0;
      // mark success at hop
      profile.pathSuccessCount += sz;
      profile.lastUpdated = llarp::time_now_ms();
    }
  }

  std::optional<std::vector<byte_t>>
  Profiling::EncodeNow() const
  {
    std::vector<byte_t> buf;
    buf.resize((m_Profiles.size() * (RouterProfile::MaxSize + 32 + 8)) + 8);
    auto storage = std::span<byte_t>{buf};
    auto out = storage;
    try
    {
      serialize::Encode(out, *this);
    }
    catch (const std::exception& e)
    {
      log::warning(logcat, "Failed to encode profiling data: {}", e.what());
      return std::nullopt;
    }
    buf.resize(llarp::span_consumed(storage, out).size());
    return buf;
  }

  bool
  Profiling::SaveNow(const fs::path fpath)
  {
    if (m_DisableProfiling.load())
    {
      m_LastSave = llarp::time_now_ms();
      return true;
    }
    const auto encoded = EncodeNow();
    if (not encoded)
      return false;

    try
    {
      util::dump_file(fpath, encoded->data(), encoded->size());
    }
    catch (const std::exception& e)
    {
      log::warning(logcat, "Failed to save profiling data to {}: {}", fpath, e.what());
      return false;
    }

    m_LastSave = llarp::time_now_ms();
    return true;
  }

  bool
  Profiling::LoadNow(const fs::path fname)
  {
    if (m_DisableProfiling.load())
    {
      m_LastSave = llarp::time_now_ms();
      return true;
    }
    try
    {
      std::string data = util::slurp_file(fname);
      auto view =
          std::span<const byte_t>{reinterpret_cast<const byte_t*>(data.data()), data.size()};
      serialize::Decode(view, *this);
    }
    catch (const std::exception& e)
    {
      log::warning(logcat, "failed to load router profiles from {}: {}", fname, e.what());
      return false;
    }
    m_LastSave = llarp::time_now_ms();
    return true;
  }

  runtime::Task<std::optional<std::vector<byte_t>>>
  Profiling::EncodeForSave()
  {
    if (m_Actor.running() and not co_await m_Actor.schedule())
      co_return std::nullopt;
    if (m_DisableProfiling.load())
    {
      m_LastSave = llarp::time_now_ms();
      co_return std::vector<byte_t>{};
    }
    co_return EncodeNow();
  }

  runtime::Task<void>
  Profiling::MarkSaved()
  {
    if (m_Actor.running() and not co_await m_Actor.schedule())
      co_return;
    m_LastSave = llarp::time_now_ms();
  }

  runtime::Task<bool>
  Profiling::Save(const fs::path fpath, runtime::Actor& diskActor)
  {
    const auto encoded = co_await EncodeForSave();
    if (not encoded)
      co_return false;
    if (encoded->empty())
      co_return true;
    if (not co_await diskActor.schedule())
      co_return false;
    try
    {
      util::dump_file(fpath, encoded->data(), encoded->size());
    }
    catch (const std::exception& e)
    {
      log::warning(logcat, "Failed to save profiling data to {}: {}", fpath, e.what());
      co_return false;
    }
    co_await MarkSaved();
    co_return true;
  }

  runtime::Task<bool>
  Profiling::Load(const fs::path fname)
  {
    if (m_DisableProfiling.load())
    {
      m_LastSave = llarp::time_now_ms();
      co_return true;
    }
    std::string data;
    try
    {
      data = util::slurp_file(fname);
    }
    catch (const std::exception& e)
    {
      log::warning(logcat, "failed to load router profiles from {}: {}", fname, e.what());
      co_return false;
    }
    if (m_Actor.running() and not co_await m_Actor.schedule())
      co_return false;
    try
    {
      auto view =
          std::span<const byte_t>{reinterpret_cast<const byte_t*>(data.data()), data.size()};
      serialize::Decode(view, *this);
    }
    catch (const std::exception& e)
    {
      log::warning(logcat, "failed to load router profiles from {}: {}", fname, e.what());
      co_return false;
    }
    m_LastSave = llarp::time_now_ms();
    co_return true;
  }

  bool
  Profiling::ShouldSave(llarp_time_t now) const
  {
    auto dlt = now - m_LastSave;
    return dlt > 1min;
  }
}  // namespace llarp
