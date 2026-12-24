#pragma once

#include <llarp/util/time.hpp>
#include <functional>
#include <unordered_map>

namespace llarp::util
{
  template <typename Val_t, typename Hash_t = std::hash<Val_t>>
  struct DecayingHashSet
  {
    using Time_t = std::chrono::milliseconds;

    DecayingHashSet(Time_t cacheInterval = 1s) : m_CacheInterval(cacheInterval)
    {}

    size_t
    Size() const
    {
      return m_Values.size();
    }

    /// determine if we have v contained in our decaying hashset
    bool
    Contains(const Val_t& v) const
    {
      return m_Values.count(v) != 0;
    }

    /// return true if inserted
    /// return false if not inserted
    bool
    Insert(const Val_t& v, Time_t now = 0s)
    {
      if (now == 0s)
        now = llarp::time_now_ms();
      return m_Values.try_emplace(v, now).second;
    }

    /// upsert will insert or update a value with time as now
    void
    Upsert(const Val_t& v)
    {
      m_Values[v] = llarp::time_now_ms();
    }

    /// decay hashset entries
    void
    Decay(Time_t now = 0s)
    {
      if (now == 0s)
        now = llarp::time_now_ms();
      EraseIf([&](const auto& item) { return (m_CacheInterval + item.second) <= now; });
      // unordered_map never shrinks its bucket array on erase; drop it once empty
      // so a traffic burst does not pin the high-water mark for the object's life.
      if (m_Values.empty() and m_Values.bucket_count() > 1)
      {
        std::unordered_map<Val_t, Time_t, Hash_t> empty;
        m_Values.swap(empty);
      }
    }

    Time_t
    DecayInterval() const
    {
      return m_CacheInterval;
    }

    bool
    Empty() const
    {
      return m_Values.empty();
    }

    void
    DecayInterval(Time_t interval)
    {
      m_CacheInterval = interval;
    }

    void
    Remove(const Val_t& val)
    {
      m_Values.erase(val);
    }

   private:
    template <typename Predicate_t>
    void
    EraseIf(Predicate_t pred)
    {
      for (auto i = m_Values.begin(), last = m_Values.end(); i != last;)
      {
        if (pred(*i))
        {
          i = m_Values.erase(i);
        }
        else
        {
          ++i;
        }
      }
    }

    Time_t m_CacheInterval;
    std::unordered_map<Val_t, Time_t, Hash_t> m_Values;
  };
}  // namespace llarp::util
