#ifndef LLARP_DHT_TX
#define LLARP_DHT_TX

#include <llarp/dht/key.hpp>
#include <llarp/dht/txowner.hpp>
#include <llarp/runtime/task.hpp>
#include <llarp/util/logging.hpp>

#include <coroutine>
#include <set>
#include <utility>
#include <vector>

namespace llarp::dht
{
  struct AbstractContext;

  template <typename K, typename V>
  struct TX
  {
    K target{};
    AbstractContext* parent;
    std::set<Key_t> peersAsked;
    std::vector<V> valuesFound;
    TXOwner whoasked{};

    TX(const TXOwner& asker, const K& k, AbstractContext* p) : target(k), parent(p), whoasked(asker)
    {}

    virtual ~TX()
    {
      Cancel();
    }

    void
    OnFound(const Key_t& askedPeer, const V& value);

    void
    Complete();

    /// cancel this transaction on shutdown without calling SendReply
    void
    Cancel();

    /// suspend until the transaction receives its result or times out
    runtime::Task<void>
    Wait();

    /// run this transaction as a coroutine: start (if sendRequest), await completion, and SendReply
    runtime::Task<std::vector<V>>
    Run(TXOwner peer, bool sendRequest);

    virtual bool
    Validate(const V& value) const = 0;

    virtual void
    Start(const TXOwner& peer) = 0;

    virtual runtime::Task<void>
    SendReply() = 0;

   private:
    std::coroutine_handle<> m_Waiter{};
    bool m_Completed{false};
    bool m_Cancelled{false};
  };

  template <typename K, typename V>
  inline void
  TX<K, V>::OnFound(const Key_t& askedPeer, const V& value)
  {
    peersAsked.insert(askedPeer);
    if (Validate(value))
    {
      valuesFound.push_back(value);
    }
  }

  template <typename K, typename V>
  inline void
  TX<K, V>::Complete()
  {
    if (m_Completed)
      return;
    m_Completed = true;
    if (auto h = std::exchange(m_Waiter, std::coroutine_handle<>{}))
      h.resume();
  }

  template <typename K, typename V>
  inline void
  TX<K, V>::Cancel()
  {
    if (m_Completed)
      return;
    m_Cancelled = true;
    m_Completed = true;
    if (auto h = std::exchange(m_Waiter, std::coroutine_handle<>{}))
      h.resume();
  }

  template <typename K, typename V>
  inline runtime::Task<void>
  TX<K, V>::Wait()
  {
    struct Awaiter
    {
      TX* self;
      std::coroutine_handle<> handle{};

      ~Awaiter() noexcept
      {
        if (handle and self and self->m_Waiter == handle)
          self->m_Waiter = {};
      }

      bool
      await_ready() const noexcept
      {
        return self->m_Completed;
      }

      void
      await_suspend(std::coroutine_handle<> h) noexcept
      {
        handle = h;
        self->m_Waiter = h;
      }

      void
      await_resume() noexcept
      {
        handle = {};
      }
    };

    co_await Awaiter{.self = this};
  }

  template <typename K, typename V>
  inline runtime::Task<std::vector<V>>
  TX<K, V>::Run(TXOwner peer, bool sendRequest)
  {
    if (sendRequest)
      Start(peer);
    co_await Wait();
    if (m_Cancelled)
      co_return {};
    co_await SendReply();
    co_return valuesFound;
  }
}  // namespace llarp::dht

#endif
