#include <test_router_harness.hpp>

#include <actor_test_util.hpp>

#include <llarp/config/config.hpp>
#include <llarp/crypto/crypto.hpp>
#include <llarp/dht/context.hpp>
#include <llarp/nodedb.hpp>
#include <llarp/routing/message.hpp>

#include <chrono>
#include <filesystem>
#include <stdexcept>
#include <thread>
#include <utility>

namespace llarp::test
{
  void
  FakeWakeup::Trigger()
  {}

  void
  FakeWakeup::Stop()
  {}

  llarp::runtime::Task<bool>
  FakeWakeup::Wait()
  {
    co_return false;
  }

  void
  FakeRepeater::start(llarp_time_t)
  {}

  llarp::runtime::Task<bool>
  FakeRepeater::Wait()
  {
    co_return false;
  }

  void
  FakeRepeater::stop()
  {}

  llarp::runtime::Task<bool>
  FakeTicker::Wait()
  {
    co_return false;
  }

  void
  FakeTicker::stop()
  {}

  void
  FakeEventLoop::run()
  {}

  bool
  FakeEventLoop::running() const
  {
    return true;
  }

  llarp_time_t
  FakeEventLoop::time_now() const
  {
    return llarp_time_t{nowMs.load()};
  }

  llarp::runtime::Task<void>
  FakeEventLoop::schedule_soon()
  {
    co_return;
  }

  llarp::runtime::Task<void>
  FakeEventLoop::sleep(llarp_time_t delay_ms, llarp::runtime::Actor& resume_on)
  {
    if (onSleep)
      onSleep(delay_ms);
    else
      std::this_thread::sleep_for(std::chrono::milliseconds{1});
    co_await resume_on.defer();
  }

  std::shared_ptr<llarp::EventLoopPoller>
  FakeEventLoop::add_poller(int)
  {
    throw std::logic_error{"FakeEventLoop::add_poller not supported"};
  }

  llarp::runtime::AsyncGenerator<llarp::net::IPPacket>
  FakeEventLoop::add_network_interface(std::shared_ptr<llarp::vpn::NetworkInterface>)
  {
    co_return;
  }

  std::shared_ptr<llarp::EventLoopTicker>
  FakeEventLoop::make_ticker()
  {
    return std::make_shared<FakeTicker>();
  }

  void
  FakeEventLoop::stop()
  {}

  std::shared_ptr<llarp::UDPHandle>
  FakeEventLoop::make_udp()
  {
    throw std::logic_error{"FakeEventLoop::make_udp not supported"};
  }

  std::shared_ptr<llarp::EventLoopWakeup>
  FakeEventLoop::make_waker()
  {
    return std::make_shared<FakeWakeup>();
  }

  std::shared_ptr<llarp::EventLoopRepeater>
  FakeEventLoop::make_repeater()
  {
    return std::make_shared<FakeRepeater>();
  }

  bool
  FakeEventLoop::inEventLoop() const
  {
    return true;
  }

  void
  FakeEventLoop::wakeup()
  {}

  llarp::runtime::Task<void>
  FakeEventLoop::schedule_work()
  {
    co_return;
  }

  llarp::runtime::Task<void>
  FakeEventLoop::schedule_slow_work()
  {
    co_return;
  }

  size_t
  FakeEventLoop::num_worker_threads() const
  {
    return 1;
  }

  llarp::TCPConnectionPool&
  FakeEventLoop::connection_pool()
  {
    throw std::logic_error{"FakeEventLoop::connection_pool not supported"};
  }

  llarp::RouterID
  KeyedRC::id() const
  {
    return llarp::RouterID{rc.pubkey};
  }

  KeyedRC
  MakeKeyedRC(llarp::RouterVersion version, bool validEncKey)
  {
    KeyedRC out;
    auto* crypto = llarp::CryptoManager::instance();
    crypto->identity_keygen(out.identity);
    out.rc.pubkey = llarp::seckey_topublic(out.identity);
    if (validEncKey)
    {
      crypto->encryption_keygen(out.encryption);
      out.rc.enckey = llarp::seckey_topublic(out.encryption);
    }
    else
    {
      out.rc.enckey.Zero();
    }
    out.rc.routerVersion = version;
    out.rc.last_updated = llarp::time_now_ms();
    return out;
  }

  TestRouter::TestRouter(std::shared_ptr<FakeEventLoop> loopPtr, bool isServiceNode)
      : llarp::Router{loopPtr, nullptr}, fakeLoop{std::move(loopPtr)}, serviceNode{isServiceNode}
  {
    auto* crypto = llarp::CryptoManager::instance();
    crypto->identity_keygen(_identity);
    crypto->encryption_keygen(_encryption);
    _rc.pubkey = llarp::seckey_topublic(_identity);
    _rc.enckey = llarp::seckey_topublic(_encryption);

    m_Config = std::make_shared<llarp::Config>();
    m_Config->paths.m_UniqueHopsNetmaskSize = 0;

    m_LogicActor.start("test-logic");
    m_WorkerActor.start("test-worker");
    nodeDBActor.start("test-nodedb");
    m_PathWorker.Start(1, 1);
    _routerProfiling.Enable();
    _nodedb = std::make_shared<llarp::NodeDB>(std::filesystem::current_path(), nodeDBActor);

    llarp_dht_context_start(_dht, pubkey());
    if (isServiceNode)
      llarp_dht_allow_transit(_dht);
    _rcLookupHandler.Init(_dht, _nodedb, &_hiddenServiceContext, {}, {}, false, isServiceNode);
  }

  TestRouter::~TestRouter()
  {
    m_WorkerActor.stop();
    m_LogicActor.stop();
    nodeDBActor.stop();
    _nodedb.reset();
  }

  void
  TestRouter::AddRC(const llarp::RouterContact& rc)
  {
    run_on(nodeDBActor, _nodedb->Put(rc));
  }

  void
  TestRouter::AddPeer(const llarp::RouterContact& rc, bool established, bool isOutbound)
  {
    llarp::PeerInfo info{};
    info.rc = rc;
    info.established = established;
    info.isOutbound = isOutbound;
    peers.push_back(std::move(info));
  }

  llarp_time_t
  TestRouter::Now() const
  {
    return fakeLoop->time_now();
  }

  bool
  TestRouter::IsServiceNode() const
  {
    return serviceNode;
  }

  bool
  TestRouter::IsBootstrapNode(llarp::RouterID) const
  {
    return false;
  }

  llarp::runtime::Task<std::vector<llarp::PeerInfo>>
  TestRouter::GetPeers(bool) const
  {
    co_return peers;
  }

  llarp::runtime::Task<bool>
  TestRouter::HasSessionTo(llarp::RouterID router) const
  {
    co_return sessions.count(router) > 0;
  }

  llarp::runtime::Task<bool>
  TestRouter::IsInvalidRelay(llarp::RouterID relay) const
  {
    co_return invalidRelays.count(relay) > 0;
  }

  llarp::runtime::Task<void>
  TestRouter::PersistSessionUntil(const llarp::RouterID& remote, llarp_time_t until)
  {
    if (delegatePersistSession)
      co_await linkManager().PersistSessionUntil(remote, until);
  }

  llarp::runtime::Task<llarp::SendStatus>
  TestRouter::SendToOrQueue(const llarp::RouterID& remote, const llarp::ILinkMessage& msg)
  {
    const auto st = onSend ? onSend(remote, msg) : llarp::SendStatus::Success;
    return [](llarp::SendStatus s) -> llarp::runtime::Task<llarp::SendStatus> { co_return s; }(st);
  }

  llarp::runtime::Task<bool>
  TestRouter::QueueToOrQueue(const llarp::RouterID& remote, const llarp::ILinkMessage& msg)
  {
    const bool ok = onQueue ? onQueue(remote, msg) : true;
    return [](bool res) -> llarp::runtime::Task<bool> { co_return res; }(ok);
  }

  llarp::runtime::Task<bool>
  TestRouter::QueueManyToOrQueue(
      const llarp::RouterID& remote, std::span<const llarp::ILinkMessage* const> msgs)
  {
    bool ok = true;
    if (onQueue)
    {
      for (const auto* msg : msgs)
      {
        if (msg and not onQueue(remote, *msg))
          ok = false;
      }
    }
    return [](bool res) -> llarp::runtime::Task<bool> { co_return res; }(ok);
  }

  llarp::runtime::Task<void>
  TestRouter::QueryHopStats(llarp::RouterID target, std::optional<llarp::RouterID> peer)
  {
    if (onQueryHopStats)
    {
      onQueryHopStats(target, peer);
      co_return;
    }
    co_await llarp::Router::QueryHopStats(target, std::move(peer));
  }
}  // namespace llarp::test
