#pragma once

#include <llarp/ev/ev.hpp>
#include <llarp/path/path.hpp>
#include <llarp/router/router.hpp>
#include <llarp/router_contact.hpp>
#include <llarp/runtime/actor.hpp>
#include <llarp/util/time.hpp>

#include <atomic>
#include <functional>
#include <memory>
#include <optional>
#include <set>
#include <string>
#include <vector>

namespace llarp::test
{
  class FakeWakeup final : public llarp::EventLoopWakeup
  {
   public:
    void
    Trigger() override;

    void
    Stop() override;

    llarp::runtime::Task<bool>
    Wait() override;
  };

  class FakeRepeater final : public llarp::EventLoopRepeater
  {
   public:
    void start(llarp_time_t) override;

    llarp::runtime::Task<bool>
    Wait() override;

    void
    stop() override;
  };

  class FakeTicker final : public llarp::EventLoopTicker
  {
   public:
    llarp::runtime::Task<bool>
    Wait() override;

    void
    stop() override;
  };

  class FakeEventLoop final : public llarp::EventLoop
  {
   public:
    std::atomic<int64_t> nowMs{llarp::time_now_ms().count()};
    std::function<void(llarp_time_t)> onSleep;

    void
    run() override;

    bool
    running() const override;

    llarp_time_t
    time_now() const override;

    llarp::runtime::Task<void>
    schedule_soon() override;

    llarp::runtime::Task<void>
    sleep(llarp_time_t delay_ms, llarp::runtime::Actor& resume_on) override;

    std::shared_ptr<llarp::EventLoopPoller>
    add_poller(int) override;

    llarp::runtime::AsyncGenerator<llarp::net::IPPacket> add_network_interface(
        std::shared_ptr<llarp::vpn::NetworkInterface>) override;

    std::shared_ptr<llarp::EventLoopTicker>
    make_ticker() override;

    void
    stop() override;

    std::shared_ptr<llarp::UDPHandle>
    make_udp() override;

    std::shared_ptr<llarp::EventLoopWakeup>
    make_waker() override;

    std::shared_ptr<llarp::EventLoopRepeater>
    make_repeater() override;

    bool
    inEventLoop() const override;

    void
    wakeup() override;

    llarp::runtime::Task<void>
    schedule_work() override;

    llarp::runtime::Task<void>
    schedule_slow_work() override;

    size_t
    num_worker_threads() const override;

    llarp::TCPConnectionPool&
    connection_pool() override;
  };

  struct KeyedRC
  {
    llarp::SecretKey identity{};
    llarp::SecretKey encryption{};
    llarp::RouterContact rc{};

    llarp::RouterID
    id() const;
  };

  KeyedRC
  MakeKeyedRC(
      llarp::RouterVersion version =
          llarp::RouterVersion{{0, 13, 0}, llarp::constants::proto_version},
      bool validEncKey = true);

  struct TestRouter final : public llarp::Router
  {
    std::shared_ptr<FakeEventLoop> fakeLoop;
    llarp::runtime::Actor nodeDBActor;
    bool serviceNode = false;

    std::vector<llarp::PeerInfo> peers;
    std::set<llarp::RouterID> sessions;
    std::set<llarp::RouterID> invalidRelays;
    std::function<llarp::SendStatus(const llarp::RouterID&, const llarp::LinkMessageView&)> onSend;
    std::function<bool(const llarp::RouterID&, const llarp::LinkMessageView&)> onQueue;
    std::function<void(const llarp::RouterID&, const std::optional<llarp::RouterID>&)>
        onQueryHopStats;
    bool delegatePersistSession = false;

    explicit TestRouter(
        std::shared_ptr<FakeEventLoop> loopPtr = std::make_shared<FakeEventLoop>(),
        bool isServiceNode = false);

    ~TestRouter() override;

    void
    AddRC(const llarp::RouterContact& rc);

    void
    AddPeer(const llarp::RouterContact& rc, bool established = true, bool isOutbound = true);

    llarp_time_t
    Now() const override;

    bool
    IsServiceNode() const override;

    bool IsBootstrapNode(llarp::RouterID) const override;

    llarp::runtime::Task<std::vector<llarp::PeerInfo>>
    GetPeers(bool) const override;

    llarp::runtime::Task<bool>
    HasSessionTo(llarp::RouterID router) const override;

    llarp::runtime::Task<bool>
    IsInvalidRelay(llarp::RouterID relay) const override;

    llarp::runtime::Task<void>
    PersistSessionUntil(const llarp::RouterID&, llarp_time_t) override;

    llarp::runtime::Task<llarp::SendStatus>
    SendToOrQueue(const llarp::RouterID& remote, const llarp::LinkMessageView& msg) override;

    llarp::runtime::Task<bool>
    QueueToOrQueue(const llarp::RouterID& remote, const llarp::LinkMessageView& msg) override;

    llarp::runtime::Task<bool>
    QueueManyToOrQueue(
        const llarp::RouterID& remote, std::span<const llarp::LinkMessageView> msgs) override;

    llarp::runtime::Task<void>
    QueryHopStats(
        llarp::RouterID target, std::optional<llarp::RouterID> peer = std::nullopt) override;
  };
}  // namespace llarp::test
