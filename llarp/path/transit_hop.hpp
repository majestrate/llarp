#pragma once

#include <llarp/runtime/task.hpp>

#include <llarp/constants/path.hpp>
#include <llarp/path/ihophandler.hpp>
#include <llarp/path/path_types.hpp>
#include <llarp/routing/handler.hpp>
#include <llarp/router_id.hpp>
#include <llarp/util/compare_ptr.hpp>
#include <llarp/util/logging.hpp>
#include <llarp/util/thread/queue.hpp>

#include <atomic>
#include <memory>
#include <vector>

namespace llarp
{
  namespace runtime
  {
    class Actor;
  }

  struct LR_CommitRecord;

  namespace dht
  {
    struct GotIntroMessage;
  }

  namespace path
  {
    struct TransitHopInfo
    {
      TransitHopInfo() = default;
      TransitHopInfo(const RouterID& down, const LR_CommitRecord& record);

      PathID_t txID{}, rxID{};
      RouterID upstream{}, downstream{};

      std::string
      ToString() const;
    };

    inline bool
    operator==(const TransitHopInfo& lhs, const TransitHopInfo& rhs)
    {
      return std::tie(lhs.txID, lhs.rxID, lhs.upstream, lhs.downstream)
          == std::tie(rhs.txID, rhs.rxID, rhs.upstream, rhs.downstream);
    }

    inline bool
    operator!=(const TransitHopInfo& lhs, const TransitHopInfo& rhs)
    {
      return !(lhs == rhs);
    }

    inline bool
    operator<(const TransitHopInfo& lhs, const TransitHopInfo& rhs)
    {
      return std::tie(lhs.txID, lhs.rxID, lhs.upstream, lhs.downstream)
          < std::tie(rhs.txID, rhs.rxID, rhs.upstream, rhs.downstream);
    }

    struct PathContext;
    struct TransitHop;

    class TransitWorker
    {
      using Hop_ptr = std::weak_ptr<TransitHop>;
      using Traffic_t = IHopHandler::TrafficEvent_t;
      using SubmitQueue_t = thread::Queue<std::pair<Hop_ptr, Traffic_t>>;

      static constexpr size_t queue_length = 2048;

      thread::Queue<std::pair<Hop_ptr, RelayUpstreamMessage>> m_UpstreamGather;
      thread::Queue<std::pair<Hop_ptr, RelayDownstreamMessage>> m_DownstreamGather;
      std::vector<std::unique_ptr<SubmitQueue_t>> m_UpstreamShards;
      std::vector<std::unique_ptr<SubmitQueue_t>> m_DownstreamShards;
      std::vector<std::jthread> m_Threads;
      std::atomic<size_t> m_NumUpstreamShards{0};
      std::atomic<size_t> m_NumDownstreamShards{0};
      std::atomic<size_t> m_UpstreamInFlight{0};
      std::atomic<size_t> m_DownstreamInFlight{0};
      PathContext& m_PathContext;
      runtime::Actor& m_Actor;
      std::atomic<bool> m_GatherScheduled{false};

      void
      RunUpstream(size_t shard_idx);

      void
      RunDownstream(size_t shard_idx);

      void
      TriggerGather();

      runtime::Task<void>
      GatherLoop();

      runtime::Task<void>
      Gather();

     public:
      explicit TransitWorker(PathContext& ctx, runtime::Actor& actor);
      ~TransitWorker();

      void
      Start(size_t upstream_threads, size_t downstream_threads);
      void
      SubmitUpstream(std::weak_ptr<TransitHop> hop, IHopHandler::TrafficEvent_t ev);
      void
      SubmitDownstream(std::weak_ptr<TransitHop> hop, IHopHandler::TrafficEvent_t ev);
    };

    struct TransitHop : IHopHandler,
                        routing::IMessageHandler,
                        std::enable_shared_from_this<TransitHop>
    {
      inline static auto logcat = log::Cat("path");

      friend TransitWorker;
      explicit TransitHop(runtime::Actor& actor);

      runtime::Actor&
      owningActor() const noexcept override
      {
        return m_Actor;
      }

      TransitHopInfo info{};
      SharedSecret pathKey{};
      ShortHash nonceXOR{};
      llarp_time_t started = 0s;
      // 10 minutes default
      llarp_time_t lifetime = default_lifetime;
      llarp_time_t m_LastActivity = 0s;
      llarp_proto_version_t version;
      bool destroy = false;

      PathID_t
      RXID() const override
      {
        return info.rxID;
      }

      void
      Stop();

      bool
      operator<(const TransitHop& other) const
      {
        return info < other.info;
      }

      bool
      IsEndpoint(const RouterID& us) const
      {
        return info.upstream == us;
      }

      llarp_time_t
      ExpireTime() const;

      llarp_time_t
      LastRemoteActivityAt() const override
      {
        return m_LastActivity;
      }

      runtime::Task<bool>
      HandleLRSM(
          uint64_t status, std::array<EncryptedFrame, 8>& frames, AbstractRouter* r) override;

      std::string
      ToString() const;

      bool
      Expired(llarp_time_t now) const override;

      bool
      ExpiresSoon(llarp_time_t now, llarp_time_t dlt) const override
      {
        return now >= ExpireTime() - dlt;
      }

      // send routing message when end of path
      runtime::Task<bool>
      SendRoutingMessage(const routing::IMessage& msg, AbstractRouter* r) override;

      // handle routing message when end of path
      bool
      HandleRoutingMessage(const routing::IMessage& msg, AbstractRouter* r);

      runtime::Task<bool>
      HandleDataDiscardMessage(const routing::DataDiscardMessage& msg, AbstractRouter* r) override;

      bool
      HandlePathConfirmMessage(AbstractRouter* r);

      runtime::Task<bool>
      HandlePathConfirmMessage(const routing::PathConfirmMessage& msg, AbstractRouter* r) override;
      runtime::Task<bool>
      HandlePathTransferMessage(
          const routing::PathTransferMessage& msg, AbstractRouter* r) override;
      runtime::Task<bool>
      HandlePathLatencyMessage(const routing::PathLatencyMessage& msg, AbstractRouter* r) override;

      runtime::Task<bool>
      HandleObtainExitMessage(const routing::ObtainExitMessage& msg, AbstractRouter* r) override;

      runtime::Task<bool>
      HandleUpdateExitVerifyMessage(
          const routing::UpdateExitVerifyMessage& msg, AbstractRouter* r) override;

      runtime::Task<bool>
      HandleTransferTrafficMessage(
          const routing::TransferTrafficMessage& msg, AbstractRouter* r) override;

      runtime::Task<bool>
      HandleUpdateExitMessage(const routing::UpdateExitMessage& msg, AbstractRouter* r) override;

      runtime::Task<bool>
      HandleGrantExitMessage(const routing::GrantExitMessage& msg, AbstractRouter* r) override;
      runtime::Task<bool>
      HandleRejectExitMessage(const routing::RejectExitMessage& msg, AbstractRouter* r) override;

      runtime::Task<bool>
      HandleCloseExitMessage(const routing::CloseExitMessage& msg, AbstractRouter* r) override;

      runtime::Task<bool>
      HandleHiddenServiceFrame(const service::ProtocolFrame& /*frame*/) override
      {
        /// TODO: implement me
        log::warning(logcat, "Got hidden service data on transit hop");
        return runtime::make_ready_task(false);
      }

      bool
      HandleGotIntroMessage(const dht::GotIntroMessage& msg);

      runtime::Task<bool>
      HandleDHTMessage(const dht::IMessage& msg, AbstractRouter* r) override;

      void
      QueueDestroySelf(AbstractRouter* r);

      runtime::Task<bool>
      HandleUpstream(std::vector<byte_t> X, TunnelNonce Y, AbstractRouter* r) override;
      runtime::Task<bool>
      HandleDownstream(std::vector<byte_t> X, TunnelNonce Y, AbstractRouter* r) override;

     protected:
      runtime::Task<void>
      HandleAllUpstream(std::vector<RelayUpstreamMessage> msgs, AbstractRouter* r) override;

      runtime::Task<void>
      HandleAllDownstream(std::vector<RelayDownstreamMessage> msgs, AbstractRouter* r) override;

     private:
      void
      SetSelfDestruct();

      runtime::Actor& m_Actor;
    };
  }  // namespace path

  template <>
  constexpr inline bool IsToStringFormattable<path::TransitHop> = true;
  template <>
  constexpr inline bool IsToStringFormattable<path::TransitHopInfo> = true;

}  // namespace llarp

namespace std
{
  template <>
  struct hash<llarp::path::TransitHopInfo>
  {
    std::size_t
    operator()(llarp::path::TransitHopInfo const& a) const
    {
      hash<llarp::RouterID> RHash{};
      hash<llarp::PathID_t> PHash{};
      return RHash(a.upstream) ^ RHash(a.downstream) ^ PHash(a.txID) ^ PHash(a.rxID);
    }
  };
}  // namespace std
