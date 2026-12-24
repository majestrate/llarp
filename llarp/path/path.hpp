#pragma once

#include <llarp/constants/path.hpp>
#include <llarp/crypto/encrypted_frame.hpp>
#include <llarp/crypto/types.hpp>
#include <llarp/messages/relay.hpp>
#include <llarp/path/ihophandler.hpp>
#include <llarp/path/path_types.hpp>
#include <llarp/path/pathset.hpp>
#include <llarp/router_id.hpp>
#include <llarp/routing/handler.hpp>
#include <llarp/service/intro.hpp>
#include <llarp/util/aligned.hpp>
#include <llarp/util/thread/threading.hpp>
#include <llarp/util/thread/queue.hpp>

#include <algorithm>
#include <atomic>
#include <functional>
#include <map>
#include <memory>
#include <unordered_set>
#include <vector>

namespace llarp
{
  namespace runtime
  {
    class Actor;
  }

  struct AbstractRouter;
  struct LR_CommitMessage;

  namespace path
  {
    struct TransitHop;
    struct TransitHopInfo;

    using TransitHop_ptr = std::shared_ptr<TransitHop>;

    /// configuration for a single hop when building a path
    struct PathHopConfig
    {
      /// path id
      PathID_t txID, rxID;
      // router contact of router
      RouterContact rc;
      // temp public encryption key
      SecretKey commkey;
      /// shared secret at this hop
      SharedSecret shared;
      /// hash of shared secret used for nonce mutation
      ShortHash nonceXOR;
      /// next hop's router id
      RouterID upstream;
      /// nonce for key exchange
      TunnelNonce nonce;
      // lifetime
      llarp_time_t lifetime = default_lifetime;
    };

    inline bool
    operator<(const PathHopConfig& lhs, const PathHopConfig& rhs)
    {
      return std::tie(lhs.txID, lhs.rxID, lhs.rc, lhs.upstream, lhs.lifetime)
          < std::tie(rhs.txID, rhs.rxID, rhs.rc, rhs.upstream, rhs.lifetime);
    }

    struct Path;
    struct PathContext;

    class PathWorker
    {
      using Ptr_t = std::weak_ptr<Path>;
      using SubmitQueue_t = thread::Queue<std::pair<Ptr_t, IHopHandler::TrafficEvent_t>>;
      thread::Queue<std::pair<Ptr_t, RelayUpstreamMessage>> m_UpstreamGather;
      thread::Queue<std::pair<Ptr_t, RelayDownstreamMessage>> m_DownstreamGather;
      std::vector<std::unique_ptr<SubmitQueue_t>> m_UpstreamShards;
      std::vector<std::unique_ptr<SubmitQueue_t>> m_DownstreamShards;
      std::vector<std::jthread> m_Workers;
      std::atomic<size_t> m_NumUpstreamShards{0};
      std::atomic<size_t> m_NumDownstreamShards{0};
      std::atomic<size_t> m_UpstreamInFlight{0};
      std::atomic<size_t> m_DownstreamInFlight{0};
      PathContext& m_PathContext;
      runtime::Actor& m_Actor;
      std::atomic<bool> m_WakeupScheduled{false};

      void
      UpstreamWork(size_t shard_idx);

      void
      DownstreamWork(size_t shard_idx);

      void
      TriggerWakeup();

      runtime::Task<void>
      WakeupLoop();

      runtime::Task<void>
      Wakeup();

      static constexpr size_t queue_size = 2048;

     public:
      explicit PathWorker(PathContext&, runtime::Actor& actor);
      ~PathWorker();
      void
      Start(size_t upstream_threads, size_t downstream_threads);
      void
      SubmitUpstream(std::weak_ptr<Path> path, IHopHandler::TrafficEvent_t ev);
      void
      SubmitDownstream(std::weak_ptr<Path> path, IHopHandler::TrafficEvent_t ev);
    };

    /// A path we made
    struct Path final : IHopHandler, routing::IMessageHandler, std::enable_shared_from_this<Path>
    {
      friend PathWorker;
      using HopList = std::vector<PathHopConfig>;

      HopList hops;

      std::weak_ptr<PathSet> m_PathSet;

      service::Introduction intro;

      llarp_time_t buildStarted = 0s;

      Path(
          const std::vector<RouterContact>& routers,
          std::weak_ptr<PathSet> parent,
          PathRole startingRoles,
          std::string shortName,
          runtime::Actor& actor);

      ~Path() override;

      runtime::Actor&
      owningActor() const noexcept override
      {
        return m_Actor;
      }

      PathRole
      Role() const
      {
        return _role;
      }

      struct Hash
      {
        size_t
        operator()(const Path& p) const
        {
          const auto& tx = p.hops[0].txID;
          const auto& r = p.hops[0].upstream;
          size_t h = 0;
          for (const auto b : r)
            h ^= b;
          for (const auto b : tx)
            h ^= b;
          return h;
        }
      };

      /// hash for std::shared_ptr<Path>
      struct Ptr_Hash
      {
        size_t
        operator()(const Path_ptr& p) const
        {
          if (p == nullptr)
            return 0;
          return Hash{}(*p);
        }
      };

      /// hash for std::shared_ptr<Path> by path endpoint
      struct Endpoint_Hash
      {
        size_t
        operator()(const Path_ptr& p) const
        {
          if (p == nullptr)
            return 0;
          return std::hash<RouterID>{}(p->Endpoint());
        }
      };

      /// comparision for equal endpoints
      struct Endpoint_Equals
      {
        bool
        operator()(const Path_ptr& left, const Path_ptr& right) const
        {
          return left && right && left->Endpoint() == right->Endpoint();
        }
      };

      /// unordered set of paths with unique endpoints
      using UniqueEndpointSet_t = std::unordered_set<Path_ptr, Endpoint_Hash, Endpoint_Equals>;

      bool
      operator<(const Path& other) const
      {
        return hops < other.hops;
      }

      void
      MarkActive(llarp_time_t now)
      {
        m_LastRecvMessage = std::max(now, m_LastRecvMessage);
      }

      /// return true if ALL of the specified roles are supported
      bool
      SupportsAllRoles(PathRole roles) const
      {
        return (_role & roles) == roles;
      }

      /// return true if ANY of the specified roles are supported
      bool
      SupportsAnyRoles(PathRole roles) const
      {
        return roles == ePathRoleAny || (_role | roles) != 0;
      }

      /// clear role bits
      void
      ClearRoles(PathRole roles)
      {
        _role &= ~roles;
      }

      PathStatus
      Status() const
      {
        return _status;
      }

      // handle data in upstream direction
      runtime::Task<bool>
      HandleUpstream(std::vector<byte_t> X, TunnelNonce Y, AbstractRouter*) override;
      // handle data in downstream direction

      runtime::Task<bool>
      HandleDownstream(std::vector<byte_t> X, TunnelNonce Y, AbstractRouter*) override;

      const std::string&
      ShortName() const;

      std::string
      HopsString() const;

      llarp_time_t
      LastRemoteActivityAt() const override
      {
        return m_LastRecvMessage;
      }

      runtime::Task<bool>
      HandleLRSM(
          uint64_t status, std::array<EncryptedFrame, 8>& frames, AbstractRouter* r) override;

      void
      EnterState(PathStatus st, llarp_time_t now);

      llarp_time_t
      ExpireTime() const
      {
        return buildStarted + hops[0].lifetime;
      }

      bool
      ExpiresSoon(llarp_time_t now, llarp_time_t dlt = 5s) const override
      {
        return now >= (ExpireTime() - dlt);
      }

      bool
      Expired(llarp_time_t now) const override;

      /// build a new path on the same set of hops as us
      /// regenerates keys
      void
      Rebuild();

      runtime::Task<void>
      Tick(llarp_time_t now, AbstractRouter* r);

      /// Encode and pad a routing message off-actor for later SubmitEncodedUpstream().
      static bool
      EncodeRoutingMessage(
          const routing::IMessage& msg, std::vector<byte_t>& payload, TunnelNonce& nonce);

      /// Submit a pre-encoded routing message directly to the path worker.
      /// Must be called on owningActor().
      bool
      SubmitEncodedUpstream(std::vector<byte_t> payload, TunnelNonce nonce, AbstractRouter* r);

      runtime::Task<bool>
      SendRoutingMessage(const routing::IMessage& msg, AbstractRouter* r) override;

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
      HandleCloseExitMessage(const routing::CloseExitMessage& msg, AbstractRouter* r) override;
      runtime::Task<bool>
      HandleGrantExitMessage(const routing::GrantExitMessage& msg, AbstractRouter* r) override;
      runtime::Task<bool>
      HandleRejectExitMessage(const routing::RejectExitMessage& msg, AbstractRouter* r) override;

      runtime::Task<bool>
      HandleDataDiscardMessage(const routing::DataDiscardMessage& msg, AbstractRouter* r) override;

      runtime::Task<bool>
      HandlePathConfirmMessage(AbstractRouter* r);

      runtime::Task<bool>
      HandlePathConfirmMessage(const routing::PathConfirmMessage& msg, AbstractRouter* r) override;

      runtime::Task<bool>
      HandlePathLatencyMessage(const routing::PathLatencyMessage& msg, AbstractRouter* r) override;

      runtime::Task<bool>
      HandlePathTransferMessage(
          const routing::PathTransferMessage& msg, AbstractRouter* r) override;

      runtime::Task<bool>
      HandleHiddenServiceFrame(const service::ProtocolFrame& frame) override;

      bool
      HandleGotIntroMessage(const dht::GotIntroMessage& msg);

      runtime::Task<bool>
      HandleDHTMessage(const dht::IMessage& msg, AbstractRouter* r) override;

      runtime::Task<bool>
      HandleRoutingMessage(std::span<const byte_t> buf, AbstractRouter* r);

      bool
      IsReady() const;

      // Is this deprecated?
      // nope not deprecated :^DDDD
      PathID_t
      TXID() const;

      RouterID
      Endpoint() const;

      PubKey
      EndpointPubKey() const;

      bool
      IsEndpoint(const RouterID& router, const PathID_t& path) const;

      PathID_t
      RXID() const override;

      RouterID
      Upstream() const;

      std::string
      Name() const;

      /// send exit request and await grant/reject backoff (0s on grant, nullopt on send/path fail)
      runtime::Task<std::optional<llarp_time_t>>
      ObtainExit(routing::ObtainExitMessage msg, AbstractRouter* r);

      runtime::Task<bool>
      SendExitClose(const routing::CloseExitMessage& msg, AbstractRouter* r);

      void
      DecayFilters(llarp_time_t now) override;

      void
      DecayDownstreamFilter(llarp_time_t now) override;

     protected:
      runtime::Task<void>
      HandleAllUpstream(std::vector<RelayUpstreamMessage> msgs, AbstractRouter* r) override;

      runtime::Task<void>
      HandleAllDownstream(std::vector<RelayDownstreamMessage> msgs, AbstractRouter* r) override;

     private:
      runtime::Task<bool>
      SendLatencyMessage(AbstractRouter* r);

      /// resume pending ObtainExit coroutines
      bool
      InformExitResult(std::optional<llarp_time_t> b);

      struct ObtainExitWaiter
      {
        std::coroutine_handle<> handle{};
        std::optional<llarp_time_t> backoff{};
      };

      std::vector<ObtainExitWaiter*> m_ObtainExitWaiters;
      llarp_time_t m_LastRecvMessage = 0s;
      llarp_time_t m_LastLatencyTestTime = 0s;
      uint64_t m_LastLatencyTestID = 0;
      uint64_t m_UpdateExitTX = 0;
      uint64_t m_CloseExitTX = 0;
      uint64_t m_ExitObtainTX = 0;
      PathStatus _status;
      PathRole _role;
      uint64_t m_LastRXRate = 0;
      uint64_t m_RXRate = 0;
      uint64_t m_LastTXRate = 0;
      std::atomic<uint64_t> m_TXRate{0};
      std::deque<llarp_time_t> m_LatencySamples;
      const std::string m_shortName;
      runtime::Actor& m_Actor;
      util::DecayingHashSet<TunnelNonce> m_UpstreamReplayFilter;
      util::DecayingHashSet<TunnelNonce> m_DownstreamReplayFilter;
    };
  }  // namespace path
}  // namespace llarp

namespace std
{
  template <>
  struct hash<llarp::path::Path>
  {
    size_t
    operator()(const llarp::path::Path& path) const
    {
      constexpr std::hash<llarp::PathID_t> hasher{};
      return hasher(path.RXID()) ^ hasher(path.TXID());
    }
  };
}  // namespace std