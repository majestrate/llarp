#include <llarp/util/alloc.h>
#include <llarp/messages/relay_commit.hpp>
#include <llarp/messages/relay_status.hpp>

#include <llarp/crypto/crypto.hpp>
#include <llarp/link/session.hpp>
#include <llarp/nodedb.hpp>
#include <llarp/path/path_context.hpp>
#include <llarp/path/transit_hop.hpp>
#include <llarp/profiling.hpp>
#include <llarp/router/abstractrouter.hpp>
#include <llarp/router/i_outbound_message_handler.hpp>
#include <llarp/routing/path_confirm_message.hpp>
#include <llarp/serialize.hpp>
#include <llarp/util/buffer.hpp>
#include <llarp/util/logging.hpp>
#include <llarp/net/sock_addr.hpp>

#include <algorithm>
#include <functional>
#include <optional>
#include <span>

namespace llarp
{
  static auto logcat = log::Cat("path");

  LR_CommitMessage::LR_CommitMessage(const LR_CommitMessage&) = default;
  LR_CommitMessage::LR_CommitMessage(LR_CommitMessage&&) noexcept = default;
  LR_CommitMessage&
  LR_CommitMessage::operator=(const LR_CommitMessage&) = default;
  LR_CommitMessage&
  LR_CommitMessage::operator=(LR_CommitMessage&&) noexcept = default;

  void
  LR_CommitMessage::Clear()
  {
    for (auto& f : frames)
      f.Clear();
    version = 0;
  }

  runtime::Task<bool>
  LR_CommitMessage::HandleMessage(AbstractRouter* router)
  {
    if (frames.size() != path::max_len)
    {
      log::error(logcat, "LRCM invalid number of records, {}!={}", frames.size(), path::max_len);
      co_return false;
    }
    if (!router->pathContext().AllowingTransit())
    {
      log::error(logcat, "got LRCM when not permitting transit");
      co_return false;
    }
    co_return co_await AsyncDecrypt(&router->pathContext());
  }

  bool
  LR_CommitRecord::operator==(const LR_CommitRecord& other) const
  {
    return nextHop == other.nextHop && commkey == other.commkey && txid == other.txid
        && rxid == other.rxid;
  }

  struct LRCMFrameDecrypt
  {
    using Context = llarp::path::PathContext;
    using Hop = llarp::path::TransitHop;
    AsyncFrameDecrypter decrypter;
    std::array<EncryptedFrame, 8> frames;
    Context* context;
    // decrypted record
    LR_CommitRecord record;
    // the actual hop
    std::shared_ptr<Hop> hop;

    const std::optional<SockAddr> fromAddr;

    LRCMFrameDecrypt(Context* ctx, const LR_CommitMessage* commit)
        : decrypter(ctx->EncryptionSecretKey())
        , frames(commit->frames)
        , context(ctx)
        , hop(std::make_shared<Hop>(ctx->Router()->logicActor()))
        , fromAddr(
              commit->session->GetRemoteRC().IsPublicRouter()
                  ? std::optional<SockAddr>{}
                  : commit->session->GetRemoteEndpoint())
    {
      hop->info.downstream = commit->session->GetPubKey();
    }

    ~LRCMFrameDecrypt() = default;

    static runtime::Task<void>
    OnForwardLRCMResult(
        AbstractRouter* router,
        std::shared_ptr<path::TransitHop> path,
        const PathID_t pathid,
        const RouterID replyHop,
        const RouterID profilePeer,
        const SharedSecret pathKey,
        SendStatus sendStatus)
    {
      uint64_t status = LR_StatusRecord::FAIL_DEST_INVALID;

      switch (sendStatus)
      {
        case SendStatus::Success:
          co_await router->routerProfiling().MarkPairSuccess(
              RouterID{router->pubkey()}, profilePeer);
          co_return;
        case SendStatus::Timeout:
          status = LR_StatusRecord::FAIL_TIMEOUT;
          break;
        case SendStatus::NoLink:
          status = LR_StatusRecord::FAIL_CANNOT_CONNECT;
          break;
        case SendStatus::InvalidRouter:
          status = LR_StatusRecord::FAIL_DEST_INVALID;
          break;
        case SendStatus::RouterNotFound:
          status = LR_StatusRecord::FAIL_DEST_UNKNOWN;
          break;
        case SendStatus::Congestion:
          status = LR_StatusRecord::FAIL_CONGESTION;
          break;
        default:
          log::error(logcat, "llarp::SendStatus value not in enum class");
          std::abort();
          break;
      }
      if (status == LR_StatusRecord::FAIL_TIMEOUT)
        co_await router->routerProfiling().MarkPairTimeout(RouterID{router->pubkey()}, profilePeer);
      else
        co_await router->routerProfiling().MarkPairFail(RouterID{router->pubkey()}, profilePeer);
      co_await router->ScheduleWork();
      co_await LR_StatusMessage::CreateAndSend(router, path, pathid, replyHop, pathKey, status);
    }

    /// this is done from logic thread
    static runtime::Task<void>
    SendLRCM(std::shared_ptr<LRCMFrameDecrypt> self, runtime::Actor& owner)
    {
      if (self->context->HasTransitHop(self->hop->info))
      {
        log::error(logcat, "duplicate transit hop {}", self->hop->info);
        co_await LR_StatusMessage::CreateAndSend(
            self->context->Router(),
            self->hop,
            self->hop->info.rxID,
            self->hop->info.downstream,
            self->hop->pathKey,
            LR_StatusRecord::FAIL_DUPLICATE_HOP);
        self->hop = nullptr;
        co_return;
      }

      if (self->fromAddr)
      {
        // only do ip limiting from non service nodes
        if (self->context->CheckPathLimitHitByAddr(*self->fromAddr))
        {
          // we hit a limit so tell it to slow tf down
          log::error(logcat, "client path build hit limit {}", *self->fromAddr);
          co_await OnForwardLRCMResult(
              self->context->Router(),
              self->hop,
              self->hop->info.rxID,
              self->hop->info.downstream,
              self->hop->info.downstream,
              self->hop->pathKey,
              SendStatus::Congestion);
          self->hop = nullptr;
          co_return;
        }
      }

      if (not self->context->Router()->PathToRouterAllowed(self->hop->info.upstream))
      {
        // we are not allowed to forward it ... now what?
        log::error(
            logcat,
            "path to {} not allowed, dropping build request on the floor",
            self->hop->info.upstream);
        co_await OnForwardLRCMResult(
            self->context->Router(),
            self->hop,
            self->hop->info.rxID,
            self->hop->info.downstream,
            self->hop->info.upstream,
            self->hop->pathKey,
            SendStatus::InvalidRouter);
        self->hop = nullptr;
        co_return;
      }
      // persist sessions to upstream and downstream routers until the commit
      // ends
      co_await self->context->Router()->PersistSessionUntil(
          self->hop->info.downstream, self->hop->ExpireTime() + 10s);
      co_await self->context->Router()->PersistSessionUntil(
          self->hop->info.upstream, self->hop->ExpireTime() + 10s);
      // PersistSessionUntil hops onto the link actor; return to the logic actor
      // before mutating PathContext::m_TransitPaths (guarded by NullMutex).
      bool duplicate = false;
      try
      {
        duplicate = co_await owner.invoke([&self]() -> bool {
          if (self->context->HasTransitHop(self->hop->info))
            return true;
          // put hop
          self->context->PutTransitHop(self->hop);
          return false;
        });
        if (not owner.on_actor())
          co_return;
      }
      catch (const runtime::ActorNotRunning&)
      {
        co_return;
      }
      if (duplicate)
      {
        log::error(logcat, "duplicate transit hop {}", self->hop->info);
        co_await LR_StatusMessage::CreateAndSend(
            self->context->Router(),
            self->hop,
            self->hop->info.rxID,
            self->hop->info.downstream,
            self->hop->pathKey,
            LR_StatusRecord::FAIL_DUPLICATE_HOP);
        self->hop = nullptr;
        co_return;
      }
      // forward to next hop
      const auto status =
          co_await self->context->ForwardLRCM(self->hop->info.upstream, self->frames);
      co_await OnForwardLRCMResult(
          self->context->Router(),
          self->hop,
          self->hop->info.rxID,
          self->hop->info.downstream,
          self->hop->info.upstream,
          self->hop->pathKey,
          status);
      self->hop = nullptr;
    }

    // this is called from the logic thread
    static runtime::Task<void>
    SendPathConfirm(std::shared_ptr<LRCMFrameDecrypt> self, runtime::Actor& owner)
    {
      // send path confirmation
      // TODO: other status flags?
      uint64_t status = LR_StatusRecord::SUCCESS;
      if (self->context->HasTransitHop(self->hop->info))
      {
        status = LR_StatusRecord::FAIL_DUPLICATE_HOP;
      }
      else
      {
        // persist session to downstream until path expiration
        co_await self->context->Router()->PersistSessionUntil(
            self->hop->info.downstream, self->hop->ExpireTime() + 10s);
        // PersistSessionUntil hops onto the link actor; return to the logic actor
        // before mutating PathContext::m_TransitPaths (guarded by NullMutex).
        try
        {
          status = co_await owner.invoke([&self]() -> uint64_t {
            if (self->context->HasTransitHop(self->hop->info))
              return LR_StatusRecord::FAIL_DUPLICATE_HOP;
            // put hop
            self->context->PutTransitHop(self->hop);
            return LR_StatusRecord::SUCCESS;
          });
          if (not owner.on_actor())
            co_return;
        }
        catch (const runtime::ActorNotRunning&)
        {
          co_return;
        }
      }

      if (not co_await LR_StatusMessage::CreateAndSend(
              self->context->Router(),
              self->hop,
              self->hop->info.rxID,
              self->hop->info.downstream,
              self->hop->pathKey,
              status))
      {
        log::error(logcat, "failed to send path confirmation for {}", self->hop->info);
      }
      self->hop = nullptr;
    }

    // TODO: If decryption has succeeded here but we otherwise don't
    //       want to or can't accept the path build request, send
    //       a status message saying as much.
    static runtime::Task<void>
    RunAsync(std::shared_ptr<LRCMFrameDecrypt> self, runtime::Actor& owner)
    {
      auto& workerActor = self->context->Router()->workerActor();
      auto buf = co_await self->decrypter.AsyncDecrypt(self->frames[0], workerActor);

      auto now = self->context->Router()->Now();
      auto& info = self->hop->info;
      if (!buf)
      {
        log::error(logcat, "LRCM decrypt failed from {}", info.downstream);
        co_return;
      }
      log::debug(logcat, "decrypted LRCM from {}", info.downstream);
      // successful decrypt
      auto raw = *buf;
      auto cursor = span_const_cast(raw);
      try
      {
        serialize::Decode(cursor, self->record);
      }
      catch (const std::exception&)
      {
        log::error(logcat, "malformed frame inside LRCM from {}", info.downstream);
        co_return;
      }

      info.txID = self->record.txid;
      info.rxID = self->record.rxid;

      if (info.txID.IsZero() || info.rxID.IsZero())
      {
        log::error(logcat, "LRCM refusing zero pathid");
        co_return;
      }

      info.upstream = self->record.nextHop;

      // generate path key and nonceXOR on worker actor, then resume on owner
      const bool dh_ok = co_await workerActor.invoke(owner, [&self, &info]() -> bool {
        auto crypto = CryptoManager::instance();
        const KeyExchangeNonce n{self->record.tunnelNonce.data()};
        if (!crypto->dh_server(
                self->hop->pathKey, self->record.commkey, self->context->EncryptionSecretKey(), n))
        {
          log::error(logcat, "LRCM DH Failed {}", info);
          return false;
        }
        // generate hash of hop key for nonce mutation
        crypto->shorthash(self->hop->nonceXOR, std::span<byte_t>(self->hop->pathKey));
        return true;
      });
      if (not dh_ok or not owner.on_actor())
        co_return;
      if (self->record.lifetime < path::default_lifetime && self->record.lifetime > 10s)
      {
        self->hop->lifetime = self->record.lifetime;
        log::debug(
            logcat, "LRCM short lifespan set to {} for {}", ToString(self->hop->lifetime), info);
      }

      // TODO: check if we really want to accept it
      self->hop->started = now;
      co_await self->context->Router()->routerProfiling().MarkPairSuccess(
          info.downstream, RouterID{self->context->Router()->pubkey()});
      try
      {
        co_await owner.invoke([&self, &info, &owner]() -> runtime::Task<void> {
          const size_t sz = self->frames[0].size();
          // shift frames left in place
          std::ranges::move(std::span{self->frames}.subspan(1), self->frames.begin());
          // put our response on the end
          self->frames.back() = EncryptedFrame(sz - EncryptedFrameOverheadSize);
          // random junk for now
          self->frames.back().Randomize();
          if (self->context->HopIsUs(info.upstream))
          {
            // we are the farthest hop
            log::debug(logcat, "We are the farthest hop for {}", info);
            // send a LRSM down the path
            co_await SendPathConfirm(self, owner);
          }
          else
          {
            // forward upstream
            co_await SendLRCM(self, owner);
          }
          // trigger idempotent pump to ensure that the build messages propagate
          self->context->Router()->TriggerPump();
        });
      }
      catch (const runtime::ActorNotRunning&)
      {
        co_return;
      }
    }
  };

  runtime::Task<bool>
  LR_CommitMessage::AsyncDecrypt(llarp::path::PathContext* context) const
  {
    // copy frames so we own them
    auto frameDecrypt = std::make_shared<LRCMFrameDecrypt>(context, this);
    // decrypt frames async
    auto& logicActor = context->Router()->logicActor();
    co_await LRCMFrameDecrypt::RunAsync(std::move(frameDecrypt), logicActor);
    co_return true;
  }

  LR_CommitMessage::LR_CommitMessage(std::array<EncryptedFrame, 8> _frames)
      : LinkMessageHeader(), frames(std::move(_frames))
  {}

  const char*
  LR_CommitMessage::Name() const
  {
    return "RelayCommit";
  }

  uint16_t
  LR_CommitMessage::Priority() const
  {
    return 5;
  }
}  // namespace llarp
