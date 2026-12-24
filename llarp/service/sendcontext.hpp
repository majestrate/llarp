#pragma once

#include <llarp/path/pathset.hpp>
#include <llarp/routing/path_transfer_message.hpp>
#include <llarp/service/auth.hpp>
#include <llarp/service/intro.hpp>
#include <llarp/service/protocol.hpp>
#include <llarp/util/buffer.hpp>
#include <llarp/util/types.hpp>
#include <llarp/util/thread/ordered_completion_queue.hpp>
#include <llarp/util/thread/queue.hpp>

namespace llarp::service
{
  struct ServiceInfo;
  struct Endpoint;
  struct Introduction;

  struct SendContext
  {
    SendContext(ServiceInfo ident, const Introduction& intro, path::PathSet* send, Endpoint* ep);
    virtual ~SendContext()
    {
      ResolveAuth(AuthResult{.code = AuthResultCode::eAuthFailed, .reason = "context destroyed"});
    }

    virtual std::shared_ptr<void>
    SelfRef()
    {
      return {};
    }

    void
    AsyncEncryptAndSendTo(std::vector<std::vector<byte_t>> payloads, ProtocolType t);

    /// queue send a fully encrypted hidden service frame
    /// via a path
    bool
    Send(std::shared_ptr<ProtocolFrame> f, path::Path_ptr path);

    /// flush upstream traffic when in router thread
    void
    FlushUpstream();

    /// flush upstream traffic inline on endpoint actor
    runtime::Task<void>
    FlushUpstreamAsync();

    path::PathSet* const m_PathSet;
    IDataHandler* const m_DataHandler;
    Endpoint* const m_Endpoint;
    struct AuthWaiter
    {
      SendContext& owner;
      std::span<const byte_t> authdata{};
      AuthResult result{.code = AuthResultCode::eAuthFailed, .reason = "unknown reason"};
      std::coroutine_handle<> handle{};

      bool
      await_ready() const noexcept
      {
        return false;
      }

      void
      await_suspend(std::coroutine_handle<> h);

      AuthResult
      await_resume() noexcept
      {
        return std::move(result);
      }
    };

    AuthWaiter* m_AuthWaiter = nullptr;
    std::atomic<uint64_t> sequenceNo{0};
    llarp_time_t lastGoodSend = 0s;
    const llarp_time_t createdAt;

    using Msg_ptr = std::shared_ptr<routing::PathTransferMessage>;
    using SendEvent_t = std::pair<Msg_ptr, path::Path_ptr>;

    struct EncodedSendEvent
    {
      std::vector<byte_t> payload;
      TunnelNonce nonce{};
      path::Path_ptr path;
      ConvoTag tag{};
      size_t overhead = 0;
      size_t total_size = 0;
    };

    thread::Queue<SendEvent_t> m_SendQueue;

   private:
    thread::OrderedCompletionQueue<std::vector<EncodedSendEvent>> m_OrderedSend;

   public:
    ServiceInfo remoteIdent;
    Introduction remoteIntro;
    llarp_time_t sendTimeout = path::build_timeout;
    llarp_time_t connectTimeout = path::build_timeout * 2;
    llarp_time_t shiftTimeout = (path::build_timeout * 5) / 2;
    llarp_time_t estimatedRTT = 0s;
    SharedSecret sharedKey;
    ConvoTag currentConvoTag;
    bool markedBad = false;

    void
    ResolveAuth(AuthResult result)
    {
      if (auto* w = std::exchange(m_AuthWaiter, nullptr))
      {
        w->result = std::move(result);
        w->handle.resume();
      }
    }

    virtual bool
    ShiftIntroduction(bool rebuild = true)
    {
      (void)rebuild;
      return true;
    }

    virtual void
    ShiftIntroRouter(const RouterID) = 0;

    virtual void
    UpdateIntroSet() = 0;

    virtual void
    MarkCurrentIntroBad(llarp_time_t now) = 0;

    runtime::Task<AuthResult>
    AsyncSendAuth();

   private:
    runtime::Task<void>
    FlushBatch(
        std::shared_ptr<void> selfRef,
        std::shared_ptr<path::PathSet> epRef,
        std::vector<SendEvent_t> items);

    runtime::Task<void>
    EncryptAndSendAsync(
        std::shared_ptr<void> selfRef,
        std::shared_ptr<path::PathSet> epRef,
        uint64_t ticket,
        uint64_t firstSeqNo,
        Introduction introReply,
        std::deque<ProtocolMessage> msgs,
        SharedSecret shared,
        path::Path_ptr path,
        Identity ident);

    void
    TriggerOrderedSendFlush(std::shared_ptr<void> selfRef);

    void
    FlushOrderedSend();

    virtual bool
    IntroGenerated() const = 0;
    virtual bool
    IntroSent() const = 0;

    void
    EncryptAndSendTo(std::vector<std::vector<byte_t>>, ProtocolType t);

    virtual void
    AsyncGenIntro(std::span<const byte_t>, ProtocolType t) = 0;
  };
}  // namespace llarp::service
