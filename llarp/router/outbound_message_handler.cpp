#include <llarp/util/alloc.h>
#include <llarp/router/outbound_message_handler.hpp>

#include <llarp/messages/link_message.hpp>
#include <llarp/router/router.hpp>
#include <llarp/constants/link_layer.hpp>
#include <llarp/serialize.hpp>
#include <algorithm>
#include <cstdlib>

namespace llarp
{
  static auto logcat = log::Cat("router");

  const PathID_t OutboundMessageHandler::zeroID{};

  using namespace std::chrono_literals;

  OutboundMessageHandler::OutboundMessageHandler(size_t maxQueueSize)
      : outboundQueue(maxQueueSize), recentlyRemovedPaths(5s), removedSomePaths(false)
  {}

  runtime::Task<void>
  OutboundMessageHandler::ResumeOnLoop(EventLoop_ptr loop, std::coroutine_handle<> coro)
  {
    co_await loop->schedule();
    coro.resume();
  }

  void
  OutboundMessageHandler::SendWaiter::Resolve(SendStatus s)
  {
    status = s;
    auto h = handle;
    handle = {};
    if (h)
    {
      if (router and router->loop())
      {
        router->loop()->spawn(ResumeOnLoop(router->loop(), h));
      }
      else
        h.resume();
    }
  }

  void
  OutboundMessageHandler::SendWaiter::ResolveDirect(SendStatus s)
  {
    status = s;
    auto h = handle;
    handle = {};
    if (h)
      h.resume();
  }

  runtime::Task<SendStatus>
  OutboundMessageHandler::ImmediateStatus(SendStatus status)
  {
    co_return status;
  }

  runtime::Task<bool>
  OutboundMessageHandler::ImmediateBool(bool value)
  {
    co_return value;
  }

  runtime::Task<SendStatus>
  OutboundMessageHandler::QueueMessage(const RouterID& remote, const ILinkMessage& msg)
  {
    // ILinkMessage is only valid for the duration of this call, so encode first.
    MessageQueueEntry ent;
    ent.router = remote;
    ent.pathid = msg.pathid;
    ent.priority = msg.Priority();
    ent.seqno = m_NextSeqNo.fetch_add(1, std::memory_order_relaxed);

    std::array<byte_t, MAX_LINK_MSG_SIZE> linkmsg_buffer;
    auto buf_storage = std::span<byte_t>{linkmsg_buffer};
    auto buf = buf_storage;

    if (!EncodeBuffer(msg, buf))
    {
      return ImmediateStatus(SendStatus::Congestion);
    }

    auto written = llarp::span_consumed(buf_storage, buf);
    ent.message.assign(written.begin(), written.end());

    return QueueEncodedMessage(std::move(ent));
  }

  runtime::Task<bool>
  OutboundMessageHandler::QueueMessageNoWait(const RouterID& remote, const ILinkMessage& msg)
  {
    const ILinkMessage* ptr = &msg;
    return QueueMessagesNoWait(remote, std::span<const ILinkMessage* const>{&ptr, 1});
  }

  runtime::Task<bool>
  OutboundMessageHandler::QueueMessagesNoWait(
      const RouterID& remote, std::span<const ILinkMessage* const> msgs)
  {
    if (msgs.empty())
      return ImmediateBool(true);

    std::vector<MessageQueueEntry> entries;
    entries.reserve(msgs.size());
    std::array<byte_t, MAX_LINK_MSG_SIZE> linkmsg_buffer;

    for (const ILinkMessage* msg : msgs)
    {
      if (not msg)
        continue;
      auto buf_storage = std::span<byte_t>{linkmsg_buffer};
      auto buf = buf_storage;
      if (!EncodeBuffer(*msg, buf))
        continue;

      MessageQueueEntry ent;
      ent.router = remote;
      ent.pathid = msg->pathid;
      ent.priority = msg->Priority();
      ent.seqno = m_NextSeqNo.fetch_add(1, std::memory_order_relaxed);
      auto written = llarp::span_consumed(buf_storage, buf);
      ent.message.assign(written.begin(), written.end());
      entries.emplace_back(std::move(ent));
    }

    if (entries.empty())
      return ImmediateBool(false);

    return QueueEncodedMessagesNoWait(remote, std::move(entries));
  }

  runtime::Task<bool>
  OutboundMessageHandler::QueueEncodedMessageNoWait(MessageQueueEntry ent)
  {
    const auto remote = ent.router;
    std::vector<MessageQueueEntry> entries;
    entries.emplace_back(std::move(ent));
    co_return co_await QueueEncodedMessagesNoWait(remote, std::move(entries));
  }

  runtime::Task<bool>
  OutboundMessageHandler::QueueEncodedMessagesNoWait(
      RouterID remote, std::vector<MessageQueueEntry> entries)
  {
    if (not co_await m_Actor.schedule())
      co_return false;
    const auto is_client = co_await _router->linkManager().SessionIsClient(remote);
    if (not co_await m_Actor.schedule())
      co_return false;
    if (not is_client and not _router->rcLookupHandler().SessionIsAllowed(remote))
      co_return false;

    const bool has_session = co_await _router->linkManager().HasSessionTo(remote);
    if (not co_await m_Actor.schedule())
      co_return false;

    if (has_session)
    {
      bool queued_any = false;
      bool all_queued = true;
      for (auto& ent : entries)
      {
        if (outboundQueue.tryPushBack(std::move(ent)) != llarp::thread::QueueReturn::Success)
        {
          m_queueStats.dropped++;
          all_queued = false;
        }
        else
        {
          m_queueStats.queued++;
          queued_any = true;
        }
      }
      if (queued_any)
      {
        uint32_t queueSize = outboundQueue.size();
        m_queueStats.queueWatermark = std::max(queueSize, m_queueStats.queueWatermark);
        _router->TriggerPump();
      }
      co_return all_queued;
    }

    bool shouldCreateSession = false;
    {
      util::Lock l{_mutex};
      auto [queue_itr, is_new] = pendingSessionMessageQueues.emplace(remote, MessageQueue());
      for (auto& ent : entries)
        queue_itr->second.push(std::move(ent));
      shouldCreateSession = is_new;
    }

    if (shouldCreateSession)
    {
      m_Actor.dispatch([this, remote] { return QueueSessionCreation(remote); });
    }
    co_return true;
  }

  runtime::Task<SendStatus>
  OutboundMessageHandler::QueueEncodedMessage(MessageQueueEntry ent)
  {
    co_await m_Actor.schedule();
    const auto remote = ent.router;
    const auto is_client = co_await _router->linkManager().SessionIsClient(remote);
    co_await m_Actor.schedule();
    // if the destination is invalid, return failure on the router event loop
    if (not is_client and not _router->rcLookupHandler().SessionIsAllowed(remote))
    {
      if (auto loop = _router->loop())
        co_await loop->schedule();
      co_return SendStatus::InvalidRouter;
    }

    const bool has_session = co_await _router->linkManager().HasSessionTo(remote);
    co_await m_Actor.schedule();

    struct EnqueueAwaiter
    {
      OutboundMessageHandler& self;
      MessageQueueEntry ent;
      bool has_session;
      SendWaiter waiter;

      bool
      await_ready() const noexcept
      {
        return false;
      }

      void
      await_suspend(std::coroutine_handle<> h)
      {
        waiter.handle = h;
        waiter.router = self._router;
        ent.waiter = &waiter;
        // if we have a session to the destination, queue the message and return
        if (has_session)
        {
          self.QueueOutboundMessage(std::move(ent));
          return;
        }

        // if we don't have a session to the destination, queue the message onto
        // a special pending session queue for that destination, and then create
        // that pending session if there is not already a session establish attempt
        // in progress.
        bool shouldCreateSession = false;
        const auto dst = ent.router;
        {
          util::Lock l{self._mutex};

          // create queue for <remote> if it doesn't exist, and get iterator
          auto [queue_itr, is_new] = self.pendingSessionMessageQueues.emplace(dst, MessageQueue());
          queue_itr->second.push(std::move(ent));

          shouldCreateSession = is_new;
        }

        if (shouldCreateSession)
        {
          self.m_Actor.dispatch([&s = self, dst] { return s.QueueSessionCreation(dst); });
        }
      }

      SendStatus
      await_resume() const noexcept
      {
        return waiter.status;
      }
    };

    co_return co_await EnqueueAwaiter{
        .self = *this, .ent = std::move(ent), .has_session = has_session, .waiter = {}};
  }

  runtime::Task<void>
  OutboundMessageHandler::Pump()
  {
    if (not co_await m_Actor.schedule())
      co_return;
    m_Killer.TryAccess([this]() {
      recentlyRemovedPaths.Decay();
      ProcessOutboundQueue();
      // TODO: this probably shouldn't be pumping, as it defeats the purpose
      // of having a limit on sends per tick, but chaning it is potentially bad
      // and requires testing so it should be changed later.
      if (/*bool more = */ SendRoundRobin())
        _router->TriggerPump();
    });
  }

  runtime::Task<void>
  OutboundMessageHandler::RemovePath(PathID_t pathid)
  {
    if (not co_await m_Actor.schedule())
      co_return;
    m_Killer.TryAccess([this, pathid]() {
      /* add the path id to a list of recently removed paths to act as a filter
       * for messages that are queued but haven't been sorted into path queues yet.
       *
       * otherwise these messages would re-create the path queue we just removed, and
       * those path queues would be leaked / never removed.
       */
      recentlyRemovedPaths.Insert(pathid);
      auto itr = outboundMessageQueues.find(pathid);
      if (itr != outboundMessageQueues.end())
      {
        while (not itr->second.empty())
        {
          auto entry = std::move(const_cast<MessageQueueEntry&>(itr->second.top()));
          itr->second.pop();
          if (entry.waiter)
            entry.waiter->Resolve(SendStatus::NoLink);
        }
        outboundMessageQueues.erase(itr);
      }
      removedSomePaths = true;
    });
  }

  void
  OutboundMessageHandler::Init(AbstractRouter* router)
  {
    _router = router;
    outboundMessageQueues.emplace(zeroID, MessageQueue());
  }

  void
  OutboundMessageHandler::startActor()
  {
    m_Actor.start("llarp-omh");
  }

  void
  OutboundMessageHandler::stopActor()
  {
    m_Actor.stop();
    while (not outboundQueue.empty())
    {
      MessageQueueEntry entry = outboundQueue.popFront();
      if (entry.waiter)
        entry.waiter->ResolveDirect(SendStatus::NoLink);
    }
    for (auto& [pathid, mq] : outboundMessageQueues)
    {
      while (not mq.empty())
      {
        auto entry = std::move(const_cast<MessageQueueEntry&>(mq.top()));
        mq.pop();
        if (entry.waiter)
          entry.waiter->ResolveDirect(SendStatus::NoLink);
      }
    }
    outboundMessageQueues.clear();
    {
      util::Lock l{_mutex};
      for (auto& [remote, mq] : pendingSessionMessageQueues)
      {
        while (not mq.empty())
        {
          auto entry = std::move(const_cast<MessageQueueEntry&>(mq.top()));
          mq.pop();
          if (entry.waiter)
            entry.waiter->ResolveDirect(SendStatus::NoLink);
        }
      }
      pendingSessionMessageQueues.clear();
    }
  }

  static inline SendStatus
  ToSendStatus(const SessionResult result)
  {
    switch (result)
    {
      case SessionResult::Establish:
        return SendStatus::Success;
      case SessionResult::Timeout:
      case SessionResult::EstablishFail:
        return SendStatus::Timeout;
      case SessionResult::RouterNotFound:
        return SendStatus::RouterNotFound;
      case SessionResult::InvalidRouter:
        return SendStatus::InvalidRouter;
      case SessionResult::NoLink:
        return SendStatus::NoLink;
    }
    throw std::invalid_argument{
        fmt::format("SessionResult {} has no corresponding SendStatus when transforming", result)};
  }

  runtime::Task<void>
  OutboundMessageHandler::QueueSessionCreation(RouterID remote)
  {
    const auto result = co_await _router->linkManager().GetSessionMaker()->CreateSessionTo(remote);
    if (not co_await m_Actor.schedule())
      co_return;
    FinalizeSessionRequest(remote, ToSendStatus(result));
  }

  bool
  OutboundMessageHandler::EncodeBuffer(const ILinkMessage& msg, std::span<byte_t>& buf)
  {
    try
    {
      serialize::Encode(buf, msg);
      return true;
    }
    catch (const std::exception& e)
    {
      log::warning(logcat, "failed to encode outbound message: {}", e.what());
      return false;
    }
  }

  runtime::Task<void>
  OutboundMessageHandler::Send(MessageQueueEntry ent)
  {
    m_queueStats.sent++;
    auto* waiter = ent.waiter;
    const auto status = co_await SendAsync(ent.router, std::move(ent.message), ent.priority);
    if (waiter)
      waiter->Resolve(status);
  }

  runtime::Task<SendStatus>
  OutboundMessageHandler::SendAsync(
      RouterID router, ILinkSession::Message_t message, uint16_t priority)
  {
    const auto status =
        co_await _router->linkManager().SendTo(router, std::move(message), priority);
    if (status == ILinkSession::DeliveryStatus::eDeliverySuccess)
      co_return SendStatus::Success;
    if (status == ILinkSession::DeliveryStatus::eDeliveryTimeout)
      co_return SendStatus::Timeout;
    co_return SendStatus::Congestion;
  }

  bool
  OutboundMessageHandler::QueueOutboundMessage(MessageQueueEntry entry)
  {
    auto* waiter = entry.waiter;
    if (outboundQueue.tryPushBack(std::move(entry)) != llarp::thread::QueueReturn::Success)
    {
      m_queueStats.dropped++;
      if (waiter)
        waiter->Resolve(SendStatus::Congestion);
      return false;
    }
    else
    {
      m_queueStats.queued++;
      uint32_t queueSize = outboundQueue.size();
      m_queueStats.queueWatermark = std::max(queueSize, m_queueStats.queueWatermark);
      _router->TriggerPump();
    }

    return true;
  }

  void
  OutboundMessageHandler::ProcessOutboundQueue()
  {
    while (auto maybe = outboundQueue.tryPopFront())
    {
      MessageQueueEntry entry = std::move(*maybe);

      // messages may still be queued for processing when a pathid is removed,
      // so check here if the pathid was recently removed.
      if (recentlyRemovedPaths.Contains(entry.pathid))
      {
        if (entry.waiter)
          entry.waiter->Resolve(SendStatus::NoLink);
        continue;
      }

      auto [queue_itr, is_new] = outboundMessageQueues.emplace(entry.pathid, MessageQueue());

      if (is_new && !entry.pathid.IsZero())
      {
        roundRobinOrder.push(entry.pathid);
      }

      MessageQueue& path_queue = queue_itr->second;

      if (path_queue.size() < MAX_PATH_QUEUE_SIZE || entry.pathid.IsZero())
      {
        path_queue.push(std::move(entry));
      }
      else
      {
        if (entry.waiter)
          entry.waiter->Resolve(SendStatus::Congestion);
        m_queueStats.dropped++;
      }
    }
  }

  bool
  OutboundMessageHandler::SendRoundRobin()
  {
    m_queueStats.numTicks++;

    // send routing messages first priority
    auto& routing_mq = outboundMessageQueues[zeroID];
    while (not routing_mq.empty())
    {
      auto entry = std::move(const_cast<MessageQueueEntry&>(routing_mq.top()));
      routing_mq.pop();
      m_Actor.dispatch([this, ent = std::move(entry)]() mutable { return Send(std::move(ent)); });
    }

    size_t num_queues = roundRobinOrder.size();

    // if any paths have been removed since last tick, remove any stale
    // entries from the round-robin ordering
    if (removedSomePaths)
    {
      for (size_t i = 0; i < num_queues; i++)
      {
        PathID_t pathid = std::move(roundRobinOrder.front());
        roundRobinOrder.pop();

        if (outboundMessageQueues.find(pathid) != outboundMessageQueues.end())
        {
          roundRobinOrder.push(std::move(pathid));
        }
      }
    }
    removedSomePaths = false;

    num_queues = roundRobinOrder.size();
    if (num_queues == 0)
    {
      return false;
    }

    // send messages for each pathid in roundRobinOrder, stopping when
    // either every path's queue is empty or a set maximum amount of
    // messages have been sent.
    size_t consecutive_empty = 0;
    for (size_t sent_count = 0; sent_count < MAX_OUTBOUND_MESSAGES_PER_TICK;)
    {
      PathID_t pathid = std::move(roundRobinOrder.front());
      roundRobinOrder.pop();

      auto& message_queue = outboundMessageQueues[pathid];
      if (message_queue.size() > 0)
      {
        auto entry = std::move(const_cast<MessageQueueEntry&>(message_queue.top()));
        message_queue.pop();

        m_Actor.dispatch([this, ent = std::move(entry)]() mutable { return Send(std::move(ent)); });

        consecutive_empty = 0;
        sent_count++;
      }
      else
      {
        consecutive_empty++;
      }

      roundRobinOrder.push(std::move(pathid));

      // if num_queues empty queues in a row, all queues empty.
      if (consecutive_empty == num_queues)
      {
        break;
      }
    }

    m_queueStats.perTickMax = std::max((uint32_t)consecutive_empty, m_queueStats.perTickMax);

    return consecutive_empty != num_queues;
  }

  void
  OutboundMessageHandler::FinalizeSessionRequest(const RouterID& router, SendStatus status)
  {
    MessageQueue movedMessages;
    {
      util::Lock l(_mutex);
      auto itr = pendingSessionMessageQueues.find(router);

      if (itr == pendingSessionMessageQueues.end())
      {
        return;
      }

      movedMessages.swap(itr->second);

      pendingSessionMessageQueues.erase(itr);
    }

    while (!movedMessages.empty())
    {
      auto entry = std::move(const_cast<MessageQueueEntry&>(movedMessages.top()));
      movedMessages.pop();

      if (status == SendStatus::Success)
      {
        m_Actor.dispatch([this, ent = std::move(entry)]() mutable { return Send(std::move(ent)); });
      }
      else
      {
        if (entry.waiter)
          entry.waiter->Resolve(status);
      }
    }
  }

}  // namespace llarp
