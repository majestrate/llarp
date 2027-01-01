#include <mocks/mock_service.hpp>

#include <llarp/service/protocol.hpp>

namespace mocks
{
  llarp::runtime::Task<llarp::service::AuthResult>
  MockAuthPolicy::AuthenticateAsync(std::shared_ptr<llarp::service::ProtocolMessage> msg)
  {
    authenticated_msgs.push_back(std::move(msg));
    co_return default_result;
  }

  bool
  MockAuthPolicy::AsyncAuthPending(llarp::service::ConvoTag tag) const
  {
    return pending_tags.contains(tag);
  }

  bool
  MockDataHandler::HandleDataMessage(
      llarp::path::Path_ptr,
      const llarp::PathID_t,
      std::shared_ptr<llarp::service::ProtocolMessage> msg)
  {
    handled_messages.push_back(std::move(msg));
    return handle_data_result;
  }

  bool
  MockDataHandler::GetCachedSessionKeyFor(
      const llarp::service::ConvoTag& remote, llarp::SharedSecret& secret) const
  {
    const auto it = session_keys.find(remote);
    if (it == session_keys.end())
      return false;
    secret = it->second;
    return true;
  }

  void
  MockDataHandler::PutCachedSessionKeyFor(
      const llarp::service::ConvoTag& remote, const llarp::SharedSecret& secret)
  {
    session_keys[remote] = secret;
  }

  void
  MockDataHandler::ConvoTagTX(const llarp::service::ConvoTag& tag)
  {
    ++tx_counts[tag];
  }

  void
  MockDataHandler::ConvoTagRX(const llarp::service::ConvoTag& tag)
  {
    ++rx_counts[tag];
  }

  void
  MockDataHandler::RemoveConvoTag(const llarp::service::ConvoTag& remote)
  {
    session_keys.erase(remote);
    senders.erase(remote);
    sender_inbound.erase(remote);
    intros.erase(remote);
    reply_intros.erase(remote);
  }

  bool
  MockDataHandler::HasConvoTag(const llarp::service::ConvoTag& remote) const
  {
    return session_keys.contains(remote) or senders.contains(remote);
  }

  void
  MockDataHandler::PutSenderFor(
      const llarp::service::ConvoTag& remote, const llarp::service::ServiceInfo& si, bool inbound)
  {
    senders[remote] = si;
    sender_inbound[remote] = inbound;
  }

  bool
  MockDataHandler::GetSenderFor(
      const llarp::service::ConvoTag& remote, llarp::service::ServiceInfo& si) const
  {
    const auto it = senders.find(remote);
    if (it == senders.end())
      return false;
    si = it->second;
    return true;
  }

  void
  MockDataHandler::PutIntroFor(
      const llarp::service::ConvoTag& remote, const llarp::service::Introduction& intro)
  {
    intros[remote] = intro;
  }

  bool
  MockDataHandler::GetIntroFor(
      const llarp::service::ConvoTag& remote, llarp::service::Introduction& intro) const
  {
    const auto it = intros.find(remote);
    if (it == intros.end())
      return false;
    intro = it->second;
    return true;
  }

  void
  MockDataHandler::PutReplyIntroFor(
      const llarp::service::ConvoTag& remote, const llarp::service::Introduction& intro)
  {
    reply_intros[remote] = intro;
  }

  bool
  MockDataHandler::GetReplyIntroFor(
      const llarp::service::ConvoTag& remote, llarp::service::Introduction& intro) const
  {
    const auto it = reply_intros.find(remote);
    if (it == reply_intros.end())
      return false;
    intro = it->second;
    return true;
  }

  bool
  MockDataHandler::GetConvoTagsForService(
      const llarp::service::Address& si, std::set<llarp::service::ConvoTag>& tags) const
  {
    bool found = false;
    for (const auto& [tag, info] : senders)
    {
      if (info.Addr() == si)
      {
        tags.insert(tag);
        found = true;
      }
    }
    return found;
  }

  bool
  MockDataHandler::HasInboundConvo(const llarp::service::Address& addr) const
  {
    for (const auto& [tag, info] : senders)
    {
      if (info.Addr() == addr)
      {
        const auto it = sender_inbound.find(tag);
        if (it != sender_inbound.end() and it->second)
          return true;
      }
    }
    return false;
  }

  bool
  MockDataHandler::HasOutboundConvo(const llarp::service::Address& addr) const
  {
    for (const auto& [tag, info] : senders)
    {
      if (info.Addr() == addr)
      {
        const auto it = sender_inbound.find(tag);
        if (it != sender_inbound.end() and not it->second)
          return true;
      }
    }
    return false;
  }

  bool
  MockDataHandler::WantsOutboundSession(const llarp::service::Address&) const
  {
    return wants_outbound_result;
  }

  void
  MockDataHandler::QueueRecvData(llarp::service::RecvDataEvent ev)
  {
    queued_events.push_back(std::move(ev));
  }

  llarp::runtime::Actor&
  MockDataHandler::actor()
  {
    return m_Actor;
  }
}  // namespace mocks
