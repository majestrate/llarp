#pragma once

#include <llarp/runtime/actor.hpp>
#include <llarp/service/auth.hpp>
#include <llarp/service/handler.hpp>

#include <unordered_map>
#include <unordered_set>
#include <vector>

namespace mocks
{
  struct MockAuthPolicy : public llarp::service::IAuthPolicy
  {
    llarp::service::AuthResult default_result{
        .code = llarp::service::AuthResultCode::eAuthAccepted, .reason = "mock accepted"};
    std::unordered_set<llarp::service::ConvoTag> pending_tags;
    std::vector<std::shared_ptr<llarp::service::ProtocolMessage>> authenticated_msgs;

    llarp::runtime::Task<llarp::service::AuthResult>
    AuthenticateAsync(std::shared_ptr<llarp::service::ProtocolMessage> msg) override;

    bool
    AsyncAuthPending(llarp::service::ConvoTag tag) const override;
  };

  struct MockDataHandler : public llarp::service::IDataHandler
  {
    bool handle_data_result{true};
    bool wants_outbound_result{true};

    std::unordered_map<llarp::service::ConvoTag, llarp::SharedSecret> session_keys;
    std::unordered_map<llarp::service::ConvoTag, llarp::service::ServiceInfo> senders;
    std::unordered_map<llarp::service::ConvoTag, bool> sender_inbound;
    std::unordered_map<llarp::service::ConvoTag, llarp::service::Introduction> intros;
    std::unordered_map<llarp::service::ConvoTag, llarp::service::Introduction> reply_intros;
    std::unordered_map<llarp::service::ConvoTag, size_t> tx_counts;
    std::unordered_map<llarp::service::ConvoTag, size_t> rx_counts;
    std::vector<llarp::service::RecvDataEvent> queued_events;
    std::vector<std::shared_ptr<llarp::service::ProtocolMessage>> handled_messages;

    llarp::runtime::Actor m_Actor;

    bool
    HandleDataMessage(
        llarp::path::Path_ptr path,
        const llarp::PathID_t from,
        std::shared_ptr<llarp::service::ProtocolMessage> msg) override;

    bool
    GetCachedSessionKeyFor(
        const llarp::service::ConvoTag& remote, llarp::SharedSecret& secret) const override;

    void
    PutCachedSessionKeyFor(
        const llarp::service::ConvoTag& remote, const llarp::SharedSecret& secret) override;

    void
    ConvoTagTX(const llarp::service::ConvoTag& tag) override;

    void
    ConvoTagRX(const llarp::service::ConvoTag& tag) override;

    void
    RemoveConvoTag(const llarp::service::ConvoTag& remote) override;

    bool
    HasConvoTag(const llarp::service::ConvoTag& remote) const override;

    void
    PutSenderFor(
        const llarp::service::ConvoTag& remote,
        const llarp::service::ServiceInfo& si,
        bool inbound) override;

    bool
    GetSenderFor(
        const llarp::service::ConvoTag& remote, llarp::service::ServiceInfo& si) const override;

    void
    PutIntroFor(
        const llarp::service::ConvoTag& remote, const llarp::service::Introduction& intro) override;

    bool
    GetIntroFor(
        const llarp::service::ConvoTag& remote, llarp::service::Introduction& intro) const override;

    void
    PutReplyIntroFor(
        const llarp::service::ConvoTag& remote, const llarp::service::Introduction& intro) override;

    bool
    GetReplyIntroFor(
        const llarp::service::ConvoTag& remote, llarp::service::Introduction& intro) const override;

    bool
    GetConvoTagsForService(
        const llarp::service::Address& si, std::set<llarp::service::ConvoTag>& tags) const override;

    bool
    HasInboundConvo(const llarp::service::Address& addr) const override;

    bool
    HasOutboundConvo(const llarp::service::Address& addr) const override;

    bool
    WantsOutboundSession(const llarp::service::Address& addr) const override;

    void
    QueueRecvData(llarp::service::RecvDataEvent ev) override;

    llarp::runtime::Actor&
    actor() override;
  };
}  // namespace mocks
