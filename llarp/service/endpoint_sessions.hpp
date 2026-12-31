#pragma once

#include <llarp/path/path.hpp>
#include <llarp/router_id.hpp>
#include <llarp/runtime/task.hpp>
#include <llarp/service/address.hpp>
#include <llarp/service/convotag.hpp>
#include <llarp/service/endpoint_types.hpp>
#include <llarp/service/info.hpp>
#include <llarp/service/intro.hpp>
#include <llarp/service/session.hpp>
#include <llarp/util/time.hpp>
#include <llarp/util/types.hpp>

#include <cstddef>
#include <cstdint>
#include <functional>
#include <optional>
#include <set>
#include <string_view>
#include <unordered_set>
#include <variant>

namespace llarp::runtime
{
  class Actor;
}  // namespace llarp::runtime

namespace llarp::service
{
  /// Owns all active conversation tags, outbound/dead/snode sessions, and
  /// in-flight intro auth tags for an Endpoint.
  struct SessionTable
  {
    using PathByRouterFn = std::function<path::Path_ptr(const RouterID&)>;
    using RemoveConvoTagFn = std::function<void(const ConvoTag&)>;

    ConvoMap sessions;
    Sessions remoteSessions;
    Sessions deadSessions;
    SNodeSessions snodeSessions;
    OutboundSessions_t outboundSessions;
    std::unordered_set<ConvoTag> inFlightIntroTags;

    bool
    HasConvoTag(const ConvoTag& tag) const;

    bool
    HasInboundConvo(const Address& addr) const;

    bool
    HasOutboundConvo(const Address& addr) const;

    bool
    HasFlowToService(const Address& addr) const;

    bool
    BeginIntroAuth(const ConvoTag& tag);

    void
    EndIntroAuth(const ConvoTag& tag);

    bool
    InsertSessionIfAbsent(
        const ConvoTag& tag,
        const ServiceInfo& info,
        bool inbound,
        const Introduction& replyIntro,
        const SharedSecret& sharedKey,
        std::string_view endpointName);

    void
    NotifyVerifiedInboundTraffic(const ConvoTag& tag, const Address& remote, llarp_time_t now);

    void
    PutSenderFor(
        const ConvoTag& tag, const ServiceInfo& info, bool inbound, std::string_view endpointName);

    bool
    GetSenderFor(const ConvoTag& tag, ServiceInfo& si) const;

    void
    PutIntroFor(const ConvoTag& tag, const Introduction& intro);

    bool
    GetIntroFor(const ConvoTag& tag, Introduction& intro) const;

    void
    PutReplyIntroFor(const ConvoTag& tag, const Introduction& intro);

    bool
    GetReplyIntroFor(const ConvoTag& tag, Introduction& intro) const;

    bool
    GetConvoTagsForService(const Address& addr, std::set<ConvoTag>& tags) const;

    bool
    GetCachedSessionKeyFor(const ConvoTag& tag, SharedSecret& secret) const;

    void
    PutCachedSessionKeyFor(const ConvoTag& tag, const SharedSecret& secret);

    void
    ConvoTagTX(const ConvoTag& tag);

    void
    ConvoTagRX(const ConvoTag& tag);

    std::optional<uint64_t>
    GetSeqNoForConvo(const ConvoTag& tag);

    void
    RemoveConvoTag(const ConvoTag& tag);

    void
    MarkAddressOutbound(const std::variant<Address, RouterID>& addr);

    bool
    WantsOutboundSession(const Address& addr) const;

    size_t
    UniqueEndpoints() const noexcept;

    std::optional<std::variant<Address, RouterID>>
    GetEndpointWithConvoTag(const ConvoTag& tag) const;

    std::optional<ConvoTag>
    GetBestConvoTagFor(
        const std::variant<Address, RouterID>& remote,
        const Address& localAddr,
        const PathByRouterFn& getPathByRouter) const;

    std::optional<ConvoTag>
    GetBestInboundConvoTagFor(
        const Address& remote,
        const Address& localAddr,
        const PathByRouterFn& getPathByRouter) const;

    void
    ResetInternalState();

    /// Returns false if the owning actor stopped while flushing upstream sessions.
    runtime::Task<bool>
    PumpSessions(llarp_time_t now, runtime::Actor& actor, const RemoveConvoTagFn& onRemoveConvoTag);
  };

}  // namespace llarp::service
