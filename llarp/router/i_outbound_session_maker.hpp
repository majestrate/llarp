#pragma once

#include <llarp/util/types.hpp>
#include <llarp/util/formattable.hpp>
#include <llarp/runtime/task.hpp>

#include <fmt/format.h>

#include <functional>

namespace llarp
{
  struct ILinkSession;
  struct RouterID;
  struct RouterContact;

  enum class SessionResult
  {
    Establish,
    Timeout,
    RouterNotFound,
    InvalidRouter,
    NoLink,
    EstablishFail
  };

  constexpr std::string_view
  ToString(SessionResult sr)
  {
    return sr == llarp::SessionResult::Establish     ? "success"sv
        : sr == llarp::SessionResult::Timeout        ? "timeout"sv
        : sr == llarp::SessionResult::NoLink         ? "no link"sv
        : sr == llarp::SessionResult::InvalidRouter  ? "invalid router"sv
        : sr == llarp::SessionResult::RouterNotFound ? "not found"sv
        : sr == llarp::SessionResult::EstablishFail  ? "establish failed"sv
                                                     : "???"sv;
  }
  template <>
  constexpr inline bool IsToStringFormattable<SessionResult> = true;

  struct IOutboundSessionMaker
  {
    virtual ~IOutboundSessionMaker() = default;

    virtual bool
    OnSessionEstablished(ILinkSession* session) = 0;

    virtual void
    OnConnectTimeout(ILinkSession* session) = 0;

    virtual runtime::Task<SessionResult>
    CreateSessionTo(RouterID router) = 0;

    virtual runtime::Task<SessionResult>
    CreateSessionTo(RouterContact rc) = 0;

    /// start a session attempt without waiting for the result
    virtual void
    MakeSessionTo(RouterID router) = 0;

    virtual runtime::Task<bool>
    HavePendingSessionTo(const RouterID& router) const = 0;

    virtual runtime::Task<void>
    ConnectToRandomRouters(int numDesired) = 0;

    virtual runtime::Task<bool>
    ShouldConnectTo(RouterID router) const = 0;
  };

}  // namespace llarp
