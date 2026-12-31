#include <llarp/util/alloc.h>
#include <llarp/service/lookup.hpp>

#include <llarp/path/path.hpp>
#include <llarp/util/time.hpp>
#include <llarp/router/abstractrouter.hpp>
#include <utility>

namespace llarp
{
  struct AbstractRouter;
}  // namespace llarp

namespace llarp::service
{
  IServiceLookup::IServiceLookup(
      ILookupHolder* p,
      runtime::Actor& actor,
      uint64_t tx,
      std::string n,
      llarp_time_t timeout,
      LookupResponse_t timeoutResponse)
      : txid(tx)
      , name(std::move(n))
      , m_Actor{actor}
      , m_created{time_now_ms()}
      , m_timeout{timeout}
      , m_TimeoutResponse{std::move(timeoutResponse)}
      , m_State{std::make_shared<ResponseState>(&actor)}
  {
    p->PutLookup(this, tx);
  }

  IServiceLookup::~IServiceLookup()
  {
    if (m_State)
    {
      m_State->actor = nullptr;
      m_State->Resolve(TimeoutResponse());
    }
  }

  void
  IServiceLookup::HandleIntrosetResponse(std::set<EncryptedIntroSet> results)
  {
    if (m_State)
      m_State->Resolve(std::move(results));
  }

  void
  IServiceLookup::HandleNameResponse(std::optional<Address> addr)
  {
    if (m_State)
      m_State->Resolve(std::move(addr));
  }

  void
  IServiceLookup::HandleTimeout()
  {
    if (m_State)
      m_State->Resolve(TimeoutResponse());
  }

  runtime::Task<LookupResponse_t>
  IServiceLookup::WaitForResponse()
  {
    auto state = m_State;
    if (not state->resolved)
    {
      struct Awaiter
      {
        std::shared_ptr<ResponseState> state;

        bool
        await_ready() const noexcept
        {
          return state->resolved;
        }

        void
        await_suspend(std::coroutine_handle<> h) noexcept
        {
          state->handle = h;
        }

        void
        await_resume() const noexcept
        {}
      };

      co_await Awaiter{state};
    }
    if (auto* actor = state->actor)
      co_await actor->invoke([]() {});
    if (not state->response)
      co_return TimeoutResponse();
    co_return std::move(*state->response);
  }

  runtime::Task<bool>
  IServiceLookup::SendRequestViaPath(path::Path_ptr path, AbstractRouter* r)
  {
    auto state = m_State;
    auto msg = BuildRequestMessage();
    if (!msg)
      co_return false;
    auto& pathActor = path->owningActor();
    const bool sent = co_await pathActor.invoke(
        [&]() -> runtime::Task<bool> { co_return co_await path->SendRoutingMessage(*msg, r); });
    if (not sent)
    {
      if (auto* actor = state->actor)
        co_await actor->invoke([]() {});
    }
    co_return sent;
  }
  IServiceLookup::ResponseState::ResponseState(runtime::Actor* a) : actor{a}
  {}

  void
  IServiceLookup::ResponseState::Resolve(LookupResponse_t resp)
  {
    if (resolved)
      return;
    resolved = true;
    response.emplace(std::move(resp));
    if (auto h = std::exchange(handle, {}))
      h.resume();
  }

  runtime::Actor&
  IServiceLookup::actor() const noexcept
  {
    return m_Actor;
  }

  bool
  IServiceLookup::IsTimedOut(llarp_time_t now) const
  {
    return TimeLeft(now) == 0ms;
  }

  llarp_time_t
  IServiceLookup::TimeLeft(llarp_time_t now) const
  {
    return ComputeTimeLeft(m_created, m_timeout, now);
  }

  llarp_time_t
  IServiceLookup::ComputeTimeLeft(llarp_time_t created, llarp_time_t timeout, llarp_time_t now)
  {
    if (now >= created + timeout)
      return 0s;
    return (created + timeout) - now;
  }

  bool
  IServiceLookup::IsFor(EndpointBase::AddressVariant_t) const
  {
    return false;
  }

  LookupResponse_t
  IServiceLookup::TimeoutResponse() const
  {
    return m_TimeoutResponse;
  }

}  // namespace llarp::service
