#pragma once

#include <llarp/routing/message.hpp>
#include <llarp/runtime/actor.hpp>
#include <llarp/runtime/task.hpp>
#include <llarp/service/address.hpp>
#include <llarp/service/intro_set.hpp>
#include <llarp/path/pathset.hpp>

#include <llarp/endpoint_base.hpp>

#include <coroutine>
#include <memory>
#include <optional>
#include <set>
#include <variant>

namespace llarp
{
  // forward declare
  namespace path
  {
    struct Path;
  }

  namespace service
  {
    struct ILookupHolder;

    constexpr size_t MaxConcurrentLookups = size_t{16};

    using LookupResponse_t = std::variant<std::set<EncryptedIntroSet>, std::optional<Address>>;

    struct IServiceLookup
    {
      struct ResponseState
      {
        runtime::Actor* actor = nullptr;
        std::coroutine_handle<> handle{};
        std::optional<LookupResponse_t> response{};
        bool resolved = false;

        explicit ResponseState(runtime::Actor* a) : actor{a}
        {}

        void
        Resolve(LookupResponse_t resp)
        {
          if (resolved)
            return;
          resolved = true;
          response.emplace(std::move(resp));
          if (auto h = std::exchange(handle, {}))
            h.resume();
        }
      };

      IServiceLookup() = delete;
      virtual ~IServiceLookup();

      runtime::Actor&
      actor() const noexcept
      {
        return m_Actor;
      }

      /// deliver lookup result for introsets and resume awaiting coroutine
      void
      HandleIntrosetResponse(std::set<EncryptedIntroSet> results);

      /// deliver lookup result for LNS name and resume awaiting coroutine
      void
      HandleNameResponse(std::optional<Address> addr);

      /// resolve awaiting coroutine with timeout result
      void
      HandleTimeout();

      /// suspend until response or timeout is delivered, then resume on this lookup's actor
      runtime::Task<LookupResponse_t>
      WaitForResponse();

      /// determine if this request has timed out
      bool
      IsTimedOut(llarp_time_t now) const
      {
        return TimeLeft(now) == 0ms;
      }

      /// return how long this request has left to be fulfilled
      llarp_time_t
      TimeLeft(llarp_time_t now) const
      {
        return ComputeTimeLeft(m_created, m_timeout, now);
      }

      static llarp_time_t
      ComputeTimeLeft(llarp_time_t created, llarp_time_t timeout, llarp_time_t now)
      {
        if (now >= created + timeout)
          return 0s;
        return (created + timeout) - now;
      }

      /// build request message for service lookup
      virtual std::shared_ptr<routing::IMessage>
      BuildRequestMessage() = 0;

      /// build a new request message and send it via a path on the event loop
      runtime::Task<bool>
      SendRequestViaPath(path::Path_ptr p, AbstractRouter* r);

      ILookupHolder* m_parent;
      uint64_t txid;
      const std::string name;
      RouterID endpoint;

      /// return true if this lookup is for a remote address
      virtual bool
      IsFor(EndpointBase::AddressVariant_t) const
      {
        return false;
      }

     protected:
      IServiceLookup(
          ILookupHolder* parent,
          runtime::Actor& actor,
          uint64_t tx,
          std::string name,
          llarp_time_t timeout = 10s);

      virtual LookupResponse_t
      TimeoutResponse() const
      {
        return std::set<EncryptedIntroSet>{};
      }

      runtime::Actor& m_Actor;
      const llarp_time_t m_created, m_timeout;
      std::shared_ptr<ResponseState> m_State;
    };

    struct ILookupHolder
    {
      virtual void
      PutLookup(IServiceLookup* l, uint64_t txid) = 0;
    };

  }  // namespace service
}  // namespace llarp
