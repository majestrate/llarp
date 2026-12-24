#include <llarp/util/alloc.h>
#include <llarp/link/session.hpp>

namespace llarp
{
  bool
  ILinkSession::IsRelay() const
  {
    return GetRemoteRC().IsPublicRouter();
  }

  void
  ILinkSession::OnLinkEstablished(ILinkLayer*)
  {}

  void
  ILinkSession::DeliveryWaiter::Resolve(DeliveryStatus st)
  {
    status = st;
    if (auto h = std::exchange(handle, {}))
      h.resume();
  }

  bool
  ILinkSession::QueueMessageBuffer(Message_t& msg, uint16_t priority)
  {
    (void)msg;
    (void)priority;
    return false;
  }

  void
  ILinkSession::FlushQueuedMessages()
  {}

  void
  ILinkSession::MarkBackpressured() noexcept
  {}

  void
  ILinkSession::ClearBackpressured() noexcept
  {}

  runtime::Task<bool>
  ILinkSession::Recv_LL(Packet_t)
  {
    return runtime::make_ready_task(true);
  }

  runtime::Task<bool>
  ILinkSession::HandleLIM(const LinkIntroMessage& msg)
  {
    (void)msg;
    return runtime::make_ready_task(false);
  }

}  // namespace llarp
