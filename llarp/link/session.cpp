#include <llarp/util/alloc.h>
#include <llarp/link/session.hpp>

namespace llarp
{
  ILinkSession::MessageSlice::MessageSlice(Message_t&& buf) noexcept
      : data(std::move(buf)), length(data.size())
  {}

  ILinkSession::MessageSlice::MessageSlice(Message_t&& buf, size_t off, size_t len) noexcept
      : data(std::move(buf)), offset(off), length(len)
  {}

  ILinkSession::MessageSlice::MessageSlice(const MessageSlice&) = default;
  ILinkSession::MessageSlice::MessageSlice(MessageSlice&&) noexcept = default;
  ILinkSession::MessageSlice&
  ILinkSession::MessageSlice::operator=(const MessageSlice&) = default;
  ILinkSession::MessageSlice&
  ILinkSession::MessageSlice::operator=(MessageSlice&&) noexcept = default;
  ILinkSession::MessageSlice::~MessageSlice() = default;

  std::span<const byte_t>
  ILinkSession::MessageSlice::Span() const noexcept
  {
    if (offset > data.size())
      return {};
    const size_t avail = data.size() - offset;
    return std::span<const byte_t>{data.data() + offset, length < avail ? length : avail};
  }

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
