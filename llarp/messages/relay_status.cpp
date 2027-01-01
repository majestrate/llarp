#include <llarp/util/alloc.h>
#include <llarp/messages/relay_status.hpp>

#include <llarp/crypto/crypto.hpp>
#include <llarp/link/session.hpp>
#include <llarp/path/path_context.hpp>
#include <llarp/path/ihophandler.hpp>
#include <llarp/router/abstractrouter.hpp>
#include <llarp/routing/path_confirm_message.hpp>
#include <llarp/serialize.hpp>
#include <llarp/util/buffer.hpp>
#include <llarp/util/logging.hpp>

#include <functional>
#include <utility>

namespace llarp
{
  static auto logcat = log::Cat("path");

  LR_StatusMessage::LR_StatusMessage(const LR_StatusMessage&) = default;
  LR_StatusMessage::LR_StatusMessage(LR_StatusMessage&&) noexcept = default;
  LR_StatusMessage&
  LR_StatusMessage::operator=(const LR_StatusMessage&) = default;
  LR_StatusMessage&
  LR_StatusMessage::operator=(LR_StatusMessage&&) noexcept = default;

  void
  LR_StatusMessage::Clear()
  {
    for (auto& f : frames)
      f.Clear();
    version = 0;
    status = 0;
  }

  runtime::Task<bool>
  LR_StatusMessage::HandleMessage(AbstractRouter* router)
  {
    log::debug(logcat, "Received LR_Status message from ({})", session->GetPubKey());
    if (frames.size() != path::max_len)
    {
      log::error(logcat, "LRSM invalid number of records, {}!={}", frames.size(), path::max_len);
      co_return false;
    }

    auto path = router->pathContext().GetByUpstream(session->GetPubKey(), pathid);
    if (not path)
    {
      log::warning(
          logcat, "unhandled LR_Status message: no associated path found pathid={}", pathid);
      co_return true;
    }
    auto framesCopy = frames;
    const auto st = status;
    co_await router->ScheduleWork();
    co_await path->HandleLRSM(st, framesCopy, router);
    co_return true;
  }

  void
  LR_StatusMessage::SetDummyFrames()
  {
    for (auto& f : frames)
      f.Randomize();
  }

  // call this from a worker thread
  runtime::Task<bool>
  LR_StatusMessage::CreateAndSend(
      AbstractRouter* router,
      std::shared_ptr<path::TransitHop> hop,
      const PathID_t pathid,
      const RouterID nextHop,
      const SharedSecret pathKey,
      uint64_t status)
  {
    auto message = std::make_shared<LR_StatusMessage>();

    message->status = status;
    message->pathid = pathid;

    message->SetDummyFrames();

    message->AddFrame(pathKey, status);

    co_await QueueSendMessage(router, nextHop, std::move(message), std::move(hop));
    co_return true;  // can't guarantee delivery here, as far as we know it's fine
  }

  bool
  LR_StatusMessage::AddFrame(const SharedSecret& pathKey, uint64_t newStatus)
  {
    frames[7] = frames[6];
    frames[6] = frames[5];
    frames[5] = frames[4];
    frames[4] = frames[3];
    frames[3] = frames[2];
    frames[2] = frames[1];
    frames[1] = frames[0];

    auto& frame = frames[0];

    frame.Randomize();

    LR_StatusRecord record;

    record.status = newStatus;
    record.version = llarp::constants::proto_version;

    auto buf = std::span<byte_t>(frame.data(), frame.size()).subspan(EncryptedFrameOverheadSize);
    // encode record
    try
    {
      serialize::Encode(buf, record);
    }
    catch (const std::exception&)
    {
      // failed to encode?
      log::error(logcat, "{} Failed to generate Status Record", Name());
      DumpBuffer(buf);
      return false;
    }
    // encrypt directly with the pre-shared pathKey established during LRCM (noDH=true fills the
    // unused pubkey slot with random noise and generates a fresh nonce)
    if (!frame.DoEncrypt(pathKey, true))
    {
      log::error(logcat, "{} Failed to encrypt LRSR", Name());
      DumpBuffer(buf);
      return false;
    }

    return true;
  }

  runtime::Task<void>
  LR_StatusMessage::QueueSendMessage(
      AbstractRouter* router,
      const RouterID nextHop,
      std::shared_ptr<LR_StatusMessage> msg,
      std::shared_ptr<path::TransitHop> hop)
  {
    auto& hopActor = hop->owningActor();
    co_await hopActor.invoke(
        [router, nextHop, msg = std::move(msg), hop = std::move(hop)]() mutable
            -> runtime::Task<void> {
          co_await SendMessage(router, nextHop, std::move(msg), std::move(hop));
        });
  }

  runtime::Task<void>
  LR_StatusMessage::SendMessage(
      AbstractRouter* router,
      const RouterID nextHop,
      std::shared_ptr<LR_StatusMessage> msg,
      std::shared_ptr<path::TransitHop> hop)
  {
    log::debug(logcat, "Attempting to send LR_Status message to ({})", nextHop);

    const auto status = co_await router->SendToOrQueue(nextHop, *msg);
    if (status != SendStatus::Success)
    {
      log::error(
          logcat,
          "Failed to send LR_Status to {} (send={}, build={}, pathid={}); destroying hop",
          nextHop,
          SendStatusToString(status),
          LRStatusCodeToString(msg->status),
          msg->pathid);
      hop->QueueDestroySelf(router);
    }
    else if ((msg->status & LR_StatusRecord::SUCCESS) != LR_StatusRecord::SUCCESS)
    {
      log::debug(
          logcat,
          "Sent path-build failure LR_Status to {} (build={}, pathid={}); destroying hop",
          nextHop,
          LRStatusCodeToString(msg->status),
          msg->pathid);
      hop->QueueDestroySelf(router);
    }
  }

  bool
  LR_StatusRecord::operator==(const LR_StatusRecord& other) const
  {
    return status == other.status;
  }

  using namespace std::literals;
  static constexpr std::array code_strings = {
      std::make_pair(LR_StatusRecord::SUCCESS, "success"sv),
      std::make_pair(LR_StatusRecord::FAIL_TIMEOUT, "timeout"sv),
      std::make_pair(LR_StatusRecord::FAIL_CONGESTION, "congestion"sv),
      std::make_pair(LR_StatusRecord::FAIL_DEST_UNKNOWN, "destination unknown"sv),
      std::make_pair(LR_StatusRecord::FAIL_DECRYPT_ERROR, "decrypt error"sv),
      std::make_pair(LR_StatusRecord::FAIL_MALFORMED_RECORD, "malformed record"sv),
      std::make_pair(LR_StatusRecord::FAIL_DEST_INVALID, "destination invalid"sv),
      std::make_pair(LR_StatusRecord::FAIL_CANNOT_CONNECT, "cannot connect"sv),
      std::make_pair(LR_StatusRecord::FAIL_DUPLICATE_HOP, "duplicate hop"sv)};

  std::string
  LRStatusCodeToString(uint64_t status)
  {
    std::string s = "[";
    for (const auto& [val, message] : code_strings)
    {
      if ((status & val) == val)
      {
        if (s.size() > 1)
          s += ", ";
        s += message;
      }
    }
    s += ']';
    return s;
  }

  LR_StatusMessage::LR_StatusMessage(std::array<EncryptedFrame, 8> _frames)
      : LinkMessageHeader(), frames(std::move(_frames))
  {}

  const char*
  LR_StatusMessage::Name() const
  {
    return "RelayStatus";
  }

  uint16_t
  LR_StatusMessage::Priority() const
  {
    return 6;
  }

}  // namespace llarp
