#pragma once

#include <llarp/runtime/task.hpp>

#include <memory>

namespace llarp
{
  struct AbstractRouter;

  namespace dht
  {
    struct IMessage;
  }

  namespace service
  {
    struct ProtocolFrame;
  }

  namespace routing
  {
    struct DataDiscardMessage;
    struct GrantExitMessage;
    struct ObtainExitMessage;
    struct RejectExitMessage;
    struct TransferTrafficMessage;
    struct UpdateExitMessage;
    struct UpdateExitVerifyMessage;
    struct CloseExitMessage;
    struct PathTransferMessage;
    struct PathConfirmMessage;
    struct PathLatencyMessage;

    // handles messages on the routing level
    struct IMessageHandler
    {
      virtual runtime::Task<bool>
      HandleObtainExitMessage(const ObtainExitMessage& msg, AbstractRouter* r) = 0;

      virtual runtime::Task<bool>
      HandleGrantExitMessage(const GrantExitMessage& msg, AbstractRouter* r) = 0;

      virtual runtime::Task<bool>
      HandleRejectExitMessage(const RejectExitMessage& msg, AbstractRouter* r) = 0;

      virtual runtime::Task<bool>
      HandleTransferTrafficMessage(const TransferTrafficMessage& msg, AbstractRouter* r) = 0;

      virtual runtime::Task<bool>
      HandleUpdateExitMessage(const UpdateExitMessage& msg, AbstractRouter* r) = 0;

      virtual runtime::Task<bool>
      HandleUpdateExitVerifyMessage(const UpdateExitVerifyMessage& msg, AbstractRouter* r) = 0;

      virtual runtime::Task<bool>
      HandleCloseExitMessage(const CloseExitMessage& msg, AbstractRouter* r) = 0;

      virtual runtime::Task<bool>
      HandleDataDiscardMessage(const DataDiscardMessage& msg, AbstractRouter* r) = 0;

      virtual runtime::Task<bool>
      HandlePathTransferMessage(const PathTransferMessage& msg, AbstractRouter* r) = 0;

      virtual runtime::Task<bool>
      HandleHiddenServiceFrame(const service::ProtocolFrame& msg) = 0;

      virtual runtime::Task<bool>
      HandlePathConfirmMessage(const PathConfirmMessage& msg, AbstractRouter* r) = 0;

      virtual runtime::Task<bool>
      HandlePathLatencyMessage(const PathLatencyMessage& msg, AbstractRouter* r) = 0;

      virtual runtime::Task<bool>
      HandleDHTMessage(const dht::IMessage& msg, AbstractRouter* r) = 0;
    };

    using MessageHandler_ptr = std::shared_ptr<IMessageHandler>;

  }  // namespace routing
}  // namespace llarp
