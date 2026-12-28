#pragma once
#include <llarp/util/types.hpp>
#include <llarp/util/time.hpp>

#include <cstdlib>

constexpr size_t MAX_LINK_MSG_SIZE = 8192;
static constexpr auto DefaultLinkSessionLifetime = 5min;
constexpr size_t MaxSendQueueSize = size_t{1024} * 16;
static constexpr auto LinkLayerConnectTimeout = 5s;
static constexpr size_t MaxPendingSessions = 256;
/// Cap new inbound IWP intros so spoofed sources cannot burn verify/DH CPU.
static constexpr size_t MaxInboundIntrosPerSecond = 32;
/// Reject reuse of a captured intro signature within this window.
static constexpr auto IntroReplayWindow = 30s;

namespace llarp::constants
{
  static constexpr auto DefaultInboundIWPPort = uint16_t{1090};
}
