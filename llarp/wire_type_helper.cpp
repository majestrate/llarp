#include <llarp/util/alloc.h>
#include <llarp/wire_type_helper.hpp>

#include <llarp/bootstrap.hpp>
#include <llarp/router_contact.hpp>
#include <llarp/service/protocol.hpp>
#include <llarp/util/mem.hpp>

#include <algorithm>
#include <cstring>

namespace llarp
{
  void
  WireTypeHelpers::Clear(BootstrapList& list)
  {
    list.clear();
  }

  void
  WireTypeHelpers::Fill(NetID& id, byte_t ch) noexcept
  {
    id.m_data.fill(ch);
  }

  void
  WireTypeHelpers::Clear(RouterContact& rc)
  {
    rc.addrs.clear();
    rc.netID = NetID{};
    rc.signature.Zero();
    Zero(rc.nickname);
    rc.enckey.Zero();
    rc.pubkey.Zero();
    rc.routerVersion = std::nullopt;
    rc.last_updated = 0s;
    rc.signed_bt_dict.clear();
    rc.srvRecords.clear();
    rc.version = constants::proto_version;
  }

  std::string
  WireTypeHelpers::Nick(const RouterContact& rc)
  {
    auto term = std::ranges::find(rc.nickname, '\0');
    return {rc.nickname.begin(), term};
  }

  void
  WireTypeHelpers::PutBuffer(service::ProtocolMessage& msg, std::span<const byte_t> buf)
  {
    msg.payload.resize(buf.size());
    if (not buf.empty())
      std::memcpy(msg.payload.data(), buf.data(), buf.size());
  }

  bool
  WireTypeHelpers::AssignPayload(service::ProtocolPayload& dst, std::span<const byte_t> buf)
  {
    if (buf.size() <= service::ProtocolPayload::MaxSize)
    {
      dst._buf.assign(buf.begin(), buf.end());
      return true;
    }
    dst._buf.clear();
    return false;
  }

  std::span<const byte_t>
  WireTypeHelpers::PayloadSpan(const service::ProtocolPayload& src) noexcept
  {
    return src._buf;
  }
}  // namespace llarp
