#include <llarp/util/alloc.h>
#include <llarp/router_version.hpp>
#include <llarp/constants/proto.hpp>
#include <llarp/constants/version.hpp>

#include <algorithm>
#include <cassert>
#include <tuple>

namespace llarp
{
  RouterVersion::RouterVersion(const Version_t& router, uint64_t proto)
      : m_Version(router), m_ProtoVersion(proto)
  {}

  bool
  RouterVersion::IsCompatableWith(const RouterVersion& other) const
  {
    return m_ProtoVersion == other.m_ProtoVersion;
  }

  void
  RouterVersion::Clear()
  {
    m_Version.fill(0);
    m_ProtoVersion = INVALID_VERSION;
    assert(IsEmpty());
  }

  bool
  RouterVersion::IsEmpty() const
  {
    return *this == emptyRouterVersion;
  }

  std::string
  RouterVersion::ToString() const
  {
    return std::to_string(m_Version.at(0)) + "." + std::to_string(m_Version.at(1)) + "."
        + std::to_string(m_Version.at(2)) + " protocol version " + std::to_string(m_ProtoVersion);
  }

  bool
  RouterVersion::operator<(const RouterVersion& other) const
  {
    return std::tie(m_ProtoVersion, m_Version) < std::tie(other.m_ProtoVersion, other.m_Version);
  }

  bool
  RouterVersion::operator!=(const RouterVersion& other) const
  {
    return !(*this == other);
  }

  bool
  RouterVersion::operator==(const RouterVersion& other) const
  {
    return m_ProtoVersion == other.m_ProtoVersion && m_Version == other.m_Version;
  }

}  // namespace llarp
