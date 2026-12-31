#include <llarp/util/alloc.h>
#include <llarp/service/convotag.hpp>
#include <llarp/util/mem.hpp>
#include <algorithm>
#include <llarp/net/ip.hpp>

namespace llarp::service
{
  ConvoTag::ConvoTag(const byte_t* buf)
  {
    *this = buf;
  }

  std::string_view
  ConvoTag::ToView() const noexcept
  {
    return std::string_view{
        reinterpret_cast<const char*>(begin()), reinterpret_cast<const char*>(end())};
  }

  void
  ConvoTag::Fill(byte_t ch) noexcept
  {
    m_data.fill(ch);
  }

  ConvoTag&
  ConvoTag::operator=(const byte_t* ptr) noexcept
  {
    return AssignPtr{*this} = ptr;
  }

  std::string
  ConvoTag::ToHex() const noexcept
  {
    return llarp::to_hex(begin(), end());
  }

  void
  ConvoTag::Zero()
  {
    llarp::Zero(*this);
  }

  bool
  ConvoTag::IsZero() const
  {
    return llarp::IsZero(*this);
  }

  sockaddr_in6
  ConvoTag::ToV6() const
  {
    sockaddr_in6 saddr{};
    saddr.sin6_family = AF_INET6;
    std::ranges::copy(*this, saddr.sin6_addr.s6_addr);
    saddr.sin6_addr.s6_addr[0] = 0xfc;
    return saddr;
  }

  void
  ConvoTag::FromV6(sockaddr_in6 saddr)
  {
    std::ranges::copy(saddr.sin6_addr.s6_addr, data());
  }

}  // namespace llarp::service
