#pragma once
#include <llarp/dns/platform.hpp>

#include <llarp/constants/platform.hpp>
#include <type_traits>
#include <unordered_map>

namespace llarp::dns::nm
{
  // a dns platform that sets dns via network manager
  class Platform : public I_Platform
  {
   public:
    virtual ~Platform() = default;

    void
    set_resolver(unsigned int index, llarp::SockAddr dns, bool global) override;
  };
}  // namespace llarp::dns::nm

namespace llarp::dns
{
  using NM_Platform_t = std::conditional_t<false, nm::Platform, Null_Platform>;
}  // namespace llarp::dns
