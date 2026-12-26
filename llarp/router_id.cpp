#include <llarp/util/alloc.h>
#include <llarp/router_id.hpp>

#include <llarp/crypto/types.hpp>

#include <llarp/encoding/base32z.hpp>

namespace llarp
{
  constexpr std::string_view SNODE_TLD = ".snode";

  RouterID::RouterID(const byte_t* buf)
  {
    *this = buf;
  }

  std::string_view
  RouterID::ToView() const noexcept
  {
    return std::string_view{
        reinterpret_cast<const char*>(begin()), reinterpret_cast<const char*>(end())};
  }

  void
  RouterID::Fill(byte_t ch) noexcept
  {
    m_data.fill(ch);
  }

  RouterID&
  RouterID::operator=(const byte_t* ptr) noexcept
  {
    return AssignPtr{*this} = ptr;
  }

  std::string
  RouterID::ToHex() const noexcept
  {
    return llarp::to_hex(begin(), end());
  }

  void
  RouterID::Zero()
  {
    llarp::Zero(data(), size());
  }

  bool
  RouterID::IsZero() const
  {
    return ::sodium_is_zero(data(), size());
  }

  bool
  RouterID::IsValidIdentity() const
  {
    return PubKey{as_array()}.IsValidIdentity();
  }

  std::string
  RouterID::ToString() const
  {
    std::string b32 = llarp::to_base32z(begin(), end());
    b32 += SNODE_TLD;
    return b32;
  }

  std::string
  RouterID::ShortString() const
  {
    // 5 bytes produces exactly 8 base32z characters:
    return llarp::to_base32z(begin(), begin() + 5);
  }

  bool
  RouterID::FromString(std::string_view str)
  {
    auto pos = str.find(SNODE_TLD);
    if (pos != str.size() - SNODE_TLD.size())
      return false;
    str.remove_suffix(SNODE_TLD.size());
    // Ensure we have something valid:
    // - must end in a 1-bit value: 'o' or 'y' (i.e. 10000 or 00000)
    // - must have 51 preceeding base32z chars
    // - thus we get 51*5+1 = 256 bits = 32 bytes of output
    if (str.size() != 52 || !llarp::is_base32z(llarp::to_const_span(str))
        || !(str.back() == 'o' || str.back() == 'y'))
      return false;
    llarp::from_base32z(str.begin(), str.end(), begin());
    return true;
  }

  bool
  RouterID::operator==(const PubKey& pk) const
  {
    return as_array() == pk.as_array();
  }
}  // namespace llarp
