#include <llarp/util/alloc.h>
#include <llarp/path/path_types.hpp>
#include <llarp/util/mem.hpp>

namespace llarp
{
  PathID_t::PathID_t(const byte_t* buf)
  {
    *this = buf;
  }

  std::string_view
  PathID_t::ToView() const noexcept
  {
    return std::string_view{
        reinterpret_cast<const char*>(begin()), reinterpret_cast<const char*>(end())};
  }

  void
  PathID_t::Fill(byte_t ch) noexcept
  {
    m_data.fill(ch);
  }

  PathID_t&
  PathID_t::operator=(const byte_t* ptr) noexcept
  {
    return AssignPtr{*this} = ptr;
  }

  std::string
  PathID_t::ToHex() const noexcept
  {
    return llarp::to_hex(begin(), end());
  }

  void
  PathID_t::Zero()
  {
    llarp::Zero(*this);
  }

  bool
  PathID_t::IsZero() const
  {
    return llarp::IsZero(*this);
  }
}  // namespace llarp
