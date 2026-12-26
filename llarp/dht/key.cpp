#include <llarp/util/alloc.h>
#include <llarp/dht/key.hpp>
#include <llarp/util/mem.hpp>

namespace llarp::dht
{
  Key_t::Key_t(const byte_t* buf)
  {
    *this = buf;
  }

  std::string_view
  Key_t::ToView() const noexcept
  {
    return std::string_view{
        reinterpret_cast<const char*>(begin()), reinterpret_cast<const char*>(end())};
  }

  void
  Key_t::Fill(byte_t ch) noexcept
  {
    m_data.fill(ch);
  }

  Key_t&
  Key_t::operator=(const byte_t* ptr) noexcept
  {
    return AssignPtr{*this} = ptr;
  }

  std::string
  Key_t::ToHex() const noexcept
  {
    return llarp::to_hex(begin(), end());
  }

  void
  Key_t::Zero()
  {
    llarp::Zero(*this);
  }

  bool
  Key_t::IsZero() const
  {
    return llarp::IsZero(*this);
  }

  std::string
  Key_t::SNode() const
  {
    const RouterID rid{data()};
    return rid.ToString();
  }

  std::string
  Key_t::ToString() const
  {
    return SNode();
  }

  RouterID
  Key_t::Router() const
  {
    return RouterID{data()};
  }
}  // namespace llarp::dht
