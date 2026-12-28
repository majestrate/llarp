#include <llarp/util/alloc.h>
#include <llarp/service/tag.hpp>
#include <llarp/util/mem.hpp>

namespace llarp::service
{
  Tag::Tag(const byte_t* buf)
  {
    *this = buf;
  }

  Tag::Tag(const std::string& str) : Tag{}
  {
    std::ranges::copy(
        std::string_view{str}.substr(0, std::min(std::string::size_type{16}, str.size())), begin());
  }

  Tag&
  Tag::operator=(const std::string& str)
  {
    Zero();
    std::ranges::copy(
        std::string_view{str}.substr(0, std::min(std::string::size_type{16}, str.size())), begin());
    return *this;
  }

  std::string_view
  Tag::ToView() const noexcept
  {
    return std::string_view{
        reinterpret_cast<const char*>(begin()), reinterpret_cast<const char*>(end())};
  }

  void
  Tag::Fill(byte_t ch) noexcept
  {
    m_data.fill(ch);
  }

  Tag&
  Tag::operator=(const byte_t* ptr) noexcept
  {
    return AssignPtr{*this} = ptr;
  }

  std::string
  Tag::ToHex() const noexcept
  {
    return llarp::to_hex(begin(), end());
  }

  void
  Tag::Zero()
  {
    llarp::Zero(*this);
  }

  bool
  Tag::IsZero() const
  {
    return llarp::IsZero(*this);
  }

  std::string
  Tag::ToString() const
  {
    return std::string(begin(), end());
  }

  bool
  Tag::Empty() const
  {
    return data()[0] == 0;
  }
}  // namespace llarp::service
