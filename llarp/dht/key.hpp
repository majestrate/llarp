#pragma once

#include <llarp/util/aligned.hpp>
#include <llarp/router_id.hpp>
#include <llarp/util/formattable.hpp>

#include <array>

namespace llarp::dht
{
  struct Key_t;

}

namespace llarp
{
  template <>
  constexpr inline bool is_aligned_buffer<dht::Key_t> = true;
}

namespace llarp::dht
{

  struct Key_t
  {
    static_assert(is_aligned_buffer<Key_t>);

   public:
    static constexpr size_t SIZE = 32;
    constexpr size_t
    size() const noexcept
    {
      return SIZE;
    }
    using Data = std::array<byte_t, SIZE>;
    constexpr byte_t*
    data() noexcept
    {
      return m_data.data();
    }
    constexpr const byte_t*
    data() const noexcept
    {
      return m_data.data();
    }
    constexpr const std::array<byte_t, SIZE>&
    as_array() const noexcept
    {
      return m_data;
    }
    using iter_t = Data::iterator;
    using c_iter_t = Data::const_iterator;
    constexpr iter_t
    begin() noexcept
    {
      return m_data.begin();
    }
    constexpr iter_t
    end() noexcept
    {
      return m_data.end();
    }
    constexpr c_iter_t
    begin() const noexcept
    {
      return m_data.begin();
    }
    constexpr c_iter_t
    end() const noexcept
    {
      return m_data.end();
    }
    std::string_view
    ToView() const noexcept;
    void
    Fill(byte_t ch) noexcept;

   private:
    Data m_data{};

   public:
    constexpr bool
    operator==(const Key_t& other) const noexcept
    {
      return as_array() == other.as_array();
    }
    constexpr bool
    operator!=(const Key_t& other) const noexcept
    {
      return not(*this == other);
    }
    constexpr bool
    operator<(const Key_t& other) const noexcept
    {
      return as_array() < other.as_array();
    }
    Key_t&
    operator=(const byte_t* ptr) noexcept;
    template <typename Other_t>
      requires llarp::is_aligned_buffer<Other_t>
    constexpr Key_t
    operator^(const Other_t& other) const noexcept
    {
      static_assert(llarp::aligned_buffer_size_v<Other_t> == SIZE);
      Key_t ret{};
      for (size_t i = 0; i < SIZE; ++i)
        ret.data()[i] = data()[i] ^ other.data()[i];
      return ret;
    }

   public:
    Key_t() = default;
    explicit Key_t(const byte_t* buf);
    template <typename Kind_t>
      requires llarp::is_aligned_buffer<Kind_t>
    explicit Key_t(const Kind_t& data)
    {
      static_assert(llarp::aligned_buffer_size_v<Kind_t> == SIZE);
      std::ranges::copy(data, m_data.begin());
    }

   public:
    std::string
    ToHex() const noexcept;
    void
    Zero();
    bool
    IsZero() const;

   public:
    /// get snode address string
    std::string
    SNode() const;

    std::string
    ToString() const;
    /*
          template <typename Kind_t>
          requires is_aligned_buffer<Kind_t>
          Key_t
          constexpr operator^(const Kind_t & other) const
          {
            static_assert(other.size() == SIZE);
            Key_t dist{};
            std::transform(begin(), end(), other.begin(), dist.begin(), std::bit_xor<byte_t>());
            return dist;
          }
          */

    auto
    operator<=>(const Key_t& other) const
    {
      return as_array() <=> other.as_array();
    }

    RouterID
    Router() const;

    template <typename Kind_t>
      requires is_aligned_buffer<Kind_t>
    bool
    operator==(const Kind_t& other) const
    {
      static_assert(llarp::aligned_buffer_size_v<Kind_t> == SIZE);
      return as_array() == other.as_array();
    }
  };
}  // namespace llarp::dht
namespace llarp
{
  template <>
  inline constexpr bool IsToStringFormattable<dht::Key_t> = true;
}  // namespace llarp
