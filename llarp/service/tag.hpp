#pragma once

#include <llarp/dht/key.hpp>
#include <llarp/util/aligned.hpp>
#include <sodium/crypto_generichash.h>

#include <algorithm>
#include <string_view>

namespace llarp::service
{
  struct Tag
  {
   public:
    static constexpr size_t SIZE = 16;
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
    operator==(const Tag& other) const noexcept
    {
      return as_array() == other.as_array();
    }
    constexpr bool
    operator!=(const Tag& other) const noexcept
    {
      return not(*this == other);
    }
    constexpr bool
    operator<(const Tag& other) const noexcept
    {
      return as_array() < other.as_array();
    }
    Tag&
    operator=(const byte_t* ptr) noexcept;
    template <typename Other_t>
      requires llarp::is_aligned_buffer<Other_t>
    constexpr Tag
    operator^(const Other_t& other) const noexcept
    {
      static_assert(llarp::aligned_buffer_size_v<Other_t> == SIZE);
      Tag ret{};
      for (size_t i = 0; i < SIZE; ++i)
        ret.data()[i] = data()[i] ^ other.data()[i];
      return ret;
    }

   public:
    Tag() = default;
    explicit Tag(const byte_t* buf);
    template <typename Kind_t>
      requires llarp::is_aligned_buffer<Kind_t>
    explicit Tag(const Kind_t& data)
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
    Tag(const std::string& str);

    Tag&
    operator=(const std::string& str);

    std::string
    ToString() const;

    bool
    Empty() const;
  };
}  // namespace llarp::service

namespace std
{
  template <>
  struct hash<llarp::service::Tag>
  {
    size_t
    operator()(const llarp::service::Tag& tag) const noexcept
    {
      return hash<llarp::AlignedBuffer<llarp::service::Tag::SIZE>>{}(tag.as_array());
    }
  };
}  // namespace std
