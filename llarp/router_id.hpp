#pragma once

#include <llarp/util/aligned.hpp>

namespace llarp
{
  struct PubKey;

  struct RouterID
  {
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
    operator==(const RouterID& other) const noexcept
    {
      return as_array() == other.as_array();
    }
    constexpr bool
    operator!=(const RouterID& other) const noexcept
    {
      return not(*this == other);
    }
    constexpr bool
    operator<(const RouterID& other) const noexcept
    {
      return as_array() < other.as_array();
    }
    RouterID&
    operator=(const byte_t* ptr) noexcept;
    template <typename Other_t>
      requires llarp::is_aligned_buffer<Other_t>
    constexpr RouterID
    operator^(const Other_t& other) const noexcept
    {
      static_assert(llarp::aligned_buffer_size_v<Other_t> == SIZE);
      RouterID ret{};
      for (size_t i = 0; i < SIZE; ++i)
        ret.data()[i] = data()[i] ^ other.data()[i];
      return ret;
    }

   public:
    RouterID() = default;
    explicit RouterID(const byte_t* buf);
    template <typename Kind_t>
      requires llarp::is_aligned_buffer<Kind_t>
    explicit RouterID(const Kind_t& data)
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
    bool
    IsValidIdentity() const;

   public:
    std::string
    ToString() const;

    std::string
    ShortString() const;

    bool
    FromString(std::string_view str);

    bool
    operator==(const PubKey&) const;
  };

  template <>
  constexpr inline bool is_aligned_buffer<RouterID> = true;

  template <>
  constexpr inline bool IsToStringFormattable<RouterID> = true;

}  // namespace llarp

namespace std
{
  template <>
  struct hash<llarp::RouterID>
  {
    size_t
    operator()(const llarp::RouterID& id) const noexcept
    {
      return hash<array<uint8_t, llarp::RouterID::SIZE>>{}(id.as_array());
    }
  };
}  // namespace std
