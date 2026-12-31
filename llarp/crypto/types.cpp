#include <llarp/util/alloc.h>
#include <llarp/crypto/types.hpp>
#include <algorithm>
#include <llarp/encoding/hex.hpp>
#include <llarp/util/mem.hpp>

#include <sodium/crypto_sign.h>
#include <sodium/crypto_sign_ed25519.h>
#include <sodium/crypto_scalarmult_ed25519.h>
#include <sodium/crypto_core_ed25519.h>

namespace llarp
{
  size_t
  overhead_for(const PQCipherBlock& block) noexcept
  {
    if (IsZero(block))
      return 0;
    return block.size() + 4 + 1;
  }

  bool
  PubKey::FromString(const std::string& str)
  {
    if (str.size() != 2 * size())
      return false;
    if (not llarp::is_hex(str.begin(), str.end()))
      return false;
    llarp::from_hex(str.begin(), str.end(), begin());
    return true;
  }

  std::string
  PubKey::ToString() const
  {
    return llarp::to_hex(begin(), end());
  }

  std::string_view
  PubKey::ToView() const noexcept
  {
    return std::string_view{
        reinterpret_cast<const char*>(begin()), reinterpret_cast<const char*>(end())};
  }

  void
  PubKey::Fill(byte_t ch) noexcept
  {
    m_data.fill(ch);
  }

  PubKey&
  PubKey::operator=(const byte_t* ptr) noexcept
  {
    return AssignPtr{*this} = ptr;
  }

  PubKey::PubKey(const byte_t* buf)
  {
    *this = buf;
  }

  std::string
  PubKey::ToHex() const noexcept
  {
    return llarp::to_hex(begin(), end());
  }

  void
  PubKey::Zero()
  {
    llarp::Zero(*this);
  }

  bool
  PubKey::IsZero() const
  {
    return llarp::IsZero(*this);
  }

  bool
  PubKey::IsValidIdentity() const
  {
    return ::crypto_core_ed25519_is_valid_point(data()) == 1;
  }

  PubKey::
  operator RouterID() const
  {
    return RouterID{data()};
  }

  bool
  PubKey::operator==(const RouterID& rid) const
  {
    return as_array() == rid.as_array();
  }

  SecretKey::SecretKey(const byte_t* buf)
  {
    *this = buf;
  }

  SecretKey::SecretKey(const std::array<byte_t, SECKEYSIZE>& buf) : SecretKey{}
  {
    std::ranges::copy(buf, begin());
  }
  SecretKey::SecretKey(const std::array<byte_t, SEEDSIZE>& seed) : SecretKey{}
  {
    std::ranges::copy(seed, begin());
    Recalculate();
  }

  SecretKey::~SecretKey()
  {
    llarp::Zero(*this);
  }

  std::string_view
  SecretKey::ToView() const noexcept
  {
    return std::string_view{
        reinterpret_cast<const char*>(begin()), reinterpret_cast<const char*>(end())};
  }

  void
  SecretKey::Fill(byte_t ch) noexcept
  {
    m_data.fill(ch);
  }

  SecretKey&
  SecretKey::operator=(const byte_t* ptr) noexcept
  {
    return AssignPtr{*this} = ptr;
  }

  std::string
  SecretKey::ToHex() const noexcept
  {
    return llarp::to_hex(begin(), end());
  }

  void
  SecretKey::Zero()
  {
    llarp::Zero(*this);
  }

  bool
  SecretKey::IsZero() const
  {
    return llarp::IsZero(*this);
  }

  std::string_view
  SecretKey::ToString() const
  {
    return "[secretkey]";
  }

  PubKey
  SecretKey::toPublic() const
  {
    return PubKey(data() + 32);
  }

  bool
  SecretKey::Recalculate()
  {
    PrivateKey key;
    PubKey pubkey;
    if (!toPrivate(key) || !key.toPublic(pubkey))
      return false;
    std::memcpy(data() + 32, pubkey.data(), 32);
    return true;
  }

  bool
  SecretKey::toPrivate(PrivateKey& key) const
  {
    // Ed25519 calculates a 512-bit hash from the seed; the first half (clamped)
    // is the private key; the second half is the hash that gets used in
    // signing.
    unsigned char h[crypto_hash_sha512_BYTES];
    if (crypto_hash_sha512(h, data(), 32) < 0)
      return false;
    h[0] &= 248;
    h[31] &= 63;
    h[31] |= 64;
    std::memcpy(key.data(), h, 64);
    return true;
  }

  bool
  PrivateKey::toPublic(PubKey& pubkey) const
  {
    return crypto_scalarmult_ed25519_base_noclamp(pubkey.data(), data()) != -1;
  }

  PrivateKey::PrivateKey(const byte_t* buf)
  {
    *this = buf;
  }

  PrivateKey::~PrivateKey()
  {
    llarp::Zero(*this);
  }

  std::string_view
  PrivateKey::ToView() const noexcept
  {
    return std::string_view{
        reinterpret_cast<const char*>(begin()), reinterpret_cast<const char*>(end())};
  }

  void
  PrivateKey::Fill(byte_t ch) noexcept
  {
    m_data.fill(ch);
  }

  PrivateKey&
  PrivateKey::operator=(const byte_t* ptr) noexcept
  {
    return AssignPtr{*this} = ptr;
  }

  std::string
  PrivateKey::ToHex() const noexcept
  {
    return llarp::to_hex(begin(), end());
  }

  void
  PrivateKey::Zero()
  {
    llarp::Zero(*this);
  }

  bool
  PrivateKey::IsZero() const
  {
    return llarp::IsZero(*this);
  }

  std::string_view
  PrivateKey::ToString() const
  {
    return "[privatekey]";
  }

  IdentitySecret::~IdentitySecret()
  {
    llarp::Zero(*this);
  }

  std::string_view
  IdentitySecret::ToView() const noexcept
  {
    return std::string_view{
        reinterpret_cast<const char*>(begin()), reinterpret_cast<const char*>(end())};
  }

  void
  IdentitySecret::Fill(byte_t ch) noexcept
  {
    m_data.fill(ch);
  }

  IdentitySecret&
  IdentitySecret::operator=(const byte_t* ptr) noexcept
  {
    return AssignPtr{*this} = ptr;
  }

  std::string_view
  IdentitySecret::ToString() const
  {
    return "[IdentitySecret]";
  }

  Signature::Signature(const byte_t* buf)
  {
    *this = buf;
  }

  std::string_view
  Signature::ToView() const noexcept
  {
    return std::string_view{
        reinterpret_cast<const char*>(begin()), reinterpret_cast<const char*>(end())};
  }

  void
  Signature::Fill(byte_t ch) noexcept
  {
    m_data.fill(ch);
  }

  Signature&
  Signature::operator=(const byte_t* ptr) noexcept
  {
    return AssignPtr{*this} = ptr;
  }

  std::string
  Signature::ToHex() const noexcept
  {
    return llarp::to_hex(begin(), end());
  }

  void
  Signature::Zero()
  {
    llarp::Zero(*this);
  }

  bool
  Signature::IsZero() const
  {
    return llarp::IsZero(*this);
  }

  bool
  Signature::FromBytestring(std::span<const byte_t> buf)
  {
    if (buf.size() != size())
      return false;
    std::ranges::copy(buf, data());
    return true;
  }

  byte_t*
  Signature::Lo()
  {
    return data();
  }

  const byte_t*
  Signature::Lo() const
  {
    return data();
  }

  byte_t*
  Signature::Hi()
  {
    return data() + 32;
  }

  const byte_t*
  Signature::Hi() const
  {
    return data() + 32;
  }

  PQKeyPair::PQKeyPair(const byte_t* buf)
  {
    *this = buf;
  }

  PQKeyPair::~PQKeyPair()
  {
    llarp::Zero(*this);
  }

  std::string_view
  PQKeyPair::ToView() const noexcept
  {
    return std::string_view{
        reinterpret_cast<const char*>(begin()), reinterpret_cast<const char*>(end())};
  }

  void
  PQKeyPair::Fill(byte_t ch) noexcept
  {
    m_data.fill(ch);
  }

  PQKeyPair&
  PQKeyPair::operator=(const byte_t* ptr) noexcept
  {
    return AssignPtr{*this} = ptr;
  }

  std::string_view
  PQKeyPair::ToString() const
  {
    return "[PQKeyPair]";
  }

  std::string
  PQKeyPair::ToHex() const noexcept
  {
    return llarp::to_hex(begin(), end());
  }

  void
  PQKeyPair::Zero()
  {
    llarp::Zero(*this);
  }

  bool
  PQKeyPair::IsZero() const
  {
    return llarp::IsZero(*this);
  }
}  // namespace llarp
