#include <llarp/util/alloc.h>
#include <llarp/crypto/crypto_libsodium.hpp>
#include <algorithm>
#include <span>
#include <sodium/crypto_generichash.h>
#include <sodium/crypto_sign.h>
#include <sodium/crypto_scalarmult.h>
#include <sodium/crypto_scalarmult_ed25519.h>
#include <sodium/crypto_stream_xchacha20.h>
#include <sodium/crypto_core_ed25519.h>
#include <sodium/crypto_aead_xchacha20poly1305.h>
#include <sodium/randombytes.h>
#include <sodium/utils.h>
#include <llarp/encoding/endian.hpp>
#include <llarp/util/mem.hpp>
#include <llarp/util/str.hpp>
#include <cassert>
#include <cstring>
#ifdef HAVE_CRYPT
#include <crypt.h>
#endif

#include <llarp/util/logging.hpp>

extern "C"
{
  extern int
  sodium_init(void);
}

namespace llarp::sodium
{
  namespace
  {
    auto logcat = log::Cat("crypto");
  }
  static bool
  dh(SharedSecret& out,
     const PubKey& client_pk,
     const PubKey& server_pk,
     const uint8_t* themPub,
     const SecretKey& usSec)
  {
    SharedSecret shared{};
    crypto_generichash_state h;

    if (crypto_scalarmult_curve25519(shared.data(), usSec.data(), themPub))
    {
      return false;
    }
    crypto_generichash_blake2b_init(&h, nullptr, 0U, shared.size());
    crypto_generichash_blake2b_update(&h, client_pk.data(), 32);
    crypto_generichash_blake2b_update(&h, server_pk.data(), 32);
    crypto_generichash_blake2b_update(&h, shared.data(), 32);
    crypto_generichash_blake2b_final(&h, out.data(), shared.size());
    return true;
  }

  static bool
  dh_client_priv(
      SharedSecret& shared, const PubKey& pk, const SecretKey& sk, const KeyExchangeNonce& n)
  {
    SharedSecret dh_result{};

    if (not dh(dh_result, sk.toPublic(), pk, pk.data(), sk))
    {
      log::warning(logcat, "dh_client(): failed");
      return false;
    }
    if (crypto_generichash_blake2b(
            shared.data(), shared.size(), n.data(), n.size(), dh_result.data(), dh_result.size())
        == -1)
    {
      log::warning(logcat, "dh_client(): crypto_generichash_blake2b failed");
      return false;
    }
    return true;
  }

  static bool
  dh_server_priv(
      SharedSecret& shared, const PubKey& pk, const SecretKey& sk, const KeyExchangeNonce& n)
  {
    SharedSecret dh_result{};
    if (not dh(dh_result, pk, sk.toPublic(), pk.data(), sk))
    {
      log::warning(logcat, "dh_server(): failed");
      return false;
    }

    if (crypto_generichash_blake2b(
            shared.data(), shared.size(), n.data(), n.size(), dh_result.data(), dh_result.size())
        == -1)
    {
      log::warning(logcat, "dh_server(): crypto_generichash_blake2b failed");
      return false;
    }
    return true;
  }

  CryptoLibSodium::CryptoLibSodium()
  {
    if (sodium_init() == -1)
    {
      throw std::runtime_error("sodium_init() returned -1");
    }
    char* avx2 = std::getenv("AVX2_FORCE_DISABLE");
    if (avx2 && std::string(avx2) == "1")
    {
      ntru_init(1);
    }
    else
    {
      ntru_init(0);
    }
    unsigned int seed{};
    randombytes(reinterpret_cast<unsigned char*>(&seed), sizeof(seed));
    srand(seed);
  }

  std::optional<AlignedBuffer<32>>
  CryptoLibSodium::maybe_decrypt_name(
      std::string_view ciphertext, SymmNonce nounce, std::string_view name)
  {
    const auto payloadsize = ciphertext.size() - crypto_aead_xchacha20poly1305_ietf_ABYTES;
    if (payloadsize != 32)
      return std::nullopt;

    SharedSecret derivedKey{};
    ShortHash namehash{};
    MemWipe wipe{&namehash};
    const std::span<const byte_t> namebuf(
        reinterpret_cast<const byte_t*>(name.data()), name.size());
    if (not shorthash(namehash, namebuf))
      return std::nullopt;

    const SharedSecret secret{namehash.data()};

    if (not hmac(derivedKey.data(), namebuf, secret))
      return std::nullopt;
    AlignedBuffer<32> result{};
    if (crypto_aead_xchacha20poly1305_ietf_decrypt(
            result.data(),
            nullptr,
            nullptr,
            reinterpret_cast<const byte_t*>(ciphertext.data()),
            ciphertext.size(),
            nullptr,
            0,
            nounce.data(),
            derivedKey.data())
        == -1)
    {
      return std::nullopt;
    }
    return result;
  }

  bool
  CryptoLibSodium::xchacha20(std::span<byte_t> buff, const SharedSecret& k, const TunnelNonce& n)
  {
    return crypto_stream_xchacha20_xor(buff.data(), buff.data(), buff.size(), n.data(), k.data())
        == 0;
  }

  bool
  CryptoLibSodium::xchacha20_alt(
      std::span<byte_t> out, std::span<const byte_t> in, const SharedSecret& k, const byte_t* n)
  {
    if (in.size() > out.size())
      return false;
    return crypto_stream_xchacha20_xor(out.data(), in.data(), in.size(), n, k.data()) == 0;
  }

  bool
  CryptoLibSodium::dh_client(
      llarp::SharedSecret& shared, const PubKey& pk, const SecretKey& sk, const KeyExchangeNonce& n)
  {
    return dh_client_priv(shared, pk, sk, n);
  }
  /// path dh relay side
  bool
  CryptoLibSodium::dh_server(
      llarp::SharedSecret& shared, const PubKey& pk, const SecretKey& sk, const KeyExchangeNonce& n)
  {
    return dh_server_priv(shared, pk, sk, n);
  }
  /// transport dh client side
  bool
  CryptoLibSodium::transport_dh_client(
      llarp::SharedSecret& shared, const PubKey& pk, const SecretKey& sk, const TunnelNonce& n)
  {
    const KeyExchangeNonce _n{n.data()};
    return dh_client_priv(shared, pk, sk, _n);
  }
  /// transport dh server side
  bool
  CryptoLibSodium::transport_dh_server(
      llarp::SharedSecret& shared, const PubKey& pk, const SecretKey& sk, const TunnelNonce& n)
  {
    const KeyExchangeNonce _n{n.data()};
    return dh_server_priv(shared, pk, sk, _n);
  }

  bool
  CryptoLibSodium::shorthash(ShortHash& result, std::span<const byte_t> buff)
  {
    return crypto_generichash_blake2b(
               result.data(), result.size(), buff.data(), buff.size(), nullptr, 0)
        != -1;
  }

  bool
  CryptoLibSodium::hmac(byte_t* result, std::span<const byte_t> buff, const SharedSecret& secret)
  {
    return crypto_generichash_blake2b(
               result, HMACSIZE, buff.data(), buff.size(), secret.data(), HMACSECSIZE)
        != -1;
  }

  static bool
  hash(uint8_t* result, std::span<const byte_t> buff)
  {
    return crypto_generichash_blake2b(result, HASHSIZE, buff.data(), buff.size(), nullptr, 0) != -1;
  }

  bool
  CryptoLibSodium::sign(Signature& sig, const SecretKey& secret, std::span<const byte_t> buf)
  {
    return crypto_sign_detached(sig.data(), nullptr, buf.data(), buf.size(), secret.data()) != -1;
  }

  bool
  CryptoLibSodium::sign(Signature& sig, const PrivateKey& privkey, std::span<const byte_t> buf)
  {
    PubKey pubkey{};

    privkey.toPublic(pubkey);

    crypto_hash_sha512_state hs{};
    unsigned char nonce[64];
    unsigned char hram[64];
    unsigned char mulres[32];

    // r = H(s || M) where here s is pseudorandom bytes typically generated as
    // part of hashing the seed (i.e. [a,s] = H(k)), but for derived
    // PrivateKeys will come from a hash of the root key's s concatenated with
    // the derivation hash.
    crypto_hash_sha512_init(&hs);
    crypto_hash_sha512_update(&hs, privkey.signingHash(), 32);
    crypto_hash_sha512_update(&hs, buf.data(), buf.size());
    crypto_hash_sha512_final(&hs, nonce);
    crypto_core_ed25519_scalar_reduce(nonce, nonce);

    // copy pubkey into sig to make (for now) sig = (R || A)
    memmove(sig.data() + 32, pubkey.data(), 32);

    // R = r * B
    crypto_scalarmult_ed25519_base_noclamp(sig.data(), nonce);

    // hram = H(R || A || M)
    crypto_hash_sha512_init(&hs);
    crypto_hash_sha512_update(&hs, sig.data(), 64);
    crypto_hash_sha512_update(&hs, buf.data(), buf.size());
    crypto_hash_sha512_final(&hs, hram);

    // S = r + H(R || A || M) * s, so sig = (R || S)
    crypto_core_ed25519_scalar_reduce(hram, hram);
    crypto_core_ed25519_scalar_mul(mulres, hram, privkey.data());
    crypto_core_ed25519_scalar_add(sig.data() + 32, mulres, nonce);

    llarp::Zero(std::span<byte_t>{nonce, sizeof nonce});

    return true;
  }

  bool
  CryptoLibSodium::verify(const PubKey& pub, std::span<const byte_t> buf, const Signature& sig)
  {
    return crypto_sign_verify_detached(sig.data(), buf.data(), buf.size(), pub.data()) != -1;
  }

  /// clamp a 32 byte ec point
  static void
  clamp_ed25519(byte_t* out)
  {
    out[0] &= 248;
    out[31] &= 127;
    out[31] |= 64;
  }

  template <typename K>
  static K
  clamp(const K& p)
  {
    K out = p;
    clamp_ed25519(out);
    return out;
  }

  template <typename K>
  static bool
  is_clamped(const K& key)
  {
    K other(key);
    clamp_ed25519(other.data());
    return other == key;
  }

  constexpr static char derived_key_hash_str[161] =
      "just imagine what would happen if we all decided to understand. you "
      "can't in the and by be or then before so just face it this text hurts "
      "to read? lokinet yolo!";

  template <typename K>
  static bool
  make_scalar(AlignedBuffer<32>& out, const K& k, uint64_t i)
  {
    // b = BLIND-STRING || k || i
    std::array<byte_t, 160 + K::SIZE + sizeof(uint64_t)> buf;
    std::ranges::copy(std::span{derived_key_hash_str, 160}, buf.begin());
    std::ranges::copy(k, buf.begin() + 160);
    llarp::write_host_as_little(i, buf.data() + 160 + K::SIZE);
    // n = H(b)
    // h = make_point(n)
    ShortHash n;
    return -1
        != crypto_generichash_blake2b(n.data(), SHORTHASHSIZE, buf.data(), buf.size(), nullptr, 0)
        && -1 != crypto_core_ed25519_from_uniform(out.data(), n.data());
  }

  bool
  CryptoLibSodium::derive_subkey(
      PubKey& out_pubkey, const PubKey& root_pubkey, uint64_t key_n, const AlignedBuffer<32>* hash)
  {
    // scalar h = H( BLIND-STRING || root_pubkey || key_n )
    AlignedBuffer<32> h;
    if (hash)
      h = *hash;
    else if (not make_scalar(h, root_pubkey, key_n))
    {
      log::error(logcat, "cannot make scalar");
      return false;
    }

    return 0 == crypto_scalarmult_ed25519(out_pubkey.data(), h.data(), root_pubkey.data());
  }

  bool
  CryptoLibSodium::derive_subkey_private(
      PrivateKey& out_key, const SecretKey& root_key, uint64_t key_n, const AlignedBuffer<32>* hash)
  {
    // Derives a private subkey from a root key.
    //
    // The basic idea is:
    //
    // h = H( BLIND-STRING || A || key_n )
    // a - private key
    // A = aB - public key
    // s - signing hash
    // a' = ah - derived private key
    // A' = a'B = (ah)B - derived public key
    // s' = H(h || s) - derived signing hash
    //
    // libsodium throws some wrenches in the mechanics which are a nuisance,
    // the biggest of which is that sodium's secret key is *not* `a`; rather
    // it is the seed.  If you want to get the private key (i.e. "a"), you
    // need to SHA-512 hash it and then clamp that.
    //
    // This also makes signature verification harder: we can't just use
    // sodium's sign function because it wants to be given the seed rather
    // than the private key, and moreover we can't actually *get* the seed to
    // make libsodium happy because we only have `ah` above; thus we
    // reimplemented most of sodium's detached signing function but without
    // the hash step.
    //
    // Lastly, for the signing hash s', we need some value that is both
    // different from the root s but also unknowable from the public key
    // (since otherwise `r` in the signing function would be known), so we
    // generate it from a hash of `h` and the root key's (psuedorandom)
    // signing hash, `s`.
    //
    const auto root_pubkey = root_key.toPublic();

    AlignedBuffer<32> h;
    if (hash)
      h = *hash;
    else if (not make_scalar(h, root_pubkey, key_n))
    {
      log::error(logcat, "cannot make scalar");
      return false;
    }

    h[0] &= 248;
    h[31] &= 63;
    h[31] |= 64;

    PrivateKey a;
    if (!root_key.toPrivate(a))
      return false;

    // a' = ha
    crypto_core_ed25519_scalar_mul(out_key.data(), h.data(), a.data());

    // s' = H(h || s)
    std::array<byte_t, 64> buf;
    std::ranges::copy(h, buf.begin());
    std::ranges::copy(std::span{a.signingHash(), 32}, buf.begin() + 32);
    return -1
        != crypto_generichash_blake2b(
            out_key.signingHash(), 32, buf.data(), buf.size(), nullptr, 0);

    return true;
  }

  bool
  CryptoLibSodium::seed_to_secretkey(llarp::SecretKey& secret, const llarp::IdentitySecret& seed)
  {
    return crypto_sign_ed25519_seed_keypair(secret.data() + 32, secret.data(), seed.data()) != -1;
  }
  void
  CryptoLibSodium::randomize(std::span<byte_t> buff)
  {
    randombytes(buff.data(), buff.size());
  }

  void
  CryptoLibSodium::randbytes(byte_t* ptr, size_t sz)
  {
    randombytes((unsigned char*)ptr, sz);
  }

  void
  CryptoLibSodium::identity_keygen(llarp::SecretKey& keys)
  {
    PubKey pk;
    int result = crypto_sign_keypair(pk.data(), keys.data());
    assert(result != -1);
    const PubKey sk_pk = keys.toPublic();
    assert(pk == sk_pk);
    (void)result;
    (void)sk_pk;

    // encryption_keygen(keys);
  }

  bool
  CryptoLibSodium::check_identity_privkey(const llarp::SecretKey& keys)
  {
    AlignedBuffer<crypto_sign_SEEDBYTES> seed;
    llarp::PubKey pk;
    llarp::SecretKey sk;
    if (crypto_sign_ed25519_sk_to_seed(seed.data(), keys.data()) == -1)
      return false;
    if (crypto_sign_seed_keypair(pk.data(), sk.data(), seed.data()) == -1)
      return false;
    return keys.toPublic() == pk && sk == keys;
  }

  void
  CryptoLibSodium::encryption_keygen(llarp::SecretKey& keys)
  {
    auto d = keys.data();
    randbytes(d, 32);
    crypto_scalarmult_curve25519_base(d + 32, d);
  }

  bool
  CryptoLibSodium::pqe_encrypt(
      PQCipherBlock& ciphertext, SharedSecret& sharedkey, const PQPubKey& pubkey)
  {
    return crypto_kem_enc(ciphertext.data(), sharedkey.data(), pubkey.data()) != -1;
  }
  bool
  CryptoLibSodium::pqe_decrypt(
      const PQCipherBlock& ciphertext, SharedSecret& sharedkey, const byte_t* secretkey)
  {
    return crypto_kem_dec(sharedkey.data(), ciphertext.data(), secretkey) != -1;
  }

  void
  CryptoLibSodium::pqe_keygen(PQKeyPair& keypair)
  {
    auto d = keypair.data();
    crypto_kem_keypair(d + PQ_SECRETKEYSIZE, d);
  }

  bool
  CryptoLibSodium::check_passwd_hash(std::string pwhash, std::string challenge)
  {
    (void)pwhash;
    (void)challenge;
    bool ret = false;
#ifdef HAVE_CRYPT
    if (pwhash.size() < 2)
      return false;
    const auto pos = pwhash.find_last_of('$');
    if (pos == 0)
      return false;
    // For modular crypt hashes ($id$salt$hash), strip the digest; for legacy DES, use the
    // 2-char salt.
    const auto settings = (pos == std::string::npos) ? pwhash.substr(0, 2) : pwhash.substr(0, pos);
    crypt_data data{};
    if (char* ptr = crypt_r(challenge.c_str(), settings.c_str(), &data);
        ptr != nullptr and ptr[0] != '*')
    {
      const std::string_view out{ptr};
      ret = out.size() == pwhash.size()
          and sodium_memcmp(out.data(), pwhash.data(), pwhash.size()) == 0;
    }
    llarp::Zero(std::span<byte_t>{reinterpret_cast<byte_t*>(&data), sizeof(data)});
#endif
    return ret;
  }
}  // namespace llarp::sodium
namespace llarp
{
  const byte_t*
  seckey_topublic(const SecretKey& sec)
  {
    return sec.data() + 32;
  }

  const byte_t*
  pq_keypair_to_public(const PQKeyPair& k)
  {
    return k.data() + PQ_SECRETKEYSIZE;
  }

  const byte_t*
  pq_keypair_to_secret(const PQKeyPair& k)
  {
    return k.data();
  }

  uint64_t
  randint()
  {
    uint64_t i{};
    randombytes(reinterpret_cast<byte_t*>(&i), sizeof(i));
    return i;
  }

}  // namespace llarp
