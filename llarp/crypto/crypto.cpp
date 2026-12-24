#include <llarp/util/alloc.h>
#include <llarp/crypto/crypto.hpp>

#include <cassert>
#include <cstdlib>

namespace llarp
{
  Crypto::~Crypto() = default;

  Crypto* CryptoManager::m_crypto = nullptr;

  CryptoManager::CryptoManager(Crypto* crypto) : m_prevCrypto(m_crypto)
  {
    m_crypto = crypto;
  }

  CryptoManager::~CryptoManager()
  {
    m_crypto = m_prevCrypto;
  }

  Crypto*
  CryptoManager::instance()
  {
#ifdef NDEBUG
    return m_crypto;
#else
    if (m_crypto)
      return m_crypto;

    assert(false && "Cryptomanager::instance() was undefined");
    abort();
#endif
  }

  uint64_t
  CSRNG::operator()()
  {
    return llarp::randint();
  }
}  // namespace llarp
