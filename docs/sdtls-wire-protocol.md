# sdtls wire protocol

This document is the normative profile for dialect `sdtls`. The stack is standard DTLS 1.3, then SCTP, then an independently encrypted inner LLARP link protocol. It is a transport upgrade of the hop-to-hop LLARP link. Relay identity keys, RC signatures, path/onion cryptography, and upper-layer link message bodies stay as they are today.

After a session is Ready, application payloads are the bencoded link messages used by [IWP](wire-protocol.md), carried inside inner encrypted frames. Obtaining a remote RC, and the bodies of DHT, path, and service messages, are outside this page.

The outer DTLS layer is genuine standardized DTLS with a pinned self-signed Ed448 certificate. It is not a custom BLAKE2b or sntrup761 DTLS profile. The inner protocol provides the required post-quantum confidentiality and forward secrecy. A session that completes only outer DTLS is not Ready and MUST NOT carry LIM or other LLARP link messages.

The inner protocol is not implemented in this tree. No `sdtls` handshake or inner-protocol interoperability test has been run here.

What was tested, and where:

* In this tree: inner HMAC, HKDF, Finished, application-frame, AddressInfo, and LIM-exporter vectors were recomputed with Python BLAKE2b / HMAC / HKDF and an XChaCha20-Poly1305 implementation. sntrup761 KEM known-answer vectors are not included, because no sntrup761 implementation was available here. In-tree `crypto/libntrup` is sntrup4591761. Current RC decode in this tree still rejects AddressInfo `v != 0` and RC versions other than 0 and 1; the parser changes below are required before RC v2 can be published.
* From the December 2026 review, not rerun here: OpenSSL 4.1.0 and wolfSSL 5.9.6 DTLS handshakes, pin and exporter checks, 22-byte DTLS overhead, usrsctp send-queue / replay / throughput simulations, and dcSCTP delivery-callback notes. This environment has LibreSSL 3.3.6, no OpenSSL 4.1.0, no wolfSSL, and no usrsctp.

IWP remains documented in [wire-protocol.md](wire-protocol.md). During migration a node may speak both.

## Normative references

| Document | Role |
| --- | --- |
| RFC 9147 | Outer DTLS 1.3 |
| RFC 8446 | TLS 1.3 handshake, key schedule, CertificateVerify, and exporters, as used by DTLS 1.3 |
| RFC 5280 | X.509 certificates |
| RFC 8410 | Ed448 SubjectPublicKeyInfo |
| RFC 8261 | SCTP over DTLS encapsulation |
| RFC 9260 | SCTP |
| RFC 8899 | Packetization-layer PMTU discovery |
| RFC 7748 | X25519 and X448 |
| RFC 8032 | Ed448 |
| RFC 8439 | ChaCha20 and Poly1305 primitives used by XChaCha20-Poly1305 |
| draft-irtf-cfrg-xchacha | XChaCha20 and XChaCha20-Poly1305 |
| RFC 7693 | BLAKE2b |
| RFC 2104 | HMAC |
| RFC 5869 | HKDF |
| RFC 9954 | Fixed-length hybrid concatenation construction |
| RFC 9941 | sntrup761 public-key, ciphertext, and shared-secret sizes |

Where this page and a cited RFC differ, this page is normative for LLARP `sdtls` configuration. This page does not redefine the DTLS or SCTP state machines.

RFC 7250 RawPublicKey is not used.

## Terminology

* **Initiator**: DTLS client; sends the first ClientHello.
* **Responder**: DTLS server.
* **Outer session**: one DTLS 1.3 connection.
* **Inner session**: the sntrup761/X448 handshake and keys above SCTP.
* **Session**: one outer DTLS connection, one SCTP association, and one inner session between two UDP endpoints.
* **Identity key**: Ed25519 RC `k` and LIM signatures.
* **Transport signing key**: Ed448 key published as AddressInfo `s`.
* **Ready**: inner handshake and LIM identity verification succeeded on this connection.
* **HashLen**: 64 for the inner protocol.
* **sender_role**: `0x01` for the initiator, `0x02` for the responder.

Multi-byte DTLS, SCTP, and inner-protocol integers are unsigned big-endian unless noted. SCTP CRC32c is stored little-endian. Bencode integers are decimal text. X448 values are 56-byte little-endian strings as in RFC 7748.

## Sizes

| Object | Size (bytes) |
| --- | --- |
| Ed25519 public key / signature | 32 / 64 |
| Ed448 public key / signature | 57 / 114 |
| Ed448 SubjectPublicKeyInfo | 69 |
| X448 public key / shared secret | 56 / 56 |
| sntrup761 public key / ciphertext / shared secret | 1158 / 1039 / 32 |
| Hybrid client share | 1214 |
| Hybrid server share | 1095 |
| Hybrid IKM | 88 |
| BLAKE2b-512 digest / inner HashLen | 64 |
| XChaCha20-Poly1305 key / nonce / tag | 32 / 24 / 16 |
| Hybrid client share in LIM `h` | 1214 |
| Hybrid server share in LIM `h` | 1095 |
| Inner Finished plaintext | 65 |
| Inner Finished frame | 129 |
| Inner encrypted frame header | 64 |
| Inner encrypted frame overhead | 64 |
| Max inner plaintext link message | 8192 |
| Max inner SCTP user message | 8256 |
| Max encoded RC | 1024 |
| Max encoded IWP LIM | 1280 |
| Max encoded `sdtls` LIM | link-layer message limit, 8192 |
| Initial UDP payload budget | 1200 |
| Max UDP read buffer | 1500 |

## Identifiers

IANA values below were checked against the TLS registries.

| Parameter | Value | Registry note |
| --- | --- | --- |
| DTLS 1.3 `supported_versions` | `0xFEFC` | Standard DTLS 1.3 |
| DTLS 1.2 legacy version | `0xFEFD` | `legacy_version` and plaintext record version |
| Outer cipher suite accepted by the responder | `0x1303` | `TLS_CHACHA20_POLY1305_SHA256` |
| Outer named groups accepted by the responder | `0x001E`, then `0x11EC`, then `0x001D` | X448 preferred, then X25519MLKEM768, then X25519 |
| Signature scheme `ed448` | `0x0808` | IANA TLS SignatureScheme |
| Certificate | self-signed X.509 | RFC 5280, RFC 8410 Ed448 leaf key |

v1 sends no ALPN, SNI, or `server_certificate_type`. Private-use cipher suites `0xFF02` and named groups `0xFE00` from earlier drafts are retired and MUST NOT appear on the wire. Standardized code points MUST NOT be used to represent custom algorithms.

## UDP transport

`sdtls` runs over UDP. Default inbound port **2090**. IWP stays on **1090**. Some relays already use 1091, so `sdtls` does not use that port. Relays that support both dialects listen on both ports. The `sdtls` listener is dedicated and configurable.

Sockets may use IPv4 or IPv6. Loopback bind addresses are rejected.

The initiator MUST use a new local UDP port for each outer session. RFC 9147 §5.11 makes a server abandon an existing association once a new handshake completes on the same address pair. A responder that still sees a valid new handshake on a live address pair follows §5.11 and treats the old session as closed.

### Dialect selection

1. Keep the newest RC per identity, by `u`. Never replace a stored RC with an older one.
2. If that newest RC has any usable AddressInfo with dialect `sdtls` in list `a`, dial `sdtls` using the usable `sdtls` address with the highest rank `c`.
3. Otherwise, during migration, dial `iwp`.
4. Never dial IWP to a relay whose newest RC has a usable `sdtls` entry.

An `sdtls` outer handshake, inner handshake, or authentication failure MUST NOT automatically retry that attempt as IWP. It MUST NOT continue with outer-only encryption.

### Session addressing

Until LIM authentication succeeds, sessions are keyed by UDP address. After LIM authentication, `MapAddr` binds identity to that address. A changed UDP address is a new session. Connection IDs are not used.

Outer DTLS source-address validation uses mandatory cookies and HelloRetryRequest. Anti-amplification applies before the peer address is validated, as required by RFC 9147.

### Datagram rules

* The first byte of a UDP payload is the first byte of a DTLS record.
* DTLS records do not span datagrams.
* Multiple records may share a datagram.
* Handshake messages may be fragmented across records.
* If the UDP receive path reports truncation, drop the datagram.
* No DTLS compression.
* IP fragmentation is not the fragmentation plan.
* Datagram size is determined by PMTUD. A DTLS record MUST fit in one datagram. SCTP carries messages larger than the path MTU by fragmenting them across packets.

## AddressInfo, RC, and bencode

Bencode is unchanged from IWP: `i<digits>e`, `<len>:<bytes>`, `l...e`, `d...e`, dict keys sorted.

Decode is not free-form. Each structure has an exact contract: the required keys, value types, lengths, and sorted key order. Decode MUST fail if the bytes do not match that contract. Extra keys, missing keys, wrong types, wrong lengths, unsorted keys, and trailing bytes are failures, except for discard messages as specified below. Nested values, such as the RC inside a LIM or the frames inside a commit message, are decoded by that nested structure’s own contract. This profile does not define a generic nested-bencode depth limit.

A discard message MUST have `a` = `x`. Extra fields after `a` MUST be accepted when parsing and MUST be discarded. Nested values in a discard message MUST NOT be deeper than 2.

`sdtls` AddressInfo:

| Key | Meaning |
| --- | --- |
| `c` | rank (uint16); higher is preferred; `0` is invalid |
| `d` | `sdtls` |
| `s` | 57-byte Ed448 verifying key |
| `i` | IPv6 text; IPv4 is IPv4-mapped |
| `p` | port; `0` invalid |
| `v` | `1` |

Decode MUST reject an `sdtls` AddressInfo if `d` is not `sdtls`, `v` is not `1`, `s` is not 57 bytes, `p` is 0, or `c` is 0. Field `e` MUST be omitted. A decoder MUST NOT interpret a 32-byte legacy key, including a legacy field `e`, as the Ed448 transport signing key.

IWP AddressInfo stays at its existing version and encoding, including field `e`.

A relay that publishes `sdtls` MUST publish RC version 2. RC version 2 indicates AddressInfo version 1 support. Outer encoding is the version 1 list form with the version integer set to 2: `[2, signature(64), signed_dict_bytes]`. The signature covers the inner signed dict bytes.

Current nodes publish RC version 1. Version 0 is legacy. Unmodified nodes that accept only RC versions 0 and 1 will reject a version 2 RC, and will also reject a LIM carrying one. On a small network that break is accepted. Parsers MUST be updated before `sdtls` RCs are published. Relay identity keys stay Ed25519.

`sdtls` AddressInfo MUST appear in list `a` of an RC v2, together with any IWP AddressInfo kept during migration. Do not introduce a separate list `t`.

Schematic of an RC v2 that publishes both dialects:

```
[2, signature(64), signed_dict]

signed_dict keys in bencode order:
  a  list of AddressInfo dicts (IWP and sdtls)
  i  netid
  k  identity public key
  n  nickname, omitted when empty
  p  encryption public key
  r  router version list
  s  SRV records
  u  last updated
  v  2
  x  exit list
```

AddressInfo version 1 can be parsed by seeking the `v` field and rewinding. The RC AddressInfo field itself does not change. A decoder MUST:

* read AddressInfo `v` first, or seek it and rewind
* decode IWP AddressInfo with the existing version 0 rules
* decode `sdtls` AddressInfo with the version 1 rules above
* skip AddressInfo entries with an unknown dialect or version instead of failing the RC
* apply the bogon check to every AddressInfo address
* never accept a 32-byte key as the Ed448 key

A relay publishes an `sdtls` AddressInfo only after its own reachability test on the `sdtls` port passes, and keeps an IWP address in `a` during migration.

RC encoding, signature, netid, 10-day expiry, and bogon checks otherwise remain as in [wire-protocol.md](wire-protocol.md), except that the outer list version is 2. If the encoded RC would exceed 1024 bytes, omit AddressInfo entries from the end of `a`, keep at least one `sdtls` address and one IWP address during migration, else publication fails.

A node keeps the newest RC per identity (by `u`), never replaces it with an older one, and never dials IWP to a relay whose newest RC has a usable `sdtls` entry.

Transport-key rotation publishes a new Ed448 key in `s` and a newly signed RC. New dials pin the new `s`. Existing sessions keep the key they authenticated until close. Pinning uses the signed RC. The pin is the extracted leaf Ed448 public key, not a CA chain.

Decode MUST reject allocations larger than the enclosing message limit (RC 1024, `sdtls` LIM up to the link-layer message limit, inner plaintext 8192).

## Outer DTLS profile

The outer handshake, record layer, ACK, retransmission, KeyUpdate, cookies, and exporters are standard DTLS 1.3. Implementations MUST use an established DTLS stack. This page does not redefine the DTLS state machine.

A ClientHello that offers one suite, one group, Ed448, and RawPublicKey is unique to LLARP. The initiator therefore sends its library’s default ClientHello. The responder makes the restricted choices, which appear in the ServerHello, and presents a certificate that DTLS 1.3 encrypts.

### Initiator

* Send the library’s default ClientHello, unmodified: do not restrict or reorder suites, groups, signature algorithms, or extensions, and do not add ALPN, SNI, `server_certificate_type`, or private extensions
* The default offer MUST include `TLS_CHACHA20_POLY1305_SHA256`, a key share for X448, X25519MLKEM768, or X25519, and `ed448`. If a library lacks one of these, add only what is missing and note that the ClientHello then differs from the default
* Store no tickets, and offer no PSK or early data
* Verify the certificate with a callback that ignores the chain, names, and dates, and accepts only if the leaf key is Ed448 and equals AddressInfo `s`
* Abort unless DTLS 1.3, `0x1303`, and an `ed448` CertificateVerify were negotiated
* Send no client certificate

### Responder

* Accept only DTLS 1.3 and `0x1303`
* Accept X448, then X25519MLKEM768, then X25519, preferring that order from high to low
* Present a self-signed X.509 certificate carrying the Ed448 transport key (RFC 8410), and sign CertificateVerify with `ed448`
* Cookie exchange is mandatory. With OpenSSL use `SSL_new_listener`, or `SSL_OP_COOKIE_EXCHANGE` with stateless cookie callbacks
* Send no NewSessionTicket, no CertificateRequest, and no connection ID

The initiator MUST abort if the leaf certificate key is not Ed448 or does not equal AddressInfo `s`.

The outer SHA-256 hash in `TLS_CHACHA20_POLY1305_SHA256` is an intentional compatibility exception. It is not the inner protocol hash.

If the selected library cannot negotiate this configuration, that result MUST come from an actual test. This profile does not authorize custom outer identifiers as a fallback.

The review tested a stock OpenSSL 4.1.0 client against a responder limited to ChaCha20-Poly1305 with a self-signed Ed448 certificate, over an in-memory datagram pair with a 1500-byte MTU and no loss. Those tests were not rerun in this tree.

| Responder groups | Cookies | Flights | Negotiated | Pin | Exporter matches |
| --- | --- | --- | --- | --- | --- |
| X25519 | off | 4 | ChaCha20-Poly1305, X25519, ed448 | enforced | yes |
| X448 | off | 6 (retry for X448) | ChaCha20-Poly1305, X448, ed448 | enforced | yes |
| X25519 | on | 6 | ChaCha20-Poly1305, X25519, ed448 | enforced | yes |
| X448 | on | 6 | ChaCha20-Poly1305, X448, ed448 | enforced | yes |
| X25519MLKEM768 | off | 4 | ChaCha20-Poly1305, X25519MLKEM768, ed448 | enforced | yes |

A key one bit off the pin aborted at certificate verification. A stock wolfSSL 5.9.6 client, built without X25519, negotiated X448 with an OpenSSL responder accepting both groups. Record overhead measured 22 bytes on both stacks. Loss, KeyUpdate, and PMTU changes were not tested. Those review runs used X25519-first responder preference. The required preference is now X448, then X25519MLKEM768, then X25519, and has not been retested here.

Outer DTLS exporters used by the inner protocol:

```
outer_bind = TLS-Exporter("EXPORTER-LLARP-SDTLS-OUTER-v1", "", 64)
```

For DTLS 1.3 this is the RFC 8446 exporter as used by RFC 9147. The empty context is the TLS 1.3 empty context, not a missing-context TLS 1.2 exporter. This value is computed after the outer handshake. It is mixed into the inner key schedule and transcript. It is not sent on the wire. It MUST NOT be used as the sole source of inner encryption secrets.

If outer KeyUpdate cannot be implemented correctly, disable sending KeyUpdate and rekey the DTLS session before the usage limits in RFC 9147. Prefer DTLS session rekeying over a full reconnect. Outer KeyUpdate does not rekey the inner protocol.

## Inner cryptographic algorithms

| Purpose | Algorithm |
| --- | --- |
| Identity signatures | Ed25519 |
| Transport signatures | Ed448 on the outer DTLS handshake |
| Classical KEX | X448. Use all 56 public-key bytes. Reject all-zero output. |
| PQ KEM | sntrup761 from a maintained implementation |
| Hybrid IKM | `x448_ss \|\| sntrup761_ss` (88 bytes) |
| Transcript hash | BLAKE2b-512 |
| KDF | HKDF with HMAC-BLAKE2b-512 |
| AEAD | XChaCha20-Poly1305 with a random 24-byte nonce |

Before HMAC-BLAKE2b-512, bring every key to exactly 64 bytes, the BLAKE2b-512 output size:

```
if len(key) != 64:
    key = BLAKE2b-512(key)
key = key || zero_bytes(128 - len(key))
```

HMAC then uses RFC 2104 with block size 128 bytes and digest size 64 bytes. A key cannot be hashed up to 128 bytes, because BLAKE2b-512 outputs 64. Padding a fixed-length key is harmless. The only problem padding causes is keys of different lengths padding to the same block (in RFC 2104, `K` and `K || 0x00` are the same key), and fixing the length removes it. BLAKE2b’s own keyed mode (RFC 7693 §3.3) also pads its key to a full block.

Every HMAC key in the inner key schedule is already 64 bytes. Implementations MUST still apply the rule or reject other lengths.

Inner HKDF-Expand-Label uses:

```
uint16 length
opaque label<7..255> = "sdtls-inner " || Label
opaque context<0..255>
```

The label length occupies one byte. `"sdtls-inner "` is 12 bytes. The encoded structure is:

```
struct {
    uint16 length;
    opaque label<7..255>;
    opaque context<0..255>;
} InnerHkdfLabel;
```

X448 decode MUST NOT apply the X25519 high-bit mask.

sntrup761 wire objects are 1158-byte public keys, 1039-byte ciphertexts, and 32-byte shared secrets. Implementations MUST use a maintained sntrup761 implementation. They MUST NOT invent a KEM from incomplete prose, and MUST NOT rewrite polynomial arithmetic, encoding, or decapsulation. Required implementation properties:

* Fresh ephemeral keypair per handshake
* Implicit rejection with constant-time selection of `rho` / success secret
* Constant-time weight check
* Secret destruction on success and on every error path

There is no classical-only fallback and no KEM-only fallback. There is no ML-KEM substitution for sntrup761. There is no ML-DSA in v1. If ML-DSA is added later, it is acceptable only when paired with X25519 or X448 in a hybrid scheme.

Hybrid shares concatenate the fixed-size X448 value first, then sntrup761. RFC 9954’s concatenation method is used:

```
client_share = x448_pk || sntrup761_pk     // 1214
server_share = x448_pk || sntrup761_ct     // 1095
IKM          = x448_ss || sntrup761_ss     // 88
```

IKM is fed to HKDF-Extract directly. There is no additional BLAKE2b pre-hash of the two secrets.

Secure randomness is required for ephemeral keys, KEM encapsulation coins, and any other secret material.

## Inner handshake

The inner handshake starts only after the outer DTLS handshake has completed and the SCTP association is Established. All inner cryptographic members are sent in the Link Introduction Message on stream 0. Handshake LIMs are protected by outer DTLS and are not yet inner-encrypted, because inner traffic keys do not exist yet. They MUST remain inside the DTLS application payload.

Stream 0 is ordered and reliable. The first stream-0 user message from the initiator MUST be a LIM v1 carrying the client hybrid share. The first stream-0 user message from the responder MUST be a LIM v1 carrying the server hybrid share.

LIM field `h` is the hybrid handshake share.

### Client hybrid share

Initiator LIM field `h`, 1214 bytes:

```
client_share(1214) = x448_pk(56) || sntrup761_pk(1158)
```

### Server hybrid share

Responder LIM field `h`, 1095 bytes:

```
server_share(1095) = x448_pk(56) || sntrup761_ct(1039)
```

The responder MUST verify the initiator LIM, including `h` length, perform sntrup761 encapsulation and X448, reject an all-zero X448 shared secret, then send its LIM. The initiator MUST verify the responder LIM, including `h` length, perform sntrup761 decapsulation and X448, and reject an all-zero X448 shared secret.

Transport authentication is the outer DTLS pin and handshake. The inner handshake does not carry a second transport signature.

### Inner key schedule

```
transcript_hs = BLAKE2b-512(outer_bind || client_share || server_share)

Inner Secret = HKDF-Extract(outer_bind, IKM)

client_inner_handshake_traffic_secret =
    HKDF-Expand-Label(Inner Secret, "c hs traffic", transcript_hs, 64)
server_inner_handshake_traffic_secret =
    HKDF-Expand-Label(Inner Secret, "s hs traffic", transcript_hs, 64)

derived = HKDF-Expand-Label(Inner Secret, "derived", BLAKE2b-512(""), 64)
Inner Master Secret = HKDF-Extract(derived, 0^64)
```

Handshake Finished messages are encrypted under the handshake traffic secrets. Application traffic secrets are derived after both Finished messages:

```
transcript_fin = BLAKE2b-512(
    outer_bind || client_share || server_share
    || server Finished plaintext || client Finished plaintext)
```

Each Finished plaintext is the 65-byte `type || verify_data` value, not the encrypted frame. Transcript order follows wire order: the responder Finished is sent first.

```
client_inner_application_traffic_secret =
    HKDF-Expand-Label(Inner Master Secret, "c ap traffic", transcript_fin, 64)
server_inner_application_traffic_secret =
    HKDF-Expand-Label(Inner Master Secret, "s ap traffic", transcript_fin, 64)
inner_exporter_master_secret =
    HKDF-Expand-Label(Inner Master Secret, "exp master", transcript_fin, 64)
```

Per-direction, per-stream keys:

```
stream_secret(secret, stream_id) =
    HKDF-Expand-Label(secret, "stream", uint16be(stream_id), 64)
write_key = HKDF-Expand-Label(stream_secret, "key", "", 32)
```

Handshake keys are derived only for stream 0, from the handshake traffic secrets. Application keys are derived for streams 0 through 15, from the application traffic secrets. Initiator write keys use the client secrets. Responder write keys use the server secrets.

Inner exporter:

```
InnerExporter(label, context_value, key_length) =
  HKDF-Expand-Label(
    HKDF-Expand-Label(inner_exporter_master_secret, label, BLAKE2b-512(""), 64),
    "exporter",
    BLAKE2b-512(context_value),
    key_length)
```

Wipe ephemeral sntrup761 and X448 secrets after the inner handshake, including on every error path. Wipe handshake traffic secrets after application keys are derived. Wipe IKM, `Inner Secret`, `derived`, `Inner Master Secret`, and `outer_bind` once their outputs exist.

### Inner Finished

Each Finished is an inner encrypted frame on stream 0 whose plaintext is:

```
type(1) = 0x03
verify_data(64) = HMAC-BLAKE2b-512(finished_key, transcript_hs)
finished_key = HKDF-Expand-Label(handshake_traffic_secret, "finished", "", 64)
```

The responder sends its handshake LIM, then its Finished. The initiator verifies the responder LIM and the responder Finished, then sends its Finished. The responder verifies the initiator Finished before Ready.

Invalid sntrup761 ciphertexts generally cause Finished deprotection or verification to fail. There is no outer-only continuation. Incorrect `verify_data` aborts the session.

## Inner encrypted-message format

After the corresponding handshake or application keys are in use, every inner SCTP user message is:

```
[seq_be(8) || xchacha20_nonce(24) || poly1305_tag(16) || replaytag(16)]
[ciphertext]
```

The 64-byte header is the sequence number, a random 24-byte XChaCha20 nonce, the Poly1305 tag, and a 16-byte uniform-random replay tag. Overhead is 64 bytes. Application plaintext is at most 8192 bytes, so the maximum inner SCTP user message is 8256 bytes. A frame shorter than 65 bytes is malformed.

Encrypt:

1. Choose a fresh random 24-byte nonce.
2. Encrypt the plaintext with XChaCha20 under the stream write key and that nonce.
3. Choose a uniform-random 16-byte `replaytag`.
4. Assemble the message with the Poly1305 tag field set to 16 zero bytes.
5. Compute the Poly1305 tag over the entire assembled message, keyed to the Poly1305 one-time key derived from the same XChaCha20 key and nonce.
6. Write the tag into the header.

Each transmission, including a retransmission, MUST generate a new `replaytag` and MUST recompute the Poly1305 tag. Sequence number, nonce, and ciphertext MAY be reused on retransmission of the same logical message.

Decrypt MUST recompute the Poly1305 tag and reject a mismatch. The Poly1305 key is the XChaCha20-Poly1305 one-time key for that nonce, not a separately published secret. After the tag verifies, the receiver checks `replaytag` against that stream’s replay filter. A filter miss adds the tag and continues. A filter hit drops the message. Then decrypt.

### Keys, sequence numbers, and nonces

Each direction and each stream has its own write key and sequence counter.

* Handshake epoch, stream 0: counters start at 0 under handshake keys
* Application epoch, streams 0–15: counters start at 0 under application keys
* The sender increments the counter by 1 for each new logical inner message on that stream
* Each new logical message MUST use a fresh random 24-byte nonce
* Sequence numbers MUST NOT wrap. If a stream sequence counter would overflow `2^64-1`, negotiate the next unused SCTP stream currently registered to discard so that stream takes the overflowing stream’s type, and start the new stream’s sequence at 0. If no unused discard stream remains, close the session.
* Retransmission of the same logical message MUST reuse the same sequence number, nonce, and ciphertext, and MUST use a new `replaytag` and a recomputed Poly1305 tag
* The inner layer MUST NOT encrypt different plaintext under a reused key and nonce

SCTP retransmission therefore repeats ciphertext with a new `replaytag`. It does not create a new logical inner message.

`stream_id` is the SCTP stream on which the message was delivered. After decrypt, the message type is the value of key `a` in the bencoded dict, so successful deprotection authenticates the type.

After decrypt:

* Handshake Finished plaintext MUST be exactly 65 bytes and MUST begin with `0x03`
* Application plaintext MUST decode as the bencode contract of one link-message type
* The value of key `a` MUST match the stream registry below
* A type/stream mismatch MUST be rejected

### Replay rejection and unordered delivery

Each receiver maintains one replay filter per peer direction, key epoch, and stream, and a sequence replay window with the same scope.

The replay filter stores `replaytag` values seen on that stream:

* After Poly1305 verification, if `replaytag` is already in the filter, drop the message
* If `replaytag` is not in the filter, add it and continue
* Filter capacity is 8192 tags. When the filter is full, evict the oldest tag
* A retransmission carries a new `replaytag`, so it is a filter miss unless that exact tag was already seen

The sequence window:

* Window size: 8192
* Accept a sequence number if it has not already been accepted and it is not more than 8191 behind the highest accepted sequence number on that stream
* After accept, mark the sequence number seen and update the highest value if needed
* Reject duplicates
* Reject sequence numbers older than the window
* A retransmission of an already accepted sequence number is a duplicate and MUST NOT be delivered to the application a second time

Streams 1–6 use unordered reliable SCTP delivery. A later sequence number MAY arrive before an earlier one. The receiver MUST accept both if both are inside the window and neither is a duplicate. A highest-sequence-only filter MUST NOT be used.

Stream 0 is ordered. The same window still applies, so duplicates are rejected.

### Key lifetime and reconnection

v1 defines no inner KeyUpdate. Inner keys are independent of outer DTLS KeyUpdate.

A session SHOULD rekey before inner sequence numbers approach wrap. If a stream sequence counter would overflow, negotiate the next unused discard stream as specified above. Prefer a new inner handshake on the existing DTLS session over a full reconnect when the implementation can do that safely. A full reconnect creates a new outer DTLS connection, a new SCTP association, and a new inner handshake with fresh ephemeral keys.

## SCTP profile

RFC 8261 is normative for encapsulation. RFC 9260 is normative for association behavior. Prefer an established userspace stack such as usrsctp or dcSCTP. If no suitable SCTP implementation is available, an implementation MAY carry the existing IWP message transmission mechanism inside DTLS without the IWP handshake, and MUST add replay protection. Each DTLS session owns an isolated SCTP association context. State Cookies are opaque and implementation-specific; they MUST be bound to that DTLS session and MUST NOT be reusable across distinct DTLS sessions.

This page does not redefine SCTP INIT, COOKIE, SACK, retransmission, congestion control, or shutdown, except for the restart filter below. Those otherwise follow RFC 9260.

Profile constraints:

* Both endpoints use SCTP port 1
* Single-homed; no ASCONF, AUTH, PR-SCTP, or multihoming
* Reliable message delivery
* PPID 0
* INIT carries no address parameters
* Negotiate at least 16 inbound and 16 outbound streams
* Abort if the negotiated inbound or outbound stream count is less than 16
* One SCTP packet per DTLS application record
* After establishment, discard any SCTP packet containing INIT, INIT ACK, COOKIE ECHO, or COOKIE ACK before it reaches the stack, and SHOULD close the session. A reconnect is always a new outer session, so restart is never legitimate here
* Duplicate COOKIE ECHO before establishment follows RFC 9260
* Congestion control, RTO, Max.Burst, retransmission priority, and serial-number arithmetic follow RFC 9260
* Receiver window credit is enforced by the sender
* Gap Ack Blocks may be reneged
* Keepalive uses discard messages on stream 6, not SCTP HEARTBEAT
* Send queue 64 KiB by default, 256 KiB maximum. When the send queue is full, the send fails and the upper layer sees a dropped delivery
* Each side MUST have reassembly and receive capacity for a complete 8256-byte inner frame. Partial delivery of a link message is not used. A message that cannot be reassembled in full fails the association
* Receive window and reassembly capacity MUST be large enough that a fragmented maximum-sized message can complete without deadlock. Require association receive capacity of at least `16 * 8256` bytes plus chunk overhead
* IWP transmits messages in 1024-byte blocks. SCTP MAY fragment to a similar payload size; PMTUD still determines the datagram size

### Stream registry

| Stream ID | Message type | Purpose | Delivery |
| --- | --- | --- | --- |
| 0 | `i`, `l`, other control | LIM, renegotiation, Link Close, other stateful control | Ordered, reliable |
| 1 | `d` | Relay downstream | Unordered, reliable |
| 2 | `u` | Relay upstream | Unordered, reliable |
| 3 | `m` | DHT immediate | Unordered, reliable |
| 4 | `c` | Path/relay commit | Unordered, reliable |
| 5 | `s` | Path/relay status | Unordered, reliable |
| 6–15 | `x` unless negotiated | Discard, unless stream 0 negotiates another type | Unordered, reliable |

Stream 0 is the ordered, reliable control channel. Handshake LIMs are the first stream-0 user messages. After both Finished messages verify, stream 0 carries later renegotiation LIMs, Link Close, and other stateful control messages.

Allocated unused channels expect discard. Streams 6 and up carry discard messages unless a type is negotiated on stream 0. If a stream sequence counter or the LIM counter would overflow, stream 0 negotiates the next unused discard stream to take the overflowing stream’s role.

Messages on streams 1–15 MUST NOT be dispatched before Ready. If they arrive before Ready because of cross-stream reordering, buffer them. The pre-Ready buffer size is an implementation default and MAY be tuned locally. If the buffer is full, drop further messages. If Ready is not reached before the non-ready timeout, discard the buffer and close the session.

A decoded message type that does not match its stream MUST be rejected. A message on a stream whose type has not been assigned or negotiated MUST be treated as discard if it is a discard message, otherwise rejected.

Separate SCTP streams do not have independent congestion windows and do not completely eliminate transmission-level head-of-line blocking.

One association per relay pair runs under one loss-based congestion controller. Throughput options are an open decision in the proposal.

### Delivery and acceptance

Distinguish:

1. **Transport reception**: DTLS deprotection and SCTP chunk receipt
2. **Reassembly**: complete SCTP user message
3. **Inner acceptance**: successful inner deprotection and replay check
4. **Application acceptance**: LIM / link-message validation

SCTP SACK does not prove identity acceptance. Gap Ack Blocks may be reneged. Delivery success for an upper-layer send is reported only when every DATA chunk of that user message has been covered by Cumulative TSN Ack, or when the SCTP stack otherwise guarantees the data cannot be reneged. Gap ACK alone is not irreversible success.

Existing LLARP send paths wait for delivery completion. usrsctp has no per-message delivery notification, so the implementation tracks the Cumulative TSN Ack itself. dcSCTP’s `OnLifecycleMessageDelivered` fires only on cumulative acknowledgement, which matches this rule. `SCTP_SENDER_DRY_EVENT` means the association send queue is empty; it is not a per-message delivery callback. `SCTP_SEND_FAILED_EVENT` reports failure, not success. An implementation MUST map upper-layer delivery callbacks onto irreversible acknowledgement of that user message.

## LIM, Ready, and channel binding

LIM field encoding extends IWP. The `sdtls` size limit is the link-layer message limit:

| Key | Type |
| --- | --- |
| `a` | `"i"` |
| `h` | hybrid handshake share. Initiator: `x448_pk \|\| sntrup761_pk` (1214 bytes). Responder: `x448_pk \|\| sntrup761_ct` (1095 bytes) |
| `n` | 32 bytes |
| `p` | integer, current nodes send `60000` |
| `r` | RC |
| `v` | `1` |
| `z` | 64-byte Ed25519 signature |

`v` is 1 because the post-quantum hybrid handshake share is in LIM field `h`. Decode requires those keys in sorted order and MUST fail if the encoding does not match that contract. Maximum encoded `sdtls` LIM size is whatever fits in the link-layer message limit, 8192 bytes. IWP LIM remains limited to 1280 bytes.

Sign and verify:

1. Set `z` to 64 zero bytes.
2. Bencode the LIM.
3. Sign or verify that encoding with the RC identity key.
4. Verify the embedded RC: matching netid, age under 10 days, bogon policy, and Ed25519 signature, as in [wire-protocol.md](wire-protocol.md). An `sdtls`-aware verifier also applies the bogon check to every AddressInfo entry in `a`, and accepts RC version 2.

On the initiator, `r.k` MUST equal the identity public key from the RC used to dial. On the responder, the first accepted LIM establishes the initiator identity.

Handshake LIMs are sent before inner keys exist, so their `n` is random, as in IWP. After Ready, renegotiation `n` is not random:

```
context = sender_role(1) || control_stream_id(2, big-endian) || message_counter(8, big-endian)
LIM.n = InnerExporter("EXPORTER-LLARP-LIM-v1", context, 32)
```

* Initiator `sender_role` = `0x01`
* Responder `sender_role` = `0x02`
* `control_stream_id` is the SCTP stream currently used for control; it starts at 0
* Each direction has its own counter, starting at 0
* The counter advances by 1 only when a new logical LIM is generated for this connection
* SCTP retransmission of the same LIM MUST reuse the same `n` and MUST NOT advance the counter
* Renegotiation generates a new LIM with the next counter
* If a counter would overflow `2^64-1`, negotiate the next unused SCTP stream currently registered to discard so that stream takes the control-stream role, reset that direction’s LIM counter to 0, and continue. If no unused discard stream remains, close the session. This overflow is not expected in normal operation.

The receiver MUST derive the expected renegotiation `n` from the inner session and reject any other value, in addition to validating the Ed25519 signature and embedded RC. An exporter taken from outer DTLS alone MUST NOT be accepted. IWP continues to randomize `n`.

Handshake LIMs are sent on stream 0 after SCTP is Established, protected by outer DTLS. After both Finished messages verify, later LIMs are inner encrypted frames. The embedded RC of a handshake LIM is therefore protected by outer DTLS. Later LIMs are inner-encrypted.

### Initial exchange

1. After SCTP is Established, the initiator sends its handshake LIM v1 on stream 0, including client share `h`.
2. The responder verifies signature, RC, netid, bogon, expiry, and `h`, then sends its handshake LIM v1, including server share `h`.
3. Both sides derive inner handshake keys. The responder sends Finished. The initiator verifies the responder LIM and Finished, then sends Finished.
4. The initiator verifies the responder LIM, including `r.k` equal to the RC used to dial.
5. Ready:
   * Responder: after accepting the initiator LIM and Finished
   * Initiator: after accepting the responder LIM and Finished

SCTP acknowledgement of a LIM does not by itself make either role Ready. The responder LIM is the authenticated acceptance of the initiator identity.

A node is recognized as a routing node only when both ends have both an inbound session and an outbound session with each other open at the same time. That simultaneous pair is the reachability test. When an inbound session arrives from a node claiming to be publicly reachable, establish an outbound session to that node’s advertised `sdtls` address before accepting the inbound LIM. If this node is the initiator of an outbound session to that identity and is waiting for that LIM to be acknowledged, and an inbound LIM arrives from the same identity, accept the inbound LIM without a new test, because the outbound session is already partially established.

`MapAddr` and replacement of an existing authenticated session happen only after that role's LIM verification. Ordinary link messages MUST NOT be dispatched before Ready.

Round-trip estimate, labelled as an estimate: with mandatory cookies, the responder is Ready after about 4.5 round trips and the initiator after about 5. That is 2 for DTLS and 2 for SCTP, assuming the initiator LIM is bundled with COOKIE ECHO, then the responder LIM and Finished messages. A public-node reachability test adds at least one extra outbound handshake.

### Simultaneous connections

* At most one Ready session per peer identity in each direction
* A newer Ready session replaces an older one in the same direction
* When both directions are Ready, prefer the accepted session if and only if the peer’s identity key is bytewise smaller than one’s own

Close the other session. `MapAddr` MUST apply this rule.

Pending handshakes are bounded as specified under resource limits. Count pending-handshake limits only after the cookie exchange. A new inbound handshake MUST NOT replace an authenticated session until the new session has completed inner authentication and LIM verification.

### Renegotiation

A later LIM is renegotiation. Verify signature, RC, and the next expected `n`. Keep the session if identity is unchanged and the peer is still allowed; otherwise close. A replay of an earlier LIM fails the counter check.

## PMTU

Distinguish:

| Term | Meaning |
| --- | --- |
| IP path MTU | Largest IP packet on the path |
| UDP payload budget | Bytes available for one UDP datagram payload; initial value 1200 |
| DTLS overhead | Actual ciphertext expansion of the selected DTLS implementation, including header, inner content type, tag, and any padding the library emits |
| SCTP packet budget | UDP payload budget minus DTLS overhead |
| Aligned SCTP packet | SCTP packet budget rounded down to a multiple of 4 |
| PMDCS | RFC 9260: maximum DATA chunk size, **including** the DATA chunk header, that fits in an SCTP packet not exceeding the SCTP PMTU |

Do not reuse the retired custom DTLS record overhead. Recalculate from the selected library.

Worked example, not a universal constant: the review measured 22-byte record overhead on OpenSSL 4.1.0 and wolfSSL 5.9.6. OpenSSL’s DTLS 1.3 guide documents a unified header with no CID, a 16-bit sequence number, and a length field. That is a 5-byte header. With a 1-byte inner content type and a 16-byte tag, and no extra padding, overhead is 22 bytes. For a 1200-byte UDP payload budget in that case:

```
DTLS overhead:                  22
SCTP packet budget:           1178
Maximum aligned SCTP packet:  1176
SCTP common header:             12
PMDCS:                        1164
DATA chunk header:              16
Maximum single-fragment data: 1148
```

An exact 1200-byte probe may use 2 bytes of DTLS inner padding so that `22 + 1176 + 2 = 1200`.

If the selected library emits a different header, CID, or padding, recompute every line above. PMTU changes were not tested in the review’s DTLS runs.

Inner encryption overhead sits inside the SCTP user message. A maximum 8192-byte link plaintext becomes an 8256-byte inner frame and is fragmented by SCTP as needed.

The SCTP stack PMTU is the aligned SCTP packet size, not the IP path MTU and not the UDP payload budget.

PMTU discovery follows RFC 8899. Probe size is a candidate UDP payload budget. Keepalive and PMTUD probes use discard messages. If the path budget shrinks, outstanding DATA chunks larger than the new PMDCS MUST be fragmented or otherwise retransmitted according to RFC 9260 / RFC 8899. They MUST NOT be sent again unchanged if they no longer fit. A DTLS record MUST fit in the current datagram budget.

## Resource limits

| Resource | Limit |
| --- | --- |
| Outer DTLS handshake messages | library / DTLS RFC limits, plus a 16384-byte cap per message |
| Fragments per outer handshake message | 16 |
| Incomplete outer handshake messages per session | 8 |
| Handshake-pending sessions per source prefix | 8, counted only after the cookie exchange |
| Global pending outer handshakes | 1024, counted only after the cookie exchange |
| Handshake LIM `h` | exact sizes 1214 / 1095 |
| Replay filter per stream | 8192 tags |
| Concurrent sntrup761 operations | 32 |
| Buffered SCTP messages before inner Finished | 16 |
| Streams 1–15 messages buffered before Ready | implementation default; further messages dropped when full |
| SCTP send queue per association | 64 KiB default, 256 KiB maximum |
| SCTP receive / reassembly per association | at least `16 * 8256` bytes plus chunk overhead |

These limits MAY be tuned locally for performance. The protocol requires that malformed or oversized inputs fail closed; the exact numeric defaults are implementation choices.

Overlapping fragments with conflicting bytes abort the handshake. Invalid SCTP chunk sizes, counts, offsets, and integer overflows drop the packet or abort the association. Authenticated peers are still treated as potentially hostile senders of malformed data.

A ClientHello without a valid cookie produces a HelloRetryRequest and keeps no state.

## Timers and close

| Timer | Value | Action |
| --- | --- | --- |
| Non-ready connect | 30 s | Close if not Ready. Longer than IWP’s 5 s because the outer and inner handshakes retransmit. |
| Ready idle | 25 s, or 5 min inbound non-public | Close |
| Keepalive | discard message on stream 6 | Maintain association |

Close:

1. Send Link Close on stream 0.
2. Both ends drain all existing streams until empty or the timeout in the Link Close message is hit.
3. SCTP shutdown.
4. DTLS `close_notify`.

Handshake failure, authentication failure, and idle timeout may close immediately.

Link Close encoding:

| Key | Type |
| --- | --- |
| `a` | `"l"` |
| `t` | drain timeout in milliseconds |

```
d1:a1:l1:ti5000ee
```

## Fingerprint constraints

v1 MUST NOT send ALPN, SNI, `server_certificate_type`, RawPublicKey, private-use DTLS identifiers, or a custom canonical ClientHello. The initiator sends its library’s default ClientHello.

A passive observer sees:

* the library’s ClientHello
* the cookie HelloRetryRequest
* a ServerHello choosing ChaCha20-Poly1305 and X448, when the client offered X448
* UDP ports, packet sizes, and timing
* SCTP-over-DTLS without STUN

A passive observer does not see the certificate or the signature scheme, which DTLS 1.3 encrypts. An active prober that completes a handshake does see a self-signed Ed448 certificate.

These constraints do not make `sdtls` indistinguishable from other DTLS applications. Dedicated port 2090 and SCTP-over-DTLS without WebRTC setup remain observable.

Custom cryptographic identifiers and hybrid key shares in LIM remain inside the encrypted DTLS application payload. The inner layer protects LLARP messages against retrospective decryption of the outer transport, assuming the hybrid exchange and AEAD remain secure. It does not automatically provide post-quantum confidentiality for SCTP transport metadata or outer handshake metadata.

## Test vectors

These values were recomputed locally. They are not a report of a completed handshake. Dummy shares below are encoding aids, not valid sntrup761 or X448 values.

### BLAKE2b-512 empty

```
BLAKE2b-512("") =
786a02f742015903c6c6fd852552d272912f4740e15847618a86e217f71f5419
d25e1031afee585313896444934eb04b903a685b1448b755d56f701afe9be2ce
```

### HMAC-BLAKE2b-512

```
HMAC-BLAKE2b-512(key=0x0b repeated 64, data="Hi There") =
5167ed316aa2ef02e37eca45fec219dcac2a89846d883276f840e299b3806f0c
e201c9ccb42259e7ded3265eb5bda88c0c43e993fa3288468615d4335906c7ee

HMAC-BLAKE2b-512(key=0x0b repeated 32, data="Hi There") =
38747d2b43b5972519972f8a9f1f592979e65404e33175c817ab7493ed301878
7481cabb9cb2a43b2c9ff3c505c6591a4facd007ba3080970b126a25b928bc03

HMAC-BLAKE2b-512(key=0xaa repeated 128, data=0xdd repeated 128) =
2246a603942c321170a0247c7a0c9919660374f62d3fd26b6396f8c8bf9c8048
e217b8a5a0958a02f282f9366ff51b82c06d6ad089b9d4bbce21a55309a6fa7c

HMAC-BLAKE2b-512(key=0x11 repeated 200, data="abc") =
ba57058053c14e1c430753f7227692defe9b52b0bd4f2f0534b949073022dff3
6c8077c10e3d25c08d84c29cb1f8b93018f502637da529d3c89ce2e18bcecf48
```

The 64-byte key is used as-is, then zero-padded to 128 bytes. The 32-byte, 128-byte, and 200-byte keys are replaced with BLAKE2b-512(key) first, because they are not 64 bytes.

### Inner HkdfLabel encodings

`key`, length 32, empty context:

```
00 20                         // length 32
0f                            // label length 15
73 64 74 6c 73 2d 69 6e 6e 65 72 20
                              // "sdtls-inner "
6b 65 79                      // "key"
00                            // empty context
```

`stream`, length 64, context `00 01`:

```
00 40
12
73 64 74 6c 73 2d 69 6e 6e 65 72 20 73 74 72 65 61 6d
02 00 01
```

`finished`, length 64, empty context:

```
00 40
14
73 64 74 6c 73 2d 69 6e 6e 65 72 20 66 69 6e 69 73 68 65 64
00
```

### Dummy handshake shares

Dummy client share uses X448 public key = 56 bytes of `0x22` and sntrup761 public key = 1158 bytes of `0x11`:

```
56 bytes of 0x22 || 1158 bytes of 0x11
```

Dummy server share uses X448 public key = 56 bytes of `0x44` and sntrup761 ciphertext = 1039 bytes of `0x33`:

```
56 bytes of 0x44 || 1039 bytes of 0x33
```

### Synthetic inner schedule

```
outer_bind = BLAKE2b-512("outer-dtls-exporter") =
078dc0e3777cfb326b5713785367ed45a7a271c188dc06d25233cee271e9c5fc
e1704f878d22aa964247170c0367854ccc911698fa8763534e4665e61a91d47a

x448_ss   = 000102...37
sntrup_ss = 000102...1f
IKM       = x448_ss || sntrup_ss

Inner Secret =
09112a7e885b9c59abbdbc24b96faca973eb9e8cc2247b02fcf17e605c754329
1ff0fcd4eaaf5bfaa9258bd18d233ec4f341eb434f9beed500327888850bbc12
```

```
transcript_hs = BLAKE2b-512(outer_bind || client_share || server_share) =
02e8c4be93eea24f1055561f1d8cc25ad17462a11b6d1f34f9084ec804eb95a9
570a026c9752a46eb310c26aeb9f01e68184373517bd5bf7595bc802a14e3786

client_inner_handshake_traffic_secret =
51e1f398da3c9695d1965c061ed534eaa6b220c57c6c994c02c831b61fce5627
a578b450e5b271357f11e2dbf2266f3be631f56d1683afb5bd7b38a087fc742d

server_inner_handshake_traffic_secret =
a97fa88834923ee8c74c33551f3d0d4a33d6c72567d887bca14f74e2722f6a45
8c40cb04348eecdd32a8fe57aa1c45d9725d318be7c72f2b5dd971e2ad861027
```

Handshake stream-0 keys:

```
client hs stream 0 key =
807e962c7cf382e4d26ecd04967fd9368a0e494062277f692bde62849ead32df

server hs stream 0 key =
664f039f5715d356112a1fb65b4e947353e73052fed83b67329ae26d97f4555c
```

```
client verify_data =
805cd1a11b9e849045af85e67459b192889a1f9a31690447faccf5886dca757c
721ec157017af39e5b23e69deee0fdacf3e60046df2b9ce20688a35c45353e15

server verify_data =
7fd72514c3d1dfa97d3876e4e1624a0978fa16e3cead0534532b343353b94c6a
4270d9a08b99bf6fe08d4661c830160d9a5bc2e6f55ac7473e06f89884569c91
```

Dummy nonce for these frame examples:

```
000102030405060708090a0b0c0d0e0f1011121314151617
```

Dummy `replaytag` for these frame examples. Real tags are uniform random:

```
101112131415161718191a1b1c1d1e1f
```

Server Finished frame, seq 0:

```
0000000000000000000102030405060708090a0b0c0d0e0f1011121314151617
a272db2fd5f4ebc988adc47176e86f0a101112131415161718191a1b1c1d1e1f
14ef5084ef429f04896e5a451966664ec5805957491ccf17711ad42c4ba62a0e
00647d8a3b809e6dea07780ed7194b4e4d922b4512781b87e5ddf7afe3f436dc
91
```

Client Finished frame, seq 0:

```
0000000000000000000102030405060708090a0b0c0d0e0f1011121314151617
b89e45c75ebde8234f5e0ba6704459ec101112131415161718191a1b1c1d1e1f
293708e979fe3e33d04047a3d1e01b5c110929c872a3ffd65aa3b0e2824ee95b
d1822abfc0e8b2b9d88ae1505c2506ca728c1340ee3a39b136f57e05decdf285
3f
```

```
Inner Master Secret =
c87af4a7d3f2692cdf63188a3644e39759f7982c305172499f0ec94e686b6f68
085242539f37b81683c05b17d4b3faf976da6f6600db8851cd6e44483856e82b

transcript_fin =
d891eb4cc007909d9f081ec39880d359a45e3d8bcc506304402e7559e2a434d0
0228172d3b38e5cbbab035bd203fea8bb32095250cb2c854b83e75201204c8a1

client_inner_application_traffic_secret =
97c4b9368e43d21d52e6c0c96a63d312491836c7736d70292e606ba92d8ccaf3
7e7720c076553c657b553bd478246f5003e976cbad7c7f9c1c73632ff3bc0e65

server_inner_application_traffic_secret =
68e11ab8ef8de16bf01f557fb42ab4fecf26206b0d8cf4429ce6a87172cee1c6
0c9b496f3e2c37600a6e66c61105e02fa26b92c3aab8c6c4268eb0bddc02aea4
```

Client application stream keys:

```
stream 0 key = 6443f4f8f5052a511a62b5647f0fee97b6688970e95918fd8074839f306d904f
stream 1 key = 45c74c85f7167a0e54f976c078e262145d2d6e5a7465fe114ca62b92dd60a337
stream 2 key = 8a19eadb22c4d099b2474dd45180beba4b02269798af17dcaf97fbfbb0b79e96
stream 3 key = a5bb2386b3cf9c954bfd97fa36c1362cf822b06f1babc8f3104af9dbd96cd3c7
stream 4 key = efdacd5a596f250064a3df516ad8e9a3701de1d31b8e011fcc411cc869e90204
stream 5 key = 16dd9d7f39aa57c8d27e68bb38c24d6e5d527ba09bc33494d2c23ad84b2f8006
stream 6 key = c1fbd46af986917263b30bdc07817f5e6b7364bcf51585c919950b0b44fa19a7
```

Server application stream keys:

```
stream 0 key = 4b620c629ddc628e182c166a06170b31bc534e8811ff11ad45503ca2910b74f5
stream 1 key = b136d76ee5f70a1ddd4f6b4ebd26109b9ad6add751139b22b39b0e96ab61084b
stream 2 key = 713454677a96aa28b9710def1998041940517d1e11fd221fbb6ca41523540ffb
stream 3 key = 90a4f03db7b2efc39244d83c6d206aef3201a2d0f221148201b2c144165cecaf
stream 4 key = 9528b688d64bd4344c81042ae1a5d5718fa93d1f4ae6a0a39cffc98ca256cf08
stream 5 key = 79a6d9d3cd271b29da1243661115184ac5228c4731cb64db61d08fac347be970
stream 6 key = d87f8f9bcec00160df90ac7033d8fd19307d2156b0b2fa21e9336e0036840276
```

### Application frame example

Initiator application keys, stream 1, seq 0, dummy nonce and dummy `replaytag` above, plaintext `d1:a1:de` (a minimal dict, not a complete relay message):

```
0000000000000000000102030405060708090a0b0c0d0e0f1011121314151617
aa0f5d7763d61c55b2b5e4660f17506c101112131415161718191a1b1c1d1e1f
be9e88bcc42382ec
```

Initiator application keys, stream 0, seq 0, dummy nonce and dummy `replaytag` above, plaintext `d1:a1:ie`:

```
0000000000000000000102030405060708090a0b0c0d0e0f1011121314151617
48c731dde48027a89b963ad7fb2de0f2101112131415161718191a1b1c1d1e1f
c28fa2d80f8f71c4
```

Discard encoding:

```
d1:a1:xe
```

A discard parser MUST accept extra fields after `a` = `x` and MUST discard those fields. Nested values MUST NOT be deeper than 2.

### Certificate pin

Dummy Ed448 key is 57 bytes of `0x22`.

```
SPKI =
3043300506032b6571033a00 || ed448_pk
```

The pin is this 57-byte leaf key, extracted from the self-signed X.509 certificate.

### AddressInfo

Dummy `s` is 57 bytes of `0x22`:

```
d1:ci2e1:d5:sdtls1:i19:::ffff:203.0.113.101:pi2090e1:s57:"""""""""""""""""""""""""""""""""""""""""""""""""""""""""1:vi1ee
```

Encoded length 121. RC version is 2. AddressInfo `v` is 1. Field `e` is omitted. Rank `c` is 2 in this example.

203.0.113.101 is a documentation address. This tree’s bogon ranges include `203.0.113.0/24`, and a local check confirmed that 203.0.113.101 fails the bogon check. This vector is an encoding aid. A real RC MUST use a reachable non-bogon address, and `sdtls`-aware nodes MUST apply the bogon check to every AddressInfo address.

The AddressInfo belongs in RC v2 list `a`, as shown in the RC schematic above.

### LIM exporter

```
inner_exporter_master_secret =
53b91a9ae954c5ed350971dd6284cbcb436346ffc88a6258168b8c197a04b2ba
eb1c63995adf55807117948c6208a16274653ee86ce1195d5f9875383adcbf1a

initiator n, stream 0, counter 0 =
fff2c5d23b2ec98a0bf66db15883574b11cf19f34699102fbf2227ed6f157d8c

responder n, stream 0, counter 0 =
b533294e1717be21dc0468fa561cffcfcdf4b3690ccbe446dba3c0eb9ac381a0

initiator n, stream 0, counter 1 =
f265c7c18cbfed93f92425ce04878ddb365f55a961030843bcb6124bcb975bb3
```

Initiator and responder values differ for the same counter because `sender_role` differs. These values use control stream 0.

### CRC32c

```
CRC32c("123456789") = 0xE3069283
on-wire = 83 92 06 e3
```

## Negative tests

These cases MUST fail as specified. They are requirements, not a report that they have been executed.

| Case | Expected result |
| --- | --- |
| Outer DTLS completes, inner handshake omitted, LIM sent | Reject; do not Ready or MapAddr |
| Link message sent under outer DTLS with no inner frame | Reject |
| Renegotiation LIM `n` derived from the outer DTLS exporter | Reject LIM |
| Renegotiation LIM `n` copied from another inner session | Reject LIM; do not Ready or MapAddr |
| LIM replayed during renegotiation with an old counter | Reject LIM; close |
| Initiator renegotiation LIM presented with responder `sender_role` | Reject LIM |
| Responder renegotiation LIM presented with initiator `sender_role` | Reject LIM |
| Initiator LIM `h` with a flipped share byte | Abort; Finished or key confirmation fails |
| Responder LIM `h` with a flipped share byte | Abort |
| Finished `verify_data` with one bit flipped | Abort; do not Ready |
| Finished encrypted under the wrong direction key | Abort |
| Certificate leaf key ≠ AddressInfo `s`, or not Ed448 | Abort handshake |
| Negotiated version other than DTLS 1.3, or suite other than `0x1303` | Abort |
| ClientHello without a valid cookie | HelloRetryRequest; no state kept |
| Conforming initiator ClientHello | Library default; no ALPN, SNI, or `server_certificate_type` |
| No common DTLS parameters | Handshake fails |
| LIM `h` of the wrong length | Abort |
| LIM `v` other than `1` | Abort |
| Application message whose type does not match its stream | Reject |
| `d` message delivered on stream 0 after Ready | Reject |
| Discard message on stream 5 | Reject |
| Unnegotiated non-discard message on stream 7 | Reject |
| Negotiated inbound or outbound streams < 16 | Abort association |
| Stream 1–15 message before Ready | Buffer within limits; do not dispatch |
| Pre-Ready buffer overflow | Drop further messages |
| `sdtls` LIM larger than the link-layer message limit | Reject |
| Bencode that does not match the structure contract | Reject, except discard extra fields after `a`=`x` |
| Duplicate inner seq on the same stream | Drop; do not deliver twice |
| Duplicate `replaytag` on the same stream | Drop |
| Retransmission with a new `replaytag` of an already accepted seq | Drop; do not deliver twice |
| Unordered stream delivers seq 2 before seq 0, both unseen | Accept both |
| Seq more than 8191 behind the highest accepted seq | Reject |
| Same stream key and nonce used for two different plaintexts | Forbidden; implementation MUST NOT emit this |
| Inner frame shorter than 65 bytes | Reject |
| Inner frame with truncated tag | Reject |
| Inner frame with a modified `replaytag` | Reject; Poly1305 fails |
| Inner sequence or LIM counter overflow with an unused discard stream | Negotiate that stream to take the overflowing stream’s role |
| Inner sequence or LIM counter overflow with no unused discard stream | Close |
| 8193-byte link plaintext | Drop / fail send |
| Reassembly that cannot hold a complete 8256-byte inner frame | Abort association |
| Gap ACK only, later reneged | Do not report irreversible delivery success |
| UDP datagram marked truncated | Drop |
| Free-form bencode with unexpected nested values | Reject; nested values must match their own structure contract |
| Discard nested deeper than 2 | Reject |
| `sdtls` handshake failure | Do not automatically dial IWP; do not continue outer-only |
| X448 public key with high bit set | Accept and process as RFC 7748; do not mask |
| All-zero X448 shared secret | Abort |
| CRC32c stored big-endian | Reject the SCTP packet |
| Restart chunks after establishment | Discard; SHOULD close |
| Crossed dials | Both ends prefer the same session |
| Newer Ready session in the same direction | Replace the older one |
| HMAC key that is not 64 bytes | Hash first with BLAKE2b-512 |
| `sdtls` AddressInfo `v=0` | Reject |
| `sdtls` AddressInfo with 32-byte `s` or legacy `e` | Reject; do not treat as Ed448 |
| Unknown AddressInfo dialect or version in `a` | Skip it; RC still accepted |
| Older RC for a known identity | Ignore |
| IWP AddressInfo decoded with `sdtls` v1 rules | Reject; IWP stays on its existing version |
| MapAddr before LIM verification | Forbidden |
| Send queue full | Send fails; upper layer sees a dropped delivery |
| Claimed public node without simultaneous inbound and outbound sessions at both ends | Do not recognize as a routing node |
| LIM from a claimed public node before outbound reachability, with no partial outbound session | Do not accept |

## Implementation checklist

* [ ] Initiator sends the library default ClientHello; default offer includes `0x1303`, an X448, X25519MLKEM768, or X25519 key share, and `ed448`
* [ ] No ALPN, SNI, `server_certificate_type`, RawPublicKey, or private-use DTLS identifiers
* [ ] Responder accepts only DTLS 1.3 and `0x1303`; prefers X448, then X25519MLKEM768, then X25519
* [ ] Responder presents a self-signed X.509 Ed448 certificate; CertificateVerify uses `ed448`
* [ ] Cookie exchange is mandatory; no NewSessionTicket, CertificateRequest, or connection ID
* [ ] Pin extracted leaf Ed448 key to AddressInfo `s`; ignore chain, names, and dates
* [ ] Abort unless DTLS 1.3, `0x1303`, and `ed448` CertificateVerify were negotiated; send no client certificate
* [ ] Inner protocol uses sntrup761 + X448, BLAKE2b-512, and XChaCha20-Poly1305
* [ ] Inner keys mix `outer_bind` and fresh hybrid secrets
* [ ] Wipe IKM, `Inner Secret`, `derived`, `Inner Master Secret`, and `outer_bind` once their outputs exist
* [ ] No outer-only fallback and no classical-only or KEM-only inner fallback
* [ ] HMAC keys that are not 64 bytes are replaced with BLAKE2b-512(key)
* [ ] Handshake hybrid shares are in LIM `h` as `x448` then sntrup761; renegotiation LIM `n` is the inner exporter; initiator sends first LIM
* [ ] MapAddr only after inner handshake and LIM verification
* [ ] Directional Ready-session rule; newer same-direction Ready session replaces the older one
* [ ] Fresh local UDP port per outbound session
* [ ] Stream 0 is control; streams 1–5 carry `d`/`u`/`m`/`c`/`s`; streams 6–15 are discard unless negotiated
* [ ] Discard parse accepts extra fields after `a`=`x` and discards them; nesting not deeper than 2
* [ ] `sdtls` LIM may be up to the link-layer message limit; IWP LIM remains 1280
* [ ] Per-direction-and-stream keys; uniform-random `replaytag` on each transmission; one replay filter per stream; sequence window 8192 accepts unordered delivery
* [ ] Sequence or LIM counter overflow negotiates the next unused discard stream to take the overflowing stream’s role
* [ ] Prefer DTLS session rekeying over a full reconnect near usage limits
* [ ] SCTP via RFC 8261 / RFC 9260; restart chunks discarded after establishment; keepalive uses discard
* [ ] Send queue 64 KiB default, 256 KiB maximum; delivery success is Cumulative TSN Ack
* [ ] PMTU recalculated from the selected DTLS implementation; PMDCS includes the DATA chunk header
* [ ] `sdtls` AddressInfo `v=1`, 57-byte `s`, no `e`; published in RC v2 list `a`
* [ ] Relays publishing `sdtls` publish RC v2; `sdtls` AddressInfo only after reachability; keep IWP in `a` during migration
* [ ] Keep newest RC by `u`; do not dial IWP when the newest RC has usable `sdtls`
* [ ] Resource limits and anti-amplification enforced; pending-handshake limits counted after cookies
* [ ] No automatic IWP downgrade after `sdtls` failure
* [ ] Close with Link Close on stream 0, drain, SCTP shutdown, then DTLS `close_notify`
