# sdtls wire protocol

This document is the normative profile for dialect `sdtls`. The stack is standard DTLS 1.3, then SCTP, then an independently encrypted inner LLARP link protocol. It is a transport upgrade of the hop-to-hop LLARP link. Relay identity keys, RC signatures, path/onion cryptography, and upper-layer link message bodies stay as they are today.

After a session is Ready, application payloads are the bencoded link messages used by [IWP](wire-protocol.md), carried inside inner encrypted frames. Obtaining a remote RC, and the bodies of DHT, path, and service messages, are outside this page.

The outer DTLS layer is genuine standardized DTLS with a pinned self-signed Ed448 certificate. It is not a custom BLAKE2b or sntrup761 DTLS profile. The inner protocol provides the required post-quantum confidentiality and forward secrecy. A session that completes only outer DTLS is not Ready and MUST NOT carry LIM or other LLARP link messages.

The inner protocol is not implemented in this tree. No `sdtls` handshake or inner-protocol interoperability test has been run here.

What was tested, and where:

* In this tree: inner HMAC, HKDF, Finished, application-frame, AddressInfo, and LIM-exporter vectors were recomputed with Python BLAKE2b / HMAC / HKDF and a ChaCha20-Poly1305 implementation that matched the RFC 8439 §2.8.2 tag. The four RC placement cases were fed to this tree’s own RC and LIM decoder. sntrup761 KEM known-answer vectors are not included, because no sntrup761 implementation was available here. In-tree `crypto/libntrup` is sntrup4591761.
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
| RFC 8439 | ChaCha20-Poly1305 |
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
| ChaCha20-Poly1305 key / nonce / tag | 32 / 12 / 16 |
| InnerHello | 1216 |
| InnerReply | 1097 |
| Inner Finished plaintext | 65 |
| Inner Finished frame | 89 |
| Inner encrypted frame header | 8 |
| Inner encrypted frame overhead | 24 |
| Max inner plaintext link message | 8192 |
| Max inner SCTP user message | 8216 |
| Max encoded RC | 1024 |
| Max encoded IWP LIM | 1280 |
| Max encoded `sdtls` LIM | 8192 |
| Initial UDP payload budget | 1200 |
| Max UDP read buffer | 1500 |

## Identifiers

IANA values below were checked against the TLS registries.

| Parameter | Value | Registry note |
| --- | --- | --- |
| DTLS 1.3 `supported_versions` | `0xFEFC` | Standard DTLS 1.3 |
| DTLS 1.2 legacy version | `0xFEFD` | `legacy_version` and plaintext record version |
| Outer cipher suite accepted by the responder | `0x1303` | `TLS_CHACHA20_POLY1305_SHA256` |
| Outer named groups accepted by the responder | `0x001D`, then `0x001E` | X25519 preferred, then X448 |
| Signature scheme `ed448` | `0x0808` | IANA TLS SignatureScheme |
| Certificate | self-signed X.509 | RFC 5280, RFC 8410 Ed448 leaf key |

v1 sends no ALPN, SNI, or `server_certificate_type`. Private-use cipher suites `0xFF02` and named groups `0xFE00` from earlier drafts are retired and MUST NOT appear on the wire. Standardized code points MUST NOT be used to represent custom algorithms.

## UDP transport

`sdtls` runs over UDP. Default inbound port **1091**. IWP stays on **1090**. Relays that support both dialects listen on both ports. The `sdtls` listener is dedicated and configurable.

Sockets may use IPv4 or IPv6. Loopback bind addresses are rejected.

The initiator MUST use a new local UDP port for each outer session. RFC 9147 §5.11 makes a server abandon an existing association once a new handshake completes on the same address pair. A responder that still sees a valid new handshake on a live address pair follows §5.11 and treats the old session as closed.

### Dialect selection

1. Keep the newest RC per identity, by `u`. Never replace a stored RC with an older one.
2. If that newest RC has any usable AddressInfo with dialect `sdtls` in list `t`, dial `sdtls` using the first such address.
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

## AddressInfo, RC, and bencode

Bencode is unchanged from IWP: `i<digits>e`, `<len>:<bytes>`, `l...e`, `d...e`, dict keys sorted.

Decode is not free-form. Each structure has an exact contract: the required keys, value types, lengths, and sorted key order. Decode MUST fail if the bytes do not match that contract. Extra keys, missing keys, wrong types, wrong lengths, unsorted keys, and trailing bytes are failures. Nested values, such as the RC inside a LIM or the frames inside a commit message, are decoded by that nested structure’s own contract. This profile does not define a generic nested-bencode depth limit.

`sdtls` AddressInfo:

| Key | Meaning |
| --- | --- |
| `c` | `2` |
| `d` | `sdtls` |
| `s` | 57-byte Ed448 verifying key |
| `i` | IPv6 text; IPv4 is IPv4-mapped |
| `p` | port; `0` invalid |
| `v` | `1` |

Decode MUST reject an `sdtls` AddressInfo if `d` is not `sdtls`, `v` is not `1`, `s` is not 57 bytes, `p` is 0, or `c` is 0. Field `e` MUST be omitted. A decoder MUST NOT interpret a 32-byte legacy key, including a legacy field `e`, as the Ed448 transport signing key.

IWP AddressInfo stays at its existing version and encoding, including field `e`.

RC version stays 1 for relays that publish `sdtls`. Do not introduce RC version 2. Unmodified v0.9.15 nodes accept only RC versions 0 and 1. They reject a version 2 RC, and also reject any LIM carrying one, because LIM decoding parses the embedded RC. LIM version stays `0`. Relay identity keys stay Ed25519.

Relays in this tree publish RC version 0 by default. An exit that has SRV records sets RC version 1. A relay publishing `sdtls` MUST publish RC v1.

`sdtls` AddressInfo MUST appear in a new top-level list `t` in the signed dict of an RC v1. Bencode order puts `t` between `s` and `u`. It MUST NOT appear in `a`.

Schematic of an RC v1 that publishes both dialects:

```
[1, signature(64), signed_dict]

signed_dict keys in bencode order:
  a  list of IWP AddressInfo dicts
  i  netid
  k  identity public key
  n  nickname, omitted when empty
  p  encryption public key
  r  router version list
  s  SRV records
  t  list of sdtls AddressInfo dicts
  u  last updated
  v  1
  x  exit list
```

This tree’s RC and LIM decoder was fed the four placement cases below. The review reported the same outcomes against Lokinet v0.9.15.

| RC given to an unmodified decoder | Decodes | Signature verifies | Sees only IWP | Byte-exact re-encode | Accepted in LIM |
| --- | --- | --- | --- | --- | --- |
| RC v1, `sdtls` AddressInfo v1 in `t` | yes | yes | yes | yes | yes |
| RC v1, `sdtls` AddressInfo v1 inside `a` | no | | | | |
| RC v0, `sdtls` AddressInfo v1 in `t` | yes | no | | | |
| RC v2, `sdtls` AddressInfo v1 in `t` | no | | | | |

Inside `a`, current AddressInfo decode rejects `v != 0`, which discards the whole RC. In an RC v0, signatures are checked by re-encoding the parsed RC, which drops unknown keys. RC v1 signatures cover the original signed dict bytes. Current RC dict decode skips unknown keys, so an unmodified node can accept RC v1 with `t` and still see only the IWP addresses in `a`.

`sdtls`-aware decoders MUST:

* parse `t`
* skip `t` entries with an unknown dialect or version instead of failing the RC
* skip any `sdtls` AddressInfo found in `a`
* apply the bogon check to `t` addresses
* never accept a 32-byte key as the Ed448 key

A relay publishes `t` only after its own reachability test on the `sdtls` port passes, and keeps an IWP address in `a` during migration.

RC encoding, signature, netid, 10-day expiry, and bogon checks otherwise remain as in [wire-protocol.md](wire-protocol.md). If the encoded RC would exceed 1024 bytes, omit AddressInfo entries from the end of the affected list, keep at least one `sdtls` address in `t` and one IWP address in `a` during migration, else publication fails.

A dual-dialect RC measured 453 bytes in the review. This tree measured 429 bytes for an RC v1 with one IWP AddressInfo, a router-version list, and one `sdtls` AddressInfo v1 in `t`. Both are under `MAX_RC_SIZE` 1024.

A node keeps the newest RC per identity (by `u`), never replaces it with an older one, and never dials IWP to a relay whose newest RC has a usable `sdtls` entry.

Transport-key rotation publishes a new Ed448 key in `s` and a newly signed RC. New dials pin the new `s`. Existing sessions keep the key they authenticated until close. Pinning uses the signed RC. The pin is the extracted leaf Ed448 public key, not a CA chain.

Decode MUST reject allocations larger than the enclosing message limit (RC 1024, `sdtls` LIM 8192, inner plaintext 8192).

## Outer DTLS profile

The outer handshake, record layer, ACK, retransmission, KeyUpdate, cookies, and exporters are standard DTLS 1.3. Implementations MUST use an established DTLS stack. This page does not redefine the DTLS state machine.

A ClientHello that offers one suite, one group, Ed448, and RawPublicKey is unique to LLARP. The initiator therefore sends its library’s default ClientHello. The responder makes the restricted choices, which appear in the ServerHello, and presents a certificate that DTLS 1.3 encrypts.

### Initiator

* Send the library’s default ClientHello, unmodified: do not restrict or reorder suites, groups, signature algorithms, or extensions, and do not add ALPN, SNI, `server_certificate_type`, or private extensions
* The default offer MUST include `TLS_CHACHA20_POLY1305_SHA256`, a key share for X25519 or X448, and `ed448`. If a library lacks one of these, add only what is missing and note that the ClientHello then differs from the default
* Store no tickets, and offer no PSK or early data
* Verify the certificate with a callback that ignores the chain, names, and dates, and accepts only if the leaf key is Ed448 and equals AddressInfo `s`
* Abort unless DTLS 1.3, `0x1303`, and an `ed448` CertificateVerify were negotiated
* Send no client certificate

### Responder

* Accept only DTLS 1.3 and `0x1303`
* Accept X25519 then X448, preferring X25519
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

A key one bit off the pin aborted at certificate verification. A stock wolfSSL 5.9.6 client, built without X25519, negotiated X448 with an OpenSSL responder accepting both groups. Record overhead measured 22 bytes on both stacks. Loss, KeyUpdate, and PMTU changes were not tested. v1 does not accept X25519MLKEM768; that group is an open decision in the proposal.

Outer DTLS exporters used by the inner protocol:

```
outer_bind = TLS-Exporter("EXPORTER-LLARP-SDTLS-OUTER-v1", "", 64)
```

For DTLS 1.3 this is the RFC 8446 exporter as used by RFC 9147. The empty context is the TLS 1.3 empty context, not a missing-context TLS 1.2 exporter. This value is computed after the outer handshake. It is mixed into the inner key schedule and transcript. It is not sent on the wire. It MUST NOT be used as the sole source of inner encryption secrets.

If outer KeyUpdate cannot be implemented correctly, disable sending KeyUpdate and reconnect before the DTLS usage limits in RFC 9147. Outer KeyUpdate does not rekey the inner protocol.

## Inner cryptographic algorithms

| Purpose | Algorithm |
| --- | --- |
| Identity signatures | Ed25519 |
| Transport signatures | Ed448 on the outer DTLS handshake |
| Classical KEX | X448. Use all 56 public-key bytes. Reject all-zero output. |
| PQ KEM | sntrup761 from a maintained implementation |
| Hybrid IKM | `sntrup761_ss \|\| x448_ss` (88 bytes) |
| Transcript hash | BLAKE2b-512 |
| KDF | HKDF with HMAC-BLAKE2b-512 |
| AEAD | ChaCha20-Poly1305 |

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

There is no classical-only fallback and no KEM-only fallback. There is no ML-KEM substitution. There is no ML-DSA in v1.

Hybrid shares concatenate sntrup761 first, then X448. RFC 9954’s concatenation method is used; the component order is the `sdtls` order, not the RFC’s illustrative classical-then-PQ example:

```
client_share = sntrup761_pk || x448_pk     // 1214
server_share = sntrup761_ct || x448_pk     // 1095
IKM          = sntrup761_ss || x448_ss     // 88
```

IKM is fed to HKDF-Extract directly. There is no additional BLAKE2b pre-hash of the two secrets.

Secure randomness is required for ephemeral keys, KEM encapsulation coins, and any other secret material.

## Inner handshake

The inner handshake starts only after the outer DTLS handshake has completed and the SCTP association is Established. Inner handshake messages are SCTP user messages on stream 0. InnerHello and InnerReply are protected by outer DTLS and are not yet inner-encrypted, because inner traffic keys do not exist yet. They MUST remain inside the DTLS application payload.

Stream 0 is ordered and reliable. The first stream-0 user message from the initiator MUST be InnerHello. The first stream-0 user message from the responder MUST be InnerReply.

### InnerHello

Initiator to responder, 1216 bytes:

```
type(1) = 0x01
version(1) = 0x01
client_share(1214) = sntrup761_pk(1158) || x448_pk(56)
```

### InnerReply

Responder to initiator, 1097 bytes:

```
type(1) = 0x02
version(1) = 0x01
server_share(1095) = sntrup761_ct(1039) || x448_pk(56)
```

The responder MUST verify InnerHello length and version, perform sntrup761 encapsulation and X448, reject an all-zero X448 shared secret, then send InnerReply. The initiator MUST verify InnerReply length and version, perform sntrup761 decapsulation and X448, and reject an all-zero X448 shared secret.

Transport authentication is the outer DTLS pin and handshake. The inner handshake does not carry a second transport signature.

### Inner key schedule

```
transcript_hs = BLAKE2b-512(outer_bind || InnerHello || InnerReply)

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
    outer_bind || InnerHello || InnerReply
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
write_iv  = HKDF-Expand-Label(stream_secret, "iv", "", 12)
```

Handshake keys are derived only for stream 0, from the handshake traffic secrets. Application keys are derived for streams 0 through 6, from the application traffic secrets. Initiator write keys use the client secrets. Responder write keys use the server secrets.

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

The responder sends InnerReply, then its Finished. The initiator verifies InnerReply and the responder Finished, then sends its Finished. The responder verifies the initiator Finished before accepting LIM.

Invalid sntrup761 ciphertexts generally cause Finished deprotection or verification to fail. There is no outer-only continuation. Incorrect `verify_data` aborts the session.

## Inner encrypted-message format

After the corresponding handshake or application keys are in use, every inner SCTP user message is:

```
seq(8) || ChaCha20-Poly1305(plaintext) || tag(16)
```

The 8-byte header is the sequence number. Overhead is 24 bytes. Application plaintext is at most 8192 bytes, so the maximum inner SCTP user message is 8216 bytes. A frame shorter than 25 bytes is malformed.

### Keys, IVs, sequence numbers, and nonces

Each direction and each stream has its own write key, write IV, and sequence counter.

* Handshake epoch, stream 0: counters start at 0 under handshake keys
* Application epoch, streams 0–6: counters start at 0 under application keys
* The sender increments the counter by 1 for each new logical inner message on that stream
* The nonce is `write_iv XOR (0x00000000 || seq)`, with the 8-byte sequence number placed in the low 8 bytes of the 12-byte nonce
* Sequence numbers MUST NOT wrap. Reconnect before any stream counter reaches `2^32`
* Retransmission of the same SCTP user message MUST reuse the same inner frame bytes
* The inner layer MUST NOT encrypt different plaintext under a reused key and nonce

SCTP retransmission therefore repeats ciphertext. It does not create a new inner record.

### Additional authenticated data

```
AAD = sender_role(1) || stream_id(2) || seq(8)
```

`stream_id` is the SCTP stream on which the message was delivered. Binding the stream in AAD authenticates the SCTP stream association. After decrypt, the message type is the value of key `a` in the bencoded dict, so successful deprotection authenticates the type.

After decrypt:

* Handshake Finished plaintext MUST be exactly 65 bytes and MUST begin with `0x03`
* Application plaintext MUST decode as the exact bencode contract of one link-message type
* The value of key `a` MUST match the stream registry below
* A type/stream mismatch MUST be rejected

### Replay rejection and unordered delivery

Each receiver maintains a replay window per peer direction, key epoch, and stream.

* Window size: 8192
* Accept a sequence number if it has not already been accepted and it is not more than 8191 behind the highest accepted sequence number on that stream
* After accept, mark the sequence number seen and update the highest value if needed
* Reject duplicates
* Reject sequence numbers older than the window
* An exact SCTP retransmission of an already accepted frame is a duplicate and MUST NOT be delivered to the application a second time

Streams 1–6 use unordered reliable SCTP delivery. A later sequence number MAY arrive before an earlier one. The receiver MUST accept both if both are inside the window and neither is a duplicate. A highest-sequence-only filter MUST NOT be used.

Stream 0 is ordered. The same window still applies, so duplicates are rejected.

### Key lifetime and reconnection

v1 defines no inner KeyUpdate. Inner keys are independent of outer DTLS KeyUpdate.

A session MUST reconnect before any inner stream key encrypts `2^32` records, and SHOULD reconnect earlier. Reconnection creates a new outer DTLS connection, a new SCTP association, and a new inner handshake with fresh ephemeral keys.

## SCTP profile

RFC 8261 is normative for encapsulation. RFC 9260 is normative for association behavior. Prefer an established userspace stack such as usrsctp or dcSCTP. Each DTLS session owns an isolated SCTP association context. State Cookies are opaque and implementation-specific; they MUST be bound to that DTLS session and MUST NOT be reusable across distinct DTLS sessions.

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
* HEARTBEAT every 5 s
* Send queue 64 KiB by default, 256 KiB maximum. When the send queue is full, the send fails and the upper layer sees a dropped delivery
* Each side MUST have reassembly and receive capacity for a complete 8216-byte inner frame. Partial delivery of a link message is not used. A message that cannot be reassembled in full fails the association
* Receive window and reassembly capacity MUST be large enough that a fragmented maximum-sized message can complete without deadlock. Require association receive capacity of at least `16 * 8216` bytes plus chunk overhead

### Stream registry

| Stream ID | Message type | Purpose | Delivery |
| --- | --- | --- | --- |
| 0 | inner handshake, then `i` | Inner handshake, LIM, renegotiation | Ordered, reliable |
| 1 | `d` | Relay downstream | Unordered, reliable |
| 2 | `u` | Relay upstream | Unordered, reliable |
| 3 | `m` | DHT immediate | Unordered, reliable |
| 4 | `c` | Path/relay commit | Unordered, reliable |
| 5 | `s` | Path/relay status | Unordered, reliable |
| 6 | `x` | Discard | Unordered, reliable |
| 7–15 | | Reserved | |

Stream 0 is reserved for the ordered, reliable inner handshake before LIM begins. After both Finished messages verify, stream 0 carries LIM and later renegotiation LIMs.

Messages on streams 1–6 MUST NOT be dispatched before Ready. If they arrive before Ready because of cross-stream reordering, buffer them, up to 8 messages and 32768 bytes across those streams. If the buffer is full, drop further messages. If Ready is not reached before the non-ready timeout, discard the buffer and close the session.

A decoded message type that does not match its stream MUST be rejected. A message on an unnegotiated or reserved stream MUST abort the association.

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

LIM field encoding is the same as IWP. The `sdtls` size limit is larger:

| Key | Type |
| --- | --- |
| `a` | `"i"` |
| `n` | 32 bytes |
| `p` | integer, current nodes send `60000` |
| `r` | RC |
| `v` | `0` |
| `z` | 64-byte Ed25519 signature |

Decode requires those keys in sorted order and MUST fail if the encoding does not match that contract. Maximum encoded `sdtls` LIM size is 8192 bytes. IWP LIM remains limited to 1280 bytes.

Sign and verify:

1. Set `z` to 64 zero bytes.
2. Bencode the LIM.
3. Sign or verify that encoding with the RC identity key.
4. Verify the embedded RC: matching netid, age under 10 days, bogon policy, and Ed25519 signature, as in [wire-protocol.md](wire-protocol.md). An `sdtls`-aware verifier also applies the bogon check to AddressInfo entries in `t`.

On the initiator, `r.k` MUST equal the identity public key from the RC used to dial. On the responder, the first accepted LIM establishes the initiator identity.

On `sdtls`, `n` is not random:

```
context = sender_role(1) || message_counter(8, big-endian)
LIM.n = InnerExporter("EXPORTER-LLARP-LIM-v1", context, 32)
```

* Initiator `sender_role` = `0x01`
* Responder `sender_role` = `0x02`
* Each direction has its own counter, starting at 0
* The counter advances by 1 only when a new logical LIM is generated for this connection
* SCTP retransmission of the same LIM MUST reuse the same `n` and MUST NOT advance the counter
* Renegotiation generates a new LIM with the next counter
* If a counter would overflow `2^64-1`, close the session

The receiver MUST derive the expected `n` from the inner session and reject any other value, in addition to validating the Ed25519 signature and embedded RC. An exporter taken from outer DTLS alone MUST NOT be accepted. IWP continues to randomize `n`.

LIM is sent only as an inner encrypted frame on stream 0 after both Finished messages verify. The embedded RC is therefore inner-encrypted.

### Initial exchange

1. After the inner handshake, the initiator sends its channel-bound LIM on stream 0.
2. The responder verifies signature, RC, netid, bogon, expiry, and `n`.
3. Only after that acceptance does the responder send its channel-bound LIM.
4. The initiator verifies the responder LIM, including `r.k` equal to the RC used to dial, and `n`.
5. Ready:
   * Responder: after accepting the initiator LIM
   * Initiator: after accepting the responder LIM

SCTP acknowledgement of a LIM does not by itself make either role Ready. The responder LIM is the authenticated acceptance of the initiator identity.

`MapAddr` and replacement of an existing authenticated session happen only after that role's LIM verification. Ordinary link messages MUST NOT be dispatched before Ready.

Round-trip estimate, labelled as an estimate: with mandatory cookies, the responder is Ready after about 4.5 round trips and the initiator after about 5. That is 2 for DTLS and 2 for SCTP, assuming InnerHello is bundled with COOKIE ECHO, then the inner handshake and LIMs.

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

Inner encryption overhead sits inside the SCTP user message. A maximum 8192-byte link plaintext becomes an 8216-byte inner frame and is fragmented by SCTP as needed.

The SCTP stack PMTU is the aligned SCTP packet size, not the IP path MTU and not the UDP payload budget.

PMTU discovery follows RFC 8899, using SCTP HEARTBEAT plus PADDING. Probe size is a candidate UDP payload budget. If the path budget shrinks, outstanding DATA chunks larger than the new PMDCS MUST be fragmented or otherwise retransmitted according to RFC 9260 / RFC 8899. They MUST NOT be sent again unchanged if they no longer fit.

## Resource limits

| Resource | Limit |
| --- | --- |
| Outer DTLS handshake messages | library / DTLS RFC limits, plus a 16384-byte cap per message |
| Fragments per outer handshake message | 16 |
| Incomplete outer handshake messages per session | 8 |
| Handshake-pending sessions per source prefix | 8, counted only after the cookie exchange |
| Global pending outer handshakes | 1024, counted only after the cookie exchange |
| InnerHello / InnerReply | exact sizes 1216 / 1097 |
| Concurrent sntrup761 operations | 32 |
| Buffered SCTP messages before inner Finished | 16 |
| Streams 1–6 messages buffered before Ready | 8 messages / 32768 bytes; further messages dropped |
| SCTP send queue per association | 64 KiB default, 256 KiB maximum |
| SCTP receive / reassembly per association | at least `16 * 8216` bytes plus chunk overhead |

Overlapping fragments with conflicting bytes abort the handshake. Invalid SCTP chunk sizes, counts, offsets, and integer overflows drop the packet or abort the association. Authenticated peers are still treated as potentially hostile senders of malformed data.

A ClientHello without a valid cookie produces a HelloRetryRequest and keeps no state.

## Timers and close

| Timer | Value | Action |
| --- | --- | --- |
| Non-ready connect | 30 s | Close if not Ready. Longer than IWP’s 5 s because the outer and inner handshakes retransmit. |
| Ready idle | 25 s, or 5 min inbound non-public | Close |
| Keepalive | SCTP HEARTBEAT every 5 s | Maintain association |

Close proceeds with SCTP SHUTDOWN, then DTLS `close_notify`. Handshake failure, authentication failure, and idle timeout may close immediately.

## Fingerprint constraints

v1 MUST NOT send ALPN, SNI, `server_certificate_type`, RawPublicKey, private-use DTLS identifiers, or a custom canonical ClientHello. The initiator sends its library’s default ClientHello.

A passive observer sees:

* the library’s ClientHello
* the cookie HelloRetryRequest
* a ServerHello choosing ChaCha20-Poly1305 and X25519, when the client offered X25519
* UDP ports, packet sizes, and timing
* SCTP-over-DTLS without STUN

A passive observer does not see the certificate or the signature scheme, which DTLS 1.3 encrypts. An active prober that completes a handshake does see a self-signed Ed448 certificate.

These constraints do not make `sdtls` indistinguishable from other DTLS applications. Dedicated port 1091 and SCTP-over-DTLS without WebRTC setup remain observable.

Custom cryptographic identifiers, hybrid key shares, and inner handshake messages remain inside the encrypted DTLS application payload. The inner layer protects LLARP messages against retrospective decryption of the outer transport, assuming the hybrid exchange and AEAD remain secure. It does not automatically provide post-quantum confidentiality for SCTP transport metadata or outer handshake metadata.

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

### Dummy handshake messages

Dummy InnerHello uses sntrup761 public key = 1158 bytes of `0x11` and X448 public key = 56 bytes of `0x22`:

```
01 01 || 1158 bytes of 0x11 || 56 bytes of 0x22
```

Dummy InnerReply uses sntrup761 ciphertext = 1039 bytes of `0x33` and X448 public key = 56 bytes of `0x44`:

```
02 01 || 1039 bytes of 0x33 || 56 bytes of 0x44
```

### Synthetic inner schedule

```
outer_bind = BLAKE2b-512("outer-dtls-exporter") =
078dc0e3777cfb326b5713785367ed45a7a271c188dc06d25233cee271e9c5fc
e1704f878d22aa964247170c0367854ccc911698fa8763534e4665e61a91d47a

sntrup_ss = 000102...1f
x448_ss   = 000102...37
IKM       = sntrup_ss || x448_ss

Inner Secret =
ab851ec126600ff244eeaa138907bcc75e88a2c86d06d581967901050155697c
7174d450c2027f686f71fda6f2b8b83280d49e50e97a5a47b91be047ada47006
```

```
transcript_hs = BLAKE2b-512(outer_bind || InnerHello || InnerReply) =
5939d68d53d001a9df25cfa5681afce754e678085277be7d345bfba06e08c558
2e48307f96e3df8f404fa1f78e8e4bdf8102f46ff29aa403ec2a44a0f880f5bf

client_inner_handshake_traffic_secret =
bc27095ab49fe4cf8ce4c210e8ee88abef02ba0087b0a2a5fda8f03ea49459f5
b7b182a341588df0485ea90590d09707f0a335bf763d850c4e0fec1a1e057920

server_inner_handshake_traffic_secret =
ae43d7ce0167c030b4efed4afbedc5133773b2358fd4194ace2d7b8921e93fe3
89de507d8dd98263fd0a8fe60f14111650b3daf892e560ab661d0319c67a987a
```

Handshake stream-0 keys:

```
client hs stream 0 key =
5c2ad46163e359a2ca0e01c350d4e6a367c71a465966793ba4bc374842a8f87e
client hs stream 0 iv  =
f7a6b14e7eec4131056cc02d

server hs stream 0 key =
bbc67959d1c093d7e7b5fb9fd32e6908ca2597798e47e34ac14e33efedc08024
server hs stream 0 iv  =
7deb46b3b7c1843904d718da
```

```
client verify_data =
e6bb2b21f333d09d43d54eaa58bdeb670d86ce1bddbfa2b00a6687d7389bf9b3
5f4aba736bc98b69a799dc11a952a2dbbb8f8323903eaba53c2051ff4cb8521e

server verify_data =
33e5c9f74ff4bb4eddaff82aff8a758c4cd6e83d3902299ea0aafe622d13bf7a
48b628e70dab919f12bd39f58039ce4526e449228e3ea4a299ae33c1d18b087d
```

Server Finished frame, seq 0, AAD `02 00 00 00 00 00 00 00 00 00 00`:

```
00000000000000007e9f22959e0e7895f77729892f0d15a163162640793d0ef7
946835772aa2615725a32429764c513de9ef310036f220b8e1cfe11a92fe036f
c270263baed0b3af7f299c9f35b14b0369bb7356a135625bb2
```

Client Finished frame, seq 0, AAD `01 00 00 00 00 00 00 00 00 00 00`:

```
0000000000000000080ef438d88d4fb1bb155ad498c278ee69e40adce7265f59
62610646a130a646ebfc2ce4614ce742d2f8258b6d671228e73b66066aa1fe7c
b737417b970fd4974ca36dbc6468f5e6836d677e0b97c6cd65
```

```
Inner Master Secret =
bf17cc2d02c25c832f89dc9ffcbb510475224e6df9285ed5bcba55c471c7e942
86db55cd413459a3011e7f9afdb8a6c2b738f7a271856308e5c687569c213414

transcript_fin =
a8d6155c8b59722b050553862ac72d37e800f903dd5ed0d6f03ebe1781caeea2
4436edca1f212c0d82aa9f192a6d776c91621452d1e1afe03157e480e8efd986

client_inner_application_traffic_secret =
793cf4298663fade8d22d95313673bbbe255ef88977c3a4062170a84cab3fc64
ec4e823b01cbdec947e20c4566643b5265573beeabc033cd2a851edd09193c02

server_inner_application_traffic_secret =
af6ac4e5200db8563c71388b828613689665f5a15061e3750af1c2e48f03d1eb
d05ccae3147b4b4efe1df48e74d5c4f3a2e8f151fd50044de32462f1c57264f3
```

Client application stream keys:

```
stream 0 key = 2cdfeae37c56438e494bc1382b11be428148c48d37394fe7fd88b8026f5fc1dc
stream 0 iv  = 952155e82601651e9a760ddf
stream 1 key = 013ac8289aa2d17bced9091c18d90e73ba539e7419a93a4d8cbbf98a61f5ab1f
stream 1 iv  = ca117a487d23587a8202ea60
stream 2 key = 0ee108d06f361e5a01d4911af399a790c1cee21bc09a77ebc2129ba64a5981e4
stream 2 iv  = 1cd9f5b2e252f4355235376a
stream 3 key = 8479d16413630ace950cb2e683554f5cc33185b15ecde8958232737bb8216b92
stream 3 iv  = 5eb021da5586fd24b7c69ca9
stream 4 key = b4a04ec4630ec8ab60b63773f3f3a28fb12de5906adf94010feddc409a9ef90a
stream 4 iv  = b0f779a63522b5e4b334db16
stream 5 key = 241d61605bdec27b1f9253be600245afff12447cac62992f0b8c42c5c7fc0cc3
stream 5 iv  = 265592275a9cd846fe6455ea
stream 6 key = 83295b0ecee0d11197e2d298b94d5d952b05f0459cc1d1e75ec27b794b13c3a8
stream 6 iv  = 321ec9e85d2c7e255417822b
```

Server application stream keys:

```
stream 0 key = ce63daf5c66cfe5edff81d8118e422540b8d2a79e5e5786f3a02fb7fef681882
stream 0 iv  = 4d32282547e940f64947ebc2
stream 1 key = 9eea27a6727f2ac8d6a6c6545d74df18955dbe6965509a65a0a2bcba91192a58
stream 1 iv  = 8f318edbb4a2cef605e164e3
stream 2 key = 9080d5825cbc2accb2ec45bb49e1454b49ca9379c038a79a5e0547cc2a424e60
stream 2 iv  = 7414c49df3698817e3111175
stream 3 key = 1ee684d382535df10221b1e11d02723ebbd0de257ff106c5474ccfcec4df954e
stream 3 iv  = d8481e666f536d8f798783bd
stream 4 key = 3e93760d235bbe1fc0caec38f47a6df4c65771e3333555bf63169094940edfff
stream 4 iv  = 3526f0ffeb91bde50881cd53
stream 5 key = 52b7f46fcfd529411ae50b6a34a5c89ff7c22d1b3a1db64c39c0996760e34e56
stream 5 iv  = 107591d1e5f2aa26eb540c76
stream 6 key = c2e06f26d56d2966ba04a77af47e0d992a8de5bfc9ee5fc474c23bd7403e5bbf
stream 6 iv  = 5d96a2ed2a562294d409dbbd
```

### Nonce uniqueness

Client stream 1 application IV `ca117a487d23587a8202ea60`:

```
seq 0 nonce = ca117a487d23587a8202ea60
seq 1 nonce = ca117a487d23587a8202ea61
seq 2 nonce = ca117a487d23587a8202ea62
```

The same sequence number on stream 0 uses a different IV, so the nonce differs even when `seq` is equal.

### Application frame example

Initiator application keys, stream 1, seq 0, plaintext `d1:a1:de` (a minimal dict, not a complete relay message), AAD `0100010000000000000000`:

```
0000000000000000d46a59b000580cdf77c48f63eb0c005f8ef0701f4643fd30
```

Initiator application keys, stream 0, seq 0, plaintext `d1:a1:ie`, AAD `0100000000000000000000`:

```
000000000000000098824021713d1377c5012f00d5f729ab5c5a3c3d6d450ae2
```

Discard encoding:

```
d1:a1:xe
```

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
d1:ci2e1:d5:sdtls1:i19:::ffff:203.0.113.101:pi1091e1:s57:"""""""""""""""""""""""""""""""""""""""""""""""""""""""""1:vi1ee
```

Encoded length 121. RC version remains 1. AddressInfo `v` is 1. Field `e` is omitted.

203.0.113.101 is a documentation address. This tree’s bogon ranges include `203.0.113.0/24`, and a local check confirmed that 203.0.113.101 fails the bogon check. This vector is an encoding aid. A real RC MUST use a reachable non-bogon address, and `sdtls`-aware nodes MUST apply the bogon check to addresses in `t`.

The AddressInfo belongs in RC v1 list `t`, between `s` and `u`, as shown in the RC schematic above.

### LIM exporter

```
inner_exporter_master_secret =
0f487fc8ce9faf8ee226da11a02a0fa189cc78b65fcf427fb0ca00ed3038f280
250a9f31b6ce22a11ee61edc266340f5699c9889b8b3eb80e02c063a085a9418

initiator n, counter 0 =
489d60f48fe266743258ddecb09a0c3ede5428a6b5b48ede46171c2b25147a49

responder n, counter 0 =
0295fc5f4af0b438d7a5ceb3c5e20d18c79db609dde78b7566bd0d7d4afaae3f

initiator n, counter 1 =
12e394283ceaa591ae5f9f05387732a662f71b84595b78af906fce368aa14bd3
```

Initiator and responder values differ for the same counter because `sender_role` differs.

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
| LIM `n` derived from the outer DTLS exporter | Reject LIM |
| LIM `n` copied from another inner session | Reject LIM; do not Ready or MapAddr |
| LIM replayed during renegotiation with an old counter | Reject LIM; close |
| Initiator LIM presented with responder `sender_role` | Reject LIM |
| Responder LIM presented with initiator `sender_role` | Reject LIM |
| InnerHello with a flipped share byte | Abort; Finished or key confirmation fails |
| InnerReply with a flipped share byte | Abort |
| Finished `verify_data` with one bit flipped | Abort; do not accept LIM |
| Finished encrypted under the wrong direction key | Abort |
| Certificate leaf key ≠ AddressInfo `s`, or not Ed448 | Abort handshake |
| Negotiated version other than DTLS 1.3, or suite other than `0x1303` | Abort |
| ClientHello without a valid cookie | HelloRetryRequest; no state kept |
| Conforming initiator ClientHello | Library default; no ALPN, SNI, or `server_certificate_type` |
| No common DTLS parameters | Handshake fails |
| InnerHello or InnerReply of the wrong length | Abort |
| InnerHello version other than `0x01` | Abort |
| Application message whose type does not match its stream | Reject |
| `d` message delivered on stream 0 after Ready | Reject |
| Discard message on stream 5 | Reject |
| Message on reserved stream 7 | Abort association |
| Negotiated inbound or outbound streams < 16 | Abort association |
| Stream 1–6 message before Ready | Buffer within limits; do not dispatch |
| Pre-Ready buffer overflow | Drop further messages |
| `sdtls` LIM larger than 8192 bytes | Reject |
| Bencode that does not exactly match the structure contract | Reject |
| Duplicate inner seq on the same stream | Drop; do not deliver twice |
| Unordered stream delivers seq 2 before seq 0, both unseen | Accept both |
| Seq more than 8191 behind the highest accepted seq | Reject |
| Same stream key and seq used for two different plaintexts | Forbidden; implementation MUST NOT emit this |
| Inner frame shorter than 25 bytes | Reject |
| Inner frame with truncated tag | Reject |
| 8193-byte link plaintext | Drop / fail send |
| Reassembly that cannot hold a complete 8216-byte inner frame | Abort association |
| Gap ACK only, later reneged | Do not report irreversible delivery success |
| UDP datagram marked truncated | Drop |
| Free-form bencode with unexpected nested values | Reject; nested values must match their own structure contract |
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
| Unknown `t` entry | Skip it; RC still accepted |
| `sdtls` AddressInfo found in `a` | Skip |
| Older RC for a known identity | Ignore |
| IWP AddressInfo decoded with `sdtls` v1 rules | Reject; IWP stays on its existing version |
| MapAddr before LIM verification | Forbidden |
| Send queue full | Send fails; upper layer sees a dropped delivery |

## Implementation checklist

* [ ] Initiator sends the library default ClientHello; default offer includes `0x1303`, an X25519 or X448 key share, and `ed448`
* [ ] No ALPN, SNI, `server_certificate_type`, RawPublicKey, or private-use DTLS identifiers
* [ ] Responder accepts only DTLS 1.3 and `0x1303`; prefers X25519 then X448
* [ ] Responder presents a self-signed X.509 Ed448 certificate; CertificateVerify uses `ed448`
* [ ] Cookie exchange is mandatory; no NewSessionTicket, CertificateRequest, or connection ID
* [ ] Pin extracted leaf Ed448 key to AddressInfo `s`; ignore chain, names, and dates
* [ ] Abort unless DTLS 1.3, `0x1303`, and `ed448` CertificateVerify were negotiated; send no client certificate
* [ ] Inner protocol uses sntrup761 + X448, BLAKE2b-512, and ChaCha20-Poly1305
* [ ] Inner keys mix `outer_bind` and fresh hybrid secrets
* [ ] Wipe IKM, `Inner Secret`, `derived`, `Inner Master Secret`, and `outer_bind` once their outputs exist
* [ ] No outer-only fallback and no classical-only or KEM-only inner fallback
* [ ] HMAC keys that are not 64 bytes are replaced with BLAKE2b-512(key)
* [ ] LIM `n` is the inner exporter; initiator sends first LIM
* [ ] MapAddr only after inner handshake and LIM verification
* [ ] Directional Ready-session rule; newer same-direction Ready session replaces the older one
* [ ] Fresh local UDP port per outbound session
* [ ] Dedicated streams 0–6; streams 7–15 reserved; type is key `a` and matches stream; stream 0 ordered
* [ ] Bencode decode requires an exact structure-contract match
* [ ] `sdtls` LIM may be up to 8192 bytes; IWP LIM remains 1280
* [ ] Per-direction-and-stream keys; replay window 8192 accepts unordered delivery
* [ ] Reconnect before `2^32` records per stream key
* [ ] SCTP via RFC 8261 / RFC 9260; restart chunks discarded after establishment; HEARTBEAT every 5 s
* [ ] Send queue 64 KiB default, 256 KiB maximum; delivery success is Cumulative TSN Ack
* [ ] PMTU recalculated from the selected DTLS implementation; PMDCS includes the DATA chunk header
* [ ] `sdtls` AddressInfo `v=1`, 57-byte `s`, no `e`; published in RC v1 list `t`, never in `a`
* [ ] Relays publishing `sdtls` publish RC v1; `t` only after `sdtls` reachability; keep IWP in `a` during migration
* [ ] Keep newest RC by `u`; do not dial IWP when the newest RC has usable `sdtls`
* [ ] Resource limits and anti-amplification enforced; pending-handshake limits counted after cookies
* [ ] No automatic IWP downgrade after `sdtls` failure
