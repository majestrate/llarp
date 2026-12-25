# IWP wire protocol

This document specifies Invisible Wire Protocol (IWP) as implemented by current LLARP nodes. A compatible IWP link peer can be implemented from this page: UDP transport, packet crypto, handshake, Link Introduction Message (LIM), Router Contact (RC), AddressInfo, fragmentation, and acknowledgements.

IWP is the hop-to-hop UDP link protocol between LLARP nodes. After a session is Ready, application payloads are bencoded link messages. Obtaining a remote RC, and the bodies of DHT, path, and service messages, are outside this page. A full LLARP node needs those later pieces as well.

## Scope and terminology

* **Initiator**: the node that sends the first packet (Intro).
* **Responder**: the node that receives the Intro.
* **Session**: a bidirectional encrypted association between two UDP endpoints.
* **Identity key**: Ed25519 long-term signing key.
* **Encryption key**: Curve25519 key used in handshake DH on the initiator side and published in the RC as field `p`.
* **Transport key**: Curve25519 key published in AddressInfo field `e` and used in handshake DH on the responder side.
* **Session key**: one 32-byte shared secret used for both directions for XChaCha20 and the packet MAC.
* **Message**: a logical payload of at most 8192 bytes, fragmented for transmission.
* **Fragment**: up to 1024 consecutive bytes of a message.

Command-packet multi-byte integers are unsigned big-endian. Bencode integers are decimal text, as described in the bencode section.

## Transport

IWP runs over UDP. Relays listen with `[bind] inbound=`. If the port is omitted, the default inbound port is **1090**. Clients typically open an outbound UDP socket only.

Sockets may use IPv4 or IPv6. Loopback bind addresses are rejected.

The dialect name in AddressInfo is the ASCII string `iwp`. When choosing a remote address from an RC, a node uses the first AddressInfo whose dialect is `iwp`.

An inbound listener creates a pending session for an unknown UDP source address. An outbound link ignores packets from unknown sources. Until LIM authentication succeeds, sessions are keyed by UDP address. After LIM authentication, the remote identity is mapped to that address. A new authenticated session for the same identity replaces and closes any previous session for that identity.

Handshake datagrams (Intro, Intro ACK, Session Request) are sent once. There is no handshake retransmit. If any of those datagrams is lost, the session fails at the 5 second non-ready timeout. LIM and later messages use the IWP reliability rules below.

## Keys and algorithms

### Algorithms

| Purpose | Algorithm |
| --- | --- |
| Identity signatures | Ed25519, 64-byte detached signature |
| Diffie–Hellman | Curve25519 scalar multiplication |
| Pre-DH session key and message digests | Unkeyed BLAKE2b-256 |
| Packet MAC | Keyed BLAKE2b-256, 32-byte output, 32-byte key |
| Packet cipher | XChaCha20 stream cipher |

The packet MAC is keyed BLAKE2b-256. It is not HMAC-SHA256. Current code names the 32-byte MAC field HMAC; the bytes on the wire are the keyed BLAKE2b output.

### Key material

Each node has three keys:

| Key | Type | Published as |
| --- | --- | --- |
| Identity | Ed25519 | RC field `k` (32-byte public key) |
| Encryption | Curve25519 | RC field `p` (32-byte public key) |
| Transport | Curve25519 | AddressInfo field `e` (32-byte public key) |

Curve25519 secret keys are 64 bytes: a 32-byte scalar followed by the corresponding 32-byte public key. The public key is bytes 32..63 of the secret key. Encryption and transport keys are generated independently.

DH uses these long-term keys. There is no ephemeral handshake key.

### Sizes

| Object | Size (bytes) |
| --- | --- |
| Public key (Ed25519 or Curve25519) | 32 |
| Ed25519 signature | 64 |
| Shared secret / session key | 32 |
| BLAKE2b-256 digest / MAC | 32 |
| Packet nonce field | 32 |
| XChaCha20 nonce consumed | first 24 of the 32-byte field |
| Session token | 24 |
| NetID | at most 8 |
| Max encoded RC | 1024 |
| Max encoded LIM | 1280 |
| Max link message | 8192 |
| Fragment | 1024 |

## Packet envelope

Every UDP datagram is:

```
MAC(32) || nonce(32) || ciphertext
```

Total fixed overhead is 64 bytes. Decrypt rejects a packet whose length is 64 bytes or less. A command packet also needs a version byte and a command byte after the envelope, so a decrypted command packet shorter than 66 bytes is dropped. Handshake packets are larger than that minimum.

### Encrypt then MAC

Given session key `K` and plaintext `P`:

1. Choose a random 32-byte nonce `N`.
2. Set `C = XChaCha20(K, N[0:24], P)` (XOR stream cipher over `P`).
3. Set `H = BLAKE2b-256(N || C, key=K)`.
4. Send `H || N || C`.

### Decrypt

1. Reject if packet length is 64 or less.
2. Split into `H`, `N`, `C`.
3. Compute `H' = BLAKE2b-256(N || C, key=K)`. Reject if `H' ≠ H`.
4. Set `P = XChaCha20(K, N[0:24], C)`.

The same session key is used for transmit, receive, cipher, and MAC. There are no separate directional keys.

Current nodes do not keep a cache of accepted packet nonces. A replayed datagram with a valid MAC decrypts again. Message-level replay is handled later by the msgid replay filter. Retransmitted XMIT, DATA, ACKS, NACK, MACK, PING, and CLOS packets use a fresh nonce.

### Plaintext forms

Handshake packets (Intro, Intro ACK, Session Request) have **no** command header. Their plaintext is only the handshake body described below. Handshake decrypt does not check a protocol version byte.

After the session enters `LinkIntro`, every command packet plaintext is:

```
version(1) || command(1) || body || optional pad
```

`version` must be `0`. A mismatched version is dropped after decrypt of established traffic. A decrypted command packet shorter than 66 bytes is dropped. Trailing pad is ignored by receivers, except that XMIT requires an exact first-fragment length as described below.

## Session keys

### Pre-DH key

Before Diffie–Hellman completes, both sides share a temporary key:

* Initiator: `K0 = BLAKE2b-256(remote_identity_pubkey)`
* Responder: `K0 = BLAKE2b-256(local_identity_pubkey)`

The initiator encrypts the Intro with `K0`. The responder decrypts the Intro with `K0`.

`K0` is derived from a public identity key. Anyone who knows that identity key can decrypt Intro. Relay identity keys are public. Intro authenticity comes from the Ed25519 signature.

### Diffie–Hellman

Let:

* `A_e` = initiator encryption public key (from Intro)
* `A_es` = initiator encryption secret key
* `B_t` = responder transport public key (from AddressInfo `e` in the remote RC)
* `B_ts` = responder transport secret key
* `N_intro` = 32-byte Intro nonce

Initiator computes:

1. `shared = Curve25519(A_es, B_t)`
2. `dh_result = BLAKE2b-256(A_e || B_t || shared)`
3. `K = BLAKE2b-256(N_intro, key=dh_result)`

Responder computes:

1. `shared = Curve25519(B_ts, A_e)`
2. `dh_result = BLAKE2b-256(A_e || B_t || shared)`
3. `K = BLAKE2b-256(N_intro, key=dh_result)`

Both sides obtain the same `K`. The keyed BLAKE2b step uses all 32 bytes of `N_intro` as the message.

### Key switch timing

1. Initiator encrypts Intro with `K0`, sends it, then replaces the session key with `K`.
2. Responder decrypts Intro with `K0`, verifies it, replaces the session key with `K`, then encrypts Intro ACK with `K`.
3. All later packets on the session use `K`.

## Handshake

### Prerequisites

The initiator must already have the remote Router Contact. From that RC it obtains:

* remote identity public key (for `K0` and later LIM checks)
* the first AddressInfo with dialect `iwp` (UDP endpoint and transport public key)

How a node obtains that RC (bootstrap, DHT, or local storage) is outside this page.

### Sequence

```
Initiator                         Responder
   |                                  |
   |-------- Intro (under K0) ------->|
   |   switches to K                  | decrypt under K0, verify, switch to K
   |<------- Intro ACK (under K) -----|
   |-------- Session Request -------->|
   |                                  | enters LinkIntro, sends LIM
   |<------- LIM --------------------|
   |-------- LIM -------------------->|
   | Ready after own LIM delivered    | Ready after initiator LIM verified
```

### States

| State | Meaning |
| --- | --- |
| `Initial` | No handshake progress |
| `Introduction` | Intro exchanged; waiting for Session Request (responder) or Intro ACK (initiator) |
| `LinkIntro` | Token accepted; exchanging LIMs with command packets |
| `Ready` | Session authenticated |
| `Closed` | Session finished |

Non-ready sessions time out **5 seconds** after creation. That includes `LinkIntro`. `LinkIntro` and `Ready` both treat the session as established for encrypt/decrypt of command packets.

An outbound session in `Initial` ignores inbound packets. An inbound session in `Initial` treats the first decryptable packet as Intro.

### Intro

Plaintext (160 bytes), no command header:

```
identity_pk(32) || encryption_pk(32) || nonce(32) || signature(64)
```

* `identity_pk`: initiator identity public key
* `encryption_pk`: initiator encryption public key
* `nonce`: random 32 bytes used in DH
* `signature`: Ed25519 signature by the initiator identity key over the first 96 bytes

Minimum wire size including envelope: **224** bytes. Extra bytes after the 160-byte plaintext are ignored after decrypt.

### Intro ACK

Plaintext: 24-byte session token chosen by the responder. No command header.

Minimum wire size: **88** bytes. Encrypted under `K`. Extra bytes after the 24-byte token are ignored.

### Session Request

Plaintext: the same 24-byte token. No command header.

Minimum wire size: **88** bytes. Encrypted under `K`. Extra bytes after the 24-byte token are ignored.

The responder accepts the request only if the first 24 plaintext bytes equal its token. The initiator stores whatever first 24 bytes arrived in the Intro ACK and echoes them. The initiator does not otherwise check the token contents.

After a valid Session Request, the responder enters `LinkIntro` and sends its LIM. The initiator enters `LinkIntro` after sending Session Request.

## Bencode

LIM, RC, AddressInfo, and later link messages use BitTorrent encoding (bencode):

* Integers: `i<digits>e`
* Byte strings: `<len>:<bytes>`
* Lists: `l<item>...e`
* Dicts: `d<key><value>...e`

Encoded dict keys are written in **sorted** order. Fixed-size binary fields are bencode byte strings of exact length.

## Link Introduction Message (LIM)

LIM is a bencoded dict carried as an IWP message after Session Request. The responder sends the first LIM. The initiator replies with its LIM. The initiator becomes Ready only after its own LIM is delivered successfully. The responder becomes Ready after verifying the initiator LIM.

LIM is delivered while the session is still in `LinkIntro`, before Ready.

### Fields

Decode requires keys in this order:

| Key | Type | Meaning |
| --- | --- | --- |
| `a` | string `"i"` | message type |
| `n` | 32-byte string | nonce |
| `p` | integer | pivot; current nodes send `60000` |
| `r` | list | Router Contact (list for RC version 1; dict for legacy version 0) |
| `v` | integer `0` | protocol version |
| `z` | 64-byte string | Ed25519 signature |

Current nodes randomize `n` and set `p` to `60000`, then do not use either value after decode. Both fields remain required on the wire because decode demands them and the signature covers them.

Maximum encoded LIM size is 1280 bytes.

### Sign and verify

1. Set `z` to 64 zero bytes.
2. Bencode the LIM.
3. Sign or verify that encoding with the RC identity key (`r.k` / the node's identity key).
4. On verify, also verify the embedded RC (see below).

Inbound LIM: `r.k` must equal the identity public key from the Intro. Outbound LIM: `r.k` must equal the identity public key from the RC used to start the session.

### Renegotiation

After Ready, a later LIM is a renegotiation. The peer keeps the session if the identity is unchanged and the peer is still allowed; otherwise it closes the session.

## Router Contact (RC)

### Version 1 (current)

Outer list: `[1, signature(64), signed_dict_bytes]`. The signature covers the inner signed dict bytes. Current nodes publish version `1`.

The signed dict uses the same field names as version 0, except `z` is absent and `s` may be present:

| Key | Required | Meaning |
| --- | --- | --- |
| `a` | yes for relays | list of AddressInfo dicts |
| `i` | yes | netid bytes, at most 8; default network is ASCII `opennet` |
| `k` | yes | 32-byte identity public key |
| `n` | no | nickname, at most 32 bytes; omit when empty |
| `p` | yes | 32-byte encryption public key |
| `r` | relays | router version list `[proto, major, minor, patch]` (exactly four integers) |
| `s` | optional | SRV records |
| `u` | yes | last updated, milliseconds since Unix epoch |
| `v` | yes | RC version; current nodes use `1` |
| `x` | yes | exit list |

Maximum encoded RC size is 1024 bytes.

Current RC decode skips to each known key, so a missing field does not fail decode by itself.

If `u` is in the future, age is treated as 0, so the RC is not expired.

Field `s`, when present, is a list of SRV records. Each record is a bencoded list:

```
[service_proto, priority, weight, port, target]
```

`service_proto` and `target` are strings. `priority`, `weight`, and `port` are integers.

### Version 0 (legacy)

Version 0 is a legacy bencoded dict. It is not published by current nodes. Compatible version 0 encoders emit the version 1 fields plus `z`, a 64-byte Ed25519 signature, and omit `s`.

Version 0 verification re-encodes the RC with `z` zeroed:

1. Set `z` to 64 zero bytes.
2. Bencode the RC.
3. Sign or verify with the identity key / identity public key.

A version 0 encoder that omitted `x` fails signature verification against nodes that always emit `x` as an empty list.

### Verification

Accept an RC only if:

* netid equals the local netid (default `opennet`)
* age since `u` is less than 10 days (`24 hours × 10`)
* no AddressInfo IP is a bogon while bogon blocking is enabled (default enabled)
* the Ed25519 signature verifies

When bogon blocking is enabled, an AddressInfo IP is rejected if it falls in any of these ranges.

IPv4 (including IPv4-mapped IPv6):

* `0.0.0.0/8`
* `10.0.0.0/8`
* `100.64.0.0/10`
* `127.0.0.0/8`
* `169.254.0.0/16`
* `172.16.0.0/12`
* `192.0.0.0/24`
* `192.0.2.0/24`
* `192.88.99.0/24`
* `192.168.0.0/16`
* `198.18.0.0/15`
* `198.51.100.0/24`
* `203.0.113.0/24`
* `224.0.0.0/4`
* `240.0.0.0/4`

Native IPv6:

* `::/128`
* `::1/128`
* `200::/7`
* `ff00::/8`
* `fc00::/8`
* `f800::/8`

A public router is an RC that has a router version `r` and at least one address.

## AddressInfo

Bencoded dict. Compatible encoders emit every field:

| Key | Meaning |
| --- | --- |
| `c` | rank (uint16); IWP uses `2`; `0` is invalid |
| `d` | dialect string; IWP uses `iwp` |
| `e` | 32-byte transport public key |
| `i` | IP as IPv6 text; IPv4 is written as IPv4-mapped IPv6 |
| `p` | port (uint16); `0` is invalid |
| `v` | protocol version; must be `0` if present |

Current AddressInfo decode skips to each known key. A missing field does not fail decode by itself. If `v` is present it must be `0`. If `c` is present it must be in 1..65535. If `p` is present it must be in 1..65535.

## Command packets

After `LinkIntro`, plaintext is `version(0) || command || body || optional pad`.

Default pad length is `16 + (random_u64 % 16)`, so 16..31 random bytes. XMIT and DATA use **no** pad. Receivers ignore trailing pad on PING, ACKS, NACK, MACK, and CLOS.

| Command | Value | Body | Pad |
| --- | --- | --- | --- |
| PING | `0x00` | empty | default |
| XMIT | `0x01` | `size(u16) \|\| msgid(u64) \|\| digest(32) \|\| first_fragment` | none |
| DATA | `0x02` | `offset(u16) \|\| msgid(u64) \|\| fragment` | none |
| ACKS | `0x03` | `msgid(u64) \|\| bitmask(1)` | default |
| NACK | `0x04` | `msgid(u64)` | default |
| MACK | `0x05` | `count(1) \|\| msgid(u64) × count` | default |
| CLOS | `0xff` | empty | default |

`size`, `msgid`, and `offset` are unsigned big-endian.

Minimum decrypted packet sizes (envelope + header + required body, before optional pad):

| Packet | Minimum decrypted size (bytes) |
| --- | --- |
| Any command packet | 66 |
| PING / CLOS | 66 (plus default pad when sent) |
| XMIT header only | 108 |
| DATA header only | 76 |
| ACKS | 75 |
| NACK | 74 |
| MACK with count only | 67 |

A valid XMIT also carries `min(size, 1024)` first-fragment bytes, so a valid XMIT is at least 109 bytes.

Message IDs are unsigned 64-bit integers starting at `0` and incrementing by one for each new outbound message.

Message digests are unkeyed BLAKE2b-256 of the full message bytes.

### PING

Keepalive. Receivers ignore the body. Sent when a Ready session has not transmitted for 5 seconds.

### XMIT

Begins transmission of message `msgid` of total length `size` (1..8192). `digest` is BLAKE2b-256 of the full message. `first_fragment` is the first `min(size, 1024)` bytes of the message.

The receiver copies the first fragment from XMIT only when the number of bytes after the fixed XMIT fields equals exactly `min(size, 1024)`. If that length does not match, the receiver still allocates the inbound buffer for a new id and leaves fragment 0 unset. Later DATA can fill fragment 0. Duplicate XMIT for an in-progress id is ignored. Duplicate XMIT for a completed id queues a MACK. XMIT with `size` 0 or greater than 8192 is dropped.

### DATA

Continues message `msgid` at byte `offset`. Fragment bytes start at plaintext offset 12 (after version, command, offset, and msgid). The fragment length is the remaining plaintext after that header. DATA has no pad, so extra trailing bytes become part of the fragment.

The receiver accepts a DATA fragment when `offset + length <= size` and `offset / 1024` is at most 7. The offset does not have to be a multiple of 1024. The fragment does not have to be 1024 bytes. Accepting a fragment sets bit `offset / 1024`. Completion is based on those bits, then the full-buffer digest.

If DATA arrives for an unknown id that is not in the replay filter, the receiver sends NACK. If the id is in the replay filter, the receiver queues a MACK.

### ACKS

`bitmask` is one byte. Bit `i` means fragment `i` (bytes `i×1024 ..`) has been received. The first ACK for a message replaces the sender's ack mask. Later ACKs OR bits into the mask.

The sender marks fragment 0 locally acked when the outbound message is created. The first ACK from the peer replaces that local mask, so a first ACK with bit 0 clear causes the sender to treat fragment 0 as unacked.

### NACK

Asks the sender to retransmit. The sender resends XMIT and unacked DATA, rate-limited to once per 300 ms per message.

### MACK

Acknowledges complete messages. Senders put at most 128 ids in one MACK. Receivers accept any count whose id list fits in the packet. Each msgid is 8 bytes. Sent after a message verifies, and when DATA/XMIT references an id already in the replay filter.

### CLOS

Closes the session. Receiving CLOS closes the local session and sends CLOS.

## Fragmentation and reliability

### Send path

* Messages of 1..1024 bytes: send XMIT only (entire message in the first fragment).
* Messages of 1025..8192 bytes: send XMIT with the first 1024 bytes, then DATA for fragments 1..n.
* The sender marks fragment 0 locally acked at construction, so fragment 0 is **not** sent as DATA on the first flush.
* On retransmit, resend XMIT if fragment 0 is still unacked by the peer, plus DATA for every locally unacked fragment.
* After the first ACK from the peer, the peer bitmask replaces the local mask; later ACKs OR bits.

Empty messages and messages larger than 8192 bytes are dropped.

### Receive path

* Allocate a buffer of `size` bytes on first valid XMIT.
* Copy fragments at their offsets. A fragment is invalid if `offset + length > size` or the fragment index is beyond 7.
* When every needed fragment bit is set, compute BLAKE2b-256 of the buffer and compare to the XMIT digest.
* On match, insert the msgid into the replay filter, deliver the message, and queue a MACK.
* On digest mismatch, drop the message and do **not** MACK.

### Delivery completion for the sender

Local delivery success is reported when:

* ACKS shows every fragment of the message received, or
* a MACK containing the msgid arrives.

The sender does not wait for MACK if ACKS already completed the message. Handshake LIM send waits for that delivery success before the initiator becomes Ready.

### Replay filter

Completed and receive-timed-out message ids are recorded in a sliding-window filter of 65472 ids. Packets for filtered ids do not create a new receive buffer; they trigger MACK instead of NACK.

An id more than 65472 behind the highest id inserted so far is treated as already seen, even if that id was never inserted.

TX and RX in-flight queues are capped at 16384 messages. There is no congestion control.

## Timers

| Timer | Value | Behavior |
| --- | --- | --- |
| Connect / non-ready timeout | 5 s from session creation | Drop incomplete handshake |
| Delivery timeout | 2500 ms | Drop outbound message |
| Receive timeout | 3000 ms | Drop incomplete inbound message; insert id into replay filter |
| ACK resend | 200 ms | Resend ACKS for incomplete inbound messages |
| Retransmit | 300 ms | Resend unacked XMIT/DATA |
| Resend scan | 20 ms | How often to scan for retransmit/ACK work |
| Ping | 5 s with no TX | Send PING while Ready |
| Ready idle (default) | 25 s with no RX | Close Ready session |
| Ready idle (inbound non-public peer) | 5 minutes with no RX | Close Ready session |
| Dead session close | 3 consecutive TX timeouts and no RX for 5 s | Close Ready session |

ACK and retransmit run in both `LinkIntro` and `Ready`.

## Link messages

A delivered IWP message is parsed as soon as it verifies. That includes LIM during `LinkIntro`, before Ready. Each delivered message must be a bencoded dict whose first key is `a` and whose first string value is a single byte. Other payloads are dropped.

| `a` | Meaning | Notes |
| --- | --- | --- |
| `i` | LinkIntro | Full encoding above; used during handshake and later renegotiation |
| `d` | Relay downstream | `v` must be `0` |
| `u` | Relay upstream | `v` must be `0` |
| `m` | DHT immediate | `v` must be `0` |
| `c` | Path commit | `v` must be `0` |
| `s` | Path status | `v` must be `0` |
| `x` | Discard | dict with only `a = x`; no `v` field |

Bodies of `d`, `u`, `m`, `c`, and `s` are outside the scope of this document.

## Worked examples

Sizes and field order only. Values are illustrative.

### 1. Derive pre-DH key

Remote identity public key `Ik` (32 bytes):

```
K0 = BLAKE2b-256(Ik)
```

### 2. Build Intro plaintext

```
P = Ik_local(32) || Ek_local(32) || N(32) || Sig(64)
```

`Sig` is Ed25519 over the first 96 bytes with the initiator identity secret key.

Encrypt under `K0` and send `MAC || nonce || ciphertext` (224 bytes minimum). Then set session key to DH result `K`.

### 3. Intro ACK / Session Request

Responder chooses random 24-byte `T`, encrypts under `K`, sends 88-byte packet. Initiator echoes `T` under `K`.

### 4. LIM (conceptual bencode)

After zeroing `z` for signing:

```
d
  1:a 1:i
  1:n 32:<nonce>
  1:p i60000e
  1:r l ... RC version 1 list ... e
  1:v i0e
  1:z 64:<signature>
e
```

Transmit as an IWP message (XMIT, and DATA if larger than 1024 bytes). Verify by zeroing `z`, re-encoding, checking Ed25519, then verifying the RC.

### 5. Multi-fragment message

Message length 2500 bytes, digest `D`, msgid `7`:

1. Send XMIT: `size=2500`, `msgid=7`, `digest=D`, first 1024 bytes. No pad.
2. Send DATA at offset 1024 with next 1024 bytes.
3. Send DATA at offset 2048 with remaining 452 bytes.
4. Receiver sets bitmask bits 0, 1, and 2, verifies `D`, delivers, sends MACK containing `7` (and may also send ACKS while incomplete).
5. Sender may complete delivery from ACKS alone once bits 0..2 are set.

## Implementation checklist

* [ ] Derive `K0` from the correct identity public key (remote outbound, local inbound)
* [ ] Encrypt Intro under `K0`, then switch to DH key `K`
* [ ] Use initiator encryption key and responder transport key in DH
* [ ] Encrypt then MAC every packet with the same session key
* [ ] Exchange 24-byte token without a command header
* [ ] Encode and verify LIM and RC with sorted bencode keys
* [ ] Send responder LIM first; become Ready as specified
* [ ] Drop command packets shorter than 66 bytes
* [ ] Fragment at 1024; do not DATA fragment 0 on first send of large messages
* [ ] Copy XMIT fragment 0 only when the trailing length is exactly `min(size, 1024)`
* [ ] Treat first ACK as authoritative; OR later ACK bits
* [ ] Complete delivery on full ACKS or MACK
* [ ] Apply the timers in the table above
