# Client Flow Fairness Audit & Bottleneck Report

Measured on the 14–16 container podman testnet (10 relays, 4-hop paths, 6 paths/client, 10s `iperf3` flows). This report covers Milestone 1 (intro diversity + return ACK protection), Fixes 1–3 (per-path BQL isolation, byte-fair DRR, and IWP priority TX), Tuning + Fixes 4–6, IWP ordering follow-ups, and HEAD **`cdc5ac3fb`** (contiguous IWP TX + 1-bit tunnel CE). HEAD was rebuilt and re-measured on `2026-12-27` across **`n = 2` independent samples** (`fairness-ecn-s1.json` + `fairness-ecn-s2.json`, **32 runs**).

Raw data:

- Milestone 1: `fairness-intro-ack.json`, `t1-t4-intro-ack.json`
- Fixes 1–3 (`n = 2`): `fairness-fixes-1-3-s1.json` (also `fairness-fixes-1-3.json`), `fairness-fixes-1-3-s2.json`, `fairness-fixes-1-3.svg`
- Tuning + Fixes 4–6 (`n = 1`, with `TcpExt` reordering telemetry): `fairness-fixes-4-6-s1.json`
- IWP ordering (`n = 2`, JSON `commit` field `510833f55` from the dirty tree that preceded `3d1396f0c`): `fairness-iwp-order-s1.json`, `fairness-iwp-order-s2.json`
- Contiguous-TX isolation (`W=6` only): `fairness-iwp-contiguous-s1.json`
- HEAD `cdc5ac3fb` (`n = 2`): `fairness-ecn-s1.json`, `fairness-ecn-s2.json`

All **32 HEAD `iperf3` tests** recorded **0** UDP/TUN/`eth0` drops and **0** `TCPTimeouts`. `T1`–`T4` was not re-run after Fixes 1–3.

## Headline After Fixes 1–3 (`n = 2` samples: `S1` + `S2`)

Compared with Milestone 1 (`fairness-intro-ack.json`):

| Metric | Milestone 1 (`n=1`) | Fixes 1–3 Mean (`n=2`) | `S1` / `S2` |
|---|---:|---:|---:|
| Mean `N=3..4` JFI | 0.6081 | **0.7813** (`+0.1732`) | 0.8241 / 0.7385 |
| Mean `N=4` JFI | 0.5762 | **0.7828** (`+0.2066`) | 0.8037 / 0.7618 |
| Mean `N=3..4` `max/min` ratio | 7.57× | **4.70×** | 3.71× / 5.69× |
| Worst `max/min` ratio | 10.30× | **7.63×** | 4.60× / 7.63× |
| Mean `N=4` aggregate (Mbps) | 260.7 | **249.3** | 238.5 / 260.1 |
| Mean `N=4` `RetransSegs` / sweep | 917.0 | **153.0** (`−83.3%`) | 203 / 103 |
| Mean total `RetransSegs` / sweep | 1,140.0 | **496.5** (`−56.4%`) | 622 / 371 |
| Mean `TCPOFOQueue` / sweep | 48,131 | **43,140** (`−10.4%`) | 33,412 / 52,867 |
| Packet drops / TCP timeouts | 0 / 0 | **0 / 0** (32 runs) | 0/0 · 0/0 |

Every `N=4` run across both `S1` and `S2` beat Milestone 1 in JFI, `max/min` ratio, and retransmits (`N=4` retransmits dropped `83.3%`). Sample 2 also showed **no throughput regression at `W=6`** (mean `N=1` forward `228.6` vs `225.2 Mbps`, `N=4` forward `252.9` vs `252.7 Mbps`, `N=4` reverse `268.1` vs `259.7 Mbps`) and **`W=4` reverse `N=4` averaging `278.0 Mbps`** (`287.3 Mbps` in `S2` at `JFI = 0.8032`). The only consistent throughput drop is `W=4` `N=1` and `W=4` forward `N=4` (`198.1` vs `260.2 Mbps`). Meanwhile `S2` `W=6` forward (`JFI = 0.6223`, `6.83×`) and `W=6` reverse `N=3` (`0.6328`, `7.63×`) show intermittent capture still happens when Endpoint ACK HOL (#4) and birthday-paradox intro collisions (#5) coincide.

## 1. Fairness Across N=1..4 Concurrent Clients (`n = 2` Mean + `S1 / S2`)

Source: `fairness-fixes-1-3-s1.json` + `fairness-fixes-1-3-s2.json` vs `fairness-intro-ack.json`. Target JFI is `>= 0.85`.

| Workers | Dir | N | Mean Agg (Mbps) | `S1 / S2` Agg | Milestone 1 | Mean JFI | `S1 / S2` JFI | M1 JFI | Mean Max/Min (`S1 / S2`) | Mean Retx (`S1 / S2`) |
|---:|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| 4 | forward | 1 | 211.0 | 215.2 / 206.8 | 223.0 | 1.0000 | 1.0000 / 1.0000 | 1.0000 | 1.00× (1.00 / 1.00) | 7.0 (7 / 7) |
| 4 | forward | 2 | 235.8 | 249.1 / 222.4 | 244.0 | 0.8764 | 0.8215 / 0.9313 | 0.8650 | 2.25× (2.75 / 1.75) | 9.5 (10 / 9) |
| 4 | forward | 3 | 240.5 | 239.9 / 241.1 | 255.6 | **0.7863** | 0.8068 / 0.7657 | 0.5834 | 5.56× (4.54 / 6.58) | 19.5 (27 / 12) |
| 4 | forward | 4 | 198.1 | 182.8 / 213.4 | 260.2 | **0.7648** | 0.8065 / 0.7230 | 0.5172 | 4.25× (3.72 / 4.77) | 11.5 (19 / 4) |
| 4 | reverse | 1 | 204.6 | 209.9 / 199.2 | 240.6 | 1.0000 | 1.0000 / 1.0000 | 1.0000 | 1.00× (1.00 / 1.00) | 34.5 (62 / 7) |
| 4 | reverse | 2 | 220.3 | 222.6 / 218.0 | 237.2 | **0.9324** | 0.9711 / 0.8937 | 0.8833 | 1.73× (1.42 / 2.05) | 23.0 (14 / 32) |
| 4 | reverse | 3 | 263.7 | 254.5 / 272.9 | 277.0 | **0.7727** | 0.7753 / 0.7700 | 0.5492 | 5.13× (4.47 / 5.80) | 149.5 (189 / 110) |
| 4 | reverse | 4 | **278.0** | 268.7 / 287.3 | 270.1 | **0.7669** | 0.7305 / 0.8032 | 0.4797 | 4.51× (4.22 / 4.80) | 26.0 (23 / 29) |
| 6 | forward | 1 | **228.6** | 207.8 / 249.3 | 225.2 | 1.0000 | 1.0000 / 1.0000 | 1.0000 | 1.00× (1.00 / 1.00) | 7.5 (5 / 10) |
| 6 | forward | 2 | **252.9** | 239.9 / 266.0 | 239.2 | 0.8108 | 0.8522 / 0.7695 | 0.8846 | 2.92× (2.43 / 3.42) | 36.0 (53 / 19) |
| 6 | forward | 3 | 254.8 | 226.6 / 282.9 | 272.7 | **0.8063** | 0.9200 / 0.6925 | 0.6190 | 4.18× (2.16 / 6.20) | 16.5 (9 / 24) |
| 6 | forward | 4 | **252.9** | 244.1 / 261.6 | 252.7 | **0.7391** | 0.8560 / 0.6223 | 0.5512 | 5.06× (3.30 / 6.83) | 32.5 (46 / 19) |
| 6 | reverse | 1 | **226.9** | 217.9 / 236.0 | 222.1 | 1.0000 | 1.0000 / 1.0000 | 1.0000 | 1.00× (1.00 / 1.00) | 3.5 (4 / 3) |
| 6 | reverse | 2 | **252.1** | 244.2 / 260.0 | 233.7 | 0.8842 | 0.8785 / 0.8900 | 0.9700 | 2.13× (2.18 / 2.08) | 14.5 (10 / 19) |
| 6 | reverse | 3 | 259.9 | 247.3 / 272.4 | 261.2 | 0.7541 | 0.8755 / 0.6328 | 0.8086 | 5.16× (2.69 / 7.63) | 22.5 (29 / 16) |
| 6 | reverse | 4 | **268.1** | 258.3 / 277.9 | 259.7 | **0.8604** | 0.8220 / 0.8988 | 0.7568 | 3.75× (4.60 / 2.91) | 83.0 (115 / 51) |

![Multi-client fairness after Fixes 1–3 (S1)](fairness-fixes-1-3.svg)

## 2. Winner Share & Sample Variance (`S1` vs `S2`)

In `S1`, winning shares at `N=3..4` dropped from Milestone 1's `64–76%` down to `36–56%`. In `S2`, most runs stayed well-balanced (`W=6` reverse `N=4` reached `JFI = 0.8988`, `2.91×`, `[86.7, 85.7, 29.8, 75.7]`; `W=4` reverse `N=4` hit `JFI = 0.8032` at `287.3 Mbps`), but `S2` `W=6` forward (`out2` `179.1 Mbps` / 63.3% at `N=3`, then `out1` `152.2 Mbps` / 58.2% at `N=4`) and `W=6` reverse `N=3` (`out2` `186.2 Mbps` / 68.4%) still exhibited intermittent capture.

| Sample & Sweep | N=3 splits (Mbps) | N=3 winner | N=3 JFI | N=4 splits (Mbps) | N=4 winner | N=4 JFI |
|---|---|---|---:|---|---|---:|
| `S1` W=4 forward | `115.7`, `98.7`, `25.5` | out1 (48.2%) | 0.8068 | `22.2`, `82.6`, `39.6`, `38.4` | out2 (45.2%) | 0.8065 |
| `S2` W=4 forward | `118.4`, `104.7`, `18.0` | out1 (49.1%) | 0.7657 | `106.9`, `22.4`, `30.2`, `53.9` | out1 (50.1%) | 0.7230 |
| `S1` W=6 forward | `101.2`, `78.5`, `46.9` | out1 (44.7%) | 0.9200 | `82.2`, `87.4`, `48.0`, `26.5` | out2 (35.8%) | 0.8560 |
| `S2` W=6 forward | `74.9`, `179.1`, `28.9` | out2 (63.3%) | 0.6925 | `152.2`, `22.3`, `47.9`, `39.2` | out1 (58.2%) | 0.6223 |
| `S1` W=4 reverse | `143.5`, `78.9`, `32.1` | out1 (56.4%) | 0.7753 | `26.5`, `111.5`, `104.3`, `26.4` | out2 (41.5%) | 0.7305 |
| `S2` W=4 reverse | `102.9`, `25.0`, `145.0` | out3 (53.1%) | 0.7700 | `22.2`, `54.0`, `106.6`, `104.5` | out3 (37.1%) | 0.8032 |
| `S1` W=6 reverse | `45.1`, `81.0`, `121.2` | out3 (49.0%) | 0.8755 | `22.8`, `54.2`, `104.8`, `76.5` | out3 (40.6%) | 0.8220 |
| `S2` W=6 reverse | `61.8`, `186.2`, `24.4` | out2 (68.4%) | 0.6328 | `86.7`, `85.7`, `29.8`, `75.7` | out1 (31.2%) | 0.8988 |

Milestone 1 winner flips, for comparison:

- `W=4` forward: `out1` won `N=3` at `187.0 Mbps` (73.2%), then `out4` won `N=4` at `173.4 Mbps` (66.6%).
- `W=6` forward: `out3` won `N=3` at `188.5 Mbps` (69.1%), then `out1` won `N=4` at `161.1 Mbps` (63.8%).
- `W=4` reverse: `out3` won `N=3` at `210.3 Mbps` (75.9%), then `out1` won `N=4` at `188.4 Mbps` (69.8%).

## 3. Throughput and Retransmit Side Effects (`n = 2` Mean)

Two samples clarify what is real vs run-to-run variance:

- **`W=6` has no throughput regression**: mean `N=1` forward (`228.6` vs `225.2`), `N=1` reverse (`226.9` vs `222.1`), `N=4` forward (`252.9` vs `252.7`), and `N=4` reverse (`268.1` vs `259.7`) all match or beat Milestone 1.
- **`W=4` reverse `N=4` beat Milestone 1**: mean `278.0` vs `270.1 Mbps` (`287.3 Mbps` in `S2`), with retransmits down `331 → 26.0` (`−92%`).
- **`W=4` forward `N=4` and `W=4` `N=1` dipped consistently**: `W=4` forward `N=4` averaged `198.1 Mbps` (`182.8 / 213.4` vs `260.2`), with inbound CPU at `194.7% / 231.5%` (vs `281.2%`), consistent with the over-share BQL soft cap (`LINK_BACKPRESSURE_LOW_WATER = 96`) under-filling links when worker headroom is tighter at `W=4`.
- **`W=4` reverse `N=3` still sees elevated retransmits**: `189` (`S1`) and `110` (`S2`), mean `149.5` vs `85`.

| Workers | Dir | Mean N=1 Mbps (vs M1) | Mean N=4 Mbps (vs M1) | Mean N=4 JFI (vs M1) | Mean N=4 Retx (vs M1) | `S1 / S2` N=4 inbound CPU |
|---:|---|---|---|---|---|---|
| 4 | forward | 211.0 (−5.4%) | 198.1 (−23.9%) | **0.7648** (0.5172) | **11.5** (382) | 194.7% / 231.5% (M1 281.2%) |
| 4 | reverse | 204.6 (−15.0%) | **278.0** (+2.9%) | **0.7669** (0.4797) | **26.0** (331) | 252.7% / 262.6% (M1 247.5%) |
| 6 | forward | **228.6** (+1.5%) | **252.9** (+0.1%) | **0.7391** (0.5512) | **32.5** (86) | 262.1% / 279.9% (M1 278.9%) |
| 6 | reverse | **226.9** (+2.2%) | **268.1** (+3.2%) | **0.8604** (0.7568) | **83.0** (118) | 242.8% / 262.6% (M1 247.7%) |

## 4. Bottleneck Status After Fixes 1–3

Findings #1–#3 shipped (`30cba0267`). Remaining work is Endpoint ACK HOL (#4), intro-collision pinning (#5), TransitWorker burst/shard effects (#6), and residual CUBIC capture (#7).

### #1 Implemented — Shared per-peer BQL stalls sibling paths and triggers collateral CoDel drops

- **Layer**: Router / `OutboundMessageHandler`
- **Location**: `llarp/router/outbound_message_handler.cpp` (`SendRoundRobin` underShare / overShare BQL)
- **Shipped**: per-path decayed load, ACK BQL headroom (160), under-share headroom (144), over-share soft cap (96), and CoDel reset on under-share paths.
- **Milestone 1 mechanism**: BQL was enforced per remote RouterID. One aggressive TCP flow filling the 128-slot IWP window stalled every sibling path and let CoDel drop innocent flows.
- **Residual**: `W=4` `N=4` forward aggregate averaged `198.1 Mbps` (`182.8 / 213.4` vs `260.2`) with lower inbound CPU (`194.7% / 231.5%` vs `281.2%`), suggesting the over-share soft cap at `LINK_BACKPRESSURE_LOW_WATER = 96` is conservative when sibling paths carry small bursts.
- **Measured impact (`n=2`)**: mean `N=3..4` JFI `0.6081 → 0.7813`; mean `N=4` JFI `0.5762 → 0.7828`; mean `N=3..4` `max/min` `7.57× → 4.70×`.

### #2 Implemented — Packet-count round-robin instead of byte-fair DRR

- **Layer**: Router / `OutboundMessageHandler`
- **Location**: `llarp/router/outbound_message_handler.cpp` (`SendRoundRobin` DRR)
- **Shipped**: byte-fair Deficit Round-Robin with `DRR_QUANTUM_BYTES = 2048`, deficit reset on empty queues, and high-priority bypass.
- **Milestone 1 mechanism**: dequeueing 1 message per path let bulk frames consume 4–6× more link bytes per turn than ACKs.
- **Residual**: shared-path collapse on `client-inbound` (`GetPathByRouter` pinning two clients onto one PathID) remains as bottleneck #5.
- **Measured impact (`n=2`)**: mean `N=4` `RetransSegs` `917 → 153.0` (`−83.3%`); mean total `RetransSegs` `1,140 → 496.5` (`−56.4%`).

### #3 Implemented — `iwp::Session` TX ignores priority, bursts jumbo fragments FIFO, and silently drops at `MaxSendQueueSize`

- **Layer**: Link / IWP Session
- **Location**: `llarp/iwp/session.cpp` (`FlushCryptoQueues` / `QueueMessageBuffer`)
- **Shipped**: priority encrypt lane flushed first, bulk fragment interleaving, `+128` TX headroom for `priority > 0`, and counted drops with `MarkBackpressured()`.
- **Milestone 1 mechanism**: XMIT + all fragments went onto a flat FIFO `m_EncryptNext`, and queue-full returned success without queueing.
- **Note**: `EncryptAndSend` still queues handshake, `CLOS`, `PING`, and `NACK` on the priority lane because those are the only callers.
- **Measured impact (`n=2`)**: 0 drops and 0 TCP timeouts across all 32 post-fix fairness tests.

### #4 Remaining — ACK batches share the same OrderedCompletionQueue ticket stream as bulk data batches

- **Severity**: High
- **Layer**: Service / Endpoint & SendContext
- **Location**: `llarp/service/endpoint.cpp:2577` (`Endpoint::FlushPendingTraffic`)
- **Summary**: ACK chunks are dispatched with `RELAY_ACK_PRIORITY`, but allocate tickets from the same per-`ConvoTag` `m_OrderedSend` sequence as already in-flight bulk chunks.
- **Mechanism**: even though `FlushPendingTraffic` dispatches `ackPending` ahead of `dataPending` within one flush, up to `MaxInFlightSendBatchesPerConvo` (8) bulk encryption batches already on worker threads hold lower ticket numbers. Newly arriving ACK batches stall until earlier bulk batches finish crypto. `m_PendingTraffic[remote]` also has no per-remote bound.
- **Recommended fix**: give pure TCP ACK batches a dedicated fast lane or bypass bulk-only ticket dependencies, bound `m_PendingTraffic` per remote with CoDel/tail-drop, and scale/tune the per-convo in-flight batch cap.
- **Expected impact**: primary remaining candidate for residual `N=3..4` skew (`2.16×–7.63×`) and `W=4` `N=4` forward aggregate recovery.

### #5 Remaining — Birthday-paradox intro collisions (72% at N=4, 6 intros) + static single-path pinning

- **Severity**: High
- **Layer**: Service / OutboundContext & PathSet
- **Location**: `llarp/path/pathset.cpp:269` (`PathSet::GetPathByRouter`)
- **Summary**: random intro choice eliminated 100% herding, but 4 clients over 6 intros still collide 72.2% of the time and share one pinned path on `client-inbound`.
- **Mechanism**: with `LLARP_PATH_COUNT = 6`, `P(at least 2 of 4 clients pick the same intro) = 1 - (6*5*4*3)/6^4 = 72.2%`. On `client-inbound`, `Endpoint::FlushPendingTraffic` calls `GetPathByRouter(replyIntro.router)` (`endpoint.cpp:2627`), which returns one cached lowest-latency path for that router. `MarkIntroBad` only fires on hard timeouts/failures.
- **Recommended fix**: spread return flows across multiple inbound paths when available (or key OMH queues by `(PathID, ConvoTag)` on endpoints), and add soft congestion-triggered intro shifting when a client's observed RTT/retransmit rate stays elevated while healthier intros exist.
- **Expected impact**: eliminates the run-to-run variance seen between `S1` (`W=6` fwd `N=4` JFI `0.8560`) and `S2` (`0.6223`).

### #6 Remaining — Static TransitHop pointer sharding and 8-packet Gather bursts

- **Severity**: Medium
- **Layer**: Path / TransitWorker
- **Location**: `llarp/path/transit_hop.cpp:279` (`TransitWorker::Gather`)
- **Summary**: heavy TransitHops can hash onto the same crypto worker shard while other shards sit idle, and Gather submits up to 8-packet bursts into OMH's single FIFO `outboundQueue`.
- **Recommended fix**: use byte-weighted Gather quanta (or smaller 2–4 packet bursts) and optionally balance hop shard assignment by active load rather than raw pointer hash.
- **Expected impact**: reduces relay jitter and smooths bursts entering `OutboundMessageHandler`.

### #7 Remaining — TCP CUBIC slow-start capture over 8-hop overlay BDP

- **Severity**: Medium
- **Layer**: End-to-end / Linux TCP + TUN
- **Location**: `llarp/handlers/tun.cpp:1456` (`TunEndpoint::WriteIPPacket`)
- **Summary**: without per-flow isolation at the remaining shared bottleneck, CUBIC still lets one flow occasionally capture 50–68% of aggregate (`S2` `W=6` fwd `N=3..4`, `W=6` rev `N=3`) when colliding on an intro or Endpoint queue.
- **Recommended fix**: fix remaining bottlenecks #4–#5 first, then evaluate ECN marking or lightweight per-convo pacing at `TunEndpoint` if residual JFI stays below 0.90.
- **Target**: `N=4` JFI `>= 0.90` with `max/min <= 1.8×`; best post-fix `N=4` JFI is `0.8988` (`S2` `W=6` reverse).

## 5. Recommended Execution Order

| Phase | Scope | Target files | Success criteria (`W=4` & `W=6`, `N=4`) |
|---|---|---|---|
| Milestone 1 (Done) | Fairness harness, intro/guard diversity, return ACK classification & priority | `outbound_context.cpp`, `pathbuilder.cpp`, `ip_packet.cpp`, `endpoint.cpp`, `sendcontext.cpp` | 0 drops, 0 timeouts; JFI 0.48–0.76 at `N=4` |
| Fixes 1–3 (Done) | Per-path BQL isolation + CoDel stall-pause + byte-fair DRR; IWP TX priority lane + fragment interleaving + drop accounting | `outbound_message_handler.{hpp,cpp}`, `iwp/session.{hpp,cpp}` | `n=2` mean `N=4` JFI `0.7828` (peak `0.8988`); `N=4` retx `−83.3%` |
| Next: tune + Endpoint (#4) | Relax over-share BQL cap so `W=4` `N=4` forward isn't throttled; separate ACK crypto lane from bulk `m_OrderedSend` tickets | `outbound_message_handler.cpp`, `endpoint.cpp`, `sendcontext.cpp` | Recover `W=4` `N=4` forward aggregate toward `260 Mbps` and hold `N=4` JFI `>= 0.85` |
| Then: intro pinning (#5) | Endpoint per-`(PathID, ConvoTag)` queueing / multi-path return spread + congestion-triggered soft intro shift | `endpoint.cpp`, `outbound_context.cpp`, `pathset.cpp` | Sustain `N=4` JFI `>= 0.90` and `max/min <= 1.8×` across samples |

## 6. Tuning + Fixes 4–6 (`fairness-fixes-4-6-s1.json`) & `TcpExt` Reordering Audit

Implemented:

- **Over-share BQL hysteresis**: `MAX_LINK_INFLIGHT_OVERSHARE = 112` (16-message band above `LINK_BACKPRESSURE_LOW_WATER = 96`, below `MAX_LINK_INFLIGHT_MESSAGES = 128`).
- **Fix #4**: dedicated `m_OrderedAckSend` fast lane in `Endpoint` and `SendContext`, independent `m_InFlightAckBatches`, and per-remote `m_PendingTraffic` cap (`512` bulk + `256` ACK headroom).
- **Fix #5**: distinct pivot selection in `Builder::GetHopsForBuild()`, deterministic multi-path return spread via `PathSet::GetPathByRouterForKey()`, and local `(PathID_t, flowKey)` queueing in `OutboundMessageHandler`.
- **Fix #6**: reduced `TransitWorker::Gather()` and `PathWorker::Wakeup()` `MaxBatchQuantum` from `8` to `4`.

### Results vs Milestone 1 & Fixes 1–3 (`n = 1` sample, 16 runs)

- **Throughput fully recovered (all-time high)**: mean `N=4` aggregate reached **`267.1 Mbps`** (vs `249.3 Mbps` in Fixes 1–3, `260.7 Mbps` in M1); `W=4` `N=4` forward recovered from **`198.1 → 263.8 Mbps`** (`+33.2%`, inbound CPU `288.0%`).
- **`N=4` `RetransSegs` dropped to `96`** (**`−89.5%`** vs Milestone 1's `917`, **`−37.3%`** vs Fixes 1–3's `153.0`).
- **Mean `N=4` JFI**: **`0.7848`** (range `0.7245–0.8244`, `0` drops, `0` `TCPTimeouts`).

### `TcpExt` Reordering Findings (Next Follow-Up Target)

Adding `TCPDSACKRecv`, `TCPFastRetrans`, `TCPSACKReorder`, and `TCPTSReorder` to `contrib/docker/testnet/fairness-bench.py` separated CoDel BDP-OOO from genuine packet reordering:

- **CoDel BDP-OOO baseline**: clean `N=1` forward runs (`W=4`, `W=6`) recorded `dsack = 0`, `ts_reorder = 0`, and `232–245` `TCPOFOQueue` per `RetransSegs` — pure single-packet CoDel head-drop BDP holes.
- **Spurious reordering drives residual multi-client & reverse skew**: across all 16 runs, **`476 / 712` (`66.9%`)** of `TCPFastRetrans` were **spurious** (`TCPDSACKRecv`), with `TCPSACKReorder = 709` and `TCPTSReorder = 262`. Spikes hit `261 / 266` (`98.1%`) on `W=6` reverse `N=2`, `130 / 156` (`83.3%`) on `W=4` reverse `N=3`, and `10 / 10` (`100%`) on `W=6` forward `N=4`.
- **Root causes to fix next**:
  1. `iwp::Session::FlushCryptoQueues` (`llarp/iwp/session.cpp:811-820`) interleaves fragments round-robin across `m_EncryptBulkMsgs` regardless of flow/path, letting shorter messages overtake earlier multi-fragment messages on RX.
  2. `iwp::Session::maybe_queue_verify` (`llarp/iwp/session.cpp:1816-1836`) delivers completed RX messages strictly in completion order rather than `rxid` order, and missing fragments wait on 200–300ms timers instead of fast fragment-gap NACKs.
  3. After eliminating IWP reordering, evaluate ECN marking or CoDel `target` tuning to shrink the ~250-segment BDP-OOO floor.

## 7. HEAD `cdc5ac3fb`: Contiguous IWP TX + 1-bit Tunnel CE (`n = 2`)

Rebuilt `llarp:testnet` from HEAD `cdc5ac3fb` (`Dockerfile.testnet`, Debian `stable-slim` `RelWithDebInfo`) and ran **`n = 2` independent multi-client fairness sweeps** (`contrib/docker/testnet/fairness-bench.py --workers 4 6 --clients 4 --duration 10 --reverse`) on `2026-12-27`.

HEAD includes:

- **`3d1396f0c`**: emit IWP bulk fragments contiguously in TXID order.
- **`3dff66a98`**: 1-bit tunnel CE on relay `v=1` (`Y[31]` MSB). CoDel marks v=1 frames while sojourn stays below `CODEL_ECN_DROP_CEILING = 250ms` and drops above that ceiling. `TunnelCEMixer` applies random packet/time deferral (`maxDeferPackets = 3`, `maxDeferDelay = 15ms`) and randomized `50–100ms` coalescing. Egress `ApplyTunnelECN(true)` marks ECT inner IP CE and drops Not-ECT on CE. Origins emit v=1 only when every hop RC is `>= 0.13.0`.

### Headline vs Fixes 4–6 and IWP-order (`n = 2` Mean, `S1 / S2`)

| Metric | Fixes 4–6 (`n=1`) | IWP-order Mean (`n=2`) | HEAD Mean (`n=2`) | HEAD `S1` / `S2` |
|---|---:|---:|---:|---:|
| Mean `N=1` aggregate (Mbps) | 215.8 | 185.7 | **215.1** | 204.5 / 225.8 |
| Mean `N=4` aggregate (Mbps) | **267.1** | 236.2 | **258.0** | 254.1 / 261.9 |
| Mean `N=4` JFI | **0.7848** | 0.7420 | 0.6731 | 0.6849 / 0.6613 |
| Mean `N=3..4` JFI | **0.7761** | 0.7418 | 0.6866 | 0.7008 / 0.6724 |
| Mean `N=4` `max/min` ratio | **5.13×** | 5.00× | 6.73× | 6.36× / 7.11× |
| Worst `N=4` JFI | 0.7245 | 0.6276 | 0.5667 | 0.5667 / 0.5804 |
| Mean `N=4` `RetransSegs` / sweep | **96** | 992.0 | 307.5 | 105 / 510 |
| Mean total `RetransSegs` / sweep | 740 | 1,225.0 | **511.5** | 308 / 715 |
| `TCPDSACKRecv` / `TCPFastRetrans` | 476 / 712 (66.9%) | 450 / 2,393 (18.8%) | 650 / 962 (67.6%) | 127/277 · 523/685 |
| Packet drops / TCP timeouts | 0 / 0 | 0 / 0 | **0 / 0** (32 runs) | 0/0 · 0/0 |

HEAD recovered single-stream and `N=4` throughput to the Fixes 4–6 band (`N=1` **215.1** vs `215.8 Mbps`; `N=4` **258.0** vs `267.1 Mbps`, `−3.4%`) after the IWP-order throughput dip (`N=4` `236.2 Mbps`). Mean total retransmits fell to **`511.5` / sweep**, the lowest `n=2` total in this series. `N=4` fairness moved the other way: mean JFI **`0.6731`**, with winner shares of `49–62%` on most `N=4` runs and two capture events (`S1` `W=4` reverse `N=4` `out2` `168.2 Mbps` / `62.4%`, JFI `0.5667`; `S2` `W=6` reverse `N=4` `out3` `167.7 Mbps` / `61.3%`, JFI `0.5804`).

### Multi-Client Fairness (`CLIENT_OUTBOUND_COUNT=4`, Forward & Reverse, `n = 2` Mean + `S1 / S2`)

| Workers | Dir | N | Mean Agg (Mbps) | `S1 / S2` Agg | Mean JFI | `S1 / S2` JFI | Mean Max/Min (`S1 / S2`) | Mean Retx (`S1 / S2`) | TO / Drops |
|---:|---|---:|---:|---:|---:|---:|---:|---:|---:|
| 4 | forward | 1 | **206.2** | 193.9 / 218.6 | 1.0000 | 1.0000 / 1.0000 | 1.00× (1.00 / 1.00) | 7.5 (8 / 7) | 0 / 0 |
| 4 | forward | 2 | **240.2** | 231.3 / 249.1 | 0.7429 | 0.7854 / 0.7004 | 3.99× (3.19 / 4.78) | 7.5 (4 / 11) | 0 / 0 |
| 4 | forward | 3 | **236.3** | 226.1 / 246.5 | 0.7306 | 0.8518 / 0.6094 | 4.11× (3.26 / 4.95) | 10.0 (12 / 8) | 0 / 0 |
| 4 | forward | 4 | **237.5** | 226.4 / 248.6 | **0.7201** | 0.8123 / 0.6279 | 6.69× (5.04 / 8.33) | 36.5 (9 / 64) | 0 / 0 |
| 4 | reverse | 1 | **209.4** | 201.8 / 216.9 | 1.0000 | 1.0000 / 1.0000 | 1.00× (1.00 / 1.00) | 6.0 (6 / 6) | 0 / 0 |
| 4 | reverse | 2 | **225.2** | 217.4 / 233.0 | **0.8730** | 0.7784 / 0.9677 | 2.37× (3.29 / 1.45) | 8.5 (14 / 3) | 0 / 0 |
| 4 | reverse | 3 | **241.9** | 244.3 / 239.4 | 0.6828 | 0.5847 / 0.7810 | 6.72× (9.77 / 3.67) | 14.0 (15 / 13) | 0 / 0 |
| 4 | reverse | 4 | **265.6** | 269.4 / 261.8 | **0.6444** | 0.5667 / 0.7222 | 7.50× (8.29 / 6.71) | 39.5 (47 / 32) | 0 / 0 |
| 6 | forward | 1 | **220.0** | 204.4 / 235.6 | 1.0000 | 1.0000 / 1.0000 | 1.00× (1.00 / 1.00) | 4.0 (4 / 4) | 0 / 0 |
| 6 | forward | 2 | **245.6** | 225.9 / 265.3 | 0.8546 | 0.9384 / 0.7707 | 2.54× (1.69 / 3.40) | 9.0 (8 / 10) | 0 / 0 |
| 6 | forward | 3 | **258.0** | 257.3 / 258.6 | 0.7712 | 0.8050 / 0.7373 | 4.21× (4.38 / 4.03) | 14.0 (12 / 16) | 0 / 0 |
| 6 | forward | 4 | **260.1** | 256.6 / 263.6 | **0.6948** | 0.6747 / 0.7149 | 6.09× (6.56 / 5.62) | 59.5 (34 / 85) | 0 / 0 |
| 6 | reverse | 1 | **224.9** | 217.8 / 232.1 | 1.0000 | 1.0000 / 1.0000 | 1.00× (1.00 / 1.00) | 61.0 (92 / 30) | 0 / 0 |
| 6 | reverse | 2 | **248.3** | 249.0 / 247.7 | 0.7372 | 0.6679 / 0.8066 | 4.35× (5.78 / 2.92) | 22.0 (19 / 25) | 0 / 0 |
| 6 | reverse | 3 | **256.4** | 257.7 / 255.0 | 0.6156 | 0.6252 / 0.6060 | 5.64× (5.63 / 5.65) | 40.5 (9 / 72) | 0 / 0 |
| 6 | reverse | 4 | **268.8** | 264.0 / 273.5 | **0.6332** | 0.6860 / 0.5804 | 6.65× (5.55 / 7.76) | 172.0 (15 / 329) | 0 / 0 |

### Winner Share (`N=3..4`)

| Sample & Sweep | N=3 splits (Mbps) | N=3 winner | N=3 JFI | N=4 splits (Mbps) | N=4 winner | N=4 JFI |
|---|---|---|---:|---|---|---:|
| `S1` W=4 forward | `93.1`, `31.2`, `101.8` | out3 (45.0%) | 0.8518 | `19.0`, `57.9`, `53.7`, `95.8` | out4 (42.3%) | 0.8123 |
| `S2` W=4 forward | `175.2`, `35.9`, `35.4` | out1 (71.1%) | 0.6094 | `39.7`, `49.3`, `17.1`, `142.5` | out4 (57.3%) | 0.6279 |
| `S1` W=6 forward | `132.6`, `94.4`, `30.3` | out1 (51.5%) | 0.8050 | `28.6`, `76.0`, `131.9`, `20.1` | out3 (51.4%) | 0.6747 |
| `S2` W=6 forward | `39.2`, `157.8`, `61.6` | out2 (61.0%) | 0.7373 | `129.2`, `23.0`, `34.8`, `76.6` | out1 (49.0%) | 0.7149 |
| `S1` W=4 reverse | `18.1`, `176.8`, `49.4` | out2 (72.4%) | 0.5847 | `45.1`, `168.2`, `35.8`, `20.3` | out2 (62.4%) | 0.5667 |
| `S2` W=4 reverse | `37.5`, `137.5`, `64.4` | out2 (57.4%) | 0.7810 | `66.5`, `129.5`, `46.5`, `19.3` | out2 (49.5%) | 0.7222 |
| `S1` W=6 reverse | `46.2`, `179.6`, `31.9` | out2 (69.7%) | 0.6252 | `25.2`, `23.5`, `130.4`, `84.9` | out3 (49.4%) | 0.6860 |
| `S2` W=6 reverse | `32.2`, `41.0`, `181.8` | out3 (71.3%) | 0.6060 | `48.6`, `21.6`, `167.7`, `35.6` | out3 (61.3%) | 0.5804 |

### Diagnostic Takeaways

- **Throughput recovered after IWP-order**: mean `N=1` `185.7 → 215.1 Mbps` and mean `N=4` `236.2 → 258.0 Mbps`. `W=6` reverse `N=4` aggregate returned to **`268.8 Mbps`** (Fixes 4–6: `273.4`). `W=4` forward `N=4` averaged **`237.5 Mbps`** (`226.4 / 248.6` vs Fixes 4–6 `263.8`).
- **`N=4` fairness is the open regression**: mean JFI `0.7848 → 0.6731`, mean `max/min` `5.13× → 6.73×`. Capture still flips winners inside one testnet instance (`S2` `W=4` forward: `out1` `175.2 Mbps` at `N=3`, then `out4` `142.5 Mbps` at `N=4`).
- **Retransmits concentrate on reverse `W=6`**: `S1` `W=6` reverse `N=1` recorded `92` `RetransSegs` with `83` `TCPDSACKRecv` and `82` `TCPTSReorder` on a single stream. `S2` `W=6` reverse `N=4` recorded `329` retransmits (`315` DSACK, `311` TS reorder) and accounts for most of `S2`'s `510` `N=4` retransmits. Across both HEAD sweeps, **`650 / 962` (`67.6%`)** of `TCPFastRetrans` were DSACK-confirmed spurious, matching the Fixes 4–6 reordering share (`66.9%`).
- **CE marking left `N=4` JFI below both prior baselines on this harness**. CoDel now signals congestion on v=1 paths by marking CE below `250ms` sojourn, and Linux TCP on the testnet is ECT-capable, so CE can shrink CUBIC windows while CoDel keeps the packet. The measured `N=4` JFI of `0.6731` and residual reverse DSACK/TS-reorder spikes show remaining IWP/path reordering and CUBIC capture still set `N=3..4` share.
- **Startup readiness stayed variable**: `S1` ready times `132.7s / 43.8s / 20.1s / 17.9s` (`W=4` fwd/rev, `W=6` fwd/rev); `S2` `17.0s / 113.1s / 82.3s / 67.7s`.

Target remains `N=4` JFI `>= 0.90` with `max/min <= 1.8×`. Best HEAD `N=4` JFI is `0.8123` (`S1` `W=4` forward).

## Reproducing

```bash
podman build -f Dockerfile.testnet -t llarp:testnet .
python3 contrib/docker/testnet/fairness-bench.py --workers 4 6 --clients 4 --duration 10 --reverse --out docs/testnet-benchmark/fairness-ecn-s2.json
```

## 8. Phase 0–4 Instrumentation, IWP Ordering/Gap Recovery & Round-Robin Sharding (`c6878d903`)

Raw data:

- Phase 0 baseline (`90d24f348` + telemetry, `N=4` only): `phase0-default-ecn.json`
- Phases 1–4 (`c6878d903`, `N=4` only): `phase1-4-n4.json`

### Key Corrections From Phase 0 Telemetry

1. **`net.ipv4.tcp_ecn = 2` inside testnet containers** (passive only; client `sysctl -w net.ipv4.tcp_ecn=1` returns `permission denied` without compose `sysctls:`). Prior assumption in Section 7 that testnet TCP flows were ECT-capable was incorrect.
2. **CoDel and ECN never fired** across all 8 sweeps (**0** `codel_drop`, **0** `ecn_trig`, **0** `ecn_emit`, **0** `ecn_supp`, **0** `TCPDeliveredCE` over >15M sent messages). The `cdc5ac3fb` JFI regression was **not** caused by ECN marking; `bp_stalls` (`15.6k–28.4k` per sweep) dominates instead of sustained `>= 10ms` for `100ms` CoDel sojourn.
3. **`fairness-iwp-contiguous-s1.json` already showed `W=6 N=4` JFI at `0.6319`** before ECN (`3dff66a98`) landed.

### Changes Shipped (`c5015185a`, `5180dfec6`, `c6878d903`)

- **Telemetry & CoDel guard (`c5015185a`)**: added `codelEcnEmitted`, `codelEcnSuppressed`, `totalDroppedRX`, `m_PendingTrafficDrops`, change-gated `[OMH_STATS]`/`[IWP_STATS]`/`[EP_STATS]` logging, and `fairness-bench.py` support for `tcp_ecn`, `TCPDeliveredCE`, per-stream `iperf3 -J` metrics, and `--n-only`. Counted `smallPacketProtected` against `MaxCoDelDropsPerTurn`.
- **IWP ordering & gap recovery (`5180dfec6`)**: prevented `EncryptWorker` `udp_sendmmsg` calls from overtaking deferred `SendRemainingAsync` tails on `would_block` via lock-free `m_DeferredUDPCount`, accounted `res.error` as `totalDroppedTX` + `MarkBackpressured()`, added `25ms`-rate-limited selective gap `eACKS` on missing lower fragments, lowered `ShouldRespondToNACK()` cooldown from `300ms` to `50ms`, and counted `m_RXMsgs` drops.
- **Endpoint & worker sharding (`c6878d903`)**: bounded outbound-session-establishment `m_PendingTraffic` with `m_PendingTrafficDrops`, aligned `SendContext::EncryptAndSendTo()` to `GetPathByRouterForKey()`, and replaced static `ShardForPointer()` with immutable atomic round-robin shard assignment in `PathWorker` and `TransitWorker`.

### `N=4` Results: Phase 0 (`90d24f348`) vs Phases 1–4 (`c6878d903`)

| Workers | Dir | P0 Agg | **P1–4 Agg** | P0 JFI | **P1–4 JFI** | P0 Ratio | **P1–4 Ratio** | P0 Retx / DSACK | **P1–4 Retx / DSACK** | P0 Reord (SACK/TS) | **P1–4 Reord (SACK/TS)** | P0 `omh.tail` | **P1–4 `omh.tail`** | P0 `bp_stalls` | **P1–4 `bp_stalls`** |
|---:|---|---:|---:|---:|---:|---:|---:|---|---|---|---:|---:|---:|---:|---:|
| 4 | forward | 280.2 | 242.6 | 0.6337 | **0.6511** | 8.86× | **7.47×** | 194 / 23 | **9 / 2** | 148 / 21 | **3 / 0** | 162 | **0** | 23,307 | **22,205** |
| 4 | reverse | 277.8 | **303.5** | 0.5792 | **0.6806** | 7.70× | **7.41×** | 22 / 7 | 35 / 28 | 554 / 8 | **360 / 29** | 0 | **0** | 28,437 | **23,792** |
| 6 | forward | 259.3 | **308.0** | 0.7647 | 0.6809 | 5.86× | 7.31× | 16 / 3 | **12 / 3** | 16 / 4 | **14 / 1** | 8 | **0** | 17,851 | **15,647** |
| 6 | reverse | 284.0 | **313.1** | 0.7037 | 0.6026 | 6.34× | 7.16× | 24 / 10 | **16 / 2** | 331 / 8 | **15 / 1** | 0 | **0** | 25,517 | **22,728** |

- **All-time high throughput**: mean `N=4` aggregate rose **`275.3 → 291.8 Mbps`** (`+6.0%`), peaking at **`313.1 Mbps`** (`W=6` reverse).
- **Zero `OMH` / `IWP` drops**: `omh.tail` fell `170 → 0`, `codel_drop = 0`, `iwp = 0/0/0`. Only `W=6` reverse recorded `ep.pending_drops = 14`.
- **Reordering & retransmits slashed**: total `RetransSegs` dropped **`256 → 72`** (`−71.9%`); `TCPSACKReorder` dropped **`1,049 → 392`** (`−62.6%`, with `W=4` forward `148 → 3` and `W=6` reverse `331 → 15`).
- **Remaining open target (`N=4` JFI `>= 0.90`, `max/min <= 1.8×`)**: even with zero link/queue drops and near-zero reordering, `N=4` JFI remains `0.6026–0.6809` (`7.16×–7.47×`, slowest flow `17.5–26.1 Mbps` vs winner `130.7–187.0 Mbps`), confirming the remaining gap is driven by shared-path / intro-collision capture and TCP CUBIC / ACK-clock scheduling rather than packet loss or IWP reordering.

## 9. Root-Cause Breakthrough: Containers Were Running BBRv1, Not CUBIC (`phase5-cubic-n4.json`)

Live `ss -tin` sampling during a `W=4 N=4` forward run revealed **`net.ipv4.tcp_congestion_control = bbr`** (inherited from the host kernel), **not CUBIC**. Every prior sweep in this report was hitting classic **BBRv1 high-`minRTT` flow capture**:

- In a single `W=4 N=4` forward run, `ss -tin` captured:
  - `out3`: `minrtt=16.011ms`, `cwnd=1474`, `bw=264.5 Mbps` → **`212.8 Mbps`** (`2` retx)
  - `out1`: `minrtt=6.817ms`, `cwnd=154`, `bw=64.6 Mbps` → **`69.2 Mbps`** (`1` retx)
  - `out2`: `minrtt=4.461ms`, `cwnd=40`, `bw=13.9 Mbps` → **`19.6 Mbps`** (`4` retx)
  - `out4`: `minrtt=1.643ms`, `cwnd=30`, `bw=9.6 Mbps` → **`20.8 Mbps`** (`0` retx)
- Because BBRv1 holds `RTprop` for 10s, the flow measuring the highest initial `minrtt` gets `cwnd = 2 × BtlBw × RTprop` and starves lower-`minrtt` flows (whose `cwnd` shrinks monotonically with zero retransmits as their `delivery_rate` falls).

### Same-Instance Back-to-Back A/B (`W=4 N=4`, Zero Code Changes)

| CC | Dir | Agg (Mbps) | Splits (Mbps) | JFI | Ratio | OOO | Retx / DSACK |
|---|---|---:|---|---:|---:|---:|---|
| `bbr` | forward | 299.3 | `[45.7, 21.1, 196.3, 36.2]` | 0.5285 | 9.30× | 2,623 | 15 / 9 |
| `bbr` | reverse | 299.1 | `[63.5, 23.3, 170.8, 41.5]` | 0.6305 | 7.33× | 6,501 | 16 / 3 |
| **`cubic`** | forward | 293.8 | `[53.7, 61.6, 84.1, 94.4]` | **0.9522** | **1.76×** | 7,462 | 46 / 2 |
| **`cubic`** | reverse | 291.7 | `[51.3, 76.0, 96.3, 68.1]` | **0.9531** | **1.88×** | 3,557 | 141 / 2 |

### Controlled `--cc cubic` Sweep (`c6878d903`, `phase5-cubic-n4.json`)

| Workers | Dir | CC | Agg (Mbps) | Splits (Mbps) | **JFI** | **Ratio** | Retx / Fast / DSACK | Reord (SACK/TS) | `omh.tail` | `ecn` (trig/emit/supp) | `bp_stalls` | `iwp` / `ep` drops |
|---:|---|---|---:|---|---:|---:|---|---|---:|---|---:|---|
| 4 | forward | `cubic` | 283.5 | `[84.3, 52.5, 58.4, 88.3]` | **0.9536** | **1.68×** | 83 / 81 / 20 | 4 / 17 | 50 | 0 / 0 / 0 | 11,645 | 0 / 0 |
| 4 | reverse | `cubic` | **302.8** | `[103.0, 33.9, 50.1, 115.8]` | **0.8282** | 3.42× | 15 / 13 / 2 | 27 / 3 | 0 | 1 / 7 / 5 | 25,255 | 0 / 0 |
| 6 | forward | `cubic` | **321.7** | `[82.0, 49.1, 117.6, 73.0]` | **0.9144** | **2.40×** | 192 / 188 / 3 | 9 / 0 | 181 | 3 / 9 / 8 | 28,443 | 0 / 0 |
| 6 | reverse | `cubic` | **312.3** | `[111.8, 94.8, 39.3, 66.4]` | **0.8886** | **2.84×** | 185 / 180 / 4 | 3 / 0 | 168 | 1 / 8 / 5 | 26,172 | 0 / 0 |

- **Mean `N=4` JFI (`cubic` vs `bbr` `phase1-4-n4.json`)**: **`0.6538 → 0.8962`** (**`+0.2424`**; `W=4 fwd` **`0.9536` / `1.68×`**; `W=6 fwd` **`0.9144`**).
- **Mean `N=4` `max/min` ratio**: **`7.34× → 2.59×`** (`−64.7%`).
- **Mean `N=4` aggregate throughput**: **`291.8 → 305.1 Mbps`** (new all-time high, peaking at **`321.7 Mbps`** on `W=6` forward).
- **Loss accounting closes**: on `W=6` forward (`retx=192`), `omh.tail=181` + `ecn_emit=9` (Not-ECT egress drops because `tcp_ecn=2`) accounts for ~190/192 retransmits, with `0` `IWP` drops, `0` `ep.pending_drops`, `0` kernel drops, and `0` `TCPTimeouts`.
- **Reproducibility**: `fairness-bench.py` now records `tcp_cc` and accepts `--cc <algo>` (`iperf3 -C`).

### Updated Status of #7

- **Under CUBIC**: the overlay fairness fixes achieve **`0.8962` mean `N=4` JFI** (`0.9536` / `1.68×` on `W=4` forward, **`305.1 Mbps`** mean aggregate, **0** timeouts / **0** link drops).
- **Under BBRv1**: high-`minRTT` flow capture dominates whenever flows share a standing queue exceeding `minrtt` (a known BBRv1 property; mitigation requires either BBRv2/v3 on endpoints or keeping standing queue delay below `minrtt` via smaller `MAX_LINK_INFLIGHT_MESSAGES` / AQM).

## 10. Post-PR #111 + IWP Intro Hardening Verification (`4d0a58f0e`, `n = 12` Over 6 Hours)

Rebuilt `llarp:testnet` from `4d0a58f0e` (`2026-12-28-hotfixes`: PR #111 dev review fixes `95928c792` + IWP multi-bucket `(ip + intro)` replay filter with rotating salt and `30/min` per-IP intro rate limiter) and collected **`n = 12` independent controlled `--cc cubic` `N=4` sweeps** (**48 `iperf3` `N=4` tests total**) spaced every ~30 minutes over 6 hours on `2026-12-28` (`hotfixes-cubic-n4.json` and `hotfixes-cubic-n4-s2.json` through `hotfixes-cubic-n4-s12.json`).

Values are **Median** (`Mean`; `Min–Max`) across `n = 12` samples per row.

| Workers | Dir | Ready (s) | Agg (Mbps) | **JFI** | **Max/Min Ratio** | Mean Retx (`Min–Max`) | `DSACK / Fast` | Total `omh.tail` | Mean `bp_stalls` | `iwp` / `ep` / TO / Drops |
|---:|---|---:|---:|---:|---:|---:|---:|---:|---:|---|
| 4 | forward | **83.0** (83.4; 32.8–136.4) | **248.9** (247.1; 218.9–262.9) | **0.9430** (0.9411; 0.8605–0.9898) | **2.00×** (1.98×; 1.34×–2.76×) | 37.2 (28–65) | 108 / 425 | 0 | 6,126 | 0 / 0 / 0 / 0 |
| 4 | reverse | **67.9** (69.7; 5.0–185.3) | **250.3** (248.3; 199.8–276.8) | **0.9591** (0.9457; 0.8725–0.9896) | **1.71×** (1.97×; 1.30×–3.69×) | 53.2 (26–252) | 95 / 621 | 241 | 10,795 | 0 / 0 / 0 / 0 |
| 6 | forward | **33.8** (51.1; 16.2–133.9) | **251.2** (243.8; 184.0–270.5) | **0.9331** (0.9276; 0.8220–0.9876) | **2.07×** (2.09×; 1.36×–2.96×) | 40.1 (31–71) | 130 / 466 | 0 | 3,172 | 0 / 0 / 0 / 0 |
| 6 | reverse | **70.7** (79.0; 22.9–148.5) | **256.4** (252.8; 195.8–278.6) | **0.9534** (0.9494; 0.8836–0.9938) | **1.79×** (1.87×; 1.23×–3.14×) | 36.9 (27–49) | 121 / 429 | 0 | 7,181 | 0 / 0 / 1 / 0 |

### 6-Hour Aggregate (`n = 12`, 48 Tests) vs `phase5-cubic-n4.json` (`4d0580d6b`)

- **Sustained `N=4` fairness above target**: overall median JFI **`0.9517`** (mean **`0.9409`**, range `0.8220–0.9938`, vs `0.8962` in `phase5-cubic-n4.json`), with **`41 / 48` (`85.4%`)** tests meeting `JFI >= 0.90`. Overall median `max/min` ratio **`1.81×`** (mean **`1.98×`**, range `1.23×–3.69×`, vs `2.58×` in `phase5-cubic-n4.json`), with **`24 / 48` (`50.0%`)** tests meeting `<= 1.8×` and both reverse configs under `1.8×` median (`1.71×` at `W=4`, `1.79×` at `W=6`).
- **Near-zero loss and low spurious reordering**: across all 48 tests, **`0`** `IWP` drops, **`0`** `ep.pending_drops`, **`0`** kernel UDP/TUN/`eth0` drops, and **`1`** `TCPTimeouts` total (`s4` `W=6` rev). Mean `RetransSegs` / sweep fell **`475 → 167.5`** (`−64.7%`), mean `omh.tail` / sweep fell **`399 → 20.1`** (`−95.0%`, `0` on 46 of 48 tests), and `TCPDSACKRecv / TCPFastRetrans` stood at **`454 / 1,941` (`23.4%`)** (down from `67.6%` in Section 7).
- **No startup regression from `30/min` per-IP intro rate limiting**: median readiness **`69.2s`** (mean **`70.8s`**, range `5.0s–185.3s`, vs `111.8s` mean in `phase5-cubic-n4.json`), confirming normal full-mesh relay + client handshakes stay well below the per-IP intro cap.
- **Aggregate throughput**: overall median **`251.4 Mbps`** (mean **`248.0 Mbps`**, range `184.0–278.6 Mbps`) vs `305.1 Mbps` in `phase5-cubic-n4.json` (`−18.7%` mean across the combined PR #111 `95928c792` + `4d0a58f0e` delta).
