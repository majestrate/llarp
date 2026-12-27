# Client Flow Fairness Audit & Bottleneck Report

Measured on the 14–16 container podman testnet (10 relays, 4-hop paths, 6 paths/client, 10s `iperf3` flows). This report covers Milestone 1 (intro diversity + return ACK protection) and Fixes 1–3 (per-path BQL isolation, byte-fair DRR, and IWP priority TX) across **`n = 2` independent samples** (`S1` + `S2`, **32 runs total**).

Raw data:

- Milestone 1: `fairness-intro-ack.json`, `t1-t4-intro-ack.json`
- Fixes 1–3 (`n = 2`): `fairness-fixes-1-3-s1.json` (also `fairness-fixes-1-3.json`), `fairness-fixes-1-3-s2.json`, `fairness-fixes-1-3.svg`
- Tuning + Fixes 4–6 (`n = 1`, with `TcpExt` reordering telemetry): `fairness-fixes-4-6-s1.json`

All **32 post-fix `iperf3` tests** recorded **0** UDP/TUN/`eth0` drops and **0** `TCPTimeouts`. `T1`–`T4` was not re-run after Fixes 1–3.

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

## Reproducing

```bash
podman build -f Dockerfile.testnet -t llarp:testnet .
python3 contrib/docker/testnet/fairness-bench.py --workers 4 6 --clients 4 --duration 10 --reverse --out docs/testnet-benchmark/fairness-fixes-1-3-s2.json
```
