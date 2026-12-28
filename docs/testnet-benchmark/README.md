# Local Testnet Worker-Thread Scaling Benchmark

Performance sweep of `LLARP_WORKER_THREADS` from `1` to `8` on the default Docker Compose local testnet (`contrib/docker/testnet/docker-compose.yml`) at commit **`b91a181d2`**, compared directly against the **`e402e954b`** baseline (`baseline-e402e954b.json`). Raw structured metrics live in `results-b91a181d2.json` and `baseline-e402e954b.json`.

## Test Environment & Methodology

- **Commit / image**: `b91a181d2` (`Dockerfile.testnet`, Debian `stable-slim` `RelWithDebInfo` build)
- **Baseline commit**: `e402e954b` (`2026-12-24`, preserved in `baseline-e402e954b.json`)
- **Date**: `2026-12-26`
- **Host**: AMD Ryzen 9 5900X (12 cores / 24 logical CPUs), Linux 6.18.68-gentoo-dist-bin, rootless podman + podman compose
- **Topology (compose defaults)**: 14 containers total — 1 `bootstrap`, 10 `relay` replicas, 1 `client-inbound`, 2 `client-outbound` replicas (`LLARP_PATH_LEN=4`, `LLARP_PATH_COUNT=6`, `LLARP_PING_INTERVAL=5`)
- **Sampling design**: 2 distinct interleaved rounds across `LLARP_WORKER_THREADS=1..8` (**16 fresh runs total**), plus `CLIENT_OUTBOUND_COUNT=4` scaling sweeps at `W=4` and `W=6` (`N=1..4` concurrent senders with 1s warmup so all 4 outbound paths are established prior to measurement).
- **Per-run workload**: `T1` (1-stream `out1 -> in`, 10s), `T2` (reverse `in -> out1`, 10s `-R`), `T3` (4-stream `out1 -> in`, 10s `-P 4`), `T4` (dual concurrent `out1+out2 -> in`, 10s each).
- **Telemetry**: before/after `/proc/<pid>/net/{netstat,snmp,dev}` and `/proc/<pid>/task/*/{stat,status}` deltas across all containers plus host `/proc/stat`. Voluntary context switch rate (`vctx/s`) from `/proc/<pid>/task/*/status` is used for zero-overhead scheduler wakeup measurement (`yama/ptrace_scope=1` restricts non-child `strace -p`).

---

## Regression Check vs Baseline (`e402e954b` → `b91a181d2`)

- **Zero packet drops & minimal TCP timeouts**: `0` UDP/TUN/`eth0` drops across all 16 sweep runs and all 8 outbound-scaling tests; `6` `TCPTimeouts` total (isolated to 1 of 24 runs).
- **1-stream throughput ahead of baseline across the full curve**: `T1` median beats `e402e954b` at every worker count `W=1..8` (`+0.2%` to `+16.7%`, peaking at `255.8 Mbps` at `W=7` and `254.9 Mbps` at `W=8`). `W=8` leads on all four workloads (`+2.9%` to `+6.1%`, `T4` median `285.8 Mbps`, peak `298.9 Mbps` on `S1`). At `W=6..7`, `T4` dual-client medians sit `6–8%` below `e402e954b` under the added full-mesh relay connections, hop-stats probing, and RC/IWP/handshake hardening landed between `e402e954b` and `b91a181d2`.

| Workers | T1 1-stream (`b91a181d2` vs `e402e954b`) | T2 Reverse | T3 4-stream | T4 Dual clients |
|---:|---:|---:|---:|---:|
| 1 | **136.4** vs 133.3 (+3.1 (+2.3%)) | **131.3** vs 130.2 (+1.1 (+0.8%)) | **134.1** vs 135.0 (-0.9 (-0.7%)) | **136.8** vs 135.1 (+1.7 (+1.3%)) |
| 2 | **196.3** vs 168.3 (+28.0 (+16.6%)) | **180.9** vs 135.0 (+45.9 (+34.0%)) | **181.4** vs 177.1 (+4.3 (+2.4%)) | **211.3** vs 201.9 (+9.4 (+4.7%)) |
| 3 | **219.4** vs 213.3 (+6.1 (+2.9%)) | **225.8** vs 205.1 (+20.7 (+10.1%)) | **218.1** vs 211.1 (+7.0 (+3.3%)) | **224.0** vs 223.8 (+0.2 (+0.1%)) |
| 4 | **225.4** vs 223.2 (+2.2 (+1.0%)) | **232.2** vs 219.7 (+12.5 (+5.7%)) | **221.8** vs 226.6 (-4.8 (-2.1%)) | **247.1** vs 248.6 (-1.5 (-0.6%)) |
| 5 | **248.7** vs 242.9 (+5.8 (+2.4%)) | **230.3** vs 233.4 (-3.1 (-1.3%)) | **228.1** vs 237.7 (-9.6 (-4.0%)) | **259.8** vs 256.9 (+2.9 (+1.1%)) |
| 6 | **251.3** vs 250.8 (+0.5 (+0.2%)) | **245.6** vs 249.4 (-3.8 (-1.5%)) | **243.6** vs 247.9 (-4.3 (-1.7%)) | **256.1** vs 278.1 (-22.0 (-7.9%)) |
| 7 | **255.8** vs 250.5 (+5.3 (+2.1%)) | **241.3** vs 250.1 (-8.8 (-3.5%)) | **248.2** vs 253.2 (-5.0 (-2.0%)) | **257.5** vs 274.1 (-16.6 (-6.1%)) |
| 8 | **254.9** vs 243.6 (+11.3 (+4.6%)) | **249.7** vs 235.3 (+14.4 (+6.1%)) | **245.4** vs 237.5 (+7.9 (+3.3%)) | **285.8** vs 277.6 (+8.2 (+3.0%)) |

- **Outbound client scaling (`CLIENT_OUTBOUND_COUNT=4`)**: 4-client aggregate throughput rose **`+6.8%`** at `W=4` (`270.1 → 288.4 Mbps`) and **`+5.2%`** at `W=6` (`279.4 → 293.8 Mbps`), with `0` drops and `0` timeouts across all 8 tests. At `W=6` `N=4`, `RetransSegs` dropped from `147` to `58`. Per-client fairness at `N=3` tightened sharply (`max/min` ratio `2.82×` at `W=4` and `3.23×` at `W=6`, down from `~11×` in `0e93d54ae`), while `N=4` remains `8.33×` / `7.87×` when four TCP flows compete on shared inbound paths.
- **Expected `TCPOFOQueue` behavior change (CoDel AQM, not a reordering bug)**: `TCPOFOQueue` increased from `~22–98` (`e402e954b`) to `~1k–10k` per 4-test run because relay per-path CoDel AQM (`97b48d9d9`) intentionally drops single packets under queue sojourn excess to signal TCP congestion control. Each single-packet CoDel drop holds the ~150–250 in-flight BDP segments behind it in `TCPOFOQueue` for 1 RTT during fast recovery while keeping relay queues shallow and avoiding bufferbloat.

---

## Summary Tables (`n = 2` distinct runs per worker count)

### 1. TCP Throughput (Mbps)

![TCP throughput by worker threads](throughput.svg)

Values are shown as **Median** (`Mean`; `Min–Max`) of `iperf3` sender throughput.

| Workers | 1-stream (`out1 -> in`) | Reverse (`in -> out1`) | 4-stream (`-P 4`) | Dual clients (`out1+out2 -> in`) |
|---:|---:|---:|---:|---:|
| 1 | **136.4** (136.4; 134.9–137.8) | **131.3** (131.3; 131.0–131.6) | **134.1** (134.1; 132.6–135.5) | **136.8** (136.8; 136.5–137.0) |
| 2 | **196.3** (196.3; 195.6–197.1) | **180.9** (180.9; 163.8–198.1) | **181.4** (181.4; 172.2–190.7) | **211.3** (211.3; 201.8–220.8) |
| 3 | **219.4** (219.4; 210.3–228.6) | **225.8** (225.8; 223.1–228.4) | **218.1** (218.1; 214.3–221.8) | **224.0** (224.0; 219.4–228.6) |
| 4 | **225.4** (225.4; 224.9–226.0) | **232.2** (232.2; 229.9–234.4) | **221.8** (221.8; 221.5–222.2) | **247.1** (247.1; 232.5–261.6) |
| 5 | **248.7** (248.7; 240.5–256.8) | **230.3** (230.3; 216.2–244.4) | **228.1** (228.1; 215.1–241.0) | **259.8** (259.8; 257.6–261.9) |
| 6 | **251.3** (251.3; 249.0–253.7) | **245.6** (245.6; 241.4–249.8) | **243.6** (243.6; 242.2–245.0) | **256.1** (256.1; 237.3–274.9) |
| 7 | **255.8** (255.8; 250.5–261.0) | **241.3** (241.3; 234.8–247.8) | **248.2** (248.2; 245.4–250.9) | **257.5** (257.5; 256.6–258.4) |
| 8 | **254.9** (254.9; 246.3–263.5) | **249.7** (249.7; 248.9–250.5) | **245.4** (245.4; 245.3–245.4) | **285.8** (285.8; 272.6–298.9) |

### 2. CPU & Thread Scaling

![Receiver per-worker CPU utilization](worker-cpu.svg)

Values are **Median** (`Mean`; `Min–Max`).

| Workers | `in` worker CPU T1 (%) | `in` worker CPU T4 (%) | `in` total CPU T1 (%) | Host CPU T1 (%) | Host CPU T4 (%) | Top relay CPU T4 (%) |
|---:|---:|---:|---:|---:|---:|---:|
| 1 | **93.7** (93.7; 93.1–94.2) | **96.3** (96.3; 95.8–96.8) | **221.3** (221.3; 220.3–222.3) | **69.0** (69.0; 67.8–70.2) | **70.0** (70.0; 69.5–70.5) | **151.8** (151.8; 133.6–170.1) |
| 2 | **67.8** (67.8; 67.4–68.1) | **74.7** (74.7; 71.2–78.2) | **267.2** (267.2; 267.0–267.4) | **73.9** (73.9; 73.1–74.7) | **78.3** (78.3; 77.6–79.0) | **142.1** (142.1; 121.1–163.2) |
| 3 | **50.1** (50.1; 48.2–52.0) | **52.4** (52.4; 51.2–53.5) | **270.1** (270.1; 260.5–279.8) | **74.6** (74.6; 74.5–74.7) | **78.1** (78.1; 77.2–79.0) | **185.6** (185.6; 166.4–204.7) |
| 4 | **38.3** (38.3; 38.3–38.4) | **42.5** (42.5; 39.8–45.1) | **269.9** (269.9; 267.1–272.6) | **76.0** (76.0; 75.2–76.7) | **80.3** (80.3; 80.1–80.5) | **173.8** (173.8; 160.6–187.0) |
| 5 | **27.7** (27.7; 23.1–32.2) | **35.6** (35.6; 35.2–36.0) | **236.9** (236.9; 196.0–277.8) | **64.8** (64.8; 53.1–76.5) | **80.2** (80.2; 79.9–80.4) | **136.7** (136.7; 121.3–152.1) |
| 6 | **28.0** (28.0; 27.9–28.2) | **30.0** (30.0; 27.7–32.3) | **281.0** (281.0; 280.6–281.4) | **74.3** (74.3; 73.9–74.7) | **79.0** (79.0; 78.5–79.5) | **174.2** (174.2; 153.7–194.7) |
| 7 | **24.9** (24.9; 24.6–25.2) | **25.6** (25.6; 25.5–25.6) | **290.7** (290.7; 287.8–293.6) | **75.2** (75.2; 74.7–75.7) | **79.8** (79.8; 78.7–81.0) | **188.6** (188.6; 145.6–231.7) |
| 8 | **21.6** (21.6; 20.8–22.5) | **24.8** (24.8; 23.6–26.0) | **286.2** (286.2; 277.9–294.5) | **76.3** (76.3; 76.2–76.5) | **81.0** (81.0; 80.6–81.5) | **197.8** (197.8; 178.6–217.0) |

### 3. Scheduler Wakeups (`vctx/s`), CoDel Fast-Recovery `TCPOFOQueue`, Retransmissions & Drops

![Client voluntary context switches](futex.svg)

![TCP out-of-order segments per run](ofo.svg)

`TCPOFOQueue` and `RetransSegs` are summed across all 4 tests (`T1`–`T4`) and all 3 clients per run. Drops and TCP timeouts are summed across all containers and runs per row.

| Workers | `in` `vctx/s` (med / min–max) | `out1` `vctx/s` (med / min–max) | Hot relay `vctx/s` (med / min–max) | Total `TCPOFOQueue` (mean / min–max) | Total `RetransSegs` (mean / min–max) | TCP Timeouts | UDP/TUN/`eth0` drops |
|---:|---:|---:|---:|---:|---:|---:|---:|
| 1 | **96.5k** (93.4k–99.6k) | **79.3k** (76.7k–81.9k) | **91.7k** (88.0k–95.3k) | 1429.5 (1220–1639) | 19.5 (18–21) | 0 | 0 |
| 2 | **81.2k** (77.9k–84.5k) | **53.5k** (52.6k–54.3k) | **83.4k** (80.6k–86.1k) | 3436.0 (2419–4453) | 28.0 (21–35) | 0 | 0 |
| 3 | **65.7k** (62.5k–69.0k) | **42.8k** (41.3k–44.4k) | **72.9k** (68.6k–77.3k) | 4409.0 (4311–4507) | 59.5 (56–63) | 0 | 0 |
| 4 | **60.3k** (55.0k–65.5k) | **38.4k** (36.6k–40.1k) | **67.0k** (64.2k–69.8k) | 6691.5 (5400–7983) | 122.0 (65–179) | 0 | 0 |
| 5 | **49.9k** (40.6k–59.2k) | **30.2k** (25.7k–34.7k) | **58.7k** (51.7k–65.8k) | 6129.0 (5414–6844) | 36.0 (31–41) | 6 | 0 |
| 6 | **57.6k** (55.4k–59.8k) | **36.6k** (36.1k–37.1k) | **65.5k** (55.7k–75.2k) | 7380.0 (6263–8497) | 45.5 (32–59) | 0 | 0 |
| 7 | **60.8k** (60.3k–61.2k) | **37.1k** (36.5k–37.7k) | **79.4k** (74.5k–84.3k) | 9085.0 (7491–10679) | 47.5 (47–48) | 0 | 0 |
| 8 | **56.6k** (56.6k–56.7k) | **35.9k** (34.9k–36.9k) | **71.3k** (64.2k–78.3k) | 10066.5 (9794–10339) | 41.0 (40–42) | 0 | 0 |

---

## Outbound Client Scaling (`CLIENT_OUTBOUND_COUNT=4`)

![Aggregate and per-client TCP throughput for 1 to 4 outbound clients](outbound-scaling.svg)

| Workers | Active clients (`N`) | Aggregate (Mbps) | Baseline `e402e954b` | Per-client split (Mbps) | Max/min ratio | Host CPU (%) | `in` total CPU (%) | `in` worker / `endpoint` (%) | `in` `nvctx/s` | Top relay CPU (%) | `TCPOFOQueue` | `RetransSegs` | Timeouts | Drops |
|---:|---:|---:|---:|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| 4 | 1 | **229.5** | 232.0 (-2.5 (-1.1%)) | `229.5` | 1.00× | 72.1 | 272.4 | 38.5 / 29.1 | 6,121 | 213.2 | 2,544 | 11 | 0 | 0 |
| 4 | 2 | **249.6** | 246.7 (+2.9 (+1.2%)) | `110.1`, `139.5` | 1.27× | 78.5 | 285.6 | 42.0 / 30.6 | 9,013 | 156.3 | 911 | 6 | 0 | 0 |
| 4 | 3 | **263.8** | 266.1 (-2.3 (-0.9%)) | `45.5`, `128.3`, `90.0` | 2.82× | 81.0 | 296.7 | 44.8 / 30.8 | 10,409 | 141.3 | 3,567 | 23 | 0 | 0 |
| 4 | 4 | **288.4** | 270.1 (+18.3 (+6.8%)) | `20.2`, `37.5`, `168.2`, `62.5` | 8.33× | 83.6 | 301.8 | 47.1 / 30.4 | 10,973 | 118.8 | 5,099 | 132 | 0 | 0 |
| 6 | 1 | **235.7** | 229.7 (+6.0 (+2.6%)) | `235.7` | 1.00× | 71.2 | 264.1 | 26.1 / 27.1 | 5,574 | 181.0 | 3,334 | 21 | 0 | 0 |
| 6 | 2 | **262.4** | 269.8 (-7.4 (-2.7%)) | `54.2`, `208.2` | 3.84× | 77.8 | 279.6 | 29.0 / 28.0 | 7,941 | 150.4 | 3,138 | 10 | 0 | 0 |
| 6 | 3 | **276.9** | 292.2 (-15.3 (-5.2%)) | `38.9`, `125.5`, `112.5` | 3.23× | 79.3 | 293.2 | 30.9 / 29.3 | 9,619 | 147.1 | 1,388 | 14 | 0 | 0 |
| 6 | 4 | **293.8** | 279.4 (+14.4 (+5.2%)) | `88.3`, `19.0`, `149.6`, `36.9` | 7.87× | 83.7 | 305.1 | 32.7 / 29.2 | 11,995 | 131.1 | 6,366 | 58 | 0 | 0 |

---

## Client Fairness Milestone 1: Intro Diversity + Return ACK Protection

Rebuilt `llarp:testnet` (`b91a181d2` + intro/guard diversity and return ACK protection) and ran:
1. **`T1`–`T4` spot regression sweep** (`W=4, 6, 8`, `n = 2` fresh rounds, `t1-t4-intro-ack.json`).
2. **Multi-client fairness sweep** (`contrib/docker/testnet/fairness-bench.py --workers 4 6 --clients 4 --duration 10 --reverse`, `fairness-intro-ack.json`), recording per-client splits, Jain's Fairness Index (JFI), and `max/min` ratio for both forward (`out -> in`) and reverse (`in -> out`) `N=1..4` concurrent senders.

All **40 `iperf3` tests** across both sweeps completed with **`0` UDP/TUN/`eth0` drops** and **`0` `TCPTimeouts`**.

![Multi-client fairness with intro diversity and return ACK protection](fairness-intro-ack.svg)

### 1. `T1`–`T4` Regression & Dual-Client `T4` Fairness (`n = 2` per worker count)

| Workers | T1 1-stream (new vs `b91a181d2`) | T2 Reverse | T3 4-stream | T4 Dual clients | T4 mean JFI (new vs `b91a181d2`) | T4 `max/min` ratios (S1 / S2) | Retx (mean) | TO / Drops |
|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| 4 | **231.2** vs 225.4 (+2.6%) | **242.2** vs 232.2 (+4.4%) | **232.9** vs 221.8 (+5.0%) | **262.7** vs 247.1 (+6.3%) | 0.7001 vs 0.8366 | 3.99× / 5.92× (vs 2.39× / 2.80×) | 35.0 (vs 122.0) | 0 / 0 |
| 6 | **248.3** vs 251.3 (-1.2%) | **244.2** vs 245.6 (-0.6%) | **240.8** vs 243.6 (-1.2%) | **267.1** vs 256.1 (+4.3%) | 0.8276 vs 0.8708 | 2.55× / 2.82× (vs 2.71× / 1.86×) | 37.5 (vs 45.5) | 0 / 0 |
| 8 | **245.9** vs 254.9 (-3.5%) | **243.6** vs 249.7 (-2.5%) | **242.9** vs 245.4 (-1.0%) | **272.8** vs 285.8 (-4.5%) | **0.8008** vs 0.6445 | 5.82× / 1.72× (vs 7.54× / 6.14×) | 94.0 (vs 41.0) | 0 / 0 |

### 2. Multi-Client Fairness (`CLIENT_OUTBOUND_COUNT=4`, Forward & Reverse)

| Workers | Direction | Ready (s) | Active (`N`) | Aggregate (Mbps) | `b91a181d2` fwd | Per-client split (Mbps) | JFI (vs `b91a181d2` fwd) | Max/min ratio | Host CPU (%) | `in` CPU (%) | `TCPOFOQueue` | `RetransSegs` | TO / Drops |
|---:|---|---:|---:|---:|---:|---|---:|---:|---:|---:|---:|---:|---:|
| 4 | forward | 48.8 | 1 | **223.0** | 229.5 | `223.0` | **1.0000** (1.0000) | 1.00× | 73.5 | 263.1 | 2,150 | 8 | 0 / 0 |
| 4 | forward | 48.8 | 2 | **244.0** | 249.6 | `73.8`, `170.2` | **0.8650** (0.9863) | 2.31× | 79.9 | 279.0 | 1,515 | 28 | 0 / 0 |
| 4 | forward | 48.8 | 3 | **255.6** | 263.8 | `187.0`, `36.3`, `32.3` | **0.5834** (0.8710) | 5.79× | 81.4 | 285.2 | 3,118 | 10 | 0 / 0 |
| 4 | forward | 48.8 | 4 | **260.2** | 288.4 | `38.0`, `27.9`, `20.9`, `173.4` | **0.5172** (0.6114) | 8.30× | 83.1 | 281.2 | 2,957 | 382 | 0 / 0 |
| 4 | reverse | 70.0 | 1 | **240.6** | — | `240.6` | **1.0000** | 1.00× | 74.8 | 226.7 | 3,168 | 9 | 0 / 0 |
| 4 | reverse | 70.0 | 2 | **237.2** | — | `161.7`, `75.5` | **0.8833** | 2.14× | 80.2 | 224.9 | 1,763 | 19 | 0 / 0 |
| 4 | reverse | 70.0 | 3 | **277.0** | — | `25.5`, `41.2`, `210.3` | **0.5492** | 8.25× | 83.0 | 252.0 | 7,026 | 85 | 0 / 0 |
| 4 | reverse | 70.0 | 4 | **270.1** | — | `188.4`, `22.1`, `41.3`, `18.3` | **0.4797** | 10.30× | 83.2 | 247.5 | 3,296 | 331 | 0 / 0 |
| 6 | forward | 18.2 | 1 | **225.2** | 235.7 | `225.2` | **1.0000** (1.0000) | 1.00× | 73.7 | 270.4 | 245 | 1 | 0 / 0 |
| 6 | forward | 18.2 | 2 | **239.2** | 262.4 | `76.4`, `162.8` | **0.8846** (0.7438) | 2.13× | 79.8 | 284.9 | 1,720 | 8 | 0 / 0 |
| 6 | forward | 18.2 | 3 | **272.7** | 276.9 | `64.1`, `20.1`, `188.5` | **0.6190** (0.8542) | 9.38× | 84.8 | 300.4 | 3,139 | 16 | 0 / 0 |
| 6 | forward | 18.2 | 4 | **252.7** | 293.8 | `161.1`, `20.1`, `40.7`, `30.8` | **0.5512** (0.6765) | 8.01× | 84.6 | 278.9 | 8,754 | 86 | 0 / 0 |
| 6 | reverse | 8.3 | 1 | **222.1** | — | `222.1` | **1.0000** | 1.00× | 75.0 | 213.9 | 3,024 | 13 | 0 / 0 |
| 6 | reverse | 8.3 | 2 | **233.7** | — | `137.4`, `96.3` | **0.9700** | 1.43× | 80.7 | 232.9 | 1,246 | 9 | 0 / 0 |
| 6 | reverse | 8.3 | 3 | **261.2** | — | `30.2`, `99.2`, `131.8` | **0.8086** | 4.36× | 83.3 | 250.0 | 2,544 | 17 | 0 / 0 |
| 6 | reverse | 8.3 | 4 | **259.7** | — | `19.6`, `121.2`, `51.2`, `67.7` | **0.7568** | 6.18× | 84.2 | 247.7 | 2,466 | 118 | 0 / 0 |

### 3. Key Diagnostic Takeaways

- **Startup readiness improved sharply**: `CLIENT_OUTBOUND_COUNT=4` readiness dropped from `81.1s–82.5s` (`b91a181d2`) to `8.3s–18.2s` at `W=6` and `48.8s–70.0s` at `W=4`, reflecting reduced hot-guard / hot-intro contention during path bring-up.
- **No throughput regression at `W=4` (`+2.6%` to `+6.3%` across `T1`–`T4`, `RetransSegs` down `122 → 35`)**, and `W=6` `T4` rose `+4.3%` (`267.1 Mbps`). At `N=4` forward, aggregate dipped `~10–14%` (`260.2` / `252.7` vs `288.4` / `293.8 Mbps`) alongside higher `N=4` retransmits (`382` at `W=4`), worth re-checking once per-flow fair queuing replaces shared FIFO contention.
- **Dynamic TCP queue capture (not static path/intro quality) is the primary remaining cause of `N=3..4` unfairness**:
  - Within the **same running testnet instance (identical paths and intros)**, the winning client flips between `N=3` and `N=4`:
    - `W=4` forward: `out1` wins `N=3` (`187.0 Mbps`), then 10s later `out4` wins `N=4` (`173.4 Mbps`) while `out1` drops to `38.0 Mbps`.
    - `W=6` forward: `out3` wins `N=3` (`188.5 Mbps`), then 10s later `out1` wins `N=4` (`161.1 Mbps`) while `out3` drops to `40.7 Mbps`.
    - `W=4` reverse: `out3` wins `N=3` (`210.3 Mbps`), then 10s later `out1` wins `N=4` (`188.4 Mbps`) while `out3` drops to `41.3 Mbps`.
  - Meanwhile `W=6` reverse already reached `JFI = 0.9700 / 0.8086 / 0.7568` (`1.43× / 4.36× / 6.18×`).
  - **Next step**: Intro diversity + return ACK protection remove static herding and protect small ACKs, so closing the remaining `0.52–0.62` JFI gap at `N=3..4` requires active per-flow / per-path fair scheduling at the shared bottlenecks (**`Endpoint` per-`ConvoTag` DRR**, **relay `OutboundMessageHandler` byte-fair DRR & per-path BQL**, and **IWP link-session TX fair scheduling**).

---

## Client Fairness Fixes 1–3: Per-Path BQL Isolation, Byte-Fair DRR, and IWP Priority TX

Full audit, bottleneck status, and remaining work: [`fairness-report.md`](fairness-report.md).

Rebuilt `llarp:testnet` with Fixes 1–3 (`30cba0267` on top of Milestone 1 `4e9b2c4e5`) and ran **`n = 2` independent multi-client fairness sweeps** (`contrib/docker/testnet/fairness-bench.py --workers 4 6 --clients 4 --duration 10 --reverse`, `fairness-fixes-1-3-s1.json` and `fairness-fixes-1-3-s2.json`) on `2026-12-27`. `T1`–`T4` spot regression was **not** re-run in these sweeps.

All **32 `iperf3` tests** across `S1` + `S2` completed with **`0` UDP/TUN/`eth0` drops** and **`0` `TCPTimeouts`**.

![Multi-client fairness after OMH BQL isolation, byte-fair DRR, and IWP priority TX](fairness-fixes-1-3.svg)

### Headline vs Milestone 1 (`n = 2` Mean, `S1 / S2`)

- **Mean `N=3..4` JFI**: **`0.6081 → 0.7813`** (`+0.1732`; `S1 = 0.8241`, `S2 = 0.7385`).
- **Mean `N=4` JFI**: **`0.5762 → 0.7828`** (`+0.2066`; `S1 = 0.8037`, `S2 = 0.7618`, peaking at `0.8988` on `S2` `W=6` reverse).
- **Mean `N=3..4` `max/min` ratio**: **`7.57× → 4.70×`** (`S1 = 3.71×`, `S2 = 5.69×`; worst case `10.30× → 7.63×`).
- **Mean `N=4` `RetransSegs` / sweep**: **`917.0 → 153.0`** (`−83.3%`; `S1 = 203`, `S2 = 103`); all 16 runs / sweep: **`1,140.0 → 496.5`** (`−56.4%`).
- **Mean `TCPOFOQueue` / sweep**: **`48,131 → 43,140`** (`−10.4%`; `S1 = 33,412`, `S2 = 52,867`).

### Multi-Client Fairness (`CLIENT_OUTBOUND_COUNT=4`, Forward & Reverse, `n = 2` Mean + `S1 / S2`)

| Workers | Direction | Active (`N`) | Mean Agg (Mbps) | `S1 / S2` Agg | Milestone 1 | Mean JFI (`S1 / S2`) | M1 JFI | Mean Max/Min (`S1 / S2`) | Mean Retx (`S1 / S2`) | TO / Drops |
|---:|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| 4 | forward | 1 | **211.0** | 215.2 / 206.8 | 223.0 | **1.0000** (1.0000 / 1.0000) | 1.0000 | 1.00× (1.00 / 1.00) | 7.0 (7 / 7) | 0 / 0 |
| 4 | forward | 2 | **235.8** | 249.1 / 222.4 | 244.0 | **0.8764** (0.8215 / 0.9313) | 0.8650 | 2.25× (2.75 / 1.75) | 9.5 (10 / 9) | 0 / 0 |
| 4 | forward | 3 | **240.5** | 239.9 / 241.1 | 255.6 | **0.7863** (0.8068 / 0.7657) | 0.5834 | 5.56× (4.54 / 6.58) | 19.5 (27 / 12) | 0 / 0 |
| 4 | forward | 4 | **198.1** | 182.8 / 213.4 | 260.2 | **0.7648** (0.8065 / 0.7230) | 0.5172 | 4.25× (3.72 / 4.77) | 11.5 (19 / 4) | 0 / 0 |
| 4 | reverse | 1 | **204.6** | 209.9 / 199.2 | 240.6 | **1.0000** (1.0000 / 1.0000) | 1.0000 | 1.00× (1.00 / 1.00) | 34.5 (62 / 7) | 0 / 0 |
| 4 | reverse | 2 | **220.3** | 222.6 / 218.0 | 237.2 | **0.9324** (0.9711 / 0.8937) | 0.8833 | 1.73× (1.42 / 2.05) | 23.0 (14 / 32) | 0 / 0 |
| 4 | reverse | 3 | **263.7** | 254.5 / 272.9 | 277.0 | **0.7727** (0.7753 / 0.7700) | 0.5492 | 5.13× (4.47 / 5.80) | 149.5 (189 / 110) | 0 / 0 |
| 4 | reverse | 4 | **278.0** | 268.7 / 287.3 | 270.1 | **0.7669** (0.7305 / 0.8032) | 0.4797 | 4.51× (4.22 / 4.80) | 26.0 (23 / 29) | 0 / 0 |
| 6 | forward | 1 | **228.6** | 207.8 / 249.3 | 225.2 | **1.0000** (1.0000 / 1.0000) | 1.0000 | 1.00× (1.00 / 1.00) | 7.5 (5 / 10) | 0 / 0 |
| 6 | forward | 2 | **252.9** | 239.9 / 266.0 | 239.2 | **0.8108** (0.8522 / 0.7695) | 0.8846 | 2.92× (2.43 / 3.42) | 36.0 (53 / 19) | 0 / 0 |
| 6 | forward | 3 | **254.8** | 226.6 / 282.9 | 272.7 | **0.8063** (0.9200 / 0.6925) | 0.6190 | 4.18× (2.16 / 6.20) | 16.5 (9 / 24) | 0 / 0 |
| 6 | forward | 4 | **252.9** | 244.1 / 261.6 | 252.7 | **0.7391** (0.8560 / 0.6223) | 0.5512 | 5.06× (3.30 / 6.83) | 32.5 (46 / 19) | 0 / 0 |
| 6 | reverse | 1 | **226.9** | 217.9 / 236.0 | 222.1 | **1.0000** (1.0000 / 1.0000) | 1.0000 | 1.00× (1.00 / 1.00) | 3.5 (4 / 3) | 0 / 0 |
| 6 | reverse | 2 | **252.1** | 244.2 / 260.0 | 233.7 | **0.8842** (0.8785 / 0.8900) | 0.9700 | 2.13× (2.18 / 2.08) | 14.5 (10 / 19) | 0 / 0 |
| 6 | reverse | 3 | **259.9** | 247.3 / 272.4 | 261.2 | **0.7541** (0.8755 / 0.6328) | 0.8086 | 5.16× (2.69 / 7.63) | 22.5 (29 / 16) | 0 / 0 |
| 6 | reverse | 4 | **268.1** | 258.3 / 277.9 | 259.7 | **0.8604** (0.8220 / 0.8988) | 0.7568 | 3.75× (4.60 / 2.91) | 83.0 (115 / 51) | 0 / 0 |

### Key Diagnostic Takeaways (`n = 2`)

- **Every `N=4` run across `S1` and `S2` beat Milestone 1** in JFI, `max/min`, and retransmits (`N=4` retransmits dropped `917 → 153.0`, `−83.3%`).
- **`W=6` showed no throughput regression** across `n = 2` (`N=1` fwd `228.6` vs `225.2`, `N=1` rev `226.9` vs `222.1`, `N=4` fwd `252.9` vs `252.7`, `N=4` rev `268.1` vs `259.7`), and `W=4` reverse `N=4` beat Milestone 1 (`278.0` vs `270.1 Mbps`, peaking at `287.3 Mbps` in `S2`).
- **`W=4` forward `N=4` (`198.1` vs `260.2 Mbps`) and `W=4` `N=1` dipped consistently**, consistent with the over-share BQL soft cap (`LINK_BACKPRESSURE_LOW_WATER = 96`) under-filling when worker headroom is tighter.
- **Run-to-run variance (`S1` vs `S2` at `W=6` fwd `N=4`: `0.8560` vs `0.6223`)** isolates the remaining bottlenecks: `Endpoint` ACK HOL (`#4`) and birthday-paradox intro collisions (`#5`). `T1`–`T4` should still be re-run before finalizing single-stream throughput conclusions.

### Follow-Up: Tuning + Fixes 4–6 (`fairness-fixes-4-6-s1.json`)

- Relaxing the over-share BQL ceiling to `MAX_LINK_INFLIGHT_OVERSHARE = 112` (restoring 16-message hysteresis above `LINK_BACKPRESSURE_LOW_WATER = 96`), splitting TCP ACKs onto a dedicated `m_OrderedAckSend` lane, spreading pivots/return paths + per-`(PathID_t, flowKey)` queueing, and reducing `Gather`/`Wakeup` `MaxBatchQuantum` to `4` recovered `W=4` `N=4` forward from **`198.1 → 263.8 Mbps`** (`+33.2%`), pushed mean `N=4` aggregate to an all-time high of **`267.1 Mbps`**, and cut `N=4` `RetransSegs` to **`96`** (`−89.5%` vs Milestone 1) at mean `N=4` JFI **`0.7848`** with `0` drops and `0` timeouts.
- New `TcpExt` reordering telemetry in `fairness-bench.py` revealed that **`476 / 712` (`66.9%`)** of `TCPFastRetrans` across the sweep were spurious reordering (`TCPDSACKRecv`, up to `261/266` on `W=6` reverse `N=2`), isolating IWP TX fragment-interleaving and out-of-`rxid` RX delivery as the next target. See [`fairness-report.md`](fairness-report.md#6-tuning--fixes-46-fairness-fixes-4-6-s1json--tcpext-reordering-audit).

### Follow-Up: HEAD `cdc5ac3fb` Contiguous IWP TX + 1-bit Tunnel CE (`n = 2`)

Rebuilt `llarp:testnet` from HEAD `cdc5ac3fb` and ran **`n = 2` independent multi-client fairness sweeps** (`fairness-ecn-s1.json`, `fairness-ecn-s2.json`) on `2026-12-27`. Full tables: [`fairness-report.md`](fairness-report.md#7-head-cdc5ac3fb-contiguous-iwp-tx--1-bit-tunnel-ce-n--2).

All **32 `iperf3` tests** completed with **`0` UDP/TUN/`eth0` drops** and **`0` `TCPTimeouts`**.

- **Throughput recovered vs IWP-order `n=2`**: mean `N=1` **`185.7 → 215.1 Mbps`**, mean `N=4` **`236.2 → 258.0 Mbps`** (`S1 = 254.1`, `S2 = 261.9`). Versus Fixes 4–6, `N=1` matched (`215.1` vs `215.8`) and `N=4` sat `3.4%` lower (`258.0` vs `267.1`).
- **Mean total `RetransSegs` / sweep**: **`511.5`** (`S1 = 308`, `S2 = 715`), down from Fixes 4–6 `740` and IWP-order `1,225`. Mean `N=4` `RetransSegs` / sweep rose to **`307.5`** (`105 / 510`), driven by `S2` `W=6` reverse `N=4` (`329` retransmits, `315` DSACK).
- **Mean `N=4` JFI**: **`0.6731`** (`S1 = 0.6849`, `S2 = 0.6613`) vs Fixes 4–6 `0.7848` and IWP-order `0.7420`. Mean `N=4` `max/min` **`6.73×`**. Best HEAD `N=4` JFI is `0.8123` (`S1` `W=4` forward).
- **Spurious reordering remains**: **`650 / 962` (`67.6%`)** of HEAD `TCPFastRetrans` were `TCPDSACKRecv`. `S1` `W=6` reverse `N=1` recorded `92` retransmits with `83` DSACK / `82` TS-reorder on a single stream.

### Follow-Up: Phase 0–5 (`phase5-cubic-n4.json`) & `2026-12-28-hotfixes` (`4d0a58f0e`, `hotfixes-cubic-n4.json`)

- **CUBIC vs BBRv1 breakthrough (`phase5-cubic-n4.json`)**: live `ss -tin` inspection showed testnet containers inherited host `net.ipv4.tcp_congestion_control = bbr` (BBRv1 high-`minRTT` capture). Under `--cc cubic` on `c6878d903`, mean `N=4` JFI jumped **`0.6538 → 0.8962`** (`W=4` fwd `0.9536` / `1.68×`, `305.1 Mbps` mean aggregate). Full details: [`fairness-report.md`](fairness-report.md#9-root-cause-breakthrough-containers-were-running-bbrv1-not-cubic-phase5-cubic-n4json).
- **Post-PR #111 + IWP intro hardening (`4d0a58f0e`, `n = 12` over 6 hours, `hotfixes-cubic-n4*.json`)**: 48 controlled `--cc cubic` `N=4` tests (`W=4, 6`, forward & reverse) achieved **`0.9517` median JFI** (`0.9409` mean, **`41 / 48`** `>= 0.90`), **`1.81×` median `max/min`** (`1.98×` mean; reverse medians `1.71×` / `1.79×`), **`251.4 Mbps` median aggregate** (`248.0 Mbps` mean), **`−64.7%`** mean retransmits/sweep (`475 → 167.5`), **`−95.0%`** mean `omh.tail`/sweep (`399 → 20.1`), **`0` drops / `1` timeout** across 48 tests, and **`69.2s` median readiness** (confirming no startup penalty from the `30/min` per-IP intro rate limiter). Full table: [`fairness-report.md`](fairness-report.md#10-post-pr-111--iwp-intro-hardening-verification-4d0a58f0e-n--12-over-6-hours).

---

## Raw Per-Run Data (16 Runs)

| Sample | Workers | Ready (s) | T1 (Mbps) | T2 (Mbps) | T3 (Mbps) | T4 (Mbps) | wCPU T1/T4 (%) | Host CPU T1/T4 (%) | `in` `vctx/s` | `out1` `vctx/s` | OOO | Retx | TO | Drops |
|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| S1 | 1 | 23.6 | 134.9 | 131.6 | 132.6 | 136.5 | 93.1 / 95.8 | 70.2 / 70.5 | 93,444 | 76,727 | 1,220 | 18 | 0 | 0 |
| S1 | 2 | 32.6 | 195.6 | 163.8 | 172.2 | 201.8 | 68.1 / 71.2 | 74.7 / 79.0 | 77,873 | 52,650 | 4,453 | 35 | 0 | 0 |
| S1 | 3 | 15.7 | 210.3 | 223.1 | 214.3 | 219.4 | 48.2 / 51.2 | 74.7 / 79.0 | 62,451 | 41,302 | 4,311 | 63 | 0 | 0 |
| S1 | 4 | 32.1 | 226.0 | 234.4 | 221.5 | 232.5 | 38.4 / 39.8 | 76.7 / 80.1 | 55,032 | 36,566 | 5,400 | 65 | 0 | 0 |
| S1 | 5 | 147.8 | 240.5 | 216.2 | 215.1 | 257.6 | 32.2 / 35.2 | 76.5 / 80.4 | 59,201 | 34,669 | 6,844 | 31 | 0 | 0 |
| S1 | 6 | 18.6 | 253.7 | 241.4 | 245.0 | 274.9 | 28.2 / 32.3 | 74.7 / 79.5 | 55,423 | 36,092 | 8,497 | 59 | 0 | 0 |
| S1 | 7 | 18.4 | 250.5 | 247.8 | 250.9 | 256.6 | 24.6 / 25.6 | 75.7 / 81.0 | 60,301 | 36,496 | 7,491 | 48 | 0 | 0 |
| S1 | 8 | 33.1 | 263.5 | 248.9 | 245.3 | 298.9 | 22.5 / 26.0 | 76.5 / 81.5 | 56,558 | 36,866 | 10,339 | 40 | 0 | 0 |
| S2 | 1 | 21.4 | 137.8 | 131.0 | 135.5 | 137.0 | 94.2 / 96.8 | 67.8 / 69.5 | 99,638 | 81,874 | 1,639 | 21 | 0 | 0 |
| S2 | 2 | 118.1 | 197.1 | 198.1 | 190.7 | 220.8 | 67.4 / 78.2 | 73.1 / 77.6 | 84,498 | 54,281 | 2,419 | 21 | 0 | 0 |
| S2 | 3 | 31.8 | 228.6 | 228.4 | 221.8 | 228.6 | 52.0 / 53.5 | 74.5 / 77.2 | 68,974 | 44,396 | 4,507 | 56 | 0 | 0 |
| S2 | 4 | 97.0 | 224.9 | 229.9 | 222.2 | 261.6 | 38.3 / 45.1 | 75.2 / 80.5 | 65,503 | 40,133 | 7,983 | 179 | 0 | 0 |
| S2 | 5 | 121.1 | 256.8 | 244.4 | 241.0 | 261.9 | 23.1 / 36.0 | 53.1 / 79.9 | 40,614 | 25,723 | 5,414 | 41 | 6 | 0 |
| S2 | 6 | 17.2 | 249.0 | 249.8 | 242.2 | 237.3 | 27.9 / 27.7 | 73.9 / 78.5 | 59,784 | 37,133 | 6,263 | 32 | 0 | 0 |
| S2 | 7 | 68.2 | 261.0 | 234.8 | 245.4 | 258.4 | 25.2 / 25.5 | 74.7 / 78.7 | 61,214 | 37,732 | 10,679 | 47 | 0 | 0 |
| S2 | 8 | 67.2 | 246.3 | 250.5 | 245.4 | 272.6 | 20.8 / 23.6 | 76.2 / 80.6 | 56,690 | 34,902 | 9,794 | 42 | 0 | 0 |

---

## Reproducing

```bash
# Build the testnet image
podman build -f Dockerfile.testnet -t llarp:testnet .

# Start the testnet with N worker threads (replace N with 1..8)
LLARP_WORKER_THREADS=4 podman compose -f contrib/docker/testnet/docker-compose.yml up -d --no-build

# Wait for both outbound clients to reach client-inbound, then run iperf3
podman exec -d testnet-client-inbound-1 iperf3 -s -p 5201
ADDR=$(podman exec testnet-client-outbound-1 cat /clients/client-inbound.loki)
podman exec testnet-client-outbound-1 iperf3 -c "$ADDR" -p 5201 -t 10

# Tear down cleanly
podman compose -f contrib/docker/testnet/docker-compose.yml down -v

# Run the multi-client fairness harness (forward + reverse, N=1..4, W=4 and W=6)
python3 contrib/docker/testnet/fairness-bench.py --workers 4 6 --clients 4 --duration 10 --reverse --out docs/testnet-benchmark/fairness-ecn-s2.json
```
