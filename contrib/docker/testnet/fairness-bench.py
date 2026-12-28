#!/usr/bin/env python3
"""Multi-client fairness benchmark harness for the podman testnet.

Runs N=1..outbound_count concurrent iperf3 clients against client-inbound and records:
  - per-client throughput splits (Mbps)
  - aggregate throughput (Mbps)
  - Jain's Fairness Index (JFI)
  - max/min throughput ratio
  - TCP OOO, RetransSegs, TCPTimeouts, and UDP/TUN/eth0 drop deltas
  - host & container CPU telemetry

Automatically pauses (tears down containers and exits with code 2) if a host CPU spike is detected.
"""

import argparse
import concurrent.futures
import json
import os
import re
import subprocess
import sys
import time
from pathlib import Path

COMPOSE_FILE = "contrib/docker/testnet/docker-compose.yml"
CLK_TCK = os.sysconf(os.sysconf_names["SC_CLK_TCK"])

PRE_RUN_MAX_HOST_CPU_PCT = 25.0
DURING_TEST_MAX_HOST_CPU_PCT = 90.0


class HostCpuSpikeError(RuntimeError):
    pass


def jains_fairness_index(samples):
    vals = [max(0.0, float(v)) for v in samples]
    n = len(vals)
    if n == 0:
        return 0.0
    total = sum(vals)
    sum_sq = sum(v * v for v in vals)
    if sum_sq <= 0.0:
        return 0.0
    return round((total * total) / (n * sum_sq), 4)


def max_min_ratio(samples):
    if not samples:
        return 0.0
    lo = min(samples)
    if lo <= 0.0:
        return 0.0
    return round(max(samples) / lo, 2)


def sh(cmd, env=None, check=True, capture=True, timeout=None):
    merged_env = os.environ.copy()
    if env:
        merged_env.update(env)
    return subprocess.run(
        cmd,
        env=merged_env,
        check=check,
        text=True,
        stdout=subprocess.PIPE if capture else None,
        stderr=subprocess.PIPE if capture else None,
        timeout=timeout,
    )


def compose_down():
    sh(
        ["podman", "compose", "-f", COMPOSE_FILE, "down", "-v", "--remove-orphans"],
        check=False,
    )
    sh(["podman", "rm", "-f", "testnet-bootstrap-1"], check=False)


def compose_up(workers, outbound_count):
    env = {
        "LLARP_WORKER_THREADS": str(workers),
        "CLIENT_OUTBOUND_COUNT": str(outbound_count),
    }
    sh(
        [
            "podman",
            "compose",
            "-f",
            COMPOSE_FILE,
            "up",
            "-d",
            "--no-build",
            "--scale",
            f"client-outbound={outbound_count}",
        ],
        env=env,
        check=True,
    )


def get_containers():
    r = sh(["podman", "ps", "--format", "{{.Names}}"])
    names = [line.strip() for line in r.stdout.splitlines() if line.strip().startswith("testnet-")]
    pids = {}
    for name in sorted(names):
        pr = sh(["podman", "inspect", "--format", "{{.State.Pid}}", name])
        pid = int(pr.stdout.strip())
        if pid > 0:
            pids[name] = pid
    return pids


def wait_ready(outbound_count, timeout_s=180):
    t0 = time.monotonic()
    addr = None
    while time.monotonic() - t0 < timeout_s:
        r = sh(
            ["podman", "exec", "testnet-client-outbound-1", "cat", "/clients/client-inbound.loki"],
            check=False,
        )
        if r.returncode == 0 and r.stdout.strip().endswith(".loki"):
            addr = r.stdout.strip()
            break
        time.sleep(1.0)
    if not addr:
        raise RuntimeError("Timed out waiting for /clients/client-inbound.loki")

    outs = [f"testnet-client-outbound-{i}" for i in range(1, outbound_count + 1)]
    ready = set()
    while time.monotonic() - t0 < timeout_s and len(ready) < len(outs):
        for c in outs:
            if c in ready:
                continue
            r = sh(["podman", "exec", c, "ping", "-c", "1", "-W", "2", addr], check=False)
            if r.returncode == 0:
                ready.add(c)
        if len(ready) < len(outs):
            time.sleep(1.0)
    if len(ready) < len(outs):
        raise RuntimeError(f"Timed out waiting for ping readiness: ready={ready}, expected={outs}")
    return round(time.monotonic() - t0, 1), addr


def start_iperf_servers(ports):
    sh(["podman", "exec", "testnet-client-inbound-1", "pkill", "-x", "iperf3"], check=False)
    time.sleep(0.2)
    for p in ports:
        sh(["podman", "exec", "-d", "testnet-client-inbound-1", "iperf3", "-s", "-p", str(p)])
    time.sleep(0.5)


def read_host_cpu():
    with open("/proc/stat") as f:
        parts = f.readline().split()
    vals = [int(x) for x in parts[1:]]
    idle = vals[3] + (vals[4] if len(vals) > 4 else 0)
    return idle, sum(vals)


def check_idle_host_cpu():
    i0, t0 = read_host_cpu()
    time.sleep(1.0)
    i1, t1 = read_host_cpu()
    pct = round(100.0 * (1.0 - (i1 - i0) / max(t1 - t0, 1)), 1)
    if pct >= PRE_RUN_MAX_HOST_CPU_PCT:
        raise HostCpuSpikeError(
            f"Pre-run host CPU is {pct:.1f}% (>= {PRE_RUN_MAX_HOST_CPU_PCT:.0f}% threshold)"
        )


def check_test_host_cpu(label, host_cpu_pct):
    if host_cpu_pct >= DURING_TEST_MAX_HOST_CPU_PCT:
        raise HostCpuSpikeError(
            f"Host CPU spike during {label}: {host_cpu_pct:.1f}% "
            f"(>= {DURING_TEST_MAX_HOST_CPU_PCT:.0f}% threshold)"
        )


def read_proc_tasks(pid):
    tasks = {}
    tdir = Path(f"/proc/{pid}/task")
    if not tdir.exists():
        return tasks
    for entry in tdir.iterdir():
        try:
            stat_txt = (entry / "stat").read_text()
            rparen = stat_txt.rfind(")")
            lparen = stat_txt.find("(")
            comm = stat_txt[lparen + 1 : rparen]
            fields = stat_txt[rparen + 2 :].split()
            tasks[entry.name] = {
                "comm": comm,
                "ticks": int(fields[11]) + int(fields[12]),
            }
        except (FileNotFoundError, ProcessLookupError, ValueError, IndexError):
            continue
    return tasks


def parse_kv_netfile(path):
    res = {}
    try:
        lines = Path(path).read_text().splitlines()
    except (FileNotFoundError, ProcessLookupError):
        return res
    i = 0
    while i + 1 < len(lines):
        hdr = lines[i].split()
        vals = lines[i + 1].split()
        if hdr and vals and hdr[0] == vals[0] and hdr[0].endswith(":"):
            prefix = hdr[0][:-1]
            for k, v in zip(hdr[1:], vals[1:]):
                try:
                    res[f"{prefix}.{k}"] = int(v)
                except ValueError:
                    pass
            i += 2
        else:
            i += 1
    return res


def read_net_dev_drops(pid):
    drops = 0
    try:
        lines = Path(f"/proc/{pid}/net/dev").read_text().splitlines()
    except (FileNotFoundError, ProcessLookupError):
        return 0
    for line in lines[2:]:
        if ":" not in line:
            continue
        iface, rest = line.split(":", 1)
        if iface.strip() == "lo":
            continue
        cols = rest.split()
        if len(cols) >= 12:
            drops += int(cols[3]) + int(cols[11])
    return drops


def snapshot(pids):
    snap = {"time": time.monotonic(), "host_cpu": read_host_cpu(), "procs": {}}
    for name, pid in pids.items():
        netstat = parse_kv_netfile(f"/proc/{pid}/net/netstat")
        snmp = parse_kv_netfile(f"/proc/{pid}/net/snmp")
        udp_drops = (
            snmp.get("Udp.InErrors", 0)
            + snmp.get("Udp.RcvbufErrors", 0)
            + snmp.get("Udp.SndbufErrors", 0)
        )
        snap["procs"][name] = {
            "tasks": read_proc_tasks(pid),
            "ofo": netstat.get("TcpExt.TCPOFOQueue", 0),
            "dsack_recv": netstat.get("TcpExt.TCPDSACKRecv", 0),
            "fast_retrans": netstat.get("TcpExt.TCPFastRetrans", 0),
            "sack_reorder": netstat.get("TcpExt.TCPSACKReorder", 0),
            "ts_reorder": netstat.get("TcpExt.TCPTSReorder", 0),
            "delivered_ce": netstat.get("TcpExt.TCPDeliveredCE", 0),
            "timeouts": netstat.get("TcpExt.TCPTimeouts", 0),
            "retrans": snmp.get("Tcp.RetransSegs", 0),
            "drops": read_net_dev_drops(pid) + udp_drops,
        }
    return snap


def diff_snaps(before, after):
    dt = max(after["time"] - before["time"], 0.001)
    bi, bt = before["host_cpu"]
    ai, at = after["host_cpu"]
    host_cpu_pct = round(100.0 * (1.0 - (ai - bi) / max(at - bt, 1)), 1)
    procs = {}
    for name, ap in after["procs"].items():
        bp = before["procs"].get(name)
        if not bp:
            continue
        total_ticks = 0
        for tid, atask in ap["tasks"].items():
            btask = bp["tasks"].get(tid)
            total_ticks += max(atask["ticks"] - (btask["ticks"] if btask else 0), 0)
        procs[name] = {
            "total_cpu": round(100.0 * (total_ticks / CLK_TCK) / dt, 1),
            "ofo": max(ap["ofo"] - bp["ofo"], 0),
            "dsack_recv": max(ap["dsack_recv"] - bp["dsack_recv"], 0),
            "fast_retrans": max(ap["fast_retrans"] - bp["fast_retrans"], 0),
            "sack_reorder": max(ap["sack_reorder"] - bp["sack_reorder"], 0),
            "ts_reorder": max(ap["ts_reorder"] - bp["ts_reorder"], 0),
            "delivered_ce": max(ap["delivered_ce"] - bp["delivered_ce"], 0),
            "timeouts": max(ap["timeouts"] - bp["timeouts"], 0),
            "retrans": max(ap["retrans"] - bp["retrans"], 0),
            "drops": max(ap["drops"] - bp["drops"], 0),
        }
    return {"dt": round(dt, 2), "host_cpu": host_cpu_pct, "procs": procs}


def read_container_tcp_ecn(container):
    r = sh(["podman", "exec", container, "sysctl", "-n", "net.ipv4.tcp_ecn"], check=False)
    if r.returncode != 0:
        return None
    try:
        return int(r.stdout.strip())
    except ValueError:
        return None


def read_container_tcp_cc(container):
    r = sh(
        ["podman", "exec", container, "sysctl", "-n", "net.ipv4.tcp_congestion_control"],
        check=False,
    )
    if r.returncode != 0:
        return None
    return r.stdout.strip() or None


def set_client_tcp_ecn(outbound_count, value):
    clients = ["testnet-client-inbound-1"] + [
        f"testnet-client-outbound-{i}" for i in range(1, outbound_count + 1)
    ]
    for c in clients:
        r = sh(
            ["podman", "exec", c, "sysctl", "-w", f"net.ipv4.tcp_ecn={value}"],
            check=False,
        )
        if r.returncode != 0:
            print(
                f"[WARN] failed to set net.ipv4.tcp_ecn={value} on {c}: {r.stderr.strip()}",
                file=sys.stderr,
                flush=True,
            )


OMH_STATS_RE = re.compile(
    r"\[OMH_STATS\]\s+sent=(\d+)\s+dropped=(\d+)\s+tail=(\d+)\s+codel_drop=(\d+)\s+"
    r"ecn_trig=(\d+)\s+ecn_emit=(\d+)\s+ecn_supp=(\d+)\s+bp_stalls=(\d+)\s+small_prot=(\d+)"
)
IWP_STATS_RE = re.compile(
    r"\[IWP_STATS\]\s+peer=(\S+)\s+drop_tx=(\d+)\s+drop_rx=(\d+)\s+retx_tx=(\d+)"
)
EP_STATS_RE = re.compile(r"\[EP_STATS\]\s+name=(\S+)\s+pending_drops=(\d+)")


def collect_llarp_stats(pids):
    omh_totals = {
        "sent": 0,
        "dropped": 0,
        "tail": 0,
        "codel_drop": 0,
        "ecn_trig": 0,
        "ecn_emit": 0,
        "ecn_supp": 0,
        "bp_stalls": 0,
        "small_prot": 0,
    }
    iwp_totals = {"drop_tx": 0, "drop_rx": 0, "retx_tx": 0}
    ep_totals = {"pending_drops": 0}
    for name in sorted(pids.keys()):
        r = sh(["podman", "logs", name], check=False)
        if r.returncode != 0:
            continue
        text = r.stdout + "\n" + r.stderr
        last_omh = None
        for m in OMH_STATS_RE.finditer(text):
            last_omh = m
        if last_omh:
            keys = list(omh_totals.keys())
            for i, k in enumerate(keys, start=1):
                omh_totals[k] += int(last_omh.group(i))
        peer_iwp = {}
        for m in IWP_STATS_RE.finditer(text):
            peer_iwp[m.group(1)] = (int(m.group(2)), int(m.group(3)), int(m.group(4)))
        for dtx, drx, rtx in peer_iwp.values():
            iwp_totals["drop_tx"] += dtx
            iwp_totals["drop_rx"] += drx
            iwp_totals["retx_tx"] += rtx
        ep_map = {}
        for m in EP_STATS_RE.finditer(text):
            ep_map[m.group(1)] = int(m.group(2))
        for pd in ep_map.values():
            ep_totals["pending_drops"] += pd
    return {"omh": omh_totals, "iwp": iwp_totals, "ep": ep_totals}


def run_iperf(container, addr, port, duration, reverse=False, cc=None):
    cmd = [
        "podman",
        "exec",
        container,
        "iperf3",
        "-c",
        addr,
        "-p",
        str(port),
        "-t",
        str(duration),
        "-J",
    ]
    if cc:
        cmd.extend(["-C", cc])
    if reverse:
        cmd.append("-R")
    r = sh(cmd, timeout=duration + 45)
    data = json.loads(r.stdout)
    end = data["end"]
    sent_mbps = round(end["sum_sent"]["bits_per_second"] / 1e6, 1)
    recv_mbps = round(end.get("sum_received", {}).get("bits_per_second", 0.0) / 1e6, 1)
    detail = {"sent_mbps": sent_mbps, "recv_mbps": recv_mbps}
    streams = end.get("streams") or []
    if streams and isinstance(streams[0], dict):
        sender = streams[0].get("sender") or {}
        if "retransmits" in sender:
            detail["retransmits"] = sender["retransmits"]
        if "mean_rtt" in sender:
            detail["mean_rtt_ms"] = round(sender["mean_rtt"] / 1000.0, 2)
    return recv_mbps, detail


def run_fairness_sweep(
    workers, outbound_count, duration, reverse=False, tcp_ecn=None, n_values=None, cc=None
):
    compose_down()
    check_idle_host_cpu()
    compose_up(workers, outbound_count)
    rows = []
    try:
        ready_s, addr = wait_ready(outbound_count)
        if tcp_ecn is not None:
            set_client_tcp_ecn(outbound_count, tcp_ecn)
        actual_tcp_ecn = read_container_tcp_ecn("testnet-client-inbound-1")
        actual_tcp_cc = cc or read_container_tcp_cc("testnet-client-inbound-1")
        pids = get_containers()
        ports = [5201 + i for i in range(outbound_count)]
        start_iperf_servers(ports)

        # Warm up sessions across all clients.
        with concurrent.futures.ThreadPoolExecutor(max_workers=outbound_count) as ex:
            futs = [
                ex.submit(run_iperf, f"testnet-client-outbound-{i}", addr, 5200 + i, 1, reverse, cc)
                for i in range(1, outbound_count + 1)
            ]
            for f in futs:
                f.result()

        direction = "reverse" if reverse else "forward"
        targets = n_values if n_values else list(range(1, outbound_count + 1))
        for n in targets:
            b = snapshot(pids)
            with concurrent.futures.ThreadPoolExecutor(max_workers=n) as ex:
                futs = [
                    ex.submit(
                        run_iperf,
                        f"testnet-client-outbound-{i}",
                        addr,
                        5200 + i,
                        duration,
                        reverse,
                        cc,
                    )
                    for i in range(1, n + 1)
                ]
                results = [f.result() for f in futs]
            splits = [x[0] for x in results]
            stream_details = [x[1] for x in results]
            d = diff_snaps(b, snapshot(pids))
            check_test_host_cpu(f"W={workers} N={n} {direction}", d["host_cpu"])

            agg = round(sum(splits), 1)
            jfi = jains_fairness_index(splits)
            ratio = max_min_ratio(splits)
            clients = ["testnet-client-inbound-1"] + [
                f"testnet-client-outbound-{i}" for i in range(1, n + 1)
            ]
            ofo = sum(d["procs"][c]["ofo"] for c in clients if c in d["procs"])
            dsack_recv = sum(d["procs"][c]["dsack_recv"] for c in clients if c in d["procs"])
            fast_retrans = sum(d["procs"][c]["fast_retrans"] for c in clients if c in d["procs"])
            sack_reorder = sum(d["procs"][c]["sack_reorder"] for c in clients if c in d["procs"])
            ts_reorder = sum(d["procs"][c]["ts_reorder"] for c in clients if c in d["procs"])
            delivered_ce = sum(d["procs"][c]["delivered_ce"] for c in clients if c in d["procs"])
            retrans = sum(d["procs"][c]["retrans"] for c in clients if c in d["procs"])
            to = sum(v["timeouts"] for v in d["procs"].values())
            drops = sum(v["drops"] for v in d["procs"].values())

            row = {
                "workers": workers,
                "direction": direction,
                "ready_s": ready_s,
                "tcp_ecn": actual_tcp_ecn,
                "tcp_cc": actual_tcp_cc,
                "n_clients": n,
                "aggregate_mbps": agg,
                "per_client_mbps": splits,
                "stream_details": stream_details,
                "jains_fairness_index": jfi,
                "max_min_ratio": ratio,
                "host_cpu": d["host_cpu"],
                "in_total_cpu": d["procs"].get("testnet-client-inbound-1", {}).get("total_cpu", 0.0),
                "ofo": ofo,
                "dsack_recv": dsack_recv,
                "fast_retrans": fast_retrans,
                "sack_reorder": sack_reorder,
                "ts_reorder": ts_reorder,
                "delivered_ce": delivered_ce,
                "retrans": retrans,
                "timeouts": to,
                "drops": drops,
            }
            rows.append(row)
            print(
                f"[FAIRNESS W={workers} N={n} {direction} cc={actual_tcp_cc} ecn={actual_tcp_ecn}] "
                f"agg={agg} Mbps "
                f"splits={splits} JFI={jfi:.4f} ratio={ratio}x host={d['host_cpu']}% "
                f"OOO={ofo} retx={retrans} fast={fast_retrans} dsack={dsack_recv} "
                f"reord={sack_reorder}/{ts_reorder} ce={delivered_ce} TO={to} drops={drops}",
                flush=True,
            )
        sweep_stats = collect_llarp_stats(pids)
        if rows:
            rows[-1]["sweep_llarp_stats"] = sweep_stats
        print(
            f"[LLARP_STATS W={workers} {direction}] omh={sweep_stats['omh']} "
            f"iwp={sweep_stats['iwp']} ep={sweep_stats['ep']}",
            flush=True,
        )
        return rows
    finally:
        compose_down()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--workers", type=int, nargs="+", default=[4, 6], help="Worker counts to benchmark"
    )
    parser.add_argument("--clients", type=int, default=4, help="Max concurrent outbound clients")
    parser.add_argument("--duration", type=int, default=10, help="iperf3 test duration in seconds")
    parser.add_argument("--reverse", action="store_true", help="Also run reverse (-R) sweeps")
    parser.add_argument(
        "--tcp-ecn",
        type=int,
        choices=[0, 1, 2],
        default=None,
        help="Optional net.ipv4.tcp_ecn override on client containers",
    )
    parser.add_argument(
        "--n-only",
        type=int,
        nargs="+",
        default=None,
        help="Optional subset of client counts N to run per sweep (e.g. --n-only 4)",
    )
    parser.add_argument(
        "--cc",
        type=str,
        default=None,
        help="Optional TCP congestion control algorithm passed to iperf3 -C (e.g. cubic, bbr)",
    )
    parser.add_argument("--out", type=Path, default=None, help="Optional JSON output path")
    args = parser.parse_args()
    if args.clients < 1:
        parser.error("--clients must be >= 1")
    if args.n_only is not None:
        invalid_n = [n for n in args.n_only if n < 1 or n > args.clients]
        if invalid_n:
            parser.error(f"--n-only values must be in 1..{args.clients}, got: {invalid_n}")

    commit = sh(["git", "rev-parse", "--short=9", "HEAD"]).stdout.strip()
    results = []
    try:
        for w in args.workers:
            results.extend(
                run_fairness_sweep(
                    w,
                    args.clients,
                    args.duration,
                    reverse=False,
                    tcp_ecn=args.tcp_ecn,
                    n_values=args.n_only,
                    cc=args.cc,
                )
            )
            if args.reverse:
                results.extend(
                    run_fairness_sweep(
                        w,
                        args.clients,
                        args.duration,
                        reverse=True,
                        tcp_ecn=args.tcp_ecn,
                        n_values=args.n_only,
                        cc=args.cc,
                    )
                )
    except HostCpuSpikeError as exc:
        print(f"[PAUSED] {exc}", file=sys.stderr, flush=True)
        sys.exit(2)

    payload = {
        "commit": commit,
        "date": time.strftime("%Y-%m-%d"),
        "workers": args.workers,
        "max_clients": args.clients,
        "duration_s": args.duration,
        "runs": results,
    }
    if args.out:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(json.dumps(payload, indent=2) + "\n")
        print(f"Saved fairness benchmark results -> {args.out}", flush=True)


if __name__ == "__main__":
    main()
