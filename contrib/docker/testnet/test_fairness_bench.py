#!/usr/bin/env python3
"""Unit tests for contrib/docker/testnet/fairness-bench.py."""

import importlib.util
import json
import subprocess
import sys
import unittest
from pathlib import Path
from unittest import mock


def _load_fairness_bench():
    script_path = Path(__file__).with_name("fairness-bench.py")
    spec = importlib.util.spec_from_file_location("fairness_bench", script_path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


fb = _load_fairness_bench()


class FairnessBenchTests(unittest.TestCase):
    def test_run_iperf_returns_recv_mbps_and_records_sent_mbps(self):
        payload = {
            "end": {
                "sum_sent": {"bits_per_second": 100.0e6},
                "sum_received": {"bits_per_second": 42.5e6},
                "streams": [{"sender": {"retransmits": 3, "mean_rtt": 25000}}],
            }
        }
        fake_res = subprocess.CompletedProcess(
            args=[], returncode=0, stdout=json.dumps(payload), stderr=""
        )
        with mock.patch.object(fb, "sh", return_value=fake_res):
            rate, detail = fb.run_iperf("testnet-client-outbound-1", "test.loki", 5201, 10)

        self.assertEqual(rate, 42.5)
        self.assertEqual(detail["sent_mbps"], 100.0)
        self.assertEqual(detail["recv_mbps"], 42.5)
        self.assertEqual(detail["retransmits"], 3)
        self.assertEqual(detail["mean_rtt_ms"], 25.0)

    def test_run_fairness_sweep_uses_recv_mbps_and_guards_missing_inbound_cpu(self):
        fake_iperf_results = {
            5201: (20.0, {"sent_mbps": 100.0, "recv_mbps": 20.0}),
            5202: (60.0, {"sent_mbps": 100.0, "recv_mbps": 60.0}),
        }

        def fake_run_iperf(_container, _addr, port, _duration, _reverse=False, _cc=None):
            return fake_iperf_results[port]

        fake_diff = {
            "dt": 10.0,
            "host_cpu": 15.0,
            # Intentionally omit "testnet-client-inbound-1" to verify fallback to 0.0.
            "procs": {
                "testnet-client-outbound-1": {
                    "total_cpu": 5.0,
                    "ofo": 0,
                    "dsack_recv": 0,
                    "fast_retrans": 0,
                    "sack_reorder": 0,
                    "ts_reorder": 0,
                    "delivered_ce": 0,
                    "timeouts": 0,
                    "retrans": 0,
                    "drops": 0,
                }
            },
        }
        fake_stats = {"omh": {}, "iwp": {}, "ep": {}}

        with (
            mock.patch.object(fb, "compose_down"),
            mock.patch.object(fb, "check_idle_host_cpu"),
            mock.patch.object(fb, "compose_up"),
            mock.patch.object(fb, "wait_ready", return_value=(1.0, "test.loki")),
            mock.patch.object(fb, "read_container_tcp_ecn", return_value=0),
            mock.patch.object(fb, "read_container_tcp_cc", return_value="cubic"),
            mock.patch.object(fb, "get_containers", return_value={"testnet-client-outbound-1": 1}),
            mock.patch.object(fb, "start_iperf_servers"),
            mock.patch.object(fb, "snapshot", return_value={}),
            mock.patch.object(fb, "diff_snaps", return_value=fake_diff),
            mock.patch.object(fb, "run_iperf", side_effect=fake_run_iperf),
            mock.patch.object(fb, "collect_llarp_stats", return_value=fake_stats),
        ):
            rows = fb.run_fairness_sweep(
                workers=4, outbound_count=2, duration=10, n_values=[2]
            )

        self.assertEqual(len(rows), 1)
        row = rows[0]
        self.assertEqual(row["per_client_mbps"], [20.0, 60.0])
        self.assertEqual(row["aggregate_mbps"], 80.0)
        self.assertEqual(row["jains_fairness_index"], fb.jains_fairness_index([20.0, 60.0]))
        self.assertEqual(row["max_min_ratio"], 3.0)
        self.assertEqual(row["stream_details"][0]["sent_mbps"], 100.0)
        self.assertEqual(row["stream_details"][1]["sent_mbps"], 100.0)
        self.assertEqual(row["in_total_cpu"], 0.0)

    def test_main_rejects_invalid_clients_and_n_only(self):
        invalid_invocations = [
            ["fairness-bench.py", "--clients", "0"],
            ["fairness-bench.py", "--clients", "-2"],
            ["fairness-bench.py", "--clients", "3", "--n-only", "0"],
            ["fairness-bench.py", "--clients", "3", "--n-only", "4"],
            ["fairness-bench.py", "--clients", "3", "--n-only", "1", "5"],
        ]
        for argv in invalid_invocations:
            with self.subTest(argv=argv):
                with (
                    mock.patch.object(sys, "argv", argv),
                    mock.patch.object(fb, "run_fairness_sweep") as mock_sweep,
                    self.assertRaises(SystemExit) as cm,
                ):
                    fb.main()
                self.assertEqual(cm.exception.code, 2)
                mock_sweep.assert_not_called()

    def test_main_accepts_valid_clients_and_n_only(self):
        fake_git = subprocess.CompletedProcess(
            args=[], returncode=0, stdout="deadbeef0\n", stderr=""
        )
        with (
            mock.patch.object(
                sys,
                "argv",
                ["fairness-bench.py", "--workers", "4", "--clients", "3", "--n-only", "1", "3"],
            ),
            mock.patch.object(fb, "sh", return_value=fake_git),
            mock.patch.object(fb, "run_fairness_sweep", return_value=[]) as mock_sweep,
        ):
            fb.main()
        mock_sweep.assert_called_once_with(
            4, 3, 10, reverse=False, tcp_ecn=None, n_values=[1, 3], cc=None
        )


if __name__ == "__main__":
    unittest.main()
