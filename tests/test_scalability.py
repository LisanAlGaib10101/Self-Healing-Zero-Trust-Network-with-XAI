"""
tests/test_scalability.py

Scalability and robustness unit tests for Phase 1b:
1. Batch scoring equivalence with single scoring (RiskEngine & ShapExplainer)
2. Per-poll cap (top N by packet delta) and yielding in StatsMonitor
3. Buffered CSV writes in CSVStorage
4. Non-blocking EventDispatcher with queue bounded prioritization (never drop DECISION/MITIGATION)
5. Dataset builder grace periods, per-run/scenario reports, min-rows warnings, and train-split attack rules
6. Runner scenario timeouts and per-run yield table calculation
"""

import unittest
from unittest.mock import MagicMock, patch
import tempfile
import time
import os
import json
import csv
from pathlib import Path
import pandas as pd
import numpy as np

from sdn.features.schema import FlowFeatureRecord
from security.zero_trust.risk_engine import RiskEngine
from security.zero_trust.models import SecurityDecision, TrustState, Action
from sdn.controller.stats_monitor import StatsMonitor, _FlowKey
from sdn.features.storage import CSVStorage
from sdn.controller.event_dispatcher import EventDispatcher
from ai.training.build_live_dataset import (
    match_flow_to_labels, build_live_dataset, MODEL_FEATURE_NAMES
)
from tools.collect_traffic import TrafficCollector, Scenario, H1_IP, H2_IP


def _create_mock_record(
    eth_src="00:00:00:00:00:01",
    eth_dst="00:00:00:00:00:02",
    ipv4_src="10.0.0.1",
    ipv4_dst="10.0.0.2",
    ip_proto=6,
    tcp_src=12345,
    tcp_dst=80,
    udp_src=None,
    udp_dst=None,
    duration_sec=2.0,
    packet_count=10,
    byte_count=1000,
) -> FlowFeatureRecord:
    rec = FlowFeatureRecord(
        timestamp=time.time(),
        dpid=1,
        in_port=1,
        eth_src=eth_src,
        eth_dst=eth_dst,
        ipv4_src=ipv4_src,
        ipv4_dst=ipv4_dst,
        ip_proto=ip_proto,
        tcp_src=tcp_src,
        tcp_dst=tcp_dst,
        udp_src=udp_src,
        udp_dst=udp_dst,
        duration_sec=duration_sec,
        packet_count=packet_count,
        byte_count=byte_count,
    )
    rec.packet_rate = packet_count / duration_sec if duration_sec > 0 else 0.0
    rec.byte_rate = byte_count / duration_sec if duration_sec > 0 else 0.0
    rec.avg_packet_size = byte_count / packet_count if packet_count > 0 else 0.0
    return rec


class TestBatchScoringEquivalence(unittest.TestCase):
    """Step 1 Tests: Verify evaluate_flows_batch produces results equivalent to evaluate_flow."""

    def test_batch_vs_single_equivalence(self):
        records = [
            _create_mock_record(packet_count=4, byte_count=270, tcp_src=10000 + i)
            for i in range(5)
        ]
        records.extend([
            _create_mock_record(packet_count=300, byte_count=18000, duration_sec=0.5, tcp_src=20000 + i)
            for i in range(5)
        ])

        # Evaluate one-by-one with engine_single
        fixed_time = 1000.0
        engine_single = RiskEngine()
        engine_single.state_manager._clock = lambda: fixed_time
        decisions_single = [engine_single.evaluate_flow(r, cycle_id=1) for r in records]

        # Evaluate in batch with engine_batch
        engine_batch = RiskEngine()
        engine_batch.state_manager._clock = lambda: fixed_time
        decisions_batch = engine_batch.evaluate_flows_batch(records, cycle_id=1)

        self.assertEqual(len(decisions_single), len(decisions_batch))

        for single, batch in zip(decisions_single, decisions_batch):
            self.assertEqual(single.flow_id, batch.flow_id)
            self.assertAlmostEqual(single.ai_probability, batch.ai_probability, places=4)
            self.assertAlmostEqual(single.final_risk_score, batch.final_risk_score, delta=0.01)
            self.assertEqual(single.trust_state, batch.trust_state)
            self.assertEqual(single.action, batch.action)

            # Check SHAP explanation equivalence
            if single.shap_explanation is not None:
                self.assertIsNotNone(batch.shap_explanation)
                self.assertEqual(single.shap_explanation["prediction"], batch.shap_explanation["prediction"])
                self.assertAlmostEqual(single.shap_explanation["confidence"], batch.shap_explanation["confidence"], places=3)
            else:
                self.assertIsNone(batch.shap_explanation)


class TestPerPollCapAndYielding(unittest.TestCase):
    """Step 2 Tests: Per-poll flow cap and eventlet yielding."""

    class MockStat:
        def __init__(self, key_id, delta_pkts, priority=1):
            self.match = {
                'in_port': 1,
                'eth_src': '00:00:00:00:00:01',
                'eth_dst': '00:00:00:00:00:02',
                'ipv4_src': f'10.0.0.{key_id}',
                'ipv4_dst': '10.0.0.2',
                'ip_proto': 6,
                'tcp_src': 1000 + key_id,
                'tcp_dst': 80,
            }
            self.packet_count = delta_pkts
            self.byte_count = delta_pkts * 64
            self.duration_sec = 2
            self.duration_nsec = 0
            self.priority = priority

    def test_cap_keeps_top_n_by_delta_and_counts_skipped(self):
        app = MagicMock()
        app.config = {"stats": {"max_flows_per_poll": 3, "yield_every": 50}}

        with patch('sdn.controller.stats_monitor.hub.spawn'):
            monitor = StatsMonitor(app, interval=5, max_flows_per_poll=3, yield_every=50)

        # Mock out downstream processing to avoid live network threads
        monitor.event_dispatcher = MagicMock()
        monitor.risk_engine = MagicMock()
        monitor.healing_engine = MagicMock()

        # 6 stats with varying packet counts: 10, 50, 100, 200, 5, 20
        deltas = [10, 50, 100, 200, 5, 20]
        stats = [self.MockStat(i + 1, deltas[i]) for i in range(len(deltas))]

        mock_ev = MagicMock()
        mock_ev.msg.datapath.id = 1
        mock_ev.msg.body = stats

        with self.assertLogs('sdn.controller.stats_monitor', level='WARNING') as cm:
            monitor.handle_flow_stats_reply(mock_ev)

        # 6 candidate flows, cap is 3 -> 3 skipped
        self.assertEqual(monitor.skipped_flows_count, 3)
        log_output = " ".join(cm.output)
        self.assertIn("[STATS] capped: processed 3 of 6 flows (skipped 3)", log_output)

    def test_yielding_invoked_during_processing(self):
        app = MagicMock()
        with patch('sdn.controller.stats_monitor.hub.spawn'):
            monitor = StatsMonitor(app, interval=5, max_flows_per_poll=500, yield_every=2)

        monitor.event_dispatcher = MagicMock()
        monitor.risk_engine = MagicMock()
        monitor.healing_engine = MagicMock()

        stats = [self.MockStat(i + 1, 10) for i in range(6)]
        mock_ev = MagicMock()
        mock_ev.msg.datapath.id = 1
        mock_ev.msg.body = stats

        with patch('sdn.controller.stats_monitor.hub.sleep') as mock_sleep:
            monitor.handle_flow_stats_reply(mock_ev)
            # yield_every is 2, 6 flows -> sleep(0) should be called multiple times
            self.assertTrue(mock_sleep.called)
            mock_sleep.assert_any_call(0)


    def test_multipart_reply_is_one_poll(self):
        """A reply split into parts (OFPMPF_REPLY_MORE) is processed once, as one cycle."""
        app = MagicMock()
        with patch('sdn.controller.stats_monitor.hub.spawn'):
            monitor = StatsMonitor(app, interval=5, max_flows_per_poll=3, yield_every=50)
        monitor.event_dispatcher = MagicMock()
        monitor.risk_engine = MagicMock()
        monitor.healing_engine = MagicMock()

        deltas = [10, 50, 100, 200, 5, 20]
        stats = [self.MockStat(i + 1, deltas[i]) for i in range(len(deltas))]

        def part(body, flags):
            ev = MagicMock()
            ev.msg.datapath.id = 1
            ev.msg.datapath.ofproto.OFPMPF_REPLY_MORE = 1
            ev.msg.flags = flags
            ev.msg.body = body
            return ev

        monitor.handle_flow_stats_reply(part(stats[:4], 1))
        self.assertEqual(monitor._cycle_id, 0)          # waiting for the rest
        monitor.handle_flow_stats_reply(part(stats[4:], 0))
        self.assertEqual(monitor._cycle_id, 1)          # one poll, one cycle
        self.assertEqual(monitor.skipped_flows_count, 3)  # cap applied over all 6 flows


class TestBufferedCSVStorage(unittest.TestCase):
    """Step 3 Tests: Buffered CSV writing."""

    def test_store_records_batch_writes_all_rows(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            csv_path = Path(tmpdir) / "test_flows.csv"
            storage = CSVStorage(file_path=str(csv_path))

            records = [
                _create_mock_record(tcp_src=2000 + i) for i in range(5)
            ]
            storage.store_records_batch(records)

            self.assertTrue(csv_path.exists())
            with open(csv_path, 'r') as f:
                reader = csv.reader(f)
                header = next(reader)
                rows = list(reader)

            self.assertEqual(len(rows), 5)
            self.assertIn("flow_id", header)


class TestNonBlockingEventDispatcher(unittest.TestCase):
    """Step 4 Tests: Bounded queue with prioritized dropping (never drop DECISION/MITIGATION)."""

    def setUp(self):
        self.dispatchers = []

    def tearDown(self):
        for d in self.dispatchers:
            d.stop()

    def test_queue_drops_oldest_flow_when_full(self):
        dispatcher = EventDispatcher(max_queue_size=3, start_worker=False)
        self.dispatchers.append(dispatcher)

        # Fill with 3 FLOW events
        dispatcher.dispatch("FLOW", {"id": 1})
        dispatcher.dispatch("FLOW", {"id": 2})
        dispatcher.dispatch("FLOW", {"id": 3})
        self.assertEqual(dispatcher.queue.qsize(), 3)
        self.assertEqual(dispatcher.get_dropped_count(), 0)

        # Enqueue high-priority DECISION event
        dispatcher.dispatch("DECISION", {"decision_id": 100})
        # Oldest FLOW (id 1) should be dropped
        self.assertEqual(dispatcher.get_dropped_count(), 1)
        self.assertEqual(dispatcher.queue.qsize(), 3)

        queued_types = [item["type"] for item in dispatcher.queue.queue]
        self.assertEqual(queued_types, ["FLOW", "FLOW", "DECISION"])
        queued_ids = [item["data"].get("id", item["data"].get("decision_id")) for item in dispatcher.queue.queue]
        self.assertEqual(queued_ids, [2, 3, 100])

    def test_decision_and_mitigation_never_dropped(self):
        dispatcher = EventDispatcher(max_queue_size=2, start_worker=False)
        self.dispatchers.append(dispatcher)

        dispatcher.dispatch("DECISION", {"id": "d1"})
        dispatcher.dispatch("MITIGATION", {"id": "m1"})
        self.assertEqual(dispatcher.queue.qsize(), 2)

        # Try to enqueue FLOW when queue only contains DECISION/MITIGATION
        dispatcher.dispatch("FLOW", {"id": "f1"})
        # FLOW is dropped because no FLOW in queue can be evicted
        self.assertEqual(dispatcher.get_dropped_count(), 1)
        self.assertEqual(dispatcher.queue.qsize(), 2)

        # Enqueue another DECISION -> must NEVER be dropped
        dispatcher.dispatch("DECISION", {"id": "d2"})
        self.assertEqual(dispatcher.queue.qsize(), 3)
        queued_types = [item["type"] for item in dispatcher.queue.queue]
        self.assertNotIn("FLOW", queued_types)

    def test_dispatcher_worker_stops_cleanly(self):
        with patch('sdn.controller.event_dispatcher.hub.spawn') as mock_spawn:
            mock_thread = MagicMock()
            mock_spawn.return_value = mock_thread
            dispatcher = EventDispatcher(max_queue_size=10, start_worker=True)
            self.assertTrue(dispatcher.running)
            dispatcher.stop()
            self.assertFalse(dispatcher.running)


class TestDatasetBuilderGraceAndSplits(unittest.TestCase):
    """Step 6 Tests: Grace periods, per-run/scenario warnings, and balanced train splits."""

    def test_grace_period_matching(self):
        labels = [{
            "run_id": 1,
            "scenario": "tcp_test",
            "label": "benign",
            "src_ip": "10.0.0.1",
            "dst_ip": "10.0.0.2",
            "dst_port": 5001,
            "proto": 6,
            "start_epoch": 100.0,
            "end_epoch": 110.0,
        }]

        # Within base window
        rec_exact = {"timestamp": 105.0, "ipv4_src": "10.0.0.1", "ipv4_dst": "10.0.0.2", "ip_proto": 6, "tcp_dst": 5001, "udp_dst": None}
        self.assertEqual(len(match_flow_to_labels(rec_exact, labels, grace_seconds=10.0)), 1)

        # Within grace period (115.0 is <= 110.0 + 10.0)
        rec_grace = {"timestamp": 115.0, "ipv4_src": "10.0.0.1", "ipv4_dst": "10.0.0.2", "ip_proto": 6, "tcp_dst": 5001, "udp_dst": None}
        self.assertEqual(len(match_flow_to_labels(rec_grace, labels, grace_seconds=10.0)), 1)
        # Without grace period, it would be 0
        self.assertEqual(len(match_flow_to_labels(rec_grace, labels, grace_seconds=0.0)), 0)

        # Outside grace period (125.0 > 110.0 + 10.0)
        rec_out = {"timestamp": 125.0, "ipv4_src": "10.0.0.1", "ipv4_dst": "10.0.0.2", "ip_proto": 6, "tcp_dst": 5001, "udp_dst": None}
        self.assertEqual(len(match_flow_to_labels(rec_out, labels, grace_seconds=10.0)), 0)

    def test_refuse_split_when_no_train_attack_rows(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            labels_dir = Path(tmpdir) / "labels"
            labels_dir.mkdir()
            flow_csv = Path(tmpdir) / "flow_records.csv"
            out_csv = Path(tmpdir) / "live_dataset.csv"

            # Run 1 has only benign, Run 2 has attack
            with open(labels_dir / "run_1.jsonl", "w") as f:
                f.write(json.dumps({"run_id": 1, "scenario": "benign_scen", "label": "benign", "src_ip": "10.0.0.1", "dst_ip": "10.0.0.2", "dst_port": 5001, "proto": 6, "start_epoch": 10.0, "end_epoch": 20.0}) + "\n")
            with open(labels_dir / "run_2.jsonl", "w") as f:
                f.write(json.dumps({"run_id": 2, "scenario": "attack_scen", "label": "attack", "src_ip": "10.0.0.1", "dst_ip": "10.0.0.2", "dst_port": 80, "proto": 6, "start_epoch": 30.0, "end_epoch": 40.0}) + "\n")

            header = "timestamp,dpid,in_port,eth_src,eth_dst,ipv4_src,ipv4_dst,ip_proto,tcp_src,tcp_dst,udp_src,udp_dst,duration_sec,packet_count,byte_count,packet_rate,byte_rate,avg_packet_size,flow_id"
            rows = [
                header,
                "15.0,1,1,00:01,00:02,10.0.0.1,10.0.0.2,6,1001,5001,,,1.0,10,1000,10.0,1000.0,100.0,f1",
                "35.0,1,1,00:01,00:02,10.0.0.1,10.0.0.2,6,1002,80,,,1.0,300,18000,300.0,18000.0,60.0,f2",
            ]
            with open(flow_csv, "w") as f:
                f.write("\n".join(rows) + "\n")

            # Run 2 is test, Run 1 is train. Train has 0 attack rows -> must raise ValueError!
            with self.assertRaises(ValueError) as cm:
                build_live_dataset(
                    flow_records_path=str(flow_csv),
                    labels_dir_path=str(labels_dir),
                    output_path=str(out_csv),
                )
            self.assertIn("contains 0 attack rows", str(cm.exception))


class TestRunnerTimeoutAndYieldTable(unittest.TestCase):
    """Step 7 Tests: Runner scenario timeout killing processes and yield table reporting."""

    def test_runner_timeout_kills_processes_and_records_status(self):
        h1_mock = MagicMock()
        h2_mock = MagicMock()
        for m in (h1_mock, h2_mock):
            m.waiting = True
            m.monitor.side_effect = lambda *a, _m=m, **k: setattr(_m, 'waiting', False)

        def hanging_scenario(h1, h2, **kwargs):
            time.sleep(0.05)

        test_scenario = Scenario(
            name="hanging_test",
            label="benign",
            proto=6,
            dst_port=5001,
            required_tools=[],
            description="Hanging test scenario",
            execute_fn=hanging_scenario
        )

        with tempfile.TemporaryDirectory() as tmpdir:
            collector = TrafficCollector(
                runs=1,
                out_dir=tmpdir,
                idle_gap=0.0,
                scenario_timeout=0.02,  # 20ms timeout
            )
            collector.all_scenarios = [test_scenario]
            collector.run_collection(h1_mock, h2_mock)

            label_file = Path(tmpdir) / "run_1.jsonl"
            self.assertTrue(label_file.exists())
            with open(label_file, "r") as f:
                entry = json.loads(f.readline())

            self.assertEqual(entry["status"], "timed_out")
            # Kill commands go through a separate process (the timed-out worker
            # still holds the host shell), then the shell is interrupted/drained.
            self.assertTrue(h1_mock.popen.called)
            self.assertTrue(h2_mock.popen.called)
            self.assertTrue(h1_mock.sendInt.called)

    def test_shell_reset_never_hangs(self):
        """A host shell that never answers is given up on after the timeout."""
        host = MagicMock()
        host.name = "h1"
        host.waiting = True            # monitor() never clears it
        t0 = time.time()
        TrafficCollector._reset_host_shell(host, timeout_s=0.3)
        self.assertLess(time.time() - t0, 2.0)
        self.assertFalse(host.waiting)
        self.assertTrue(host.sendInt.called)

    def test_compute_and_print_run_yield(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            csv_path = Path(tmpdir) / "flow_records.csv"
            header = "timestamp,dpid,in_port,eth_src,eth_dst,ipv4_src,ipv4_dst,ip_proto,tcp_src,tcp_dst,udp_src,udp_dst,duration_sec,packet_count,byte_count,packet_rate,byte_rate,avg_packet_size,flow_id"
            rows = [
                header,
                "15.0,1,1,00:01,00:02,10.0.0.1,10.0.0.2,6,1001,5001,,,1.0,10,1000,10.0,1000.0,100.0,f1",
                "16.0,1,1,00:01,00:02,10.0.0.1,10.0.0.2,6,1002,5001,,,1.0,10,1000,10.0,1000.0,100.0,f2",
            ]
            with open(csv_path, "w") as f:
                f.write("\n".join(rows) + "\n")

            collector = TrafficCollector(
                flow_records_path=str(csv_path),
                min_rows=30,
                grace_seconds=10.0,
            )
            run_labels = [{
                "run_id": 1,
                "scenario": "tcp_small_nc",
                "label": "benign",
                "src_ip": "10.0.0.1",
                "dst_ip": "10.0.0.2",
                "dst_port": 5001,
                "proto": 6,
                "start_epoch": 10.0,
                "end_epoch": 20.0,
                "status": "completed"
            }]

            with self.assertLogs('collect_traffic', level='WARNING') as cm:
                yields = collector.compute_and_print_run_yield(1, run_labels)

            self.assertEqual(yields["tcp_small_nc"], 2)
            log_output = " ".join(cm.output)
            self.assertIn("produced only 2 rows (< 30)", log_output)


if __name__ == "__main__":
    unittest.main()
