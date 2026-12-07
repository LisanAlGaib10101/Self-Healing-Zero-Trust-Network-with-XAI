"""
tests/test_live_collection.py

Comprehensive test suite for Phase: Live Data Collection + Baseline Evaluation.
Tests:
1. Dry-run mode: no rule installed, MITIGATION status DRY_RUN, default unchanged,
   invalid config rejected, lifecycle held at MONITORING without entering BLOCKED/RECOVERY.
2. Dataset builder: small synthetic flow_records and label fixtures, correct labels,
   overlapping/no-window records dropped and counted, ICMP excluded, split by run,
   error when < 2 runs.
3. Baseline evaluation: metrics calculation with mock model and per-scenario breakdown.
4. Traffic runner: --dry-list output, tool availability checking, skipping missing tools,
   label JSONL schema validation.

Constraints: No Mininet, no sudo, no time.sleep.
"""

from __future__ import annotations

import io
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

import numpy as np
import pandas as pd

from sdn.features.schema import FlowFeatureRecord
from security.zero_trust.models import Action, TrustState, SecurityDecision
from security.zero_trust.risk_engine import RiskEngine
from security.self_healing.engine import SelfHealingEngine
from ai.training.build_live_dataset import (
    build_live_dataset,
    read_flow_records,
    load_labels,
    match_flow_to_labels,
    MODEL_FEATURE_NAMES,
)
from ai.training.evaluate_live import (
    compute_subset_metrics,
    evaluate_live_dataset,
    format_metrics_table,
)
from tools.collect_traffic import (
    Scenario,
    TrafficCollector,
    get_all_scenarios,
    is_tool_installed,
)


class FakeClock:
    def __init__(self, t: float = 1000.0):
        self.t = t

    def __call__(self) -> float:
        return self.t

    def advance(self, s: float):
        self.t += s


class TestDryRunMode(unittest.TestCase):
    """Step 1: Dry-Run Mode tests."""

    def setUp(self):
        self.mock_datapath = MagicMock()
        self.mock_datapath.id = 1
        self.mock_parser = MagicMock()
        self.mock_datapath.ofproto_parser = self.mock_parser

    def _make_block_decision(self) -> SecurityDecision:
        return SecurityDecision(
            timestamp=1000.0,
            eth_src="00:00:00:00:00:01",
            eth_dst="00:00:00:00:00:02",
            ipv4_src="10.0.0.1",
            ipv4_dst="10.0.0.2",
            ip_proto=6,
            ai_probability=0.85,
            context_risk=0.1,
            historical_risk=0.5,
            final_risk_score=85.0,
            trust_state=TrustState.BLOCKED,
            action=Action.BLOCK,
        )

    def _make_record(self, proto: int = 6) -> FlowFeatureRecord:
        rec = FlowFeatureRecord(
            timestamp=1000.0,
            dpid=1,
            in_port=1,
            eth_src="00:00:00:00:00:01",
            eth_dst="00:00:00:00:00:02",
            ipv4_src="10.0.0.1",
            ipv4_dst="10.0.0.2",
            ip_proto=proto,
            tcp_src=45120 if proto == 6 else None,
            tcp_dst=80 if proto == 6 else None,
            udp_src=45120 if proto == 17 else None,
            udp_dst=5002 if proto == 17 else None,
            duration_sec=2.0,
            packet_count=10,
            byte_count=1000,
        )
        rec.eth_type = 0x0800
        return rec

    @patch('security.self_healing.engine.FlowManager')
    def test_dry_run_true_no_rule_installed_status_dry_run(self, mock_fm_cls):
        """When dry_run=True, no OpenFlow rule is installed, status is DRY_RUN, log is emitted."""
        mock_flow_mgr = MagicMock()
        mock_fm_cls.return_value = mock_flow_mgr

        engine = SelfHealingEngine()
        engine.dry_run = True

        dec = self._make_block_decision()
        rec = self._make_record()

        with self.assertLogs('security.self_healing.engine', level='INFO') as cm:
            action = engine.mitigate(self.mock_datapath, dec, rec)

        self.assertIsNotNone(action)
        self.assertEqual(action.status, "DRY_RUN")
        self.assertEqual(action.action, "NONE")
        # Ensure flow_manager.drop_flow was NOT called
        mock_flow_mgr.drop_flow.assert_not_called()
        # Verify log message
        log_text = " ".join(cm.output)
        self.assertIn("[HEALING] DRY-RUN: would block", log_text)

    @patch('security.self_healing.engine.FlowManager')
    def test_dry_run_false_installs_drop_rule(self, mock_fm_cls):
        """Default dry_run=False installs drop rule with status APPLIED."""
        mock_flow_mgr = MagicMock()
        mock_fm_cls.return_value = mock_flow_mgr

        engine = SelfHealingEngine()
        engine.dry_run = False

        dec = self._make_block_decision()
        rec = self._make_record()

        action = engine.mitigate(self.mock_datapath, dec, rec)
        self.assertIsNotNone(action)
        self.assertEqual(action.status, "APPLIED")
        mock_flow_mgr.drop_flow.assert_called_once()

    def test_dry_run_invalid_config_rejected(self):
        """Non-boolean dry_run values raise ValueError."""
        self.assertEqual(SelfHealingEngine._validate_dry_run(True), True)
        self.assertEqual(SelfHealingEngine._validate_dry_run(False), False)

        with self.assertRaises(ValueError):
            SelfHealingEngine._validate_dry_run("yes")
        with self.assertRaises(ValueError):
            SelfHealingEngine._validate_dry_run(1)
        with self.assertRaises(ValueError):
            RiskEngine._validate_dry_run("true")

    def test_dry_run_lifecycle_held_at_monitoring(self):
        """In dry-run mode, a BLOCK decision does not transition endpoint to BLOCKED or RECOVERY."""
        with patch('security.zero_trust.risk_engine.RiskEngine._load_config') as mock_load, \
             patch('security.zero_trust.risk_engine.ShapExplainer') as mock_shap:

            mock_load.return_value = {
                'security': {
                    'zero_trust': {
                        'weights': {'ai': 1.0, 'context': 0.0, 'historical': 0.0},
                        'block_confirmations': 1,
                        'thresholds': {'monitor': 40, 'block': 70},
                        'lifecycle': {'initial_state': 'TRUSTED'},
                    },
                    'self_healing': {'dry_run': True, 'block_scope': 'five_tuple'}
                }
            }
            explainer = MagicMock()
            explainer.preprocessor.transform.return_value = [0]
            explainer.model.predict_proba.return_value = np.array([[0.1, 0.9]])
            explainer.explain_record.return_value = {
                "top_features": [{"feature": "Protocol", "contribution": 0.1}]
            }
            mock_shap.return_value = explainer

            clock = FakeClock(1000.0)
            engine = RiskEngine(clock=clock)
            self.assertTrue(engine.dry_run)

            # Evaluate high-risk flow
            rec = self._make_record()
            decision = engine.evaluate_flow(rec)

            self.assertEqual(decision.action, Action.BLOCK)
            self.assertEqual(decision.trust_state, TrustState.BLOCKED)

            snapshot, changed = engine.update_trust_lifecycle(decision)
            # Lifecycle MUST NOT enter BLOCKED
            self.assertNotEqual(snapshot['state'], 'BLOCKED')
            self.assertNotEqual(snapshot['state'], 'RECOVERY_MONITORING')
            self.assertEqual(snapshot['state'], 'MONITORING')

    def test_zt_config_log_includes_dry_run(self):
        """[ZT-CONFIG] startup log includes dry_run."""
        with patch('security.zero_trust.risk_engine.RiskEngine._load_config') as mock_load, \
             patch('security.zero_trust.risk_engine.ShapExplainer'):

            mock_load.return_value = {
                'security': {
                    'zero_trust': {'thresholds': {'monitor': 40, 'block': 70}},
                    'self_healing': {'dry_run': True, 'block_scope': 'five_tuple'}
                }
            }

            with self.assertLogs('security.zero_trust.risk_engine', level='INFO') as cm:
                RiskEngine()

            zt_logs = [line for line in cm.output if "[ZT-CONFIG]" in line]
            self.assertTrue(len(zt_logs) >= 1)
            self.assertIn("dry_run=true", zt_logs[0])


class TestDatasetBuilder(unittest.TestCase):
    """Step 3: Dataset Builder tests."""

    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.dir_path = Path(self.temp_dir.name)
        self.labels_dir = self.dir_path / "labels"
        self.labels_dir.mkdir()
        self.flow_csv = self.dir_path / "flow_records.csv"
        self.out_csv = self.dir_path / "live_dataset.csv"

    def tearDown(self):
        self.temp_dir.cleanup()

    def _write_labels(self):
        # Run 1
        run1 = [
            {
                "run_id": 1,
                "scenario": "tcp_small_nc",
                "label": "benign",
                "src_ip": "10.0.0.1",
                "dst_ip": "10.0.0.2",
                "dst_port": 5001,
                "proto": 6,
                "start_epoch": 100.0,
                "end_epoch": 120.0,
            },
            {
                "run_id": 1,
                "scenario": "udp_flood",
                "label": "attack",
                "src_ip": "10.0.0.1",
                "dst_ip": "10.0.0.2",
                "dst_port": 5002,
                "proto": 17,
                "start_epoch": 130.0,
                "end_epoch": 140.0,
            },
        ]
        # Run 2
        run2 = [
            {
                "run_id": 2,
                "scenario": "tcp_small_nc",
                "label": "benign",
                "src_ip": "10.0.0.1",
                "dst_ip": "10.0.0.2",
                "dst_port": 5001,
                "proto": 6,
                "start_epoch": 200.0,
                "end_epoch": 220.0,
            },
            {
                "run_id": 2,
                "scenario": "udp_flood",
                "label": "attack",
                "src_ip": "10.0.0.1",
                "dst_ip": "10.0.0.2",
                "dst_port": 5002,
                "proto": 17,
                "start_epoch": 230.0,
                "end_epoch": 240.0,
            },
        ]
        with open(self.labels_dir / "run_1.jsonl", "w") as f:
            for item in run1:
                f.write(json.dumps(item) + "\n")
        with open(self.labels_dir / "run_2.jsonl", "w") as f:
            for item in run2:
                f.write(json.dumps(item) + "\n")

    def _write_flows(self):
        header = (
            "timestamp,dpid,in_port,eth_src,eth_dst,ipv4_src,ipv4_dst,ip_proto,"
            "tcp_src,tcp_dst,udp_src,udp_dst,duration_sec,packet_count,byte_count,"
            "packet_rate,byte_rate,avg_packet_size,flow_id"
        )
        rows = [
            header,
            # Row 1: matches Run 1 tcp_small_nc (epoch 110)
            "110.0,1,1,00:01,00:02,10.0.0.1,10.0.0.2,6,40001,5001,,,2.0,10,1000,5.0,500.0,100.0,10.0.0.1:40001->10.0.0.2:5001:TCP",
            # Row 2: matches Run 2 tcp_small_nc (epoch 210)
            "210.0,1,1,00:01,00:02,10.0.0.1,10.0.0.2,6,40002,5001,,,2.5,15,1500,6.0,600.0,100.0,10.0.0.1:40002->10.0.0.2:5001:TCP",
            # Row 3: matches Run 1 udp_flood (epoch 135)
            "135.0,1,1,00:01,00:02,10.0.0.1,10.0.0.2,17,,,40003,5002,1.0,300,18000,300.0,18000.0,60.0,10.0.0.1:40003->10.0.0.2:5002:UDP",
            # Row 4: matches Run 2 udp_flood (epoch 235)
            "235.0,1,1,00:01,00:02,10.0.0.1,10.0.0.2,17,,,40004,5002,1.2,300,18000,250.0,15000.0,60.0,10.0.0.1:40004->10.0.0.2:5002:UDP",
            # Row 5: ICMP (must be excluded)
            "115.0,1,1,00:01,00:02,10.0.0.1,10.0.0.2,1,,,,,1.0,5,500,5.0,500.0,100.0,10.0.0.1->10.0.0.2:ICMP",
            # Row 6: No window match (idle gap at epoch 150, beyond grace period)
            "150.0,1,1,00:01,00:02,10.0.0.1,10.0.0.2,6,40005,5001,,,1.0,5,500,5.0,500.0,100.0,10.0.0.1:40005->10.0.0.2:5001:TCP",
            # Row 7: Non-IPv4 (missing IP)
            "110.0,1,1,00:01,00:02,,,,,,,,1.0,5,500,5.0,500.0,100.0,",
        ]
        with open(self.flow_csv, "w") as f:
            f.write("\n".join(rows) + "\n")

    def test_build_live_dataset_matching_and_split(self):
        """Dataset builder correctly joins records, handles splits, and excludes unmatching flows."""
        self._write_labels()
        self._write_flows()

        res = build_live_dataset(
            flow_records_path=str(self.flow_csv),
            labels_dir_path=str(self.labels_dir),
            output_path=str(self.out_csv),
        )

        self.assertEqual(res["total_records"], 7)
        self.assertEqual(res["kept_records"], 4)
        self.assertEqual(res["excluded_icmp_or_other_proto"], 1)
        self.assertEqual(res["dropped_no_window"], 1)
        self.assertEqual(res["dropped_non_ipv4"], 1)

        # Read resulting CSV
        df = pd.read_csv(self.out_csv)
        self.assertEqual(len(df), 4)

        # Check model features presence and units
        for col in MODEL_FEATURE_NAMES:
            self.assertIn(col, df.columns)

        # Flow duration in microseconds (2.0s -> 2,000,000 µs)
        self.assertAlmostEqual(df.loc[df["run_id"] == 1, "Flow Duration"].iloc[0], 2000000.0)

        # Check split assignment (Run 2 is test, Run 1 is train)
        run1_rows = df[df["run_id"] == 1]
        run2_rows = df[df["run_id"] == 2]
        self.assertTrue((run1_rows["split"] == "train").all())
        self.assertTrue((run2_rows["split"] == "test").all())

    def test_less_than_two_runs_raises_error(self):
        """Fewer than 2 runs raises ValueError."""
        # Only write Run 1
        with open(self.labels_dir / "run_1.jsonl", "w") as f:
            f.write(json.dumps({
                "run_id": 1, "scenario": "test", "label": "benign",
                "src_ip": "10.0.0.1", "dst_ip": "10.0.0.2", "dst_port": 5001,
                "proto": 6, "start_epoch": 10.0, "end_epoch": 20.0
            }) + "\n")

        with open(self.flow_csv, "w") as f:
            f.write("timestamp\n")

        with self.assertRaises(ValueError) as cm:
            build_live_dataset(
                flow_records_path=str(self.flow_csv),
                labels_dir_path=str(self.labels_dir),
                output_path=str(self.out_csv),
            )
        self.assertIn("At least 2 runs are required", str(cm.exception))


class TestEvaluationScript(unittest.TestCase):
    """Step 4: Baseline Evaluation script tests."""

    def test_compute_subset_metrics_accuracy_and_breakdown(self):
        """Metrics and per-scenario breakdown are calculated accurately."""
        # Construct small DataFrame
        data = {
            "Protocol": [6.0, 6.0, 17.0, 17.0],
            "Flow Duration": [1000.0, 2000.0, 500.0, 500.0],
            "Tot Fwd Pkts": [4.0, 4.0, 300.0, 300.0],
            "TotLen Fwd Pkts": [270.0, 270.0, 18000.0, 18000.0],
            "Flow Byts/s": [50.0, 50.0, 18000.0, 18000.0],
            "Flow Pkts/s": [1.0, 1.0, 300.0, 300.0],
            "Fwd Pkt Len Mean": [67.5, 67.5, 60.0, 60.0],
            "label": ["benign", "benign", "attack", "attack"],
            "scenario": ["tcp_nc", "tcp_nc", "udp_flood", "udp_flood"],
            "split": ["test", "test", "test", "test"],
        }
        df = pd.DataFrame(data)

        # Mock model & preprocessor
        mock_preprocessor = MagicMock()
        mock_preprocessor.transform.side_effect = lambda x: x.values

        mock_model = MagicMock()
        # Row 0: false positive (benign with attack prob 0.8)
        # Row 1: true negative (benign with attack prob 0.2)
        # Row 2: true positive (attack with attack prob 0.9)
        # Row 3: true positive (attack with attack prob 0.7)
        mock_model.predict_proba.return_value = np.array([
            [0.2, 0.8],
            [0.8, 0.2],
            [0.1, 0.9],
            [0.3, 0.7],
        ])

        metrics = compute_subset_metrics(df, mock_model, mock_preprocessor)

        self.assertEqual(metrics["total_rows"], 4)
        # TP=2, FP=1, TN=1, FN=0
        cm = metrics["confusion_matrix"]
        self.assertEqual(cm["tp"], 2)
        self.assertEqual(cm["fp"], 1)
        self.assertEqual(cm["tn"], 1)
        self.assertEqual(cm["fn"], 0)

        self.assertAlmostEqual(metrics["accuracy"], 0.75)
        self.assertAlmostEqual(metrics["precision"], 2 / 3, places=3)
        self.assertAlmostEqual(metrics["recall"], 1.0)
        self.assertAlmostEqual(metrics["false_positive_rate"], 0.5)

        # Scenario breakdown
        scen_metrics = metrics["per_scenario"]
        self.assertIn("tcp_nc", scen_metrics)
        self.assertIn("udp_flood", scen_metrics)
        # tcp_nc is benign with 1 FP out of 2 -> FPR = 0.5
        self.assertEqual(scen_metrics["tcp_nc"]["false_positive_rate"], 0.5)
        # udp_flood is attack with 2 TP out of 2 -> Recall = 1.0
        self.assertEqual(scen_metrics["udp_flood"]["recall"], 1.0)


class TestTrafficRunner(unittest.TestCase):
    """Step 2: Labeled Traffic Runner tests."""

    def test_dry_list_prints_plan_without_executing(self):
        """TrafficCollector.print_dry_list outputs scenario table cleanly."""
        collector = TrafficCollector(runs=3, scenarios_filter="tcp_small_nc")
        with patch('sys.stdout', new=io.StringIO()) as fake_stdout:
            collector.print_dry_list()
            output = fake_stdout.getvalue()

        self.assertIn("COLLECTION PLAN (--dry-list)", output)
        self.assertIn("tcp_small_nc", output)
        self.assertIn("Total Runs: 3", output)

    def test_missing_tool_skipped_in_collection(self):
        """When a required tool is missing, the scenario is logged and skipped."""
        collector = TrafficCollector(runs=1)
        mock_scenario = Scenario(
            name="test_missing_tool",
            label="attack",
            proto=6,
            dst_port=80,
            required_tools=["non_existent_tool_xyz_123"],
            description="Tool missing test",
            execute_fn=MagicMock(),
        )
        collector.all_scenarios = [mock_scenario]

        with tempfile.TemporaryDirectory() as tmp_dir:
            collector.out_dir = Path(tmp_dir)
            mock_h1 = MagicMock()
            mock_h2 = MagicMock()

            with self.assertLogs('collect_traffic', level='WARNING') as cm:
                collector.run_collection(mock_h1, mock_h2)

            self.assertIn("SKIPPING scenario 'test_missing_tool'", cm.output[0])
            mock_scenario.execute_fn.assert_not_called()

            # Verify no labels written
            run1_file = Path(tmp_dir) / "run_1.jsonl"
            if run1_file.exists():
                with open(run1_file) as f:
                    self.assertEqual(f.read().strip(), "")

    def test_collection_writes_valid_jsonl(self):
        """Runner writes valid JSON Lines with required schema keys."""
        clock = FakeClock(500.0)
        collector = TrafficCollector(
            runs=1,
            idle_gap=0.0,
            clock=clock,
            sleep_fn=lambda s: None,
        )
        mock_exec = MagicMock()
        mock_scenario = Scenario(
            name="dummy_scenario",
            label="benign",
            proto=6,
            dst_port=5001,
            required_tools=[],  # no tools needed
            description="Dummy",
            execute_fn=mock_exec,
        )
        collector.all_scenarios = [mock_scenario]

        with tempfile.TemporaryDirectory() as tmp_dir:
            collector.out_dir = Path(tmp_dir)
            collector.run_collection(MagicMock(), MagicMock())

            run_file = Path(tmp_dir) / "run_1.jsonl"
            self.assertTrue(run_file.exists())

            with open(run_file) as f:
                lines = [json.loads(line) for line in f if line.strip()]

            self.assertEqual(len(lines), 1)
            record = lines[0]
            self.assertEqual(record["run_id"], 1)
            self.assertEqual(record["scenario"], "dummy_scenario")
            self.assertEqual(record["label"], "benign")
            self.assertEqual(record["proto"], 6)
            self.assertEqual(record["dst_port"], 5001)
            self.assertEqual(record["start_epoch"], 500.0)
            self.assertEqual(record["end_epoch"], 500.0)


if __name__ == '__main__':
    unittest.main()
