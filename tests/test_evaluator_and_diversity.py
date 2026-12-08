#!/usr/bin/env python3
"""
tests/test_evaluator_and_diversity.py

Unit tests for Part 1c:
- Step 1: Evaluator label parsing, confusion matrix, balanced accuracy, FPR/recall metrics, --threshold.
- Step 2: Port-range / wildcard port matching diagnosis.
- Step 3: Benign diversity scenarios, --only filter, and runner execution mocks.
- Step 4: Dataset builder multi-directory loading, run_id prefixing, and --max-rows-per-scenario-run cap.
"""

import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import MagicMock

import numpy as np
import pandas as pd

from ai.training.build_live_dataset import (
    MODEL_FEATURE_NAMES,
    build_live_dataset,
    load_labels,
    match_flow_to_labels,
)
from ai.training.evaluate_live import (
    compute_subset_metrics,
    parse_label_series,
)
from tools.collect_traffic import (
    Scenario,
    TrafficCollector,
    get_all_scenarios,
    run_http_small_files,
    run_tcp_idle_keepalive,
    run_tcp_parallel_iperf3,
    run_tcp_short_conn,
    run_udp_iperf3_varied,
    run_udp_single_datagram,
)


class TestEvaluatorLabelParsing(unittest.TestCase):
    """Step 1: Robust label parsing in evaluate_live.py."""

    def test_parse_valid_labels_various_formats(self):
        s = pd.Series([0, 1, "0", "1", "benign", "attack", "BENIGN", "ATTACK", 0.0, 1.0])
        parsed = parse_label_series(s)
        expected = np.array([0, 1, 0, 1, 0, 1, 0, 1, 0, 1], dtype=int)
        np.testing.assert_array_equal(parsed, expected)

    def test_parse_missing_label_raises_error(self):
        s = pd.Series([0, None, 1])
        with self.assertRaises(ValueError) as cm:
            parse_label_series(s)
        self.assertIn("Missing label at row index 1", str(cm.exception))

    def test_parse_unknown_string_raises_error(self):
        s = pd.Series(["benign", "malware", "attack"])
        with self.assertRaises(ValueError) as cm:
            parse_label_series(s)
        self.assertIn("Unknown label 'malware'", str(cm.exception))

    def test_parse_unknown_int_raises_error(self):
        s = pd.Series([0, 2, 1])
        with self.assertRaises(ValueError) as cm:
            parse_label_series(s)
        self.assertIn("Unknown integer label '2'", str(cm.exception))

    def test_single_class_absent_raises_error(self):
        s_all_benign = pd.Series(["benign", "benign", 0])
        with self.assertRaises(ValueError) as cm:
            parse_label_series(s_all_benign)
        self.assertIn("Dataset must contain both benign (0) and attack (1) labels", str(cm.exception))

        s_all_attack = pd.Series(["attack", 1, "attack"])
        with self.assertRaises(ValueError) as cm:
            parse_label_series(s_all_attack)
        self.assertIn("Dataset must contain both benign (0) and attack (1) labels", str(cm.exception))


class TestEvaluatorMetricsAndMatrix(unittest.TestCase):
    """Step 1: Evaluator metrics with known fixture including bug reproduction case."""

    def setUp(self):
        # 4 scenarios:
        # benign_ok: 10 rows, label 0, proba 0.1 -> TN=10, FP=0
        # benign_bad: 10 rows, label 0, proba 0.9 -> TN=0, FP=10
        # attack_ok: 10 rows, label 1, proba 0.9 -> TP=10, FN=0
        # attack_bad: 10 rows, label 1, proba 0.1 -> TP=0, FN=10
        # Total: TP=10, FP=10, TN=10, FN=10
        rows = []
        probas = []

        for _ in range(10):
            rows.append({"scenario": "scen_benign_ok", "label": 0, **{f: 1.0 for f in MODEL_FEATURE_NAMES}})
            probas.append([0.9, 0.1])
        for _ in range(10):
            rows.append({"scenario": "scen_benign_bad", "label": 0, **{f: 1.0 for f in MODEL_FEATURE_NAMES}})
            probas.append([0.1, 0.9])
        for _ in range(10):
            rows.append({"scenario": "scen_attack_ok", "label": 1, **{f: 1.0 for f in MODEL_FEATURE_NAMES}})
            probas.append([0.1, 0.9])
        for _ in range(10):
            rows.append({"scenario": "scen_attack_bad", "label": 1, **{f: 1.0 for f in MODEL_FEATURE_NAMES}})
            probas.append([0.9, 0.1])

        self.df = pd.DataFrame(rows)
        self.probas = np.array(probas)

        self.mock_model = MagicMock()
        self.mock_model.predict_proba.return_value = self.probas

        self.mock_preprocessor = MagicMock()
        self.mock_preprocessor.transform.side_effect = lambda x: x.values

    def test_known_confusion_matrix_and_per_scenario_metrics(self):
        metrics = compute_subset_metrics(self.df, self.mock_model, self.mock_preprocessor, threshold=0.5)

        cm = metrics["confusion_matrix"]
        self.assertEqual(cm["tp"], 10)
        self.assertEqual(cm["fp"], 10)
        self.assertEqual(cm["tn"], 10)
        self.assertEqual(cm["fn"], 10)

        self.assertAlmostEqual(metrics["accuracy"], 0.5)
        self.assertAlmostEqual(metrics["balanced_accuracy"], 0.5)
        self.assertAlmostEqual(metrics["precision"], 0.5)
        self.assertAlmostEqual(metrics["recall"], 0.5)
        self.assertAlmostEqual(metrics["f1"], 0.5)
        self.assertAlmostEqual(metrics["false_positive_rate"], 0.5)
        self.assertAlmostEqual(metrics["false_negative_rate"], 0.5)
        self.assertAlmostEqual(metrics["true_negative_rate"], 0.5)

        # Per-scenario breakdown checks
        scen = metrics["per_scenario"]
        self.assertEqual(scen["scen_benign_ok"]["label"], "benign")
        self.assertEqual(scen["scen_benign_ok"]["false_positive_rate"], 0.0)

        self.assertEqual(scen["scen_benign_bad"]["label"], "benign")
        self.assertEqual(scen["scen_benign_bad"]["false_positive_rate"], 1.0)

        self.assertEqual(scen["scen_attack_ok"]["label"], "attack")
        self.assertEqual(scen["scen_attack_ok"]["recall"], 1.0)

        self.assertEqual(scen["scen_attack_bad"]["label"], "attack")
        self.assertEqual(scen["scen_attack_bad"]["recall"], 0.0)

    def test_threshold_parameter_shifts_predictions(self):
        # At threshold 0.95, even proba 0.9 is classified as benign (pred 0)
        # So TP becomes 0, and FN becomes 20
        metrics = compute_subset_metrics(self.df, self.mock_model, self.mock_preprocessor, threshold=0.95)
        cm = metrics["confusion_matrix"]
        self.assertEqual(cm["tp"], 0)
        self.assertEqual(cm["fn"], 20)
        self.assertEqual(cm["fp"], 0)
        self.assertEqual(cm["tn"], 20)
        self.assertAlmostEqual(metrics["recall"], 0.0)
        self.assertAlmostEqual(metrics["false_positive_rate"], 0.0)


class TestPortRangeAndMatcher(unittest.TestCase):
    """Step 2: Matcher behavior with specific and wildcard ports."""

    def test_matcher_wildcard_port_matches_any_port(self):
        labels = [{
            "run_id": 1,
            "scenario": "port_scan",
            "label": "attack",
            "src_ip": "10.0.0.1",
            "dst_ip": "10.0.0.2",
            "dst_port": None,
            "proto": 6,
            "start_epoch": 100.0,
            "end_epoch": 120.0,
        }]

        flow_p80 = {
            "timestamp": 105.0, "ipv4_src": "10.0.0.1", "ipv4_dst": "10.0.0.2",
            "ip_proto": 6, "tcp_src": 40001, "tcp_dst": 80, "udp_src": None, "udp_dst": None,
        }
        flow_p22 = {
            "timestamp": 110.0, "ipv4_src": "10.0.0.1", "ipv4_dst": "10.0.0.2",
            "ip_proto": 6, "tcp_src": 40002, "tcp_dst": 22, "udp_src": None, "udp_dst": None,
        }

        self.assertEqual(len(match_flow_to_labels(flow_p80, labels)), 1)
        self.assertEqual(len(match_flow_to_labels(flow_p22, labels)), 1)

    def test_matcher_specific_port_matches_only_exact(self):
        labels = [{
            "run_id": 1,
            "scenario": "tcp_small_nc",
            "label": "benign",
            "src_ip": "10.0.0.1",
            "dst_ip": "10.0.0.2",
            "dst_port": 5001,
            "proto": 6,
            "start_epoch": 100.0,
            "end_epoch": 120.0,
        }]

        flow_5001 = {
            "timestamp": 105.0, "ipv4_src": "10.0.0.1", "ipv4_dst": "10.0.0.2",
            "ip_proto": 6, "tcp_src": 40001, "tcp_dst": 5001, "udp_src": None, "udp_dst": None,
        }
        flow_5002 = {
            "timestamp": 105.0, "ipv4_src": "10.0.0.1", "ipv4_dst": "10.0.0.2",
            "ip_proto": 6, "tcp_src": 40001, "tcp_dst": 5002, "udp_src": None, "udp_dst": None,
        }

        self.assertEqual(len(match_flow_to_labels(flow_5001, labels)), 1)
        self.assertEqual(len(match_flow_to_labels(flow_5002, labels)), 0)


class TestRunnerBenignDiversityAndOnlyFilter(unittest.TestCase):
    """Step 3: Benign diversity scenarios and --only filtering."""

    def test_all_scenarios_contains_diversity_scenarios(self):
        scenarios = get_all_scenarios()
        scen_map = {s.name: s for s in scenarios}

        expected_new = [
            "tcp_short_conn",
            "tcp_parallel_iperf3",
            "http_small_files",
            "udp_single_datagram",
            "udp_iperf3_varied",
            "tcp_idle_keepalive",
        ]
        for name in expected_new:
            self.assertIn(name, scen_map)
            self.assertEqual(scen_map[name].label, "benign")

        self.assertEqual(len(scenarios), 17)
        benign_scenarios = [s for s in scenarios if s.label == "benign"]
        attack_scenarios = [s for s in scenarios if s.label == "attack"]
        self.assertEqual(len(benign_scenarios), 12)
        self.assertEqual(len(attack_scenarios), 5)
        self.assertIn("tcp_syn_flood_fixed_varied", scen_map)

    def test_only_benign_filter(self):
        collector = TrafficCollector(only="benign")
        filtered = collector.filter_scenarios()
        self.assertEqual(len(filtered), 12)
        self.assertTrue(all(s.label == "benign" for s in filtered))

    def test_only_attack_filter(self):
        collector = TrafficCollector(only="attack")
        filtered = collector.filter_scenarios()
        self.assertEqual(len(filtered), 5)
        self.assertTrue(all(s.label == "attack" for s in filtered))

    def test_only_benign_combined_with_scenarios_filter(self):
        collector = TrafficCollector(only="benign", scenarios_filter="tcp_short_conn,udp_iperf3_varied")
        filtered = collector.filter_scenarios()
        names = [s.name for s in filtered]
        self.assertEqual(names, ["tcp_short_conn", "udp_iperf3_varied"])

    def test_mock_execution_of_new_scenarios(self):
        h1 = MagicMock()
        h2 = MagicMock()

        # Execute all 6 without raising exceptions
        run_tcp_short_conn(h1, h2)
        run_tcp_parallel_iperf3(h1, h2)
        run_http_small_files(h1, h2, benign_repeats=1)
        run_udp_single_datagram(h1, h2)
        run_udp_iperf3_varied(h1, h2)
        run_tcp_idle_keepalive(h1, h2)

        self.assertTrue(h1.cmd.called)
        self.assertTrue(h2.cmd.called)


class TestBuilderMultiDirAndCap(unittest.TestCase):
    """Step 4: Builder multi-directory labels and row capping."""

    def test_load_labels_multi_dir_prefixes_run_id(self):
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            dir_a = base / "labels_a"
            dir_b = base / "labels_b"
            dir_a.mkdir()
            dir_b.mkdir()

            entry_a = {
                "run_id": 1, "scenario": "scen_a", "label": "benign",
                "src_ip": "10.0.0.1", "dst_ip": "10.0.0.2", "dst_port": 5001,
                "proto": 6, "start_epoch": 10.0, "end_epoch": 20.0,
            }
            entry_b = {
                "run_id": 1, "scenario": "scen_b", "label": "benign",
                "src_ip": "10.0.0.1", "dst_ip": "10.0.0.2", "dst_port": 5002,
                "proto": 6, "start_epoch": 30.0, "end_epoch": 40.0,
            }

            with open(dir_a / "run_1.jsonl", "w") as f:
                f.write(json.dumps(entry_a) + "\n")
            with open(dir_b / "run_1.jsonl", "w") as f:
                f.write(json.dumps(entry_b) + "\n")

            labels = load_labels([dir_a, dir_b])
            self.assertEqual(len(labels), 2)
            run_ids = {lbl["run_id"] for lbl in labels}
            self.assertIn("labels_a_1", run_ids)
            self.assertIn("labels_b_1", run_ids)

    def test_build_live_dataset_with_row_cap(self):
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            labels_dir = base / "labels"
            labels_dir.mkdir()
            flow_csv = base / "flow_records.csv"
            out_csv = base / "live_dataset.csv"

            # Create Run 1 and Run 2 labels with benign and attack
            l1_benign = {
                "run_id": 1, "scenario": "benign_scen", "label": "benign",
                "src_ip": "10.0.0.1", "dst_ip": "10.0.0.2", "dst_port": 5001,
                "proto": 6, "start_epoch": 10.0, "end_epoch": 20.0,
            }
            l1_attack = {
                "run_id": 1, "scenario": "attack_scen", "label": "attack",
                "src_ip": "10.0.0.1", "dst_ip": "10.0.0.2", "dst_port": 80,
                "proto": 6, "start_epoch": 30.0, "end_epoch": 40.0,
            }
            l2_attack = {
                "run_id": 2, "scenario": "attack_scen", "label": "attack",
                "src_ip": "10.0.0.1", "dst_ip": "10.0.0.2", "dst_port": 80,
                "proto": 6, "start_epoch": 50.0, "end_epoch": 60.0,
            }

            with open(labels_dir / "run_1.jsonl", "w") as f:
                f.write(json.dumps(l1_benign) + "\n" + json.dumps(l1_attack) + "\n")
            with open(labels_dir / "run_2.jsonl", "w") as f:
                f.write(json.dumps(l2_attack) + "\n")

            # Create 10 flows for benign_scen in run 1, 10 for attack_scen in run 1, 10 for run 2
            flow_rows = [
                "timestamp,dpid,in_port,eth_src,eth_dst,ipv4_src,ipv4_dst,ip_proto,"
                "tcp_src,tcp_dst,udp_src,udp_dst,duration_sec,packet_count,byte_count,"
                "packet_rate,byte_rate,avg_packet_size,flow_id"
            ]
            for i in range(10):
                flow_rows.append(f"15.0,1,1,00:01,00:02,10.0.0.1,10.0.0.2,6,{1000+i},5001,,,1.0,10,1000,10.0,1000.0,100.0,f_b{i}")
            for i in range(10):
                flow_rows.append(f"35.0,1,1,00:01,00:02,10.0.0.1,10.0.0.2,6,{2000+i},80,,,1.0,10,1000,10.0,1000.0,100.0,f_a1_{i}")
            for i in range(10):
                flow_rows.append(f"55.0,1,1,00:01,00:02,10.0.0.1,10.0.0.2,6,{3000+i},80,,,1.0,10,1000,10.0,1000.0,100.0,f_a2_{i}")

            with open(flow_csv, "w") as f:
                f.write("\n".join(flow_rows) + "\n")

            # Run with max_rows_per_scenario_run = 3
            res = build_live_dataset(
                flow_records_path=str(flow_csv),
                labels_dir_path=str(labels_dir),
                output_path=str(out_csv),
                max_rows_per_scenario_run=3,
            )

            df = pd.read_csv(out_csv)
            # Each of the 3 (run, scenario) pairs should have exactly 3 rows -> total 9 rows
            self.assertEqual(len(df), 9)
            self.assertEqual(res["kept_records"], 9)
            self.assertEqual(res["benign_rows"], 3)
            self.assertEqual(res["attack_rows"], 6)


if __name__ == "__main__":
    unittest.main()
