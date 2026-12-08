"""Tests for the live-model pipeline changes: per-source/direction features,
model-driven feature lists, EMA historical risk, the dataset builder's reply
labelling and per-flow weights, and CSV schema rotation."""
import csv
import json
import tempfile
import unittest
from pathlib import Path

from sdn.features.direction import ConnectionDirectionTracker
from sdn.features.schema import (
    INSDN_FEATURES, LIVE_FEATURES, FlowFeatureRecord, load_model_feature_names,
)
from security.zero_trust.state_manager import StateManager


def _record(**kw):
    base = dict(timestamp=0.0, dpid=1, in_port=1, eth_src="00:00:00:00:00:01", eth_dst="00:00:00:00:00:02",
                ipv4_src="10.0.0.1", ipv4_dst="10.0.0.2", ip_proto=6, tcp_src=40000, tcp_dst=80,
                duration_sec=2.0, packet_count=4, byte_count=280, packet_rate=2.0, byte_rate=140.0,
                avg_packet_size=70.0)
    base.update(kw)
    return FlowFeatureRecord(**base)


class TestFeatureVectors(unittest.TestCase):
    def test_default_is_the_seven_insdn_features(self):
        X, v = _record().to_model_features()
        self.assertEqual(list(X.columns), INSDN_FEATURES)
        self.assertEqual(v[1], 2_000_000.0)  # duration in microseconds

    def test_live_feature_list_adds_source_and_direction(self):
        rec = _record(src_flow_count=250, src_dst_port_count=1, is_reply=1)
        X, v = rec.to_model_features(LIVE_FEATURES)
        self.assertEqual(list(X.columns), LIVE_FEATURES)
        self.assertEqual(v[-3:], [250.0, 1.0, 1.0])

    def test_unknown_feature_is_an_error(self):
        with self.assertRaises(KeyError):
            _record().to_model_features(["Protocol", "Bwd Pkts/s"])

    def test_csv_header_has_no_classvar_column(self):
        headers = FlowFeatureRecord.get_csv_headers()
        self.assertNotIn("MODEL_FEATURE_NAMES", headers)
        self.assertEqual(headers[-1], "flow_id")
        self.assertIn("is_reply", headers)

    def test_feature_list_comes_from_model_metadata(self):
        with tempfile.TemporaryDirectory() as d:
            self.assertEqual(load_model_feature_names(d), INSDN_FEATURES)  # no metadata
            Path(d, "model_metadata.json").write_text(json.dumps({"features": LIVE_FEATURES}))
            self.assertEqual(load_model_feature_names(d), LIVE_FEATURES)


class TestDirectionTracker(unittest.TestCase):
    def test_reverse_of_an_earlier_flow_is_a_reply(self):
        t = ConnectionDirectionTracker(clock=lambda: 0.0)
        t.note_flow("10.0.0.1", "10.0.0.2", 6, 40000, 80, now=1.0)   # SYN
        t.note_flow("10.0.0.2", "10.0.0.1", 6, 80, 40000, now=1.1)   # SYN-ACK
        self.assertFalse(t.is_reply("10.0.0.1", "10.0.0.2", 6, 40000, 80))
        self.assertTrue(t.is_reply("10.0.0.2", "10.0.0.1", 6, 80, 40000))

    def test_flow_with_no_reverse_is_not_a_reply(self):
        t = ConnectionDirectionTracker()
        t.note_flow("10.0.0.1", "10.0.0.2", 17, 5555, 5002, now=1.0)
        self.assertFalse(t.is_reply("10.0.0.1", "10.0.0.2", 17, 5555, 5002))

    def test_prune_forgets_old_flows(self):
        t = ConnectionDirectionTracker(max_age_seconds=10)
        t.note_flow("a", "b", 6, 1, 2, now=0.0)
        t.note_flow("c", "d", 6, 1, 2, now=95.0)
        t.prune(now=100.0)
        self.assertEqual(len(t), 1)


class TestEmaHistory(unittest.TestCase):
    def test_steady_benign_host_stays_at_its_average(self):
        """Legacy accumulation saturated at 1.0 for a host scoring ~0.6 every poll; EMA tracks ~0.6."""
        ema = StateManager(history_mode="ema", ema_beta=0.3, rate_lambda=0.0)
        acc = StateManager(history_mode="accumulate", penalty_alpha=0.5, rate_lambda=0.0)
        for cycle in range(1, 20):
            ema.update_historical_risk("h", 0.6, float(cycle * 5), cycle_id=cycle)
            acc.update_historical_risk("h", 0.6, float(cycle * 5), cycle_id=cycle)
        self.assertAlmostEqual(ema.get_historical_risk("h", 95.0), 0.6, places=2)
        self.assertEqual(acc.get_historical_risk("h", 95.0), 1.0)

    def test_one_update_per_cycle_uses_the_cycle_max(self):
        sm = StateManager(history_mode="ema", ema_beta=0.5, rate_lambda=0.0)
        sm.update_historical_risk("h", 0.2, 1.0, cycle_id=1)
        sm.update_historical_risk("h", 0.8, 1.0, cycle_id=1)
        sm.update_historical_risk("h", 0.4, 1.0, cycle_id=1)
        self.assertAlmostEqual(sm.get_historical_risk("h", 1.0), 0.4)  # 0.5*0 + 0.5*0.8

    def test_sustained_attacker_reaches_ai_level_despite_decay(self):
        """With real decay and 5 s polls, H must still converge to the AI score
        while the host is observed every poll, and decay only once it goes idle."""
        sm = StateManager(history_mode="ema", ema_beta=0.5, rate_lambda=0.05,
                          ema_idle_grace_seconds=10.0)
        for cycle in range(8):
            sm.update_historical_risk("h", 0.9, float(cycle * 5), cycle_id=cycle)
        self.assertGreater(sm.get_historical_risk("h", 35.0), 0.88)
        self.assertGreater(sm.get_historical_risk("h", 45.0), 0.88)   # inside grace
        self.assertLess(sm.get_historical_risk("h", 95.0), 0.1)       # idle for 60 s

    def test_invalid_mode_rejected(self):
        with self.assertRaises(ValueError):
            StateManager(history_mode="sum")


class TestBuilder(unittest.TestCase):
    def _write(self, d, rows, labels):
        flows = Path(d) / "flow_records.csv"
        headers = FlowFeatureRecord.get_csv_headers()
        with open(flows, "w", newline="") as f:
            w = csv.DictWriter(f, fieldnames=headers)
            w.writeheader()
            for r in rows:
                w.writerow(r.to_dict())
        lab = Path(d) / "labels"
        lab.mkdir()
        for run_id, entries in labels.items():
            with open(lab / f"run_{run_id}.jsonl", "w") as f:
                for e in entries:
                    f.write(json.dumps(e) + "\n")
        return flows, lab

    def test_replies_are_benign_and_each_flow_counts_once(self):
        from ai.training.build_live_dataset import build_live_dataset
        lbl = lambda run, t0: {"run_id": run, "scenario": "syn_flood", "label": "attack", "src_ip": "10.0.0.1",
                               "dst_ip": "10.0.0.2", "proto": 6, "dst_port": 80, "start_epoch": t0, "end_epoch": t0 + 10}
        rows = []
        for run, t0 in ((1, 100.0), (2, 1000.0)):
            # attacker flow polled 3 times (3 cumulative snapshots), plus the victim's reply flow
            for k in range(3):
                rows.append(_record(timestamp=t0 + 1 + k * 5, src_flow_count=50))
            rows.append(_record(timestamp=t0 + 2, ipv4_src="10.0.0.2", ipv4_dst="10.0.0.1",
                                tcp_src=80, tcp_dst=40000, is_reply=1, eth_src="00:00:00:00:00:02"))
        with tempfile.TemporaryDirectory() as d:
            flows, lab = self._write(d, rows, {1: [lbl(1, 100.0)], 2: [lbl(2, 1000.0)]})
            out = Path(d) / "live.csv"
            build_live_dataset(str(flows), str(lab), str(out), min_rows=0)
            with open(out) as f:
                data = list(csv.DictReader(f))
        attack = [r for r in data if r["scenario"] == "syn_flood"]
        replies = [r for r in data if r["scenario"] == "syn_flood_reply"]
        self.assertEqual(len(attack), 6)
        self.assertEqual(len(replies), 2)
        self.assertTrue(all(r["label"] == "1" for r in attack))
        self.assertTrue(all(r["label"] == "0" and r["Is Reply"] == "1.0" for r in replies))
        self.assertAlmostEqual(sum(float(r["sample_weight"]) for r in attack), 2.0)  # 2 flows
        self.assertEqual(attack[0]["Src Flow Count"], "50.0")


class TestStorageRotation(unittest.TestCase):
    def test_old_header_file_is_moved_aside(self):
        from sdn.features.storage import CSVStorage
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "flow_records.csv"
            p.write_text("timestamp,dpid,in_port\n1,2,3\n")
            CSVStorage(str(p)).store_record(_record())
            with open(p) as f:
                self.assertEqual(next(csv.reader(f)), FlowFeatureRecord.get_csv_headers())
            self.assertEqual(len(list(Path(d).glob("flow_records.old-schema-*.csv"))), 1)


if __name__ == "__main__":
    unittest.main()
