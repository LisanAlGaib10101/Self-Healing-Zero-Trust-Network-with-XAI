"""
Phase 1 Unit Tests — Delta-Based Feature Extraction and Canonical Model Features.

Tests cover:
1. StatsMonitor delta computation logic (_compute_delta, _make_flow_key, cleanup)
2. FeatureExtractor.extract_features_from_delta()
3. FlowFeatureRecord.to_model_features() canonical construction
4. Consistency: to_model_features() matches the 7 column names expected by the trained model
"""

import unittest
import time
from collections import namedtuple
from unittest.mock import MagicMock

from sdn.features.schema import FlowFeatureRecord
from sdn.features.extractor import FeatureExtractor
from sdn.controller.stats_monitor import StatsMonitor, _FlowKey, _PrevStats


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------
class _MockStat:
    """Simulates an OFPFlowStats entry returned by OpenFlow."""
    def __init__(self, match: dict, packet_count=0, byte_count=0,
                 duration_sec=0, duration_nsec=0, priority=1):
        self.match = match
        self.packet_count = packet_count
        self.byte_count = byte_count
        self.duration_sec = duration_sec
        self.duration_nsec = duration_nsec
        self.priority = priority


def _make_stat(pkts=10, bts=1000, dur_s=5, dur_ns=0, proto=1,
               src='10.0.0.1', dst='10.0.0.2', port=1):
    """Convenience factory for a mock stat with typical ICMP ping values."""
    return _MockStat(
        match={
            'in_port': port,
            'eth_src': '00:00:00:00:00:01',
            'eth_dst': '00:00:00:00:00:02',
            'ipv4_src': src,
            'ipv4_dst': dst,
            'ip_proto': proto,
        },
        packet_count=pkts,
        byte_count=bts,
        duration_sec=dur_s,
        duration_nsec=dur_ns,
    )


def _make_monitor():
    """Create a StatsMonitor with a mock app (no real os-ken hub)."""
    app = MagicMock()
    # Patch hub.spawn so the background thread is not actually started
    import sdn.controller.stats_monitor as sm_mod
    original_spawn = sm_mod.hub.spawn
    sm_mod.hub.spawn = MagicMock()
    monitor = StatsMonitor(app, interval=5)
    sm_mod.hub.spawn = original_spawn
    return monitor


# =====================================================================
# Test Suite
# =====================================================================

class TestFlowKeyConstruction(unittest.TestCase):
    """Verify _FlowKey is correctly built from flow stats."""

    def test_basic_key(self):
        stat = _make_stat()
        key = StatsMonitor._make_flow_key(1, stat)
        self.assertEqual(key.dpid, 1)
        self.assertEqual(key.ipv4_src, '10.0.0.1')
        self.assertEqual(key.ipv4_dst, '10.0.0.2')
        self.assertEqual(key.ip_proto, 1)

    def test_different_ports_produce_different_keys(self):
        stat1 = _MockStat(match={'in_port': 1, 'eth_src': 'A', 'eth_dst': 'B',
                                  'tcp_src': 1000, 'tcp_dst': 80, 'ip_proto': 6,
                                  'ipv4_src': '10.0.0.1', 'ipv4_dst': '10.0.0.2'})
        stat2 = _MockStat(match={'in_port': 1, 'eth_src': 'A', 'eth_dst': 'B',
                                  'tcp_src': 2000, 'tcp_dst': 80, 'ip_proto': 6,
                                  'ipv4_src': '10.0.0.1', 'ipv4_dst': '10.0.0.2'})
        k1 = StatsMonitor._make_flow_key(1, stat1)
        k2 = StatsMonitor._make_flow_key(1, stat2)
        self.assertNotEqual(k1, k2)

    def test_missing_optional_fields(self):
        stat = _MockStat(match={'in_port': 1})
        key = StatsMonitor._make_flow_key(1, stat)
        self.assertIsNone(key.ipv4_src)
        self.assertIsNone(key.tcp_src)
        self.assertEqual(key.eth_src, '00:00:00:00:00:00')


class TestDeltaComputation(unittest.TestCase):
    """Verify delta-based stats calculation."""

    def setUp(self):
        self.mon = _make_monitor()

    def test_first_observation_returns_cumulative(self):
        """First time a flow is seen → delta == cumulative counters."""
        stat = _make_stat(pkts=10, bts=1000, dur_s=5)
        key = StatsMonitor._make_flow_key(1, stat)
        delta = self.mon._compute_delta(key, stat)

        self.assertIsNotNone(delta)
        d_pkts, d_bytes, d_dur = delta
        self.assertEqual(d_pkts, 10)
        self.assertEqual(d_bytes, 1000)
        self.assertAlmostEqual(d_dur, 5.0)

    def test_second_observation_returns_difference(self):
        """Subsequent observation → delta is the difference."""
        stat1 = _make_stat(pkts=10, bts=1000, dur_s=5)
        stat2 = _make_stat(pkts=15, bts=1500, dur_s=10)
        key = StatsMonitor._make_flow_key(1, stat1)

        self.mon._compute_delta(key, stat1)  # first: stores prev
        delta = self.mon._compute_delta(key, stat2)  # second: computes diff

        self.assertIsNotNone(delta)
        d_pkts, d_bytes, d_dur = delta
        self.assertEqual(d_pkts, 5)
        self.assertEqual(d_bytes, 500)
        self.assertAlmostEqual(d_dur, 5.0)

    def test_zero_delta_returns_none(self):
        """No new packets → None (skip AI evaluation)."""
        stat = _make_stat(pkts=10, bts=1000, dur_s=5)
        key = StatsMonitor._make_flow_key(1, stat)

        self.mon._compute_delta(key, stat)  # first
        delta = self.mon._compute_delta(key, stat)  # same counters → no activity

        self.assertIsNone(delta)

    def test_prev_stats_updated_even_on_skip(self):
        """_prev_stats must be updated even when delta is zero, so that
        next non-zero delta is correct."""
        stat1 = _make_stat(pkts=10, bts=1000, dur_s=5)
        stat2 = _make_stat(pkts=10, bts=1000, dur_s=10)  # pkts same, dur changes
        stat3 = _make_stat(pkts=15, bts=1500, dur_s=15)
        key = StatsMonitor._make_flow_key(1, stat1)

        self.mon._compute_delta(key, stat1)
        self.mon._compute_delta(key, stat2)  # skip (0 delta pkts)
        delta = self.mon._compute_delta(key, stat3)

        self.assertIsNotNone(delta)
        d_pkts, d_bytes, d_dur = delta
        self.assertEqual(d_pkts, 5)
        self.assertEqual(d_bytes, 500)
        self.assertAlmostEqual(d_dur, 5.0)  # 15 - 10

    def test_cumulative_growth_produces_bounded_deltas(self):
        """Core test for P1: cumulative counters grow, but deltas stay bounded.
        Simulates 5 polling cycles of a normal ping."""
        key = None
        deltas = []
        for cycle in range(5):
            cum_pkts = 10 * (cycle + 1)  # 10, 20, 30, 40, 50
            cum_bytes = 980 * (cycle + 1)
            cum_dur = 5 * (cycle + 1)
            stat = _make_stat(pkts=cum_pkts, bts=cum_bytes, dur_s=cum_dur)
            if key is None:
                key = StatsMonitor._make_flow_key(1, stat)
            delta = self.mon._compute_delta(key, stat)
            if delta is not None:
                deltas.append(delta)

        # All deltas should be exactly (10, 980, 5.0) — bounded, not growing
        for d_pkts, d_bytes, d_dur in deltas:
            self.assertEqual(d_pkts, 10)
            self.assertEqual(d_bytes, 980)
            self.assertAlmostEqual(d_dur, 5.0)


class TestStaleFlowCleanup(unittest.TestCase):
    """Verify stale tracking entries are cleaned up."""

    def setUp(self):
        self.mon = _make_monitor()

    def test_unregister_clears_tracking(self):
        stat = _make_stat()
        key = StatsMonitor._make_flow_key(1, stat)
        self.mon._compute_delta(key, stat)
        self.assertIn(key, self.mon._prev_stats)

        dp = MagicMock()
        dp.id = 1
        self.mon.datapaths[1] = dp
        self.mon.unregister_datapath(dp)

        self.assertNotIn(key, self.mon._prev_stats)


class TestExtractFeaturesFromDelta(unittest.TestCase):
    """Verify FeatureExtractor.extract_features_from_delta()."""

    def test_basic_delta_extraction(self):
        stat = _make_stat(pkts=100, bts=5000, dur_s=50)  # cumulative (ignored)
        record = FeatureExtractor.extract_features_from_delta(
            datapath_id=1, stat=stat,
            delta_packets=5, delta_bytes=490, delta_duration=5.0
        )

        # Record should reflect DELTA values, not cumulative
        self.assertEqual(record.packet_count, 5)
        self.assertEqual(record.byte_count, 490)
        self.assertAlmostEqual(record.duration_sec, 5.0)
        self.assertAlmostEqual(record.packet_rate, 1.0)  # 5 / 5
        self.assertAlmostEqual(record.byte_rate, 98.0)  # 490 / 5
        self.assertAlmostEqual(record.avg_packet_size, 98.0)  # 490 / 5

        # Match fields should still come from the stat
        self.assertEqual(record.ipv4_src, '10.0.0.1')
        self.assertEqual(record.ip_proto, 1)

    def test_zero_duration_safety(self):
        stat = _make_stat()
        record = FeatureExtractor.extract_features_from_delta(
            datapath_id=1, stat=stat,
            delta_packets=3, delta_bytes=300, delta_duration=0.0
        )
        # safe_duration = 1.0
        self.assertAlmostEqual(record.packet_rate, 3.0)
        self.assertAlmostEqual(record.byte_rate, 300.0)


class TestCanonicalModelFeatures(unittest.TestCase):
    """Verify FlowFeatureRecord.to_model_features()."""

    def test_feature_count_and_columns(self):
        record = FlowFeatureRecord(
            timestamp=1.0, dpid=1, in_port=1,
            eth_src='A', eth_dst='B',
            ip_proto=1, duration_sec=5.0,
            packet_count=10, byte_count=980,
            packet_rate=2.0, byte_rate=196.0,
            avg_packet_size=98.0,
        )
        X_raw, fv = record.to_model_features()

        self.assertEqual(X_raw.shape, (1, 7))
        self.assertEqual(
            list(X_raw.columns),
            FlowFeatureRecord.MODEL_FEATURE_NAMES,
        )
        self.assertEqual(len(fv), 7)

    def test_duration_converted_to_microseconds(self):
        record = FlowFeatureRecord(
            timestamp=1.0, dpid=1, in_port=1,
            eth_src='A', eth_dst='B',
            duration_sec=2.5,
        )
        X_raw, fv = record.to_model_features()

        # 2.5s → 2_500_000 µs
        self.assertAlmostEqual(fv[1], 2_500_000.0)
        self.assertAlmostEqual(float(X_raw['Flow Duration'].iloc[0]), 2_500_000.0)

    def test_none_proto_defaults_to_zero(self):
        record = FlowFeatureRecord(
            timestamp=1.0, dpid=1, in_port=1,
            eth_src='A', eth_dst='B',
            ip_proto=None,
        )
        _, fv = record.to_model_features()
        self.assertEqual(fv[0], 0.0)

    def test_feature_names_match_model_metadata(self):
        """Verify column names match model_metadata.json exactly."""
        import json
        from pathlib import Path
        meta_path = Path(__file__).resolve().parent.parent / 'ai' / 'models' / 'model_metadata.json'
        if not meta_path.exists():
            self.skipTest("model_metadata.json not found")
        with open(meta_path) as f:
            meta = json.load(f)
        self.assertEqual(
            FlowFeatureRecord.MODEL_FEATURE_NAMES,
            meta['features'],
        )

    def test_mapping_consistency(self):
        """Verify that the 7 values map to the correct columns:
        Protocol=ip_proto, Flow Duration=duration_sec*1e6,
        Tot Fwd Pkts=packet_count, TotLen Fwd Pkts=byte_count,
        Flow Byts/s=byte_rate, Flow Pkts/s=packet_rate,
        Fwd Pkt Len Mean=avg_packet_size."""
        record = FlowFeatureRecord(
            timestamp=1.0, dpid=1, in_port=1,
            eth_src='A', eth_dst='B',
            ip_proto=6,
            duration_sec=3.0,
            packet_count=20,
            byte_count=4000,
            byte_rate=1333.33,
            packet_rate=6.67,
            avg_packet_size=200.0,
        )
        X_raw, _ = record.to_model_features()

        self.assertAlmostEqual(float(X_raw['Protocol'].iloc[0]), 6.0)
        self.assertAlmostEqual(float(X_raw['Flow Duration'].iloc[0]), 3_000_000.0)
        self.assertAlmostEqual(float(X_raw['Tot Fwd Pkts'].iloc[0]), 20.0)
        self.assertAlmostEqual(float(X_raw['TotLen Fwd Pkts'].iloc[0]), 4000.0)
        self.assertAlmostEqual(float(X_raw['Flow Byts/s'].iloc[0]), 1333.33)
        self.assertAlmostEqual(float(X_raw['Flow Pkts/s'].iloc[0]), 6.67)
        self.assertAlmostEqual(float(X_raw['Fwd Pkt Len Mean'].iloc[0]), 200.0)


if __name__ == '__main__':
    unittest.main()
