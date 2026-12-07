"""
Tests for Demo Mode v2: Rate-based detector, SlidingWindowRateTracker,
config validation, mocked datapath detection, event timelines, and backend schemas.

No Mininet, sudo, real network tools, or time.sleep.
"""

import time
import unittest
from pathlib import Path
from unittest.mock import MagicMock

from os_ken.ofproto import ofproto_v1_3, ofproto_v1_3_parser

from sdn.controller.demo_mode import (
    DEMO_COOKIE,
    DemoConfig,
    DemoConfigError,
    DemoIsolation,
    FloodRateConfig,
    SlidingWindowRateTracker,
    load_demo_config,
)
from backend.models import schemas

PROJECT_ROOT = Path(__file__).resolve().parent.parent
SYN = 0x02
ACK = 0x10


class FakeDatapath:
    """Datapath double: real parser/ofproto, records messages, assigns xids like os-ken."""

    def __init__(self, dpid=1):
        self.id = dpid
        self.ofproto = ofproto_v1_3
        self.ofproto_parser = ofproto_v1_3_parser
        self.sent = []
        self._xid = 200

    def send_msg(self, msg):
        if msg.xid is None:
            self._xid += 1
            msg.xid = self._xid
        msg.serialize()
        self.sent.append(msg)
        return True

    def flow_mods(self):
        return [m for m in self.sent if isinstance(m, ofproto_v1_3_parser.OFPFlowMod)]

    def barriers(self):
        return [m for m in self.sent if isinstance(m, ofproto_v1_3_parser.OFPBarrierRequest)]


class TestRateTracker(unittest.TestCase):
    """Unit tests for the SlidingWindowRateTracker."""

    def test_threshold_not_met_returns_none(self):
        tracker = SlidingWindowRateTracker(window_seconds=3.0, min_new_flows=30)
        clock = 1000.0
        for i in range(29):
            ev = tracker.record_syn("10.0.0.1", "10.0.0.2", 80 + i, clock + i * 0.01)
            self.assertIsNone(ev)

    def test_threshold_met_returns_evidence(self):
        tracker = SlidingWindowRateTracker(window_seconds=3.0, min_new_flows=30)
        clock = 1000.0
        evidence = None
        for i in range(30):
            evidence = tracker.record_syn("10.0.0.1", "10.0.0.2", 80, clock + i * 0.01)
        self.assertIsNotNone(evidence)
        self.assertEqual(evidence.flows_counted, 30)
        self.assertEqual(evidence.window_seconds, 3.0)
        self.assertEqual(evidence.threshold, 30)
        self.assertEqual(evidence.distinct_dst_ports, 1)
        self.assertEqual(evidence.distinct_dst_ips, 1)
        self.assertAlmostEqual(evidence.first_timestamp, 1000.0)
        self.assertAlmostEqual(evidence.last_timestamp, 1000.0 + 29 * 0.01)

    def test_window_expiry(self):
        tracker = SlidingWindowRateTracker(window_seconds=3.0, min_new_flows=30)
        # 20 packets at t = 1000.0
        for i in range(20):
            tracker.record_syn("10.0.0.1", "10.0.0.2", 80, 1000.0)
        # Advance time past window (cutoff = 1004.0 - 3.0 = 1001.0 > 1000.0)
        # Next 15 packets arrive at t = 1004.0
        for i in range(15):
            ev = tracker.record_syn("10.0.0.1", "10.0.0.2", 80, 1004.0)
            self.assertIsNone(ev, "Expired packets must not count toward the threshold")

    def test_per_source_separation(self):
        tracker = SlidingWindowRateTracker(window_seconds=3.0, min_new_flows=30)
        # Source 1 sends 20 packets, Source 2 sends 20 packets
        for _ in range(20):
            self.assertIsNone(tracker.record_syn("10.0.0.1", "10.0.0.2", 80, 1000.0))
            self.assertIsNone(tracker.record_syn("10.0.0.3", "10.0.0.2", 80, 1000.0))
        # Source 1 sends 10 more -> Source 1 triggers!
        ev = None
        for _ in range(10):
            ev = tracker.record_syn("10.0.0.1", "10.0.0.2", 80, 1000.1)
        self.assertIsNotNone(ev)
        self.assertEqual(ev.flows_counted, 30)
        # Source 2 is still below threshold
        self.assertIsNone(tracker.record_syn("10.0.0.3", "10.0.0.2", 80, 1000.1))

    def test_eviction_cap(self):
        tracker = SlidingWindowRateTracker(window_seconds=3.0, min_new_flows=10, max_sources=3)
        # Add src1, src2, src3
        tracker.record_syn("10.0.0.1", "10.0.0.2", 80, 1000.0)
        tracker.record_syn("10.0.0.2", "10.0.0.3", 80, 1000.0)
        tracker.record_syn("10.0.0.3", "10.0.0.2", 80, 1000.0)
        self.assertEqual(len(tracker._sources), 3)
        # Adding src4 evicts oldest (src1)
        tracker.record_syn("10.0.0.4", "10.0.0.2", 80, 1000.0)
        self.assertEqual(len(tracker._sources), 3)
        self.assertNotIn("10.0.0.1", tracker._sources)
        self.assertIn("10.0.0.4", tracker._sources)

    def test_distinct_port_counting(self):
        # min_distinct_dst_ports = 5
        tracker = SlidingWindowRateTracker(window_seconds=3.0, min_new_flows=30, min_distinct_dst_ports=5)
        # 35 flows to single port 80 -> should NOT trigger
        for _ in range(35):
            ev = tracker.record_syn("10.0.0.1", "10.0.0.2", 80, 1000.0)
            self.assertIsNone(ev)
        # Now 30 flows across 5 ports -> triggers
        tracker.reset_source("10.0.0.1")
        evidence = None
        for i in range(30):
            evidence = tracker.record_syn("10.0.0.1", "10.0.0.2", 80 + (i % 6), 1000.0)
        self.assertIsNotNone(evidence)
        self.assertGreaterEqual(evidence.distinct_dst_ports, 5)


class TestConfigValidationV2(unittest.TestCase):
    """Validation tests for the new detector selection and flood_rate options."""

    def test_detector_selection(self):
        cfg_flood = DemoConfig.from_dict({"detector": "flood_rate"})
        self.assertEqual(cfg_flood.detector, "flood_rate")

        cfg_port = DemoConfig.from_dict({"detector": "port_trigger", "trigger": {"source_ip": "10.0.0.1", "tcp_port": 9999}})
        self.assertEqual(cfg_port.detector, "port_trigger")

    def test_invalid_detector_rejected(self):
        with self.assertRaises(DemoConfigError):
            DemoConfig.from_dict({"detector": "invalid_detector"})

    def test_flood_rate_validation(self):
        # Valid settings
        cfg = DemoConfig.from_dict({
            "detector": "flood_rate",
            "flood_rate": {
                "window_seconds": 5,
                "min_new_flows": 50,
                "min_distinct_dst_ports": 10,
                "only_protocols": ["TCP"]
            }
        })
        self.assertEqual(cfg.flood_rate.window_seconds, 5.0)
        self.assertEqual(cfg.flood_rate.min_new_flows, 50)
        self.assertEqual(cfg.flood_rate.min_distinct_dst_ports, 10)

        # Invalid window_seconds
        with self.assertRaises(DemoConfigError):
            DemoConfig.from_dict({"flood_rate": {"window_seconds": 0}})
        with self.assertRaises(DemoConfigError):
            DemoConfig.from_dict({"flood_rate": {"window_seconds": 301}})

        # Invalid min_new_flows
        with self.assertRaises(DemoConfigError):
            DemoConfig.from_dict({"flood_rate": {"min_new_flows": 1}})

        # Invalid min_distinct_dst_ports
        with self.assertRaises(DemoConfigError):
            DemoConfig.from_dict({"flood_rate": {"min_distinct_dst_ports": -1}})

        # Invalid protocols
        with self.assertRaises(DemoConfigError):
            DemoConfig.from_dict({"flood_rate": {"only_protocols": []}})
        with self.assertRaises(DemoConfigError):
            DemoConfig.from_dict({"flood_rate": {"only_protocols": ["UDP"]}})


class TestMockedDatapathDetector(unittest.TestCase):
    """Integration tests with FakeDatapath for benign and attack patterns."""

    def _make_demo(self, detector="flood_rate", **kwargs):
        events = []
        clock = [1000.0]
        scheduled = []
        fr_cfg = FloodRateConfig(
            window_seconds=kwargs.pop("window_seconds", 3.0),
            min_new_flows=kwargs.pop("min_new_flows", 30),
            min_distinct_dst_ports=kwargs.pop("min_distinct_dst_ports", 0),
        )
        cfg = DemoConfig(
            enabled=True,
            detector=detector,
            flood_rate=fr_cfg,
            **kwargs
        )
        demo = DemoIsolation(
            cfg,
            publish_fn=lambda t, d: events.append((t, d)),
            clock=lambda: clock[0],
            spawn_fn=lambda delay, cb: scheduled.append((delay, cb)),
        )
        return demo, events, clock, scheduled

    def test_benign_one_per_second_never_triggers(self):
        demo, events, clock, _ = self._make_demo()
        dp = FakeDatapath()
        # 1 new TCP SYN per second for 10 seconds
        for i in range(10):
            res = demo.handle_packet_in(
                dp,
                eth_src="00:00:00:00:00:01", eth_dst="00:00:00:00:00:02",
                ipv4_src="10.0.0.1", ipv4_dst="10.0.0.2",
                tcp_src=40000 + i, tcp_dst=80, tcp_flags=SYN,
            )
            self.assertEqual(res.outcome, "NOT_TRIGGER")
            self.assertFalse(res.consumed)
            clock[0] += 1.0
        self.assertEqual(dp.sent, [])
        self.assertEqual(events, [])

    def test_icmp_udp_and_established_tcp_never_trigger(self):
        demo, events, _, _ = self._make_demo()
        dp = FakeDatapath()

        # UDP (tcp_flags is None)
        res = demo.handle_packet_in(
            dp, eth_src="00:00:00:00:00:01", eth_dst="00:00:00:00:00:02",
            ipv4_src="10.0.0.1", ipv4_dst="10.0.0.2",
            tcp_src=None, tcp_dst=None, tcp_flags=None,
        )
        self.assertEqual(res.outcome, "NOT_TRIGGER")

        # Established TCP (ACK flag set)
        for i in range(40):
            res = demo.handle_packet_in(
                dp, eth_src="00:00:00:00:00:01", eth_dst="00:00:00:00:00:02",
                ipv4_src="10.0.0.1", ipv4_dst="10.0.0.2",
                tcp_src=40000 + i, tcp_dst=80, tcp_flags=SYN | ACK,
            )
            self.assertEqual(res.outcome, "NOT_TRIGGER")
            self.assertFalse(res.consumed)
        self.assertEqual(dp.sent, [])

    def test_flood_pattern_triggers_exactly_once_and_blocks(self):
        demo, events, clock, _ = self._make_demo(min_new_flows=30)
        dp = FakeDatapath()

        # First 29 packets do not trigger
        for i in range(29):
            res = demo.handle_packet_in(
                dp, eth_src="00:00:00:00:00:01", eth_dst="00:00:00:00:00:02",
                ipv4_src="10.0.0.1", ipv4_dst="10.0.0.2",
                tcp_src=40000 + i, tcp_dst=80, tcp_flags=SYN,
            )
            self.assertEqual(res.outcome, "NOT_TRIGGER")
            self.assertFalse(res.consumed)
            clock[0] += 0.01

        # 30th packet triggers!
        res30 = demo.handle_packet_in(
            dp, eth_src="00:00:00:00:00:01", eth_dst="00:00:00:00:00:02",
            ipv4_src="10.0.0.1", ipv4_dst="10.0.0.2",
            tcp_src=40030, tcp_dst=80, tcp_flags=SYN,
        )
        self.assertEqual(res30.outcome, "SENT")
        self.assertTrue(res30.consumed)
        self.assertEqual(len(dp.flow_mods()), 1)
        mod = dp.flow_mods()[0]
        self.assertEqual(mod.cookie, DEMO_COOKIE)
        self.assertEqual(mod.priority, 20)
        self.assertEqual(mod.match["ipv4_src"], "10.0.0.1")

        # Duplicate suppression: next packet from 10.0.0.1 is a DUPLICATE and consumed
        res_dup = demo.handle_packet_in(
            dp, eth_src="00:00:00:00:00:01", eth_dst="00:00:00:00:00:02",
            ipv4_src="10.0.0.1", ipv4_dst="10.0.0.2",
            tcp_src=40031, tcp_dst=80, tcp_flags=SYN,
        )
        self.assertEqual(res_dup.outcome, "DUPLICATE")
        self.assertTrue(res_dup.consumed)
        self.assertEqual(len(dp.flow_mods()), 1)

    def test_evidence_and_timeline_in_published_event(self):
        demo, events, clock, _ = self._make_demo(min_new_flows=30)
        dp = FakeDatapath()

        res = None
        for i in range(30):
            res = demo.handle_packet_in(
                dp, eth_src="00:00:00:00:00:01", eth_dst="00:00:00:00:00:02",
                ipv4_src="10.0.0.1", ipv4_dst="10.0.0.2",
                tcp_src=40000 + i, tcp_dst=80 + (i % 3), tcp_flags=SYN,
            )
            clock[0] += 0.01

        self.assertEqual(res.outcome, "SENT")
        clock[0] += 0.05
        # Barrier reply confirms installation
        demo.on_barrier_reply(1, res.barrier_xid)
        self.assertEqual(len(events), 1)
        ev_type, payload = events[0]
        self.assertEqual(ev_type, "MITIGATION")
        self.assertEqual(payload["status"], "DEMO_APPLIED")
        self.assertEqual(payload["action"], "DROP")

        # Evidence checks
        ev = payload.get("evidence")
        self.assertIsNotNone(ev)
        self.assertEqual(ev["flows_counted"], 30)
        self.assertEqual(ev["threshold"], 30)
        self.assertEqual(ev["distinct_dst_ports"], 3)
        self.assertEqual(ev["distinct_dst_ips"], 1)

        # Timeline checks
        timeline = payload.get("timeline")
        self.assertIsNotNone(timeline)
        stages = [t["stage"] for t in timeline]
        self.assertIn("ATTACK_OBSERVED", stages)
        self.assertIn("DETECTED", stages)
        self.assertIn("RULE_REQUESTED", stages)
        self.assertIn("RULE_CONFIRMED", stages)

        # Expiry
        demo.on_flow_removed(dp, DEMO_COOKIE, ofproto_v1_3.OFPRR_HARD_TIMEOUT)
        self.assertEqual(len(events), 2)
        exp_payload = events[1][1]
        self.assertEqual(exp_payload["status"], "DEMO_EXPIRED")
        exp_stages = [t["stage"] for t in exp_payload["timeline"]]
        self.assertIn("EXPIRED/RESTORED", exp_stages)


class TestBackendSchemasV2(unittest.TestCase):
    """Verify MitigationOut schema accepts evidence, timeline, and detector."""

    def test_schema_serialization(self):
        m = schemas.MitigationOut(
            id=1,
            timestamp=1000.0,
            datapath_id=1,
            eth_src="00:00:00:00:00:01",
            eth_dst="00:00:00:00:00:02",
            ipv4_src="10.0.0.1",
            ipv4_dst="10.0.0.2",
            ip_proto=6,
            tcp_src=None,
            tcp_dst=None,
            udp_src=None,
            udp_dst=None,
            risk_score=0.0,
            priority=20,
            hard_timeout=30,
            action="DROP",
            reason="DEMO_DETECTION",
            status="DEMO_APPLIED",
            evidence={
                "flows_counted": 30,
                "window_seconds": 3.0,
                "threshold": 30,
                "distinct_dst_ports": 1,
                "distinct_dst_ips": 1,
                "first_timestamp": 1000.0,
                "last_timestamp": 1000.5,
            },
            timeline=[
                {"stage": "ATTACK_OBSERVED", "timestamp": 1000.0},
                {"stage": "DETECTED", "timestamp": 1000.5},
                {"stage": "RULE_REQUESTED", "timestamp": 1000.5},
                {"stage": "RULE_CONFIRMED", "timestamp": 1000.6},
            ],
            detector="flood_rate",
        )
        d = m.model_dump() if hasattr(m, "model_dump") else m.dict()
        self.assertEqual(d["evidence"]["flows_counted"], 30)
        self.assertEqual(d["detector"], "flood_rate")
        self.assertEqual(len(d["timeline"]), 4)


class TestDemoConfigAndStartupLog(unittest.TestCase):
    """Test optional tiers toggle and [DEMO-CONFIG] startup log line."""

    def test_default_demo_mode_yaml_has_tiers_disabled(self):
        cfg = load_demo_config()
        self.assertIsNotNone(cfg.tiers)
        self.assertFalse(cfg.tiers.enabled)
        demo = DemoIsolation(cfg)
        self.assertIsNone(demo.tier_tracker)
        self.assertIsNotNone(demo.tracker)
        self.assertIsInstance(demo.tracker, SlidingWindowRateTracker)

    def test_startup_log_line_format(self):
        with self.assertLogs("demo_mode", level="INFO") as cm:
            cfg = load_demo_config()
        demo_logs = [l for l in cm.output if "[DEMO-CONFIG]" in l]
        self.assertTrue(len(demo_logs) >= 1)
        line = demo_logs[0]
        self.assertIn("enabled=false", line)
        self.assertIn("detector=flood_rate", line)
        self.assertIn("window=3", line)
        self.assertIn("block_threshold=30", line)
        self.assertIn("tiers=false", line)
        self.assertIn("udp=false", line)
        self.assertIn("config=", line)

    def test_tiers_enabled_toggle(self):
        raw = {
            "enabled": True,
            "detector": "flood_rate",
            "tiers": {
                "enabled": True,
                "monitor_new_flows": 10,
                "block_new_flows": 30,
                "window_seconds": 3,
                "calm_seconds": 10,
                "protocols": ["TCP", "UDP"],
            },
        }
        cfg = DemoConfig.from_dict(raw, config_path="dummy.yaml")
        self.assertTrue(cfg.tiers.enabled)
        log_line = cfg.log_line()
        self.assertIn("enabled=true", log_line)
        self.assertIn("tiers=true", log_line)
        self.assertIn("udp=true", log_line)

        demo = DemoIsolation(cfg)
        self.assertIsNotNone(demo.tier_tracker)
        self.assertIsNone(demo.tracker)

    def test_invalid_tiers_enabled_raises(self):
        with self.assertRaises(DemoConfigError):
            DemoConfig.from_dict({"tiers": {"enabled": "not_a_bool"}})


if __name__ == "__main__":
    unittest.main()
