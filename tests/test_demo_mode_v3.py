"""
Tests for Demo Mode v3: Three-Tier Rate-Based States (TRUSTED / MONITOR / BLOCK)
covering TCP and UDP, hysteresis, event emission, config validation, and backend ingest.
"""

import unittest
from pathlib import Path
from typing import Any, Dict, List, Optional
from fastapi.testclient import TestClient

from os_ken.ofproto import ofproto_v1_3, ofproto_v1_3_parser
from backend.main import app
from sdn.controller.demo_mode import (
    DEMO_COOKIE,
    DemoConfig,
    DemoConfigError,
    DemoIsolation,
    FloodRateConfig,
    TiersConfig,
    load_demo_config,
)

SYN = 0x02
ACK = 0x10


class FakeDatapath:
    """Mock datapath recording flow-mods and barriers."""
    def __init__(self, dpid=1):
        self.id = dpid
        self.ofproto = ofproto_v1_3
        self.ofproto_parser = ofproto_v1_3_parser
        self.sent = []
        self._xid = 500

    def send_msg(self, msg):
        if not getattr(msg, "xid", None):
            self._xid += 1
            msg.xid = self._xid
        msg.serialize()
        self.sent.append(msg)
        return True

    def flow_mods(self):
        return [m for m in self.sent if isinstance(m, ofproto_v1_3_parser.OFPFlowMod)]

    def barriers(self):
        return [m for m in self.sent if isinstance(m, ofproto_v1_3_parser.OFPBarrierRequest)]


def make_tier_demo(
    monitor_new_flows: int = 10,
    block_new_flows: int = 30,
    window_seconds: float = 3.0,
    calm_seconds: float = 10.0,
    protocols: tuple = ("TCP", "UDP"),
    **kwargs
):
    events = []
    clock = [1000.0]
    scheduled = []
    tiers_cfg = TiersConfig(
        monitor_new_flows=monitor_new_flows,
        block_new_flows=block_new_flows,
        window_seconds=window_seconds,
        calm_seconds=calm_seconds,
        protocols=protocols,
    )
    fr_cfg = FloodRateConfig(
        window_seconds=window_seconds,
        min_new_flows=block_new_flows,
        only_protocols=protocols,
    )
    cfg = DemoConfig(
        enabled=True,
        detector="flood_rate",
        tiers=tiers_cfg,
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


class TestConfigValidationV3(unittest.TestCase):
    """Validation tests for three-tier configuration."""

    def test_valid_tiers_config(self):
        raw = {
            "enabled": True,
            "detector": "flood_rate",
            "tiers": {
                "monitor_new_flows": 10,
                "block_new_flows": 30,
                "window_seconds": 3,
                "calm_seconds": 10,
                "protocols": ["TCP", "UDP"]
            }
        }
        cfg = DemoConfig.from_dict(raw)
        self.assertIsNotNone(cfg.tiers)
        self.assertEqual(cfg.tiers.monitor_new_flows, 10)
        self.assertEqual(cfg.tiers.block_new_flows, 30)
        self.assertEqual(cfg.tiers.window_seconds, 3.0)
        self.assertEqual(cfg.tiers.calm_seconds, 10.0)
        self.assertEqual(cfg.tiers.protocols, ("TCP", "UDP"))

    def test_monitor_must_be_strictly_less_than_block(self):
        # Equal thresholds rejected
        with self.assertRaises(DemoConfigError):
            DemoConfig.from_dict({
                "tiers": {"monitor_new_flows": 30, "block_new_flows": 30}
            })
        # Monitor > block rejected
        with self.assertRaises(DemoConfigError):
            DemoConfig.from_dict({
                "tiers": {"monitor_new_flows": 40, "block_new_flows": 30}
            })

    def test_sane_numerical_ranges(self):
        # monitor < 1
        with self.assertRaises(DemoConfigError):
            DemoConfig.from_dict({"tiers": {"monitor_new_flows": 0, "block_new_flows": 30}})
        # window_seconds <= 0
        with self.assertRaises(DemoConfigError):
            DemoConfig.from_dict({"tiers": {"window_seconds": 0}})
        # calm_seconds <= 0
        with self.assertRaises(DemoConfigError):
            DemoConfig.from_dict({"tiers": {"calm_seconds": -5}})

    def test_protocols_validation(self):
        # Empty protocols list rejected
        with self.assertRaises(DemoConfigError):
            DemoConfig.from_dict({"tiers": {"protocols": []}})
        # Invalid protocol rejected
        with self.assertRaises(DemoConfigError):
            DemoConfig.from_dict({"tiers": {"protocols": ["ICMP"]}})
        # Case insensitivity
        cfg = DemoConfig.from_dict({"tiers": {"protocols": ["tcp", "udp"]}})
        self.assertEqual(cfg.tiers.protocols, ("TCP", "UDP"))

    def test_compatibility_block_falls_back_to_min_new_flows(self):
        raw = {
            "flood_rate": {"min_new_flows": 25},
            "tiers": {"monitor_new_flows": 8}
        }
        cfg = DemoConfig.from_dict(raw)
        self.assertEqual(cfg.tiers.block_new_flows, 25)
        self.assertEqual(cfg.tiers.monitor_new_flows, 8)


class TestTierTransitionsAndHysteresis(unittest.TestCase):
    """Integration tests for state transitions, event emission, and hysteresis."""

    def test_first_observation_emits_rule_trusted_then_silent(self):
        demo, events, clock, _ = make_tier_demo()
        dp = FakeDatapath()

        # First packet: emits RULE_TRUSTED
        res1 = demo.handle_packet_in(
            dp, eth_src="00:00:00:00:00:01", eth_dst="00:00:00:00:00:02",
            ipv4_src="10.0.0.1", ipv4_dst="10.0.0.2",
            tcp_src=40001, tcp_dst=80, tcp_flags=SYN,
        )
        self.assertEqual(res1.outcome, "NOT_TRIGGER")
        self.assertFalse(res1.consumed)
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0][0], "RULE_TRUSTED")
        self.assertEqual(events[0][1]["tier"], "TRUSTED")
        self.assertEqual(events[0][1]["source"], "10.0.0.1")

        # Second to fifth packets within low rate: emit NO additional events
        for i in range(2, 6):
            demo.handle_packet_in(
                dp, eth_src="00:00:00:00:00:01", eth_dst="00:00:00:00:00:02",
                ipv4_src="10.0.0.1", ipv4_dst="10.0.0.2",
                tcp_src=40000 + i, tcp_dst=80, tcp_flags=SYN,
            )
            clock[0] += 0.5
        self.assertEqual(len(events), 1, "Subsequent packets in TRUSTED tier must NOT emit events")

    def test_benign_patterns_stay_trusted(self):
        demo, events, clock, _ = make_tier_demo(monitor_new_flows=10, block_new_flows=30)
        dp = FakeDatapath()

        # 1 new TCP flow per second for 8 seconds: count never exceeds 3 in 3s window
        for i in range(8):
            demo.handle_packet_in(
                dp, eth_src="00:00:00:00:00:01", eth_dst="00:00:00:00:00:02",
                ipv4_src="10.0.0.1", ipv4_dst="10.0.0.2",
                tcp_src=40000 + i, tcp_dst=80, tcp_flags=SYN,
            )
            clock[0] += 1.0

        self.assertEqual(len(events), 1)
        self.assertEqual(events[0][0], "RULE_TRUSTED")
        self.assertEqual(len(dp.flow_mods()), 0)

        # One long flow (same 5-tuple) sending 50 packets: deduplicated, stays TRUSTED
        for _ in range(50):
            demo.handle_packet_in(
                dp, eth_src="00:00:00:00:00:01", eth_dst="00:00:00:00:00:02",
                ipv4_src="10.0.0.1", ipv4_dst="10.0.0.2",
                tcp_src=45000, tcp_dst=80, tcp_flags=SYN,
            )
            clock[0] += 0.01

        self.assertEqual(len(events), 1)
        self.assertEqual(demo.tier_tracker.get_tier("10.0.0.1"), "TRUSTED")

    def test_icmp_ignored(self):
        demo, events, clock, _ = make_tier_demo()
        dp = FakeDatapath()

        # Neither TCP nor UDP (e.g. ICMP proto=1)
        res = demo.handle_packet_in(
            dp, eth_src="00:00:00:00:00:01", eth_dst="00:00:00:00:00:02",
            ipv4_src="10.0.0.1", ipv4_dst="10.0.0.2",
            ip_proto=1, tcp_src=None, tcp_dst=None, tcp_flags=None,
        )
        self.assertEqual(res.outcome, "NOT_TRIGGER")
        self.assertFalse(res.consumed)
        self.assertEqual(events, [])

    def test_transition_to_monitor_and_calm_hysteresis(self):
        demo, events, clock, _ = make_tier_demo(
            monitor_new_flows=10, block_new_flows=30, window_seconds=3.0, calm_seconds=10.0
        )
        dp = FakeDatapath()

        # First packet -> RULE_TRUSTED
        demo.handle_packet_in(
            dp, eth_src="00:00:00:00:00:01", eth_dst="00:00:00:00:00:02",
            ipv4_src="10.0.0.1", ipv4_dst="10.0.0.2",
            tcp_src=40001, tcp_dst=80, tcp_flags=SYN,
        )
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0][0], "RULE_TRUSTED")

        # Send 8 more packets (total 9 flows < 10) -> stays TRUSTED, no event
        for i in range(2, 10):
            demo.handle_packet_in(
                dp, eth_src="00:00:00:00:00:01", eth_dst="00:00:00:00:00:02",
                ipv4_src="10.0.0.1", ipv4_dst="10.0.0.2",
                tcp_src=40000 + i, tcp_dst=80, tcp_flags=SYN,
            )
            clock[0] += 0.05
        self.assertEqual(len(events), 1)

        # 10th packet -> crosses monitor_new_flows -> rises to MONITOR, emits RULE_MONITOR
        demo.handle_packet_in(
            dp, eth_src="00:00:00:00:00:01", eth_dst="00:00:00:00:00:02",
            ipv4_src="10.0.0.1", ipv4_dst="10.0.0.2",
            tcp_src=40010, tcp_dst=80, tcp_flags=SYN,
        )
        self.assertEqual(len(events), 2)
        self.assertEqual(events[1][0], "RULE_MONITOR")
        self.assertEqual(events[1][1]["tier"], "MONITOR")
        self.assertEqual(events[1][1]["evidence"]["flows_counted"], 10)
        self.assertEqual(len(dp.flow_mods()), 0, "MONITOR tier takes NO enforcement")

        # Next 5 packets while in MONITOR (count 11-15 < 30) -> stays MONITOR, NO event
        for i in range(11, 16):
            demo.handle_packet_in(
                dp, eth_src="00:00:00:00:00:01", eth_dst="00:00:00:00:00:02",
                ipv4_src="10.0.0.1", ipv4_dst="10.0.0.2",
                tcp_src=40000 + i, tcp_dst=80, tcp_flags=SYN,
            )
            clock[0] += 0.05
        self.assertEqual(len(events), 2, "Duplicate packets in MONITOR must emit nothing")

        # Advance clock by 5s (< calm_seconds 10s):
        # Window events (3s) expire, count drops to 0, but calm_seconds (10s) hasn't passed!
        clock[0] += 5.0
        demo.check_calm_transitions(clock[0])
        self.assertEqual(demo.tier_tracker.get_tier("10.0.0.1"), "MONITOR", "Hysteresis prevents premature return to TRUSTED")
        self.assertEqual(len(events), 2)

        # Advance clock past 10s calm period: returns to TRUSTED and emits RULE_TRUSTED
        clock[0] += 6.0  # total 11s elapsed since last above monitor
        demo.check_calm_transitions(clock[0])
        self.assertEqual(demo.tier_tracker.get_tier("10.0.0.1"), "TRUSTED")
        self.assertEqual(len(events), 3)
        self.assertEqual(events[2][0], "RULE_TRUSTED")
        self.assertEqual(events[2][1]["tier"], "TRUSTED")

    def test_transition_to_block_and_suppression(self):
        demo, events, clock, _ = make_tier_demo(
            monitor_new_flows=10, block_new_flows=30, window_seconds=3.0
        )
        dp = FakeDatapath()

        # Send 30 distinct flows within 1s
        res = None
        for i in range(30):
            res = demo.handle_packet_in(
                dp, eth_src="00:00:00:00:00:01", eth_dst="00:00:00:00:00:02",
                ipv4_src="10.0.0.1", ipv4_dst="10.0.0.2",
                tcp_src=40000 + i, tcp_dst=80, tcp_flags=SYN,
            )
            clock[0] += 0.02

        # 30th packet crossed into BLOCK
        self.assertEqual(res.outcome, "SENT")
        self.assertTrue(res.consumed)
        self.assertEqual(len(dp.flow_mods()), 1)
        mod = dp.flow_mods()[0]
        self.assertEqual(mod.cookie, DEMO_COOKIE)
        self.assertEqual(mod.match["ipv4_src"], "10.0.0.1")

        # Events emitted: [RULE_TRUSTED (first obs), RULE_MONITOR (flow 10), DEMO_DETECTION (flow 30)]
        event_types = [t for t, _ in events]
        self.assertIn("RULE_TRUSTED", event_types)
        self.assertIn("RULE_MONITOR", event_types)
        self.assertIn("DEMO_DETECTION", event_types)

        detection_data = [d for t, d in events if t == "DEMO_DETECTION"][0]
        self.assertEqual(detection_data["tier"], "BLOCK")
        self.assertEqual(detection_data["evidence"]["flows_counted"], 30)

        # Switch confirms installation
        demo.on_barrier_reply(1, res.barrier_xid)
        applied_events = [d for t, d in events if d.get("status") == "DEMO_APPLIED"]
        self.assertEqual(len(applied_events), 1)

        # Blocked source produces no further events (duplicate suppression)
        res_dup = demo.handle_packet_in(
            dp, eth_src="00:00:00:00:00:01", eth_dst="00:00:00:00:00:02",
            ipv4_src="10.0.0.1", ipv4_dst="10.0.0.2",
            tcp_src=40035, tcp_dst=80, tcp_flags=SYN,
        )
        self.assertEqual(res_dup.outcome, "DUPLICATE")
        self.assertTrue(res_dup.consumed)
        # Event count did not change
        self.assertEqual(len([d for t, d in events if d.get("status") == "DEMO_APPLIED"]), 1)

        # Hard timeout expiry
        demo.on_flow_removed(dp, DEMO_COOKIE, dp.ofproto.OFPRR_HARD_TIMEOUT)
        expired_events = [d for t, d in events if d.get("status") == "DEMO_EXPIRED"]
        self.assertEqual(len(expired_events), 1)
        self.assertFalse(demo.is_active(1, "10.0.0.1"))


class TestUDPTierTracking(unittest.TestCase):
    """Tests that first-packet UDP flows are accurately tracked and categorized."""

    def test_udp_flow_tracking_and_elevation(self):
        demo, events, clock, _ = make_tier_demo(
            monitor_new_flows=10, block_new_flows=30, protocols=("TCP", "UDP")
        )
        dp = FakeDatapath()

        # Send 10 UDP flows with varying ports
        for i in range(10):
            demo.handle_packet_in(
                dp, eth_src="00:00:00:00:00:01", eth_dst="00:00:00:00:00:02",
                ipv4_src="10.0.0.1", ipv4_dst="10.0.0.2",
                ip_proto=17, udp_src=50000 + i, udp_dst=5002,
            )
            clock[0] += 0.05

        # Must have emitted RULE_TRUSTED on flow 1, and RULE_MONITOR on flow 10
        event_types = [t for t, _ in events]
        self.assertEqual(event_types, ["RULE_TRUSTED", "RULE_MONITOR"])
        mon_event = events[1][1]
        self.assertEqual(mon_event["evidence"]["udp_flows"], 10)
        self.assertEqual(mon_event["evidence"]["tcp_flows"], 0)

        # Send 20 more UDP flows -> reaches BLOCK (30)
        res = None
        for i in range(10, 30):
            res = demo.handle_packet_in(
                dp, eth_src="00:00:00:00:00:01", eth_dst="00:00:00:00:00:02",
                ipv4_src="10.0.0.1", ipv4_dst="10.0.0.2",
                ip_proto=17, udp_src=50000 + i, udp_dst=5002,
            )
            clock[0] += 0.05

        self.assertEqual(res.outcome, "SENT")
        self.assertTrue(res.consumed)
        self.assertEqual(len(dp.flow_mods()), 1)


class TestBackendIngestV3(unittest.TestCase):
    """Tests that FastAPI backend accepts new rule tier events and exposes them via API."""

    def setUp(self):
        self.client = TestClient(app)
        self.client.post("/api/reset")

    def test_ingest_rule_tier_events_and_retrieve(self):
        # Ingest RULE_TRUSTED
        payload_trusted = {
            "type": "RULE_TRUSTED",
            "data": {
                "timestamp": 1700000000.0,
                "source": "10.0.0.1",
                "ipv4_src": "10.0.0.1",
                "tier": "TRUSTED",
                "action": "NONE",
                "status": "RULE_TRUSTED",
                "evidence": {"flows_counted": 1, "window_seconds": 3.0}
            }
        }
        res = self.client.post("/api/internal/ingest", json=payload_trusted)
        self.assertEqual(res.status_code, 200)

        # Ingest RULE_MONITOR
        payload_monitor = {
            "type": "RULE_MONITOR",
            "data": {
                "timestamp": 1700000005.0,
                "source": "10.0.0.1",
                "ipv4_src": "10.0.0.1",
                "tier": "MONITOR",
                "action": "NONE",
                "status": "RULE_MONITOR",
                "evidence": {"flows_counted": 12, "window_seconds": 3.0}
            }
        }
        res = self.client.post("/api/internal/ingest", json=payload_monitor)
        self.assertEqual(res.status_code, 200)

        # Retrieve /api/demo/events
        res_events = self.client.get("/api/demo/events")
        self.assertEqual(res_events.status_code, 200)
        items = res_events.json()
        self.assertEqual(len(items), 2)
        self.assertEqual(items[0]["status"], "RULE_TRUSTED")
        self.assertEqual(items[1]["status"], "RULE_MONITOR")
        self.assertEqual(items[1]["tier"], "MONITOR")


if __name__ == "__main__":
    unittest.main()
