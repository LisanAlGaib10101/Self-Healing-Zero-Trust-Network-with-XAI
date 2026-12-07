"""
Tests for Demo Mode v3 Fix:
- Backend ingest assigning deterministic id to demo tier events
- StatsMonitor triggering check_calm_transitions during stats polling
- Python aggregation verification matching frontend 5-second bucket collapse
"""

import unittest
from unittest.mock import MagicMock
import time
from fastapi.testclient import TestClient

from backend.main import app
from sdn.controller.demo_mode import (
    DemoConfig,
    DemoIsolation,
    TiersConfig,
)
from sdn.controller.stats_monitor import StatsMonitor


class TestBackendDemoEventIngestId(unittest.TestCase):
    """Test that ingest_event adds a deterministic id to demo events."""

    def setUp(self):
        self.client = TestClient(app)

    def test_demo_event_assigned_id(self):
        payload = {
            "type": "RULE_MONITOR",
            "data": {
                "timestamp": 12345.67,
                "source": "10.0.0.1",
                "ipv4_src": "10.0.0.1",
                "tier": "MONITOR",
                "action": "NONE",
                "status": "RULE_MONITOR",
                "reason": "Rule-based tier: MONITOR",
                "detector": "flood_rate",
                "evidence": {"flows_counted": 10},
            }
        }
        resp = self.client.post("/api/internal/ingest", json=payload)
        self.assertEqual(resp.status_code, 200)

        # Fetch demo events history
        history_resp = self.client.get("/api/demo/events")
        self.assertEqual(history_resp.status_code, 200)
        events = history_resp.json()
        matching = [e for e in events if e.get("timestamp") == 12345.67]
        self.assertTrue(len(matching) >= 1)
        self.assertIn("id", matching[0])
        self.assertEqual(matching[0]["id"], "RULE_MONITOR-10.0.0.1-12345.67")


class TestStatsMonitorCalmTransitionsHook(unittest.TestCase):
    """Test that StatsMonitor polls check_calm_transitions on controller.demo_mode."""

    def test_calm_transitions_called_on_poll(self):
        mock_controller = MagicMock()
        mock_controller.config = {}
        mock_controller.demo_mode = MagicMock()
        mock_controller.demo_mode.enabled = True

        sm = StatsMonitor(mock_controller, interval=5)
        sm.event_dispatcher = MagicMock()
        sm.risk_engine = MagicMock()
        sm.healing_engine = MagicMock()

        # Mock an OFPFlowStatsReply event
        mock_ev = MagicMock()
        mock_msg = MagicMock()
        mock_msg.datapath = MagicMock()
        mock_msg.datapath.id = 1
        mock_msg.body = []
        mock_ev.msg = mock_msg

        sm.handle_flow_stats_reply(mock_ev)

        # Ensure check_calm_transitions was invoked
        mock_controller.demo_mode.check_calm_transitions.assert_called_once()


class TestFlowNoiseAggregation(unittest.TestCase):
    """Verification of the 5-second bucket flow collapse rules."""

    def test_aggregation_bucket_logic(self):
        def aggregate(items):
            groups = {}
            for item in items:
                src = item.get("ipv4_src", "—")
                dst = item.get("ipv4_dst", "—")
                proto = item.get("ip_proto", 0)
                bucket = int(item.get("timestamp", 0) // 5) * 5
                key = (src, dst, proto, bucket)
                if key not in groups:
                    groups[key] = {
                        "src": src, "dst": dst, "proto": proto, "bucket": bucket,
                        "count": 0, "max_ts": item.get("timestamp", 0)
                    }
                g = groups[key]
                g["count"] += 1
                if item.get("timestamp", 0) > g["max_ts"]:
                    g["max_ts"] = item.get("timestamp", 0)

            proto_map = {1: "ICMP", 6: "TCP", 17: "UDP"}
            summaries = []
            for g in groups.values():
                proto_name = proto_map.get(g["proto"], str(g["proto"]))
                count_str = f"{g['count']} flow" if g["count"] == 1 else f"{g['count']} flows"
                summaries.append({
                    "id": f"summary-{g['src']}-{g['dst']}-{g['proto']}-{g['bucket']}",
                    "timestamp": g["max_ts"],
                    "ipv4_src": g["src"],
                    "ipv4_dst": g["dst"],
                    "ip_proto": g["proto"],
                    "trust_state": f"{count_str} not evaluated ({proto_name}, {g['src']} -> {g['dst']})",
                    "count": g["count"],
                    "isSummary": True,
                })
            return summaries

        # 300 flood flows
        flood = [
            {"timestamp": 1000.0 + (i * 0.01), "ipv4_src": "10.0.0.1", "ipv4_dst": "10.0.0.2", "ip_proto": 6}
            for i in range(300)
        ]
        res = aggregate(flood)
        self.assertEqual(len(res), 1)
        self.assertEqual(res[0]["count"], 300)
        self.assertEqual(res[0]["trust_state"], "300 flows not evaluated (TCP, 10.0.0.1 -> 10.0.0.2)")


if __name__ == "__main__":
    unittest.main()
