"""Live topology: controller-side tracker and the backend /api/topology endpoint."""
import time
import unittest
from types import SimpleNamespace

from fastapi.testclient import TestClient

from sdn.controller.topology_tracker import TopologyTracker, OFPPS_LINK_DOWN
from backend.main import app
from backend.api import routes


def port(no, name=None, state=0, config=0):
    return SimpleNamespace(port_no=no, name=(name or f"s1-eth{no}").encode(), state=state, config=config)


LOCAL = 0xfffffffe


class TestTopologyTracker(unittest.TestCase):
    def test_host_count_follows_switch_ports(self):
        for n in (2, 3, 5):
            t = TopologyTracker()
            t.switch_connected(1)
            t.set_ports(1, [port(LOCAL, "s1")] + [port(i) for i in range(1, n + 1)])
            snap = t.snapshot()
            self.assertEqual(snap["source"], "live")
            self.assertEqual(snap["switch"], "s1")
            self.assertEqual([h["id"] for h in snap["hosts"]], [f"h{i}" for i in range(1, n + 1)])
            self.assertTrue(all(h["ip"] is None for h in snap["hosts"]))

    def test_learns_ip_and_ignores_spoofed_ipv4_once_known(self):
        t = TopologyTracker()
        t.switch_connected(1)
        t.set_ports(1, [port(1), port(2)])
        self.assertTrue(t.learn_host(1, 2, "00:00:00:00:00:02", "10.0.0.2", authoritative=True))
        self.assertFalse(t.learn_host(1, 2, "00:00:00:00:00:02", "10.0.0.2"))
        # A spoofed IPv4 source does not relabel a known host...
        self.assertFalse(t.learn_host(1, 2, "00:00:00:00:00:02", "192.168.9.9"))
        # ...but fills in a port whose IP is still unknown.
        self.assertTrue(t.learn_host(1, 1, "00:00:00:00:00:01", "10.0.0.1"))
        hosts = {h["id"]: h for h in t.snapshot()["hosts"]}
        self.assertEqual(hosts["h1"]["ip"], "10.0.0.1")
        self.assertEqual(hosts["h2"]["ip"], "10.0.0.2")
        self.assertEqual(hosts["h2"]["mac"], "00:00:00:00:00:02")

    def test_port_changes_and_disconnect(self):
        t = TopologyTracker()
        t.switch_connected(1)
        t.set_ports(1, [port(1), port(2)])
        t.learn_host(1, 2, "00:00:00:00:00:02", "10.0.0.2", authoritative=True)
        # Port added later (e.g. a host attached at runtime)
        self.assertTrue(t.port_added_or_modified(1, port(3)))
        self.assertEqual(len(t.snapshot()["hosts"]), 3)
        # Link down hides the host and forgets what was learned on it
        self.assertTrue(t.port_added_or_modified(1, port(2, state=OFPPS_LINK_DOWN)))
        self.assertEqual([h["id"] for h in t.snapshot()["hosts"]], ["h1", "h3"])
        t.port_added_or_modified(1, port(2))
        self.assertIsNone({h["id"]: h for h in t.snapshot()["hosts"]}["h2"]["ip"])
        self.assertTrue(t.port_deleted(1, 3))
        self.assertTrue(t.switch_disconnected(1))
        snap = t.snapshot()
        self.assertIsNone(snap["switch"])
        self.assertEqual(snap["hosts"], [])


class TestTopologyEndpoint(unittest.TestCase):
    def setUp(self):
        self.client = TestClient(app)
        routes._live_topology.update({"data": None, "received_at": 0.0})

    def tearDown(self):
        routes._live_topology.update({"data": None, "received_at": 0.0})

    def _ingest(self, n_hosts):
        t = TopologyTracker()
        t.switch_connected(1)
        t.set_ports(1, [port(i) for i in range(1, n_hosts + 1)])
        r = self.client.post("/api/internal/ingest", json={"type": "TOPOLOGY", "data": t.snapshot()})
        self.assertEqual(r.status_code, 200)

    def test_config_fallback_without_controller(self):
        d = self.client.get("/api/topology").json()
        self.assertEqual(d["source"], "config")

    def test_live_topology_wins_and_follows_host_count(self):
        self._ingest(2)
        d = self.client.get("/api/topology").json()
        self.assertEqual(d["source"], "live")
        self.assertEqual(len(d["hosts"]), 2)
        self._ingest(3)
        self.assertEqual(len(self.client.get("/api/topology").json()["hosts"]), 3)

    def test_stale_live_topology_falls_back_to_config(self):
        self._ingest(2)
        routes._live_topology["received_at"] = time.time() - routes.LIVE_TOPOLOGY_MAX_AGE_SECONDS - 1
        self.assertEqual(self.client.get("/api/topology").json()["source"], "config")


if __name__ == "__main__":
    unittest.main()
