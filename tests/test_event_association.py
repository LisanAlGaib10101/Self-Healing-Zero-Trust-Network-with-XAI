"""
Tests for SHAP event association, event ID propagation,
blocked-event counting, and active vs expired mitigation counting.
"""
import unittest
import time
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from backend.main import app
from backend.models.database import Base
from backend.api.routes import get_db

# Use an in-memory SQLite for testing
SQLALCHEMY_DATABASE_URL = "sqlite:///:memory:"

engine = create_engine(
    SQLALCHEMY_DATABASE_URL, 
    connect_args={"check_same_thread": False},
    poolclass=StaticPool
)
TestingSessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)

def override_get_db():
    try:
        db = TestingSessionLocal()
        yield db
    finally:
        db.close()


class _BaseDBTest(unittest.TestCase):
    """Base class that safely manages the dependency override per test."""

    def setUp(self):
        app.dependency_overrides[get_db] = override_get_db
        Base.metadata.create_all(bind=engine)
        self.client = TestClient(app)

    def tearDown(self):
        Base.metadata.drop_all(bind=engine)
        app.dependency_overrides.pop(get_db, None)


class TestEventIdPropagation(_BaseDBTest):
    """Verify that ingested security events receive stable, unique IDs."""

    def _ingest_decision(self, **overrides):
        base = {
            "timestamp": time.time(),
            "eth_src": "00:00:00:00:00:01",
            "eth_dst": "00:00:00:00:00:02",
            "ipv4_src": "10.0.0.1",
            "ipv4_dst": "10.0.0.2",
            "ip_proto": 6,
            "ai_probability": 0.5,
            "context_risk": 0.0,
            "historical_risk": 0.0,
            "final_risk_score": 30.0,
            "trust_state": "TRUSTED",
            "action": "ALLOW",
            "shap_explanation": None
        }
        base.update(overrides)
        resp = self.client.post("/api/internal/ingest", json={"type": "DECISION", "data": base})
        self.assertEqual(resp.status_code, 200)
        return base

    def test_event_has_unique_id(self):
        """Each ingested event gets a unique auto-incremented ID."""
        self._ingest_decision()
        self._ingest_decision()
        resp = self.client.get("/api/events")
        events = resp.json()
        self.assertEqual(len(events), 2)
        ids = [e["id"] for e in events]
        self.assertEqual(len(set(ids)), 2, "IDs must be unique")
        self.assertTrue(all(isinstance(i, int) for i in ids))

    def test_event_preserves_ip_fields(self):
        """ipv4_src, ipv4_dst, ip_proto propagate through ingest and API."""
        self._ingest_decision(ipv4_src="10.0.0.1", ipv4_dst="10.0.0.2", ip_proto=6)
        resp = self.client.get("/api/events")
        events = resp.json()
        self.assertEqual(events[0]["ipv4_src"], "10.0.0.1")
        self.assertEqual(events[0]["ipv4_dst"], "10.0.0.2")
        self.assertEqual(events[0]["ip_proto"], 6)

    def test_event_ip_fields_nullable(self):
        """ipv4_src/ipv4_dst/ip_proto can be None without error."""
        self._ingest_decision(ipv4_src=None, ipv4_dst=None, ip_proto=None)
        resp = self.client.get("/api/events")
        events = resp.json()
        self.assertIsNone(events[0]["ipv4_src"])
        self.assertIsNone(events[0]["ipv4_dst"])
        self.assertIsNone(events[0]["ip_proto"])


class TestShapEventAssociation(_BaseDBTest):
    """Verify that SHAP explanations are bound to specific event IDs."""

    def _ingest_decision(self, **overrides):
        base = {
            "timestamp": time.time(),
            "eth_src": "00:00:00:00:00:01",
            "eth_dst": "00:00:00:00:00:02",
            "ipv4_src": "10.0.0.1",
            "ipv4_dst": "10.0.0.2",
            "ip_proto": 6,
            "ai_probability": 0.5,
            "context_risk": 0.0,
            "historical_risk": 0.0,
            "final_risk_score": 30.0,
            "trust_state": "TRUSTED",
            "action": "ALLOW",
            "shap_explanation": None
        }
        base.update(overrides)
        self.client.post("/api/internal/ingest", json={"type": "DECISION", "data": base})

    def test_event_with_shap_has_explanation(self):
        """An event ingested with SHAP data retains it keyed to its ID."""
        shap_data = {
            "prediction": "attack",
            "confidence": 0.95,
            "top_features": [{"feature": "Protocol", "contribution": 0.1}],
            "human_explanation": "Test"
        }
        self._ingest_decision(
            ai_probability=0.95,
            final_risk_score=80.0,
            trust_state="BLOCKED",
            action="BLOCK",
            shap_explanation=shap_data
        )
        resp = self.client.get("/api/events")
        events = resp.json()
        self.assertEqual(len(events), 1)
        evt = events[0]
        self.assertIsNotNone(evt["shap_explanation"])
        self.assertEqual(evt["shap_explanation"]["prediction"], "attack")

    def test_event_without_shap_has_none(self):
        """An event ingested without SHAP returns null explanation."""
        self._ingest_decision(
            ai_probability=0.1,
            final_risk_score=6.0,
            trust_state="TRUSTED",
            action="ALLOW",
            shap_explanation=None
        )
        resp = self.client.get("/api/events")
        events = resp.json()
        self.assertEqual(len(events), 1)
        self.assertIsNone(events[0]["shap_explanation"])

    def test_shap_does_not_leak_between_events(self):
        """SHAP from event A must not appear on event B."""
        shap_data = {
            "prediction": "attack",
            "confidence": 0.90,
            "top_features": [{"feature": "Flow Duration", "contribution": 0.2}],
            "human_explanation": "Flagged"
        }
        # Event 1: with SHAP
        self._ingest_decision(
            timestamp=1.0,
            ai_probability=0.9,
            final_risk_score=80.0,
            trust_state="BLOCKED",
            action="BLOCK",
            shap_explanation=shap_data
        )
        # Event 2: without SHAP
        self._ingest_decision(
            timestamp=2.0,
            ai_probability=0.1,
            final_risk_score=6.0,
            trust_state="TRUSTED",
            action="ALLOW",
            shap_explanation=None
        )
        resp = self.client.get("/api/events")
        events = resp.json()
        self.assertEqual(len(events), 2)
        
        evt_trusted = next(e for e in events if e["trust_state"] == "TRUSTED")
        evt_blocked = next(e for e in events if e["trust_state"] == "BLOCKED")
        
        self.assertIsNone(evt_trusted["shap_explanation"])
        self.assertIsNotNone(evt_blocked["shap_explanation"])
        self.assertEqual(evt_blocked["shap_explanation"]["prediction"], "attack")


class TestBlockedEventCounting(_BaseDBTest):
    """Verify BLOCK event counting semantics."""

    def test_count_block_events(self):
        """'BLOCK Events' KPI counts security events with action='BLOCK'."""
        for action, state in [("ALLOW", "TRUSTED"), ("LOG", "MONITOR"), ("BLOCK", "BLOCKED"), ("BLOCK", "BLOCKED")]:
            self.client.post("/api/internal/ingest", json={
                "type": "DECISION",
                "data": {
                    "timestamp": time.time(),
                    "eth_src": "a", "eth_dst": "b",
                    "ai_probability": 0.9, "context_risk": 0.0,
                    "historical_risk": 0.0, "final_risk_score": 80.0,
                    "trust_state": state, "action": action,
                    "shap_explanation": None
                }
            })
        resp = self.client.get("/api/events")
        events = resp.json()
        block_count = sum(1 for e in events if e["action"] == "BLOCK")
        self.assertEqual(block_count, 2)


class TestMitigationCounting(_BaseDBTest):
    """Verify active vs expired mitigation counting."""

    def _ingest_mitigation(self, timestamp, hard_timeout=60, status="APPLIED"):
        self.client.post("/api/internal/ingest", json={
            "type": "MITIGATION",
            "data": {
                "timestamp": timestamp,
                "datapath_id": 1,
                "eth_src": "a", "eth_dst": "b",
                "ipv4_src": "10.0.0.1", "ipv4_dst": "10.0.0.2",
                "ip_proto": 6, "tcp_src": 1234, "tcp_dst": 80,
                "risk_score": 80.0,
                "priority": 10,
                "hard_timeout": hard_timeout,
                "action": "DROP",
                "reason": "test",
                "status": status
            }
        })

    def test_active_mitigation_counted(self):
        """A mitigation within its hard_timeout is active."""
        now = time.time()
        self._ingest_mitigation(timestamp=now, hard_timeout=120)
        resp = self.client.get("/api/mitigations")
        mits = resp.json()
        self.assertEqual(len(mits), 1)
        active = [m for m in mits if m["status"] == "APPLIED" and time.time() < (m["timestamp"] + m["hard_timeout"])]
        self.assertEqual(len(active), 1)

    def test_expired_mitigation_not_active(self):
        """A mitigation past its hard_timeout is expired (not active)."""
        past = time.time() - 120
        self._ingest_mitigation(timestamp=past, hard_timeout=60)
        resp = self.client.get("/api/mitigations")
        mits = resp.json()
        self.assertEqual(len(mits), 1)
        active = [m for m in mits if m["status"] == "APPLIED" and time.time() < (m["timestamp"] + m["hard_timeout"])]
        self.assertEqual(len(active), 0, "Expired mitigation must not count as active")

    def test_expired_mitigation_still_visible(self):
        """Expired mitigations remain in the database as history."""
        past = time.time() - 120
        self._ingest_mitigation(timestamp=past, hard_timeout=60)
        resp = self.client.get("/api/mitigations")
        mits = resp.json()
        self.assertEqual(len(mits), 1, "Expired mitigation must still be visible")


if __name__ == '__main__':
    unittest.main()
