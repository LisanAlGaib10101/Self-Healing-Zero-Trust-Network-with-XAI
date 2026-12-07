import unittest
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

app.dependency_overrides[get_db] = override_get_db

class TestBackendAPI(unittest.TestCase):
    def setUp(self):
        Base.metadata.create_all(bind=engine)
        self.client = TestClient(app)

    def tearDown(self):
        Base.metadata.drop_all(bind=engine)

    def test_ingest_decision_with_shap_null(self):
        event_data = {
            "type": "DECISION",
            "data": {
                "timestamp": 1.0,
                "eth_src": "a",
                "eth_dst": "b",
                "ai_probability": 0.1,
                "context_risk": 0.1,
                "historical_risk": 0.1,
                "final_risk_score": 10.0,
                "trust_state": "TRUSTED",
                "action": "ALLOW",
                "shap_explanation": None
            }
        }
        response = self.client.post("/api/internal/ingest", json=event_data)
        self.assertEqual(response.status_code, 200)

        response = self.client.get("/api/events")
        self.assertEqual(response.status_code, 200)
        events = response.json()
        self.assertEqual(len(events), 1)
        self.assertIsNone(events[0]["shap_explanation"])

    def test_ingest_decision_with_shap_dict(self):
        event_data = {
            "type": "DECISION",
            "data": {
                "timestamp": 1.0,
                "eth_src": "a",
                "eth_dst": "b",
                "ai_probability": 0.9,
                "context_risk": 0.1,
                "historical_risk": 0.1,
                "final_risk_score": 90.0,
                "trust_state": "BLOCKED",
                "action": "BLOCK",
                "shap_explanation": {"feature1": 0.5}
            }
        }
        response = self.client.post("/api/internal/ingest", json=event_data)
        self.assertEqual(response.status_code, 200)

        response = self.client.get("/api/events")
        events = response.json()
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0]["shap_explanation"], {"feature1": 0.5})

    def test_reset_endpoint(self):
        flow_data = {
            "type": "FLOW",
            "data": {
                "timestamp": 1.0,
                "eth_src": "a",
                "eth_dst": "b",
                "packet_count": 10,
                "byte_count": 1000,
                "duration_sec": 1.0
            }
        }
        self.client.post("/api/internal/ingest", json=flow_data)
        
        resp = self.client.get("/api/flows")
        self.assertEqual(len(resp.json()), 1)

        reset_resp = self.client.post("/api/reset")
        self.assertEqual(reset_resp.status_code, 200)

        resp = self.client.get("/api/flows")
        self.assertEqual(len(resp.json()), 0)

if __name__ == '__main__':
    unittest.main()
