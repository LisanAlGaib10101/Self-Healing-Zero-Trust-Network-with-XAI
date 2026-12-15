"""
Captive portal: sign-in, session expiry, revocation on block, step-up
re-authentication for MONITOR-band risk, and the backend pages/API.
"""
import os
import unittest
from unittest.mock import MagicMock, patch

from security.zero_trust.captive_portal import (
    PortalSettings, SessionStore, PortalGate, ReauthPolicy,
    hash_password, verify_password, load_portal_settings, PORTAL_DROP_COOKIE,
)
from security.zero_trust.models import SecurityDecision, TrustState, Action


class Clock:
    def __init__(self, t=1000.0):
        self.t = t

    def __call__(self):
        return self.t


def settings(**kw):
    s = PortalSettings(enabled=True, session_ttl_seconds=300, reauth_after_cycles=2, reauth_grace_seconds=30,
                       users={"alice": hash_password("alice123", iterations=1000),
                              "bob": hash_password("bob123", iterations=1000)})
    for k, v in kw.items():
        setattr(s, k, v)
    return s


class TestPasswords(unittest.TestCase):
    def test_roundtrip(self):
        h = hash_password("pw", iterations=1000)
        self.assertTrue(verify_password("pw", h))
        self.assertFalse(verify_password("PW", h))

    def test_garbage_hash_is_rejected(self):
        self.assertFalse(verify_password("pw", "not-a-hash"))
        self.assertFalse(verify_password("pw", ""))

    def test_config_demo_users(self):
        s = load_portal_settings()
        self.assertTrue(verify_password("alice123", s.users["alice"]))
        self.assertTrue(verify_password("bob123", s.users["bob"]))


class TestSettings(unittest.TestCase):
    def test_from_config(self):
        cfg = {"security": {"captive_portal": {
            "enabled": True, "session_ttl_seconds": 60,
            "reauth": {"enabled": False, "after_cycles": 4, "grace_seconds": 5},
            "users": [{"username": "u", "password_hash": "x"}]}}}
        s = PortalSettings.from_config(cfg)
        self.assertTrue(s.enabled)
        self.assertEqual(s.session_ttl_seconds, 60)
        self.assertFalse(s.reauth_enabled)
        self.assertEqual(s.reauth_after_cycles, 4)
        self.assertEqual(s.users, {"u": "x"})

    def test_missing_section_means_disabled(self):
        self.assertFalse(PortalSettings.from_config({}).enabled)

    def test_invalid_settings_disable_the_portal(self):
        cfg = {"security": {"captive_portal": {"enabled": True, "session_ttl_seconds": -1}}}
        self.assertFalse(load_portal_settings(cfg).enabled)

    def test_env_override(self):
        cfg = {"security": {"captive_portal": {"enabled": True}}}
        with patch.dict(os.environ, {"CAPTIVE_PORTAL": "off"}):
            self.assertFalse(load_portal_settings(cfg).enabled)
        with patch.dict(os.environ, {"CAPTIVE_PORTAL": "on"}):
            self.assertTrue(load_portal_settings({}).enabled)

    def test_host_subnet(self):
        s = settings()
        self.assertTrue(s.in_host_subnet("10.0.0.3"))
        self.assertFalse(s.in_host_subnet("127.0.0.1"))
        self.assertFalse(s.in_host_subnet("testclient"))
        self.assertFalse(s.in_host_subnet(None))


class TestSessionStore(unittest.TestCase):
    def setUp(self):
        self.clock = Clock()
        self.store = SessionStore(settings(), clock=self.clock)

    def test_login_ok_and_wrong_password(self):
        s, ev = self.store.login("10.0.0.1", "alice", "alice123")
        self.assertIsNotNone(s)
        self.assertEqual(ev["event"], "SIGNED_IN")
        self.assertEqual(s.expires_at, 1300.0)
        s2, ev2 = self.store.login("10.0.0.2", "alice", "nope")
        self.assertIsNone(s2)
        self.assertEqual(ev2["event"], "LOGIN_FAILED")
        s3, _ = self.store.login("10.0.0.2", "mallory", "x")
        self.assertIsNone(s3)
        self.assertEqual([x.ip for x in self.store.active()], ["10.0.0.1"])

    def test_session_expires(self):
        self.store.login("10.0.0.1", "alice", "alice123")
        self.clock.t += 299
        self.assertEqual(self.store.expire(), [])
        self.clock.t += 1
        evs = self.store.expire()
        self.assertEqual([e["event"] for e in evs], ["EXPIRED"])
        self.assertIsNone(self.store.get("10.0.0.1"))

    def test_revoke_only_the_named_session(self):
        s, _ = self.store.login("10.0.0.1", "alice", "alice123")
        self.clock.t += 1
        s_new, _ = self.store.login("10.0.0.1", "bob", "bob123")   # signed in again
        self.assertIsNone(self.store.revoke("10.0.0.1", "block", session_id=s.session_id))
        self.assertEqual(self.store.get("10.0.0.1").user, "bob")
        ev = self.store.revoke("10.0.0.1", "block", session_id=s_new.session_id)
        self.assertEqual(ev["event"], "REVOKED")
        self.assertIsNone(self.store.get("10.0.0.1"))


class TestPortalGate(unittest.TestCase):
    def setUp(self):
        self.clock = Clock()
        self.gate = PortalGate(settings(), clock=self.clock)

    def sess(self, ip, sid, user="alice", ttl=300):
        return {"ip": ip, "session_id": sid, "user": user, "created_at": self.clock.t,
                "expires_at": self.clock.t + ttl}

    def test_default_deny_except_portal(self):
        self.assertFalse(self.gate.allow("10.0.0.1", "10.0.0.2"))
        self.assertTrue(self.gate.allow("10.0.0.1", "10.0.0.254"))
        self.assertTrue(self.gate.allow("10.0.0.254", "10.0.0.1"))

    def test_both_ends_need_a_session(self):
        self.gate.sync([self.sess("10.0.0.1", "a")])
        self.assertFalse(self.gate.allow("10.0.0.1", "10.0.0.2"))
        self.assertFalse(self.gate.allow("10.0.0.2", "10.0.0.1"))
        self.gate.sync([self.sess("10.0.0.1", "a"), self.sess("10.0.0.2", "b", "bob")])
        self.assertTrue(self.gate.allow("10.0.0.1", "10.0.0.2"))
        self.assertEqual(self.gate.user_for("10.0.0.2"), "bob")

    def test_disabled_gate_allows_everything(self):
        g = PortalGate(settings(enabled=False))
        self.assertTrue(g.allow("10.0.0.1", "10.0.0.2"))

    def test_sync_reports_added_and_removed(self):
        added, removed = self.gate.sync([self.sess("10.0.0.1", "a")])
        self.assertEqual(added, {"10.0.0.1"})
        self.assertEqual(removed, {})
        added, removed = self.gate.sync([])
        self.assertEqual(added, set())
        self.assertIn("10.0.0.1", removed)

    def test_new_session_for_same_host_counts_as_added_not_removed(self):
        self.gate.sync([self.sess("10.0.0.1", "a")])
        added, removed = self.gate.sync([self.sess("10.0.0.1", "b", "bob")])
        self.assertEqual(added, {"10.0.0.1"})
        self.assertEqual(removed, {})

    def test_local_revoke_wins_over_a_stale_poll(self):
        self.gate.sync([self.sess("10.0.0.1", "a")])
        self.assertEqual(self.gate.revoke("10.0.0.1")["session_id"], "a")
        # The backend has not processed the revocation yet and still lists it.
        added, _ = self.gate.sync([self.sess("10.0.0.1", "a")])
        self.assertEqual(added, set())
        self.assertFalse(self.gate.is_authorized("10.0.0.1"))
        # Signing in again gives a new session id, which is accepted.
        added, _ = self.gate.sync([self.sess("10.0.0.1", "c")])
        self.assertEqual(added, {"10.0.0.1"})

    def test_expiry_without_backend(self):
        self.gate.sync([self.sess("10.0.0.1", "a", ttl=10)])
        self.clock.t += 11
        self.assertFalse(self.gate.is_authorized("10.0.0.1"))
        self.assertEqual(self.gate.expire_local(), {"10.0.0.1": "Session expired"})

    def test_expired_sessions_from_backend_are_ignored(self):
        added, _ = self.gate.sync([self.sess("10.0.0.1", "a", ttl=-1)])
        self.assertEqual(added, set())


class TestReauthPolicy(unittest.TestCase):
    def setUp(self):
        self.clock = Clock()
        self.gate = PortalGate(settings(), clock=self.clock)
        self.gate.sync([{"ip": "10.0.0.1", "session_id": "a", "user": "alice",
                         "created_at": self.clock.t, "expires_at": self.clock.t + 300}])
        self.policy = ReauthPolicy(self.gate.settings, 40, 70, clock=self.clock)

    def test_two_monitor_polls_force_reauth(self):
        self.clock.t += 60
        self.assertEqual(self.policy.observe_cycle({"10.0.0.1": 55}, self.gate), [])
        out = self.policy.observe_cycle({"10.0.0.1": 50}, self.gate)
        self.assertEqual(out, [("10.0.0.1", 50, 2)])

    def test_clean_poll_resets_streak(self):
        self.clock.t += 60
        self.policy.observe_cycle({"10.0.0.1": 55}, self.gate)
        self.policy.observe_cycle({"10.0.0.1": 10}, self.gate)
        self.assertEqual(self.policy.observe_cycle({"10.0.0.1": 55}, self.gate), [])

    def test_block_band_is_left_to_self_healing(self):
        self.clock.t += 60
        self.assertEqual(self.policy.observe_cycle({"10.0.0.1": 90}, self.gate), [])
        self.assertEqual(self.policy.observe_cycle({"10.0.0.1": 95}, self.gate), [])

    def test_grace_after_sign_in(self):
        self.clock.t += 5
        self.policy.observe_cycle({"10.0.0.1": 55}, self.gate)
        self.assertEqual(self.policy.observe_cycle({"10.0.0.1": 55}, self.gate), [])
        self.clock.t += 30
        self.assertEqual(len(self.policy.observe_cycle({"10.0.0.1": 55}, self.gate)), 1)

    def test_host_without_session_is_not_asked(self):
        self.clock.t += 60
        self.policy.observe_cycle({"10.0.0.9": 55}, self.gate)
        self.assertEqual(self.policy.observe_cycle({"10.0.0.9": 55}, self.gate), [])

    def test_disabled(self):
        p = ReauthPolicy(settings(reauth_enabled=False), 40, 70, clock=self.clock)
        self.clock.t += 60
        p.observe_cycle({"10.0.0.1": 55}, self.gate)
        self.assertEqual(p.observe_cycle({"10.0.0.1": 55}, self.gate), [])


# ---------------------------------------------------------------------------
# StatsMonitor integration
# ---------------------------------------------------------------------------
class _Stat:
    def __init__(self, match, priority=1, cookie=0):
        self.match = match
        self.packet_count = 10
        self.byte_count = 1000
        self.duration_sec = 5
        self.duration_nsec = 0
        self.priority = priority
        self.cookie = cookie


class _Ev:
    def __init__(self, stats):
        self.msg = MagicMock()
        self.msg.datapath = MagicMock()
        self.msg.datapath.id = 1
        self.msg.flags = 0
        self.msg.body = stats


class _Record:
    def __init__(self, src, dst):
        self.ipv4_src, self.ipv4_dst, self.ip_proto = src, dst, 6
        self.eth_src = "00:00:00:00:00:01"
        self.eth_dst = "00:00:00:00:00:02"
        self.tcp_src, self.tcp_dst, self.udp_src, self.udp_dst = 1234, 80, None, None
        self.src_flow_count = self.src_dst_port_count = self.is_reply = 0

    def to_dict(self):
        return {"ipv4_src": self.ipv4_src}


def _decision(score, action=Action.LOG, state=TrustState.MONITOR):
    return SecurityDecision(timestamp=0, eth_src="00:00:00:00:00:01", eth_dst="00:00:00:00:00:02",
                            ai_probability=0.5, context_risk=0, historical_risk=0,
                            final_risk_score=score, trust_state=state, action=action,
                            ipv4_src="10.0.0.1", ipv4_dst="10.0.0.2", ip_proto=6)


class TestStatsMonitorPortal(unittest.TestCase):
    def setUp(self):
        import sdn.controller.stats_monitor as sm_mod
        from sdn.controller.stats_monitor import StatsMonitor
        self.app = MagicMock()
        self.app.config = {}
        self.app.portal_revoke = MagicMock(return_value=True)
        orig = sm_mod.hub.spawn
        sm_mod.hub.spawn = MagicMock()
        try:
            self.mon = StatsMonitor(self.app, interval=5)
        finally:
            sm_mod.hub.spawn = orig
        self.clock = Clock()
        self.gate = PortalGate(settings(), clock=self.clock)
        self.gate.sync([{"ip": "10.0.0.1", "session_id": "a", "user": "alice",
                         "created_at": self.clock.t - 100, "expires_at": self.clock.t + 300}])
        self.mon.portal_gate = self.gate
        self.mon.reauth_policy = ReauthPolicy(self.gate.settings, 40, 70, clock=self.clock)
        self.mon.event_dispatcher = MagicMock()
        self.mon.risk_engine = MagicMock()
        self.mon.risk_engine.update_trust_lifecycle.return_value = ({}, False)
        self.mon.risk_engine.record_mitigation.return_value = ({}, False)
        self.mon.risk_engine.record_enforcement.return_value = []
        self.mon.healing_engine = MagicMock()
        self.p1 = patch('sdn.features.extractor.FeatureExtractor.extract_features')
        self.p2 = patch('sdn.features.storage.CSVStorage')
        self.extract = self.p1.start()
        self.p2.start()

    def tearDown(self):
        self.p1.stop()
        self.p2.stop()

    def _poll(self, src="10.0.0.1", dst="10.0.0.2", stats=None):
        self.extract.return_value = _Record(src, dst)
        stat = _Stat({'ipv4_src': src, 'ipv4_dst': dst, 'ip_proto': 6, 'tcp_src': 1234, 'tcp_dst': 80})
        self.mon._prev_stats.clear()
        self.mon.handle_flow_stats_reply(_Ev(stats if stats is not None else [stat]))

    def _decisions(self):
        return [c.args[1] for c in self.mon.event_dispatcher.dispatch.call_args_list if c.args[0] == "DECISION"]

    def test_decision_carries_user(self):
        self.mon.risk_engine.evaluate_flows_batch.return_value = [_decision(10, Action.ALLOW, TrustState.TRUSTED)]
        self._poll()
        self.assertEqual(self._decisions()[0]["user"], "alice")

    def test_portal_traffic_is_not_scored(self):
        self._poll(dst="10.0.0.254")
        self.mon.risk_engine.evaluate_flows_batch.assert_not_called()

    def test_portal_drop_rules_are_not_scored(self):
        stat = _Stat({'ipv4_src': '10.0.0.3', 'ipv4_dst': '10.0.0.2'}, priority=2, cookie=PORTAL_DROP_COOKIE)
        self._poll(stats=[stat])
        self.extract.assert_not_called()

    def test_block_revokes_session(self):
        self.mon.risk_engine.evaluate_flows_batch.return_value = [_decision(90, Action.BLOCK, TrustState.BLOCKED)]
        mit = MagicMock(status="APPLIED", ipv4_src="10.0.0.1", hard_timeout=60, eth_src="x", timestamp=0)
        self.mon.healing_engine.mitigate.return_value = mit
        self._poll()
        self.app.portal_revoke.assert_called_once()
        self.assertEqual(self.app.portal_revoke.call_args.args[:2], ("10.0.0.1", "BLOCK"))

    def test_block_does_not_revoke_when_turned_off(self):
        self.gate.settings.revoke_on_block = False
        self.mon.risk_engine.evaluate_flows_batch.return_value = [_decision(90, Action.BLOCK, TrustState.BLOCKED)]
        self.mon.healing_engine.mitigate.return_value = MagicMock(
            status="APPLIED", ipv4_src="10.0.0.1", hard_timeout=60, eth_src="x", timestamp=0)
        self._poll()
        self.app.portal_revoke.assert_not_called()

    def test_monitor_band_forces_reauth_after_two_polls(self):
        self.mon.risk_engine.evaluate_flows_batch.return_value = [_decision(55)]
        self._poll()
        self.app.portal_revoke.assert_not_called()
        self._poll()
        self.app.portal_revoke.assert_called_once()
        self.assertEqual(self.app.portal_revoke.call_args.args[:2], ("10.0.0.1", "STEP_UP"))


# ---------------------------------------------------------------------------
# Backend
# ---------------------------------------------------------------------------
class TestBackendPortal(unittest.TestCase):
    def setUp(self):
        from fastapi.testclient import TestClient
        from backend.main import app
        from backend.services import portal as portal_service
        self.store = portal_service.portal_store
        self._saved = self.store.settings
        self.store.settings = settings()
        self.store.clear()
        self.client = TestClient(app)

    def tearDown(self):
        self.store.clear()
        self.store.settings = self._saved

    def test_login_logout_flow(self):
        r = self.client.post("/portal/login", data={"username": "alice", "password": "alice123", "ip": "10.0.0.1"})
        self.assertEqual(r.status_code, 200, r.text)
        self.assertTrue(r.json()["signed_in"])
        r = self.client.get("/api/internal/portal/sessions")
        self.assertEqual([s["ip"] for s in r.json()["sessions"]], ["10.0.0.1"])
        r = self.client.get("/portal/status", params={"ip": "10.0.0.1"})
        self.assertEqual(r.json()["user"], "alice")
        r = self.client.post("/portal/logout", data={"ip": "10.0.0.1"})
        self.assertFalse(r.json()["signed_in"])

    def test_wrong_password(self):
        r = self.client.post("/portal/login", json={"username": "alice", "password": "x", "ip": "10.0.0.1"})
        self.assertEqual(r.status_code, 401)

    def test_html_page(self):
        r = self.client.get("/portal", params={"ip": "10.0.0.1"}, headers={"accept": "text/html"})
        self.assertEqual(r.status_code, 200)
        self.assertIn("<form", r.text)
        r = self.client.post("/portal/login", data={"username": "alice", "password": "alice123", "ip": "10.0.0.1"},
                             headers={"accept": "text/html"})
        self.assertIn("Signed in as", r.text)

    def test_non_lab_ip_rejected(self):
        r = self.client.post("/portal/login", data={"username": "alice", "password": "alice123", "ip": "8.8.8.8"})
        self.assertEqual(r.status_code, 400)

    def test_revoke_event_from_controller(self):
        self.client.post("/portal/login", data={"username": "alice", "password": "alice123", "ip": "10.0.0.1"})
        sid = self.store.get("10.0.0.1").session_id
        r = self.client.post("/api/internal/ingest", json={"type": "PORTAL_REVOKE", "data": {
            "ip": "10.0.0.1", "session_id": sid, "cause": "STEP_UP", "reason": "risk 55", "risk": 55}})
        self.assertEqual(r.status_code, 200)
        self.assertIsNone(self.store.get("10.0.0.1"))
        ev = self.client.get("/api/portal/sessions").json()["events"][0]
        self.assertEqual((ev["event"], ev["cause"]), ("REVOKED", "STEP_UP"))

    def test_lab_hosts_only_reach_the_portal(self):
        """A request from a Mininet host (10.0.0.x) may use /portal and nothing else."""
        from backend.main import lab_hosts_only_reach_portal
        import asyncio

        class Req:
            def __init__(self, path):
                self.client = MagicMock(host="10.0.0.1")
                self.url = MagicMock(path=path)

        async def nxt(_req):
            return "passed"

        r = asyncio.run(lab_hosts_only_reach_portal(Req("/api/reset"), nxt))
        self.assertEqual(r.status_code, 403)
        self.assertEqual(asyncio.run(lab_hosts_only_reach_portal(Req("/portal/login"), nxt)), "passed")
        self.assertEqual(asyncio.run(lab_hosts_only_reach_portal(Req("/portal"), nxt)), "passed")
        self.assertEqual(asyncio.run(lab_hosts_only_reach_portal(Req("/portalx"), nxt)).status_code, 403)


if __name__ == "__main__":
    unittest.main()
