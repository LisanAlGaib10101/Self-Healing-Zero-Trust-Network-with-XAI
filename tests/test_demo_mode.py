"""
Tests for demo mode (config/demo_mode.yaml, sdn/controller/demo_mode.py).

No Mininet, sudo, network or real switch: the datapath is a fake that uses the real
os-ken OpenFlow 1.3 parser, so the flow-mod that would go on the wire is built and
serialised for real. The demo module is a deterministic, predefined rule and is
tested here as such; none of these tests involve the trained model's accuracy.
"""

import struct
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

import yaml
from os_ken.ofproto import ofproto_v1_3, ofproto_v1_3_parser

from sdn.controller.demo_mode import (
    DEMO_COOKIE,
    DemoConfig,
    DemoConfigError,
    DemoIsolation,
    load_demo_config,
)
from sdn.controller.flow_manager import FlowManager
from sdn.controller.stats_monitor import StatsMonitor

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
        self._xid = 100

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


def make_demo(enabled=True, **cfg_overrides):
    events = []
    clock = [1000.0]
    scheduled = []
    detector = cfg_overrides.pop("detector", "port_trigger")
    cfg = DemoConfig(enabled=enabled, detector=detector, **cfg_overrides)
    demo = DemoIsolation(
        cfg,
        publish_fn=lambda t, d: events.append((t, d)),
        clock=lambda: clock[0],
        spawn_fn=lambda delay, cb: scheduled.append((delay, cb)),
    )
    return demo, events, clock, scheduled


def trigger(demo, dp, **over):
    args = dict(
        eth_src="00:00:00:00:00:01", eth_dst="00:00:00:00:00:02",
        ipv4_src="10.0.0.1", ipv4_dst="10.0.0.2",
        tcp_src=45000, tcp_dst=9999, tcp_flags=SYN,
    )
    args.update(over)
    return demo.handle_packet_in(dp, **args)


class TestDisabledByDefault(unittest.TestCase):
    def test_dataclass_default_is_disabled(self):
        self.assertFalse(DemoConfig().enabled)

    def test_shipped_demo_config_is_disabled(self):
        cfg = load_demo_config(PROJECT_ROOT / "config" / "demo_mode.yaml")
        self.assertFalse(cfg.enabled)

    def test_missing_config_file_means_disabled(self):
        with tempfile.TemporaryDirectory() as td:
            self.assertFalse(load_demo_config(Path(td) / "nope.yaml").enabled)

    def test_demo_settings_are_not_in_main_config(self):
        with open(PROJECT_ROOT / "config" / "config.yaml") as f:
            main = yaml.safe_load(f)
        self.assertNotIn("demo_mode", main)

    def test_trigger_does_nothing_when_disabled(self):
        demo, events, _, scheduled = make_demo(enabled=False)
        dp = FakeDatapath()
        res = trigger(demo, dp)
        self.assertEqual(res.outcome, "DISABLED")
        self.assertFalse(res.consumed)
        self.assertEqual(dp.sent, [])
        self.assertEqual(events, [])
        self.assertEqual(scheduled, [])
        self.assertFalse(demo.is_active(1))
        self.assertIsNone(demo.cookie)


class TestConfigValidation(unittest.TestCase):
    def _cfg(self, **kw):
        raw = {"enabled": True, "trigger": {}, "isolation": {}}
        for k, v in kw.items():
            section = "trigger" if k in ("source_ip", "tcp_port") else "isolation"
            raw[section][k] = v
        return DemoConfig.from_dict(raw)

    def test_valid_values_are_loaded(self):
        cfg = self._cfg(hard_timeout_seconds=12, priority=33)
        self.assertEqual((cfg.hard_timeout_seconds, cfg.priority), (12, 33))

    def test_rejects_non_lab_or_bad_source_ip(self):
        for bad in ("8.8.8.8", "10.0.1.5", "not-an-ip", "::1"):
            with self.assertRaises(DemoConfigError, msg=bad):
                self._cfg(source_ip=bad)

    def test_rejects_normal_service_and_bad_ports(self):
        for bad in (80, 5001, 8080, 22, 0, 70000, True, "9999"):
            with self.assertRaises(DemoConfigError, msg=repr(bad)):
                self._cfg(tcp_port=bad)

    def test_rejects_bad_timeout_priority_enabled(self):
        for kw in ({"hard_timeout_seconds": 0}, {"hard_timeout_seconds": 301}, {"hard_timeout_seconds": "30"},
                   {"priority": 0}, {"priority": 1}, {"datapath_id": 0}):
            with self.assertRaises(DemoConfigError, msg=str(kw)):
                self._cfg(**kw)
        with self.assertRaises(DemoConfigError):
            DemoConfig.from_dict({"enabled": "yes"})


class TestTriggerDetection(unittest.TestCase):
    def test_valid_trigger_identifies_correct_host_and_is_consumed(self):
        demo, _, _, _ = make_demo()
        dp = FakeDatapath()
        res = trigger(demo, dp)
        self.assertEqual(res.outcome, "SENT")
        self.assertTrue(res.consumed)
        self.assertTrue(demo.is_active(1))

    def test_non_trigger_traffic_is_ignored_and_forwarded_normally(self):
        cases = {
            "normal service port": dict(tcp_dst=5001),
            "http": dict(tcp_dst=80),
            "different source host": dict(ipv4_src="10.0.0.2", ipv4_dst="10.0.0.1"),
            "non-lab destination": dict(ipv4_dst="8.8.8.8"),
            "destination is the source": dict(ipv4_dst="10.0.0.1"),
            "ACK only (existing connection)": dict(tcp_flags=ACK),
            "SYN+ACK": dict(tcp_flags=SYN | ACK),
            "no flags": dict(tcp_flags=0),
        }
        for name, over in cases.items():
            demo, events, _, _ = make_demo()
            dp = FakeDatapath()
            res = trigger(demo, dp, **over)
            self.assertEqual(res.outcome, "NOT_TRIGGER", name)
            self.assertFalse(res.consumed, name)
            self.assertEqual(dp.sent, [], name)
            self.assertEqual(events, [], name)

    def test_other_datapath_is_ignored(self):
        demo, events, _, _ = make_demo()
        dp = FakeDatapath(dpid=7)
        res = trigger(demo, dp)
        self.assertEqual(res.outcome, "WRONG_DATAPATH")
        self.assertFalse(res.consumed)
        self.assertEqual(dp.sent, [])
        self.assertEqual(events, [])


class TestFlowModConstruction(unittest.TestCase):
    def test_drop_flow_mod_fields(self):
        demo, _, _, _ = make_demo()
        dp = FakeDatapath()
        trigger(demo, dp)
        mods = dp.flow_mods()
        self.assertEqual(len(mods), 1)
        mod = mods[0]
        self.assertEqual(mod.command, ofproto_v1_3.OFPFC_ADD)
        self.assertEqual(mod.priority, 20)
        self.assertEqual(mod.hard_timeout, 30)
        self.assertEqual(mod.idle_timeout, 0)
        self.assertEqual(mod.cookie, DEMO_COOKIE)
        self.assertEqual(mod.flags, ofproto_v1_3.OFPFF_SEND_FLOW_REM)
        # Host-level match: IPv4 + source only (no ports, no protocol, no destination)
        self.assertEqual(mod.match["eth_type"], 0x0800)
        self.assertEqual(mod.match["ipv4_src"], "10.0.0.1")
        for absent in ("ipv4_dst", "ip_proto", "tcp_src", "tcp_dst", "udp_src", "udp_dst", "in_port"):
            self.assertNotIn(absent, mod.match)
        # DROP = APPLY_ACTIONS with an empty action list (not OFPActionDrop)
        self.assertEqual(len(mod.instructions), 1)
        inst = mod.instructions[0]
        self.assertEqual(inst.type, ofproto_v1_3.OFPIT_APPLY_ACTIONS)
        self.assertEqual(inst.actions, [])

    def test_priority_beats_forwarding_and_ai_healing(self):
        demo, _, _, _ = make_demo()
        dp = FakeDatapath()
        trigger(demo, dp)
        self.assertGreater(dp.flow_mods()[0].priority, 10)  # AI self-healing priority
        self.assertGreater(dp.flow_mods()[0].priority, 1)   # reactive forwarding priority

    def test_serialised_message_round_trips_through_parser(self):
        demo, _, _, _ = make_demo()
        dp = FakeDatapath()
        trigger(demo, dp)
        mod = dp.flow_mods()[0]
        version, msg_type, msg_len, xid = struct.unpack_from("!BBHI", mod.buf, 0)
        parsed = ofproto_v1_3_parser.OFPFlowMod.parser(dp, version, msg_type, msg_len, xid, mod.buf)
        self.assertEqual(parsed.priority, 20)
        self.assertEqual(parsed.hard_timeout, 30)
        self.assertEqual(parsed.match["ipv4_src"], "10.0.0.1")
        self.assertEqual(parsed.instructions[0].actions, [])

    def test_configured_timeout_and_priority_are_respected(self):
        demo, _, _, _ = make_demo(hard_timeout_seconds=12, priority=44)
        dp = FakeDatapath()
        trigger(demo, dp)
        mod = dp.flow_mods()[0]
        self.assertEqual(mod.hard_timeout, 12)
        self.assertEqual(mod.priority, 44)

    def test_configured_source_ip_is_respected(self):
        demo, _, _, _ = make_demo(source_ip="10.0.0.3")
        dp = FakeDatapath()
        self.assertEqual(trigger(demo, dp).outcome, "NOT_TRIGGER")  # h1 is no longer the demo source
        trigger(demo, dp, ipv4_src="10.0.0.3", ipv4_dst="10.0.0.2")
        self.assertEqual(dp.flow_mods()[0].match["ipv4_src"], "10.0.0.3")

    def test_flow_manager_drop_flow_default_message_is_unchanged(self):
        """Existing callers (AI self-healing) get exactly the previous message."""
        dp = FakeDatapath()
        match = ofproto_v1_3_parser.OFPMatch(eth_type=0x0800, ipv4_src="10.0.0.1")
        FlowManager(dp).drop_flow(priority=10, match=match, hard_timeout=60)
        mod = dp.flow_mods()[0]
        self.assertEqual((mod.priority, mod.hard_timeout, mod.cookie, mod.flags), (10, 60, 0, 0))
        self.assertEqual(mod.instructions[0].actions, [])


class TestDuplicatePrevention(unittest.TestCase):
    def test_second_trigger_sends_nothing_and_publishes_nothing(self):
        demo, events, _, _ = make_demo()
        dp = FakeDatapath()
        first = trigger(demo, dp)
        demo.on_barrier_reply(1, first.barrier_xid)
        n_sent, n_events = len(dp.sent), len(events)
        for port in (45001, 45002, 45003):
            res = trigger(demo, dp, tcp_src=port)
            self.assertEqual(res.outcome, "DUPLICATE")
            self.assertTrue(res.consumed)
        self.assertEqual(len(dp.sent), n_sent)
        self.assertEqual(len(dp.flow_mods()), 1)
        self.assertEqual(len(events), n_events)
        self.assertEqual(demo.suppressed_duplicates, 3)

    def test_duplicate_while_pending_confirmation(self):
        demo, events, _, _ = make_demo()
        dp = FakeDatapath()
        trigger(demo, dp)
        self.assertEqual(trigger(demo, dp, tcp_src=45009).outcome, "DUPLICATE")
        self.assertEqual(len(dp.flow_mods()), 1)
        self.assertEqual(events, [])

    def test_barrier_reply_is_idempotent(self):
        demo, events, _, _ = make_demo()
        dp = FakeDatapath()
        res = trigger(demo, dp)
        self.assertTrue(demo.on_barrier_reply(1, res.barrier_xid))
        self.assertFalse(demo.on_barrier_reply(1, res.barrier_xid))
        self.assertEqual(len(events), 1)

    def test_can_trigger_again_after_local_expiry(self):
        demo, _, clock, _ = make_demo()
        dp = FakeDatapath()
        trigger(demo, dp)
        clock[0] += 29
        self.assertEqual(trigger(demo, dp).outcome, "DUPLICATE")
        clock[0] += 2  # 31s > 30s hard timeout
        self.assertEqual(trigger(demo, dp).outcome, "SENT")
        self.assertEqual(len(dp.flow_mods()), 2)

    def test_can_trigger_again_after_flow_removed(self):
        demo, events, _, _ = make_demo()
        dp = FakeDatapath()
        res = trigger(demo, dp)
        demo.on_barrier_reply(1, res.barrier_xid)
        self.assertTrue(demo.on_flow_removed(dp, DEMO_COOKIE, ofproto_v1_3.OFPRR_HARD_TIMEOUT))
        self.assertFalse(demo.is_active(1))
        self.assertEqual(trigger(demo, dp).outcome, "SENT")


class TestEventsAndStages(unittest.TestCase):
    def test_no_event_until_switch_confirms_installation(self):
        demo, events, _, scheduled = make_demo()
        dp = FakeDatapath()
        res = trigger(demo, dp)
        self.assertEqual(events, [])  # flow-mod only SENT so far
        self.assertEqual(len(dp.barriers()), 1)
        self.assertEqual(res.barrier_xid, dp.barriers()[0].xid)
        self.assertEqual(len(scheduled), 1)
        self.assertEqual(scheduled[0][0], 5.0)

    def test_barrier_reply_publishes_one_clearly_labelled_demo_mitigation(self):
        demo, events, clock, _ = make_demo()
        dp = FakeDatapath()
        res = trigger(demo, dp)
        demo.on_barrier_reply(1, res.barrier_xid)
        self.assertEqual([t for t, _ in events], ["MITIGATION"])
        data = events[0][1]
        self.assertEqual(data["status"], "DEMO_APPLIED")
        self.assertNotEqual(data["status"], "APPLIED")
        self.assertEqual(data["action"], "DROP")
        self.assertEqual(data["ipv4_src"], "10.0.0.1")
        self.assertEqual(data["hard_timeout"], 30)
        self.assertEqual(data["priority"], 20)
        self.assertEqual(data["datapath_id"], 1)
        self.assertEqual(data["timestamp"], 1000.0)
        self.assertEqual(data["risk_score"], 0.0)  # no AI risk was computed
        self.assertIn("DEMO_DETECTION", data["reason"])
        self.assertIn("NOT an AI prediction", data["reason"])
        self.assertIsNone(data["ip_proto"])
        self.assertIsNone(data["tcp_dst"])

    def test_demo_never_emits_ai_decision_or_lifecycle_events(self):
        demo, events, _, _ = make_demo()
        dp = FakeDatapath()
        res = trigger(demo, dp)
        demo.on_barrier_reply(1, res.barrier_xid)
        demo.on_flow_removed(dp, DEMO_COOKIE, ofproto_v1_3.OFPRR_HARD_TIMEOUT)
        types = {t for t, _ in events}
        self.assertEqual(types, {"MITIGATION"})
        self.assertNotIn("DECISION", types)
        self.assertNotIn("LIFECYCLE", types)

    def test_expiry_event_on_hard_timeout(self):
        demo, events, _, _ = make_demo()
        dp = FakeDatapath()
        res = trigger(demo, dp)
        demo.on_barrier_reply(1, res.barrier_xid)
        demo.on_flow_removed(dp, DEMO_COOKIE, ofproto_v1_3.OFPRR_HARD_TIMEOUT)
        self.assertEqual([e[1]["status"] for e in events], ["DEMO_APPLIED", "DEMO_EXPIRED"])
        self.assertIn("hard_timeout elapsed", events[1][1]["reason"])

    def test_foreign_flow_removed_is_ignored(self):
        demo, events, _, _ = make_demo()
        dp = FakeDatapath()
        res = trigger(demo, dp)
        demo.on_barrier_reply(1, res.barrier_xid)
        self.assertFalse(demo.on_flow_removed(dp, 0, ofproto_v1_3.OFPRR_HARD_TIMEOUT))
        self.assertTrue(demo.is_active(1))
        self.assertEqual(len(events), 1)

    def test_switch_error_reports_failure_and_allows_retry(self):
        demo, events, _, _ = make_demo()
        dp = FakeDatapath()
        res = trigger(demo, dp)
        self.assertFalse(demo.on_error(1, res.flow_xid + 999, "other message"))
        self.assertTrue(demo.on_error(1, res.flow_xid, "type=5 code=1"))
        self.assertEqual(events[0][1]["status"], "DEMO_FAILED")
        self.assertEqual(events[0][1]["action"], "NONE")
        self.assertFalse(demo.is_active(1))
        self.assertEqual(trigger(demo, dp).outcome, "SENT")

    def test_unconfirmed_installation_is_reported_not_claimed(self):
        demo, events, _, scheduled = make_demo()
        dp = FakeDatapath()
        trigger(demo, dp)
        _, callback = scheduled[0]
        callback()  # no barrier reply arrived in time
        self.assertEqual(events[0][1]["status"], "DEMO_FAILED")
        self.assertIn("not confirmed", events[0][1]["reason"])

    def test_confirm_timeout_after_success_is_harmless(self):
        demo, events, _, scheduled = make_demo()
        dp = FakeDatapath()
        res = trigger(demo, dp)
        demo.on_barrier_reply(1, res.barrier_xid)
        scheduled[0][1]()
        self.assertEqual([e[1]["status"] for e in events], ["DEMO_APPLIED"])
        self.assertTrue(demo.is_active(1))

    def test_send_failure_is_reported_and_leaves_no_state(self):
        demo, events, _, _ = make_demo()
        dp = FakeDatapath()
        dp.send_msg = MagicMock(side_effect=RuntimeError("socket closed"))
        res = trigger(demo, dp)
        self.assertEqual(res.outcome, "SEND_FAILED")
        self.assertEqual(events[0][1]["status"], "DEMO_FAILED")
        self.assertFalse(demo.is_active(1))


class TestNormalPipelineUnchanged(unittest.TestCase):
    def test_self_healing_engine_uses_its_own_unchanged_config(self):
        from security.self_healing.engine import SelfHealingEngine
        with open(PROJECT_ROOT / "config" / "config.yaml") as f:
            sh = yaml.safe_load(f)["security"]["self_healing"]
        make_demo(hard_timeout_seconds=7, priority=99)  # constructing demo state must not leak
        engine = SelfHealingEngine()
        self.assertEqual(engine.hard_timeout, sh["hard_timeout_seconds"])
        self.assertEqual(engine.priority, sh["priority"])
        self.assertEqual(engine.block_scope, sh["block_scope"])
        self.assertEqual(engine.dry_run, sh["dry_run"])
        self.assertEqual(sh["block_scope"], "five_tuple")

    def test_demo_module_does_not_import_ai_or_risk_code(self):
        code = (
            "import sys; import sdn.controller.demo_mode; "
            "bad=[m for m in sys.modules if m.startswith(('ai.','security.','shap','sklearn'))]; "
            "print(bad); sys.exit(1 if bad else 0)"
        )
        proc = subprocess.run([sys.executable, "-c", code], cwd=PROJECT_ROOT, capture_output=True, text=True,
                              env={**__import__("os").environ, "PYTHONPATH": str(PROJECT_ROOT)})
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)

    def test_model_prediction_and_shap_identical_with_demo_active(self):
        from security.zero_trust.risk_engine import RiskEngine
        from sdn.features.schema import FlowFeatureRecord

        def record():
            r = FlowFeatureRecord(
                timestamp=1.0, dpid=1, in_port=1, eth_src="00:00:00:00:00:01", eth_dst="00:00:00:00:00:02",
                ipv4_src="10.0.0.1", ipv4_dst="10.0.0.2", ip_proto=6, tcp_src=40000, tcp_dst=5001,
                udp_src=None, udp_dst=None, duration_sec=0.2, packet_count=4, byte_count=270)
            r.packet_rate, r.byte_rate, r.avg_packet_size = 20.0, 1350.0, 67.5
            return r

        def evaluate():
            eng = RiskEngine()
            eng.state_manager._clock = lambda: 1000.0
            return eng.evaluate_flow(record(), cycle_id=1)

        before = evaluate()
        demo, _, _, _ = make_demo()
        dp = FakeDatapath()
        res = trigger(demo, dp)
        demo.on_barrier_reply(1, res.barrier_xid)
        after = evaluate()
        self.assertAlmostEqual(before.ai_probability, after.ai_probability, places=9)
        self.assertAlmostEqual(before.final_risk_score, after.final_risk_score, places=6)
        self.assertEqual(before.action, after.action)
        self.assertEqual(before.trust_state, after.trust_state)
        if before.shap_explanation is not None:
            self.assertEqual(before.shap_explanation["prediction"], after.shap_explanation["prediction"])
            self.assertAlmostEqual(before.shap_explanation["confidence"], after.shap_explanation["confidence"], places=6)
        else:
            self.assertIsNone(after.shap_explanation)


class TestStatsMonitorIgnoresDemoRule(unittest.TestCase):
    class Stat:
        def __init__(self, tcp_src, priority, cookie=0, ipv4_src="10.0.0.1"):
            self.match = {"in_port": 1, "eth_src": "00:00:00:00:00:01", "eth_dst": "00:00:00:00:00:02",
                          "ipv4_src": ipv4_src, "ipv4_dst": "10.0.0.2", "ip_proto": 6,
                          "tcp_src": tcp_src, "tcp_dst": 5001}
            self.packet_count, self.byte_count = 5, 300
            self.duration_sec, self.duration_nsec = 2, 0
            self.priority, self.cookie = priority, cookie

    def _run(self, demo_cookie):
        with patch("sdn.controller.stats_monitor.hub.spawn"):
            mon = StatsMonitor(MagicMock(), interval=5)
        mon.demo_rule_cookie = demo_cookie
        mon.event_dispatcher = MagicMock()
        mon.risk_engine = MagicMock()
        mon.healing_engine = MagicMock()
        ev = MagicMock()
        ev.msg.datapath.id = 1
        ev.msg.body = [
            self.Stat(40001, priority=1),
            # Demo host-level rule shaped like a stats entry (no L4 fields) + the demo cookie
            self.Stat(None, priority=20, cookie=DEMO_COOKIE),
        ]
        with patch("sdn.features.storage.CSVStorage"):  # never touch data/flow_records.csv
            mon.handle_flow_stats_reply(ev)
        return mon, [c for c in mon.event_dispatcher.dispatch.call_args_list if c[0][0] == "FLOW"]

    def test_demo_rule_is_skipped_when_cookie_configured(self):
        mon, flow_events = self._run(DEMO_COOKIE)
        self.assertEqual(len(flow_events), 1)
        mon.risk_engine.record_enforcement.assert_called_once()
        enforced = mon.risk_engine.record_enforcement.call_args[0][0]
        self.assertEqual(enforced, set())  # demo rule is NOT fed to the trust lifecycle

    def test_default_none_means_no_filtering(self):
        mon, flow_events = self._run(None)
        self.assertEqual(len(flow_events), 2)
        self.assertIsNone(mon.demo_rule_cookie)


if __name__ == "__main__":
    unittest.main()
