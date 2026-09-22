import time

from os_ken.base import app_manager
from os_ken.controller import ofp_event
from os_ken.controller.handler import CONFIG_DISPATCHER, set_ev_cls
from os_ken.ofproto import ofproto_v1_3

from security.self_healing.engine import SelfHealingEngine
from security.zero_trust.models import SecurityDecision, Action, TrustState
from sdn.features.schema import FlowFeatureRecord


class SelfHealingTest(app_manager.OSKenApp):
    OFP_VERSIONS = [ofproto_v1_3.OFP_VERSION]

    @set_ev_cls(ofp_event.EventOFPSwitchFeatures, CONFIG_DISPATCHER)
    def switch_features_handler(self, ev):
        datapath = ev.msg.datapath

        record = FlowFeatureRecord(
            timestamp=time.time(),
            dpid=datapath.id,
            in_port=1,
            eth_src="00:00:00:00:00:01",
            eth_dst="00:00:00:00:00:02",
            ipv4_src="10.0.0.1",
            ipv4_dst="10.0.0.2",
            ip_proto=1,
        )

        decision = SecurityDecision(
            timestamp=time.time(),
            eth_src=record.eth_src,
            eth_dst=record.eth_dst,
            ai_probability=0.95,
            context_risk=0.95,
            historical_risk=0.95,
            final_risk_score=95.0,
            trust_state=TrustState.BLOCKED,
            action=Action.BLOCK,
        )

        engine = SelfHealingEngine()

        print("\n[TEST] Sending BLOCK decision to SelfHealingEngine...")
        result = engine.mitigate(datapath, decision, record)

        print(f"[TEST] Mitigation result: {result}")
        print("[TEST] Self-healing test completed.")

        app_manager.AppManager.get_instance().close()


if __name__ == "__main__":
    app_mgr = app_manager.AppManager.get_instance(); app_mgr.load_apps(["test_self_healing"]); app_mgr.instantiate_apps()
