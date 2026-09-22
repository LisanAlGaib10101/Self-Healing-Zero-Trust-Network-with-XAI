from os_ken.base import app_manager
from os_ken.controller import ofp_event
from os_ken.controller.handler import MAIN_DISPATCH, CONFIG_DISPATCH, set_ev_cls
from os_ken.ofproto import ofproto_v1_3
import time
import sys

from sdn.controller.flow_manager import FlowManager
from security.self_healing.engine import SelfHealingEngine
from security.self_healing.models import SecurityDecision, ActionEnum
from sdn.features.models import FlowFeatureRecord

class MitigationTestApp(app_manager.RyuApp):
    OFP_VERSIONS = [ofproto_v1_3.OFP_VERSION]

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.flow_manager = FlowManager()
        self.healing_engine = SelfHealingEngine()
        self.triggered_blocks = 0
        self.test_datapath = None

    @set_ev_cls(ofp_event.EventOFPSwitchFeatures, CONFIG_DISPATCH)
    def switch_features_handler(self, ev):
        datapath = ev.msg.datapath
        self.test_datapath = datapath
        # Install table-miss flow entry
        self.flow_manager.add_flow(
            datapath=datapath,
            priority=0,
            match=datapath.ofproto_parser.OFPMatch(),
            actions=[datapath.ofproto_parser.OFPActionOutput(datapath.ofproto.OFPP_CONTROLLER, datapath.ofproto.OFPCML_NO_BUFFER)]
        )
        print(f"Switch connected: dpid={datapath.id}")

    @set_ev_cls(ofp_event.EventOFPPacketIn, MAIN_DISPATCH)
    def _packet_in_handler(self, ev):
        # We also need basic L2 forwarding so the switch can ping and verify legitimate flow!
        # But wait, if I don't implement MAC learning, ping won't work?
        # Actually, if I just import the main controller and inherit from it, or just use `SimpleSwitch13`!
        # The user wants "Keep the existing controller architecture".
        # Why don't I just write a script that connects via the REST API? Oh, we don't have one.
        # What if I just use a separate thread in THIS app to trigger it when the switch connects?
        pass

