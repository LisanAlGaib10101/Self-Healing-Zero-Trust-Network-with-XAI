"""
Statistics monitor for OpenFlow switches.
Periodically sends FlowStatsRequests and logs the replies.
"""

import logging
from os_ken.lib import hub
from os_ken.controller import ofp_event
from os_ken.controller.handler import MAIN_DISPATCHER, DEAD_DISPATCHER, set_ev_cls

logger = logging.getLogger(__name__)


class StatsMonitor:
    """
    Monitors flow statistics for connected datapaths.
    Can be instantiated from the main Ryu app.
    """
    def __init__(self, app, interval: int, healing_priority: int = 10):
        self.app = app
        self.interval = interval
        self.healing_priority = healing_priority
        self.datapaths = {}
        self.monitor_thread = hub.spawn(self._monitor)

    def register_datapath(self, datapath):
        self.datapaths[datapath.id] = datapath
        logger.debug(f"[STATS] Registered datapath {datapath.id} for monitoring")

    def unregister_datapath(self, datapath):
        if datapath.id in self.datapaths:
            if self.datapaths[datapath.id] == datapath:
                del self.datapaths[datapath.id]
                logger.debug(f"[STATS] Unregistered datapath {datapath.id} from monitoring")

    def _monitor(self):
        while True:
            for datapath in list(self.datapaths.values()):
                self._request_stats(datapath)
            hub.sleep(self.interval)

    def _request_stats(self, datapath):
        logger.debug(f"[STATS] Requesting stats for dpid={datapath.id}")
        ofproto = datapath.ofproto
        parser = datapath.ofproto_parser
        
        # Request all flow statistics
        req = parser.OFPFlowStatsRequest(datapath)
        datapath.send_msg(req)

    def handle_flow_stats_reply(self, ev):
        """
        Handles the EventOFPFlowStatsReply.
        """
        msg = ev.msg
        datapath = msg.datapath
        ofproto = datapath.ofproto
        
        for stat in ev.msg.body:
            # Ignore table-miss and self-healing drop rules.
            # Self-healing rules must not be fed back into the AI detector.
            if stat.priority == 0 or stat.priority == self.healing_priority:
                continue
                
            in_port = stat.match.get('in_port', 'UNKNOWN')
            eth_src = stat.match.get('eth_src', 'UNKNOWN')
            eth_dst = stat.match.get('eth_dst', 'UNKNOWN')
            
            ipv4_src = stat.match.get('ipv4_src')
            ipv4_dst = stat.match.get('ipv4_dst')
            ip_proto = stat.match.get('ip_proto')
            
            extra_info = ""
            if ipv4_src and ipv4_dst:
                extra_info = f" ip_src={ipv4_src} ip_dst={ipv4_dst} proto={ip_proto}"
            
            logger.info(
                f"[STATS] dpid={datapath.id} in_port={in_port} "
                f"eth_src={eth_src} eth_dst={eth_dst}{extra_info} "
                f"packets={stat.packet_count} bytes={stat.byte_count} "
                f"duration={stat.duration_sec}s"
            )
            
            # Phase 3: Feature Extraction and Storage
            try:
                from sdn.features.extractor import FeatureExtractor
                from sdn.features.storage import CSVStorage
                
                record = FeatureExtractor.extract_features(datapath.id, stat)
                storage = CSVStorage()
                storage.store_record(record)
                
                # Phase 8: Event Dispatcher (Dashboard Integration)
                if not hasattr(self, 'event_dispatcher'):
                    from sdn.controller.event_dispatcher import EventDispatcher
                    self.event_dispatcher = EventDispatcher()
                    
                # Emit flow record
                self.event_dispatcher.dispatch("FLOW", record.to_dict())
                
                # Phase 6: Zero Trust Evaluation
                if not hasattr(self, 'risk_engine'):
                    from security.zero_trust.risk_engine import RiskEngine
                    self.risk_engine = RiskEngine()
                
                # Phase 7: Self-Healing Engine
                if not hasattr(self, 'healing_engine'):
                    from security.self_healing.engine import SelfHealingEngine
                    self.healing_engine = SelfHealingEngine()
                    
                # Phase 7 Interface
                decision = self.risk_engine.evaluate_flow(record)
                
                # Emit security decision (and SHAP if present)
                decision_dict = {
                    "timestamp": decision.timestamp,
                    "eth_src": decision.eth_src,
                    "eth_dst": decision.eth_dst,
                    "ai_probability": decision.ai_probability,
                    "context_risk": decision.context_risk,
                    "historical_risk": decision.historical_risk,
                    "final_risk_score": decision.final_risk_score,
                    "trust_state": decision.trust_state.value,
                    "action": decision.action.value,
                    "shap_explanation": decision.shap_explanation
                }
                self.event_dispatcher.dispatch("DECISION", decision_dict)
                
                if decision.action.value == "BLOCK":
                    mitigation = self.healing_engine.mitigate(datapath, decision, record)
                    if mitigation:
                        mitigation_dict = {
                            "timestamp": mitigation.timestamp,
                            "datapath_id": mitigation.datapath_id,
                            "eth_src": mitigation.eth_src,
                            "eth_dst": mitigation.eth_dst,
                            "ipv4_src": mitigation.ipv4_src,
                            "ipv4_dst": mitigation.ipv4_dst,
                            "ip_proto": mitigation.ip_proto,
                            "tcp_src": mitigation.tcp_src,
                            "tcp_dst": mitigation.tcp_dst,
                            "udp_src": mitigation.udp_src,
                            "udp_dst": mitigation.udp_dst,
                            "risk_score": mitigation.risk_score,
                            "priority": mitigation.priority,
                            "hard_timeout": mitigation.hard_timeout,
                            "action": mitigation.action,
                            "reason": mitigation.reason,
                            "status": mitigation.status
                        }
                        self.event_dispatcher.dispatch("MITIGATION", mitigation_dict)
                    
            except Exception as e:
                logger.error(f"[STATS] Pipeline execution failed: {e}")
