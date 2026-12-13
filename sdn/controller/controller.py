"""
Main os-ken (Ryu) SDN controller application for Self-Healing Zero-Trust Network.
"""

import logging
import sys
from pathlib import Path

# Setup simple logging before importing project modules
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s | %(name)-25s | %(levelname)-8s | %(message)s',
    stream=sys.stdout
)

# Add project root to path so we can import config
sys.path.insert(0, str(Path(__file__).resolve().parent.parent.parent))

from os_ken.base import app_manager
from os_ken.controller import ofp_event
from os_ken.controller.handler import CONFIG_DISPATCHER, MAIN_DISPATCHER, DEAD_DISPATCHER
from os_ken.controller.handler import set_ev_cls
from os_ken.ofproto import ofproto_v1_3
from os_ken.lib.packet import packet
from os_ken.lib.packet import ethernet
from os_ken.lib.packet import ether_types
from os_ken.lib.packet import ipv4
from os_ken.lib.packet import arp
from os_ken.lib.packet import tcp
from os_ken.lib.packet import udp
from os_ken.lib.packet import in_proto

from config.config import load_config
from sdn.controller.flow_manager import FlowManager
from sdn.controller.stats_monitor import StatsMonitor
from sdn.controller.topology_tracker import TopologyTracker
from sdn.controller.demo_mode import DemoConfig, DemoConfigError, DemoIsolation, load_demo_config
from os_ken.lib import hub


class ZeroTrustController(app_manager.OSKenApp):
    OFP_VERSIONS = [ofproto_v1_3.OFP_VERSION]

    def __init__(self, *args, **kwargs):
        super(ZeroTrustController, self).__init__(*args, **kwargs)
        
        self.logger = logging.getLogger('controller')
        self.logger.setLevel(logging.INFO)
        
        # Load configuration
        try:
            self.config = load_config()
            self.logger.info("Configuration loaded successfully.")
        except Exception as e:
            self.logger.error(f"Failed to load configuration: {e}")
            self.config = {}

        # Get settings
        self.stats_interval = self.config.get('sdn', {}).get('monitoring', {}).get('stats_interval', 5)
        self.healing_priority = self.config.get('security', {}).get('self_healing', {}).get('priority', 10)
        self.idle_timeout = self.config.get('flow', {}).get('idle_timeout_seconds', 10)
        
        self.mac_to_port = {}

        # Live topology for the dashboard map (switch ports + hosts seen on them).
        self.topology = TopologyTracker()
        self.topology_resend_seconds = 10
        hub.spawn(self._topology_heartbeat)

        # Which side of each connection spoke first (feeds the 'Is Reply' feature).
        from sdn.features.direction import ConnectionDirectionTracker
        self.direction_tracker = ConnectionDirectionTracker()
        
        # Initialize StatsMonitor
        self.stats_monitor = StatsMonitor(
            self,
            interval=self.stats_interval,
            healing_priority=self.healing_priority
        )
        self.logger.info(f"SDN Controller initialized. Stats interval: {self.stats_interval}s")

        # Demo mode (opt-in, lab only, config/demo_mode.yaml). Disabled unless explicitly enabled;
        # any configuration error leaves it disabled.
        try:
            demo_cfg = load_demo_config()
        except (DemoConfigError, OSError, ValueError) as e:
            self.logger.error(f"[DEMO] invalid demo configuration, demo mode DISABLED: {e}")
            demo_cfg = DemoConfig()
        self.demo_mode = DemoIsolation(
            demo_cfg,
            publish_fn=self._demo_publish,
            spawn_fn=lambda delay, cb: hub.spawn(lambda: (hub.sleep(delay), cb())),
        )
        if self.demo_mode.enabled:
            self.stats_monitor.demo_rule_cookie = self.demo_mode.cookie
            if demo_cfg.detector == "flood_rate":
                self.logger.warning(
                    f"[DEMO] DEMO MODE ENABLED (detector=flood_rate): a predefined rate-based detector "
                    f"(NOT the AI model) will isolate any host opening >= {demo_cfg.flood_rate.min_new_flows} new TCP flows "
                    f"in {demo_cfg.flood_rate.window_seconds:.1f}s on dpid={demo_cfg.datapath_id} for {demo_cfg.hard_timeout_seconds}s"
                )
            else:
                self.logger.warning(
                    f"[DEMO] DEMO MODE ENABLED (detector=port_trigger): a predefined rule (NOT the AI model) will isolate "
                    f"{demo_cfg.source_ip} for {demo_cfg.hard_timeout_seconds}s when it opens a TCP connection to "
                    f"port {demo_cfg.trigger_tcp_port} on dpid={demo_cfg.datapath_id}"
                )

    def _demo_publish(self, event_type, data):
        """Publish demo events through the SAME EventDispatcher the AI pipeline uses."""
        sm = self.stats_monitor
        if not hasattr(sm, 'event_dispatcher'):
            from sdn.controller.event_dispatcher import EventDispatcher
            sm.event_dispatcher = EventDispatcher()
        sm.event_dispatcher.dispatch(event_type, data)

    # ---- live topology ---------------------------------------------------
    def _publish_topology(self):
        snap = self.topology.snapshot()
        self._demo_publish("TOPOLOGY", snap)

    def _topology_heartbeat(self):
        # Re-send the topology periodically so a backend started after the
        # controller (or restarted) still gets it, and so the backend can tell
        # when the controller has stopped.
        while True:
            hub.sleep(self.topology_resend_seconds)
            try:
                self._publish_topology()
            except Exception as e:
                self.logger.debug(f"[TOPOLOGY] heartbeat failed: {e}")

    def _request_port_desc(self, datapath):
        parser = datapath.ofproto_parser
        datapath.send_msg(parser.OFPPortDescStatsRequest(datapath, 0))

    @set_ev_cls(ofp_event.EventOFPPortDescStatsReply, MAIN_DISPATCHER)
    def _port_desc_reply_handler(self, ev):
        dpid = ev.msg.datapath.id
        if self.topology.set_ports(dpid, ev.msg.body):
            snap = self.topology.snapshot()
            self.logger.info(
                f"[TOPOLOGY] dpid={dpid}: {len([h for h in snap['hosts'] if h['switch'] == f's{dpid}'])} host port(s)")
            self._publish_topology()

    @set_ev_cls(ofp_event.EventOFPPortStatus, MAIN_DISPATCHER)
    def _port_status_handler(self, ev):
        msg = ev.msg
        dpid = msg.datapath.id
        ofp = msg.datapath.ofproto
        if msg.reason == ofp.OFPPR_DELETE:
            changed = self.topology.port_deleted(dpid, msg.desc.port_no)
        else:
            changed = self.topology.port_added_or_modified(dpid, msg.desc)
        if changed:
            self.logger.info(f"[TOPOLOGY] dpid={dpid} port {msg.desc.port_no} reason={msg.reason}")
            self._publish_topology()

    @set_ev_cls(ofp_event.EventOFPStateChange, [MAIN_DISPATCHER, DEAD_DISPATCHER])
    def _state_change_handler(self, ev):
        datapath = ev.datapath
        if ev.state == MAIN_DISPATCHER:
            self.logger.info(f"[CONTROLLER] Switch connected: dpid={datapath.id}")
            self.stats_monitor.register_datapath(datapath)
            self.topology.switch_connected(datapath.id)
            self._request_port_desc(datapath)
        elif ev.state == DEAD_DISPATCHER:
            if datapath.id is None:
                return
            if datapath.id in self.stats_monitor.datapaths:
                self.logger.info(f"[CONTROLLER] Switch disconnected: dpid={datapath.id}")
                self.stats_monitor.unregister_datapath(datapath)
            if self.topology.switch_disconnected(datapath.id):
                self._publish_topology()

    @set_ev_cls(ofp_event.EventOFPSwitchFeatures, CONFIG_DISPATCHER)
    def switch_features_handler(self, ev):
        datapath = ev.msg.datapath
        ofproto = datapath.ofproto
        parser = datapath.ofproto_parser
        
        self.logger.info(f"[CONTROLLER] Switch features received: dpid={datapath.id}")

        # Install table-miss flow entry
        # We specify NO buffer, empty match, and action to send to controller
        match = parser.OFPMatch()
        actions = [parser.OFPActionOutput(ofproto.OFPP_CONTROLLER,
                                          ofproto.OFPCML_NO_BUFFER)]
        
        flow_mgr = FlowManager(datapath)
        flow_mgr.add_flow(priority=0, match=match, actions=actions)
        self.logger.info(f"[FLOW] Installing forwarding flow priority=0 (table-miss) on dpid={datapath.id}")

    @set_ev_cls(ofp_event.EventOFPPacketIn, MAIN_DISPATCHER)
    def _packet_in_handler(self, ev):
        # If you hit this you might want to increase the "miss_send_length" of your switch
        msg = ev.msg
        datapath = msg.datapath
        ofproto = datapath.ofproto
        parser = datapath.ofproto_parser
        in_port = msg.match['in_port']

        pkt = packet.Packet(msg.data)
        eth = pkt.get_protocols(ethernet.ethernet)[0]

        if eth.ethertype == ether_types.ETH_TYPE_LLDP:
            # ignore lldp packet
            return

        # Demo mode hook: a single attribute check when disabled.
        if self.demo_mode.enabled and self._demo_try_trigger(datapath, pkt, eth):
            return

        dst = eth.dst
        src = eth.src

        dpid = datapath.id

        # Live topology: note which MAC/IP lives behind this port.
        arp_pkt = pkt.get_protocol(arp.arp)
        ip_seen = pkt.get_protocol(ipv4.ipv4)
        if arp_pkt is not None:
            learned = self.topology.learn_host(dpid, in_port, arp_pkt.src_mac, arp_pkt.src_ip, authoritative=True)
        else:
            learned = self.topology.learn_host(dpid, in_port, src, ip_seen.src if ip_seen else None)
        if learned:
            self._publish_topology()
        self.mac_to_port.setdefault(dpid, {})

        # Learn the MAC address to avoid FLOOD next time.
        if src not in self.mac_to_port[dpid]:
            self.logger.info(f"[FLOW] Learned MAC {src} on port {in_port}")
            self.mac_to_port[dpid][src] = in_port

        if dst in self.mac_to_port[dpid]:
            out_port = self.mac_to_port[dpid][dst]
        else:
            out_port = ofproto.OFPP_FLOOD

        actions = [parser.OFPActionOutput(out_port)]

        # Install a flow to avoid packet_in next time
        if out_port != ofproto.OFPP_FLOOD:
            match_kwargs = {
                'in_port': in_port,
                'eth_dst': dst,
                'eth_src': src,
                'eth_type': eth.ethertype
            }
            
            # Add fine-grained L3/L4 matching for stats collection
            ip_pkt = pkt.get_protocol(ipv4.ipv4)
            if ip_pkt:
                match_kwargs['ipv4_src'] = ip_pkt.src
                match_kwargs['ipv4_dst'] = ip_pkt.dst
                match_kwargs['ip_proto'] = ip_pkt.proto
                
                tcp_pkt = pkt.get_protocol(tcp.tcp)
                udp_pkt = pkt.get_protocol(udp.udp)
                
                if tcp_pkt:
                    match_kwargs['tcp_src'] = tcp_pkt.src_port
                    match_kwargs['tcp_dst'] = tcp_pkt.dst_port
                elif udp_pkt:
                    match_kwargs['udp_src'] = udp_pkt.src_port
                    match_kwargs['udp_dst'] = udp_pkt.dst_port

                if tcp_pkt or udp_pkt:
                    l4 = tcp_pkt or udp_pkt
                    self.direction_tracker.note_flow(
                        ip_pkt.src, ip_pkt.dst, ip_pkt.proto, l4.src_port, l4.dst_port)
            
            match = parser.OFPMatch(**match_kwargs)
            flow_mgr = FlowManager(datapath)
            
            # verify if we have a valid buffer_id, if yes avoid to send both
            # flow_mod & packet_out
            self.logger.info(f"[FLOW] Installing forwarding flow for {match_kwargs}")
            if msg.buffer_id != ofproto.OFP_NO_BUFFER:
                flow_mgr.add_flow(priority=1, match=match, actions=actions, buffer_id=msg.buffer_id, idle_timeout=self.idle_timeout)
                return
            else:
                flow_mgr.add_flow(priority=1, match=match, actions=actions, idle_timeout=self.idle_timeout)

        data = None
        if msg.buffer_id == ofproto.OFP_NO_BUFFER:
            data = msg.data

        out = parser.OFPPacketOut(datapath=datapath, buffer_id=msg.buffer_id,
                                  in_port=in_port, actions=actions, data=data)
        datapath.send_msg(out)

    @set_ev_cls(ofp_event.EventOFPFlowStatsReply, MAIN_DISPATCHER)
    def _flow_stats_reply_handler(self, ev):
        self.stats_monitor.handle_flow_stats_reply(ev)

    # ------------------------------------------------------------------
    # Demo mode (inert unless config/demo_mode.yaml sets enabled: true)
    # ------------------------------------------------------------------
    def _demo_try_trigger(self, datapath, pkt, eth) -> bool:
        """Returns True if the packet was consumed by the demo trigger (do not forward it)."""
        ip_pkt = pkt.get_protocol(ipv4.ipv4)
        if ip_pkt is None:
            return False
        tcp_pkt = pkt.get_protocol(tcp.tcp)
        udp_pkt = pkt.get_protocol(udp.udp)
        if tcp_pkt is None and udp_pkt is None:
            return False
        result = self.demo_mode.handle_packet_in(
            datapath,
            eth_src=eth.src, eth_dst=eth.dst,
            ipv4_src=ip_pkt.src, ipv4_dst=ip_pkt.dst,
            ip_proto=ip_pkt.proto,
            tcp_src=tcp_pkt.src_port if tcp_pkt else None,
            tcp_dst=tcp_pkt.dst_port if tcp_pkt else None,
            tcp_flags=tcp_pkt.bits if tcp_pkt else None,
            udp_src=udp_pkt.src_port if udp_pkt else None,
            udp_dst=udp_pkt.dst_port if udp_pkt else None,
        )
        return result.consumed

    @set_ev_cls(ofp_event.EventOFPBarrierReply, MAIN_DISPATCHER)
    def _barrier_reply_handler(self, ev):
        if self.demo_mode.enabled:
            self.demo_mode.on_barrier_reply(ev.msg.datapath.id, ev.msg.xid)

    @set_ev_cls(ofp_event.EventOFPErrorMsg, MAIN_DISPATCHER)
    def _error_msg_handler(self, ev):
        if self.demo_mode.enabled:
            msg = ev.msg
            self.demo_mode.on_error(
                msg.datapath.id, msg.xid, f"type={msg.type} code={msg.code}"
            )

    @set_ev_cls(ofp_event.EventOFPFlowRemoved, MAIN_DISPATCHER)
    def _flow_removed_handler(self, ev):
        if self.demo_mode.enabled:
            msg = ev.msg
            self.demo_mode.on_flow_removed(msg.datapath, msg.cookie, msg.reason)
