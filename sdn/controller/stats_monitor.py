"""
Statistics monitor for OpenFlow switches.
Periodically sends FlowStatsRequests and logs the replies.

Phase 1 Delta Tracking
----------------------
OpenFlow flow statistics are *cumulative* counters that grow over the
lifetime of a flow entry.  The ML model was trained on per-session
(bounded) features from CIC-InSDN, so feeding it cumulative totals
causes normal traffic to look increasingly like an attack with every
polling cycle.

This module now maintains per-flow previous counters and computes
**deltas** (activity since the last poll).  Only the delta values are
fed to the downstream pipeline (feature extraction, AI, risk engine).
Flows with zero delta (no new packets) are silently skipped to avoid
redundant AI evaluations.
"""

import logging
import time
from collections import namedtuple
from typing import Dict, Optional, Tuple

from os_ken.lib import hub

from security.zero_trust.captive_portal import PORTAL_DROP_COOKIE
from os_ken.controller import ofp_event
from os_ken.controller.handler import MAIN_DISPATCHER, DEAD_DISPATCHER, set_ev_cls

logger = logging.getLogger(__name__)

# Immutable key that uniquely identifies a flow entry on a specific switch.
# We include all match fields that the controller installs so that two
# flows with different L4 ports are tracked independently.
_FlowKey = namedtuple('_FlowKey', [
    'dpid',
    'in_port',
    'eth_src',
    'eth_dst',
    'ipv4_src',
    'ipv4_dst',
    'ip_proto',
    'tcp_src',
    'tcp_dst',
    'udp_src',
    'udp_dst',
])

# Previous-cycle snapshot for a single flow.
_PrevStats = namedtuple('_PrevStats', [
    'packet_count',
    'byte_count',
    'duration_sec',
    'last_seen_time',  # wall-clock time of last poll where this flow was present
    'initial_packet_accounted',
])


class StatsMonitor:
    """
    Monitors flow statistics for connected datapaths.
    Can be instantiated from the main Ryu app.
    """
    def __init__(self, app, interval: int, healing_priority: int = 10,
                 max_flows_per_poll: Optional[int] = None, yield_every: Optional[int] = None):
        self.app = app
        self.interval = interval
        self.healing_priority = healing_priority
        self.datapaths = {}

        # Demo mode only: cookie of the demo DROP flow, set by the controller when
        # demo mode is enabled. None (default) => this check never fires.
        self.demo_rule_cookie = None

        # Captive portal (set by the controller; None = no portal). The gate
        # says who is signed in; the policy decides step-up re-authentication.
        self.portal_gate = None
        self.reauth_policy = None

        # Delta tracking: _FlowKey -> _PrevStats
        self._prev_stats: Dict[_FlowKey, _PrevStats] = {}
        # Set of flow keys seen in the *current* stats reply (used for cleanup)
        self._current_reply_keys: set = set()
        self._cycle_id: int = 0
        # Parts of a multipart flow-stats reply that are still being received,
        # per datapath id (see _collect_reply_parts).
        self._pending_reply_parts: Dict[object, list] = {}
        self.skipped_flows_count: int = 0

        # Load and validate stats config
        stats_conf = {}
        if hasattr(app, 'config') and isinstance(getattr(app, 'config'), dict):
            raw_stats = app.config.get('stats', {})
            if isinstance(raw_stats, dict):
                stats_conf = raw_stats

        self.max_flows_per_poll = max_flows_per_poll if max_flows_per_poll is not None else stats_conf.get('max_flows_per_poll', 500)
        self.yield_every = yield_every if yield_every is not None else stats_conf.get('yield_every', 50)

        if isinstance(self.max_flows_per_poll, bool) or not isinstance(self.max_flows_per_poll, int) or self.max_flows_per_poll <= 0:
            raise ValueError(f"stats.max_flows_per_poll must be an integer > 0, got {self.max_flows_per_poll!r}")
        if isinstance(self.yield_every, bool) or not isinstance(self.yield_every, int) or self.yield_every <= 0:
            raise ValueError(f"stats.yield_every must be an integer > 0, got {self.yield_every!r}")

        self.monitor_thread = hub.spawn(self._monitor)

    def register_datapath(self, datapath):
        self.datapaths[datapath.id] = datapath
        logger.debug(f"[STATS] Registered datapath {datapath.id} for monitoring")

    def unregister_datapath(self, datapath):
        if datapath.id in self.datapaths:
            if self.datapaths[datapath.id] == datapath:
                del self.datapaths[datapath.id]
                logger.debug(f"[STATS] Unregistered datapath {datapath.id} from monitoring")
                # Clean up tracking entries for this switch
                stale = [k for k in self._prev_stats if k.dpid == datapath.id]
                for k in stale:
                    del self._prev_stats[k]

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

    # ------------------------------------------------------------------
    # Flow key extraction
    # ------------------------------------------------------------------
    @staticmethod
    def _make_flow_key(dpid: int, stat) -> _FlowKey:
        """Build a deterministic key from a flow stats entry."""
        match = stat.match
        return _FlowKey(
            dpid=dpid,
            in_port=match.get('in_port', 0),
            eth_src=match.get('eth_src', '00:00:00:00:00:00'),
            eth_dst=match.get('eth_dst', '00:00:00:00:00:00'),
            ipv4_src=match.get('ipv4_src'),
            ipv4_dst=match.get('ipv4_dst'),
            ip_proto=match.get('ip_proto'),
            tcp_src=match.get('tcp_src'),
            tcp_dst=match.get('tcp_dst'),
            udp_src=match.get('udp_src'),
            udp_dst=match.get('udp_dst'),
        )

    # ------------------------------------------------------------------
    # Delta computation
    # ------------------------------------------------------------------
    def _direction_tracker(self):
        from sdn.features.direction import ConnectionDirectionTracker
        tracker = getattr(self.app, 'direction_tracker', None)
        return tracker if isinstance(tracker, ConnectionDirectionTracker) else None

    def _compute_delta(
        self, key: _FlowKey, stat
    ) -> Optional[Tuple[int, int, float]]:
        """
        Compute (delta_packets, delta_bytes, delta_duration) for a flow.

        Returns None if there is no new activity (delta_packets <= 0).
        For newly installed TCP/UDP flows whose counters are 0 because their first 
        packet was handled via PacketIn, we account for that initial packet exactly once.
        """
        now = time.time()
        cur_pkts = stat.packet_count
        cur_bytes = stat.byte_count
        cur_dur = stat.duration_sec + (stat.duration_nsec / 1e9)

        prev = self._prev_stats.get(key)
        
        is_first_observation = (prev is None)
        prev_packet_count = prev.packet_count if prev else 0
        initial_packet_accounted = prev.initial_packet_accounted if prev else False

        # 1. Compute physical delta from switch counters
        delta_pkts = cur_pkts - prev_packet_count
        delta_bytes = cur_bytes - (prev.byte_count if prev else 0)
        delta_dur = cur_dur - (prev.duration_sec if prev else 0.0)

        # 2. Account for initial uncounted PacketIn for TCP/UDP
        is_tcp_udp = key.ip_proto in (6, 17)
        if is_tcp_udp and cur_pkts == 0 and not initial_packet_accounted:
            delta_pkts = 1
            delta_bytes = 64
            initial_packet_accounted = True



        # Update stored counters
        self._prev_stats[key] = _PrevStats(
            packet_count=cur_pkts,
            byte_count=cur_bytes,
            duration_sec=cur_dur,
            last_seen_time=now,
            initial_packet_accounted=initial_packet_accounted
        )

        if delta_pkts <= 0:
            return None  # No new activity — skip AI evaluation

        if delta_dur < 0:
            delta_dur = 0.0

        return (delta_pkts, delta_bytes, delta_dur)

    def _collect_reply_parts(self, msg, ofproto):
        """A switch splits a large flow-stats reply into several messages, all
        but the last flagged OFPMPF_REPLY_MORE. Join them so one poll is one
        cycle: handling each part separately bumped the cycle id several times
        per poll (which reset per-cycle block confirmation and EMA history)
        and dropped delta state for flows that were in the other parts.
        Returns the full body, or None while parts are still arriving."""
        more_flag = getattr(ofproto, 'OFPMPF_REPLY_MORE', 1)
        flags = getattr(msg, 'flags', 0)
        has_more = isinstance(flags, int) and isinstance(more_flag, int) and bool(flags & more_flag)
        key = getattr(getattr(msg, 'datapath', None), 'id', None)
        if not isinstance(key, (int, str)):
            key = None
        parts = self._pending_reply_parts.setdefault(key, [])
        parts.extend(msg.body)
        if has_more:
            return None
        return self._pending_reply_parts.pop(key)

    def _portal_revoke(self, ip, cause, reason, risk=None):
        """Ask the controller to end the host's captive-portal session."""
        if not ip or self.portal_gate is None or not self.portal_gate.enabled:
            return False
        if cause == "BLOCK" and not self.portal_gate.settings.revoke_on_block:
            return False
        fn = getattr(self.app, 'portal_revoke', None)
        if not callable(fn):
            return False
        try:
            return bool(fn(ip, cause, reason, risk))
        except Exception as e:
            logger.error(f"[PORTAL] revoke {ip} failed: {e}")
            return False

    # ------------------------------------------------------------------
    # Main handler
    # ------------------------------------------------------------------
    def handle_flow_stats_reply(self, ev):
        """
        Handles the EventOFPFlowStatsReply with:
        - delta tracking & zero-delta skip
        - top-N per-poll flow capping by packet delta
        - cooperative yielding to eventlet hub
        - buffered CSV writes
        - batched AI scoring & explanation
        - non-blocking dispatch and mitigation
        """
        t_start = time.time()
        msg = ev.msg
        datapath = msg.datapath
        ofproto = datapath.ofproto

        body = self._collect_reply_parts(msg, ofproto)
        if body is None:
            return  # more parts of this poll's reply are still coming

        self._cycle_id += 1
        self._current_reply_keys.clear()
        enforced_ipv4_srcs = set()
        active_candidates = []

        for stat in body:
            # Demo-mode isolation rule: not an AI-pipeline flow and not AI enforcement.
            # Never scored, never fed to the trust lifecycle.
            if self.demo_rule_cookie is not None and getattr(stat, 'cookie', None) == self.demo_rule_cookie:
                continue

            # Captive-portal drop rules (traffic of hosts that have not signed in):
            # enforcement, not host traffic. Never scored.
            if getattr(stat, 'cookie', None) == PORTAL_DROP_COOKIE:
                continue

            # Check for self-healing drop rules (enforcement)
            if stat.priority == self.healing_priority:
                ipv4_src = stat.match.get('ipv4_src')
                if ipv4_src:
                    enforced_ipv4_srcs.add(ipv4_src)
                continue

            # Ignore table-miss rules
            if stat.priority == 0:
                continue

            key = self._make_flow_key(datapath.id, stat)
            self._current_reply_keys.add(key)

            # Compute delta — skip if no new activity
            delta = self._compute_delta(key, stat)
            if delta is None:
                continue

            active_candidates.append((stat, delta, key))

        # Per-source context for this poll, computed over ALL flows with new
        # packets (before capping, so a flood's true size is counted): how many
        # active flows each source has, and how many distinct destination
        # (ip, port) pairs they target.
        src_flows: dict = {}
        src_targets: dict = {}
        for stat, _delta, _key in active_candidates:
            m = stat.match
            src = m.get('ipv4_src')
            if not src:
                continue
            dport = m.get('tcp_dst') or m.get('udp_dst') or 0
            src_flows[src] = src_flows.get(src, 0) + 1
            src_targets.setdefault(src, set()).add((m.get('ipv4_dst'), dport))

        # Capping: when reply has more flows with new packets, process top N by packet delta
        M = len(active_candidates)
        if M > self.max_flows_per_poll:
            active_candidates.sort(key=lambda item: item[1][0], reverse=True)
            processed_candidates = active_candidates[:self.max_flows_per_poll]
            skipped_count = M - len(processed_candidates)
            self.skipped_flows_count += skipped_count
            logger.warning(f"[STATS] capped: processed {len(processed_candidates)} of {M} flows (skipped {skipped_count})")
        else:
            processed_candidates = active_candidates

        P = len(processed_candidates)

        # Feature Extraction
        from sdn.features.extractor import FeatureExtractor
        from sdn.features.storage import CSVStorage

        extracted_records = []
        flow_items = []

        for idx, (stat, delta, key) in enumerate(processed_candidates):
            delta_pkts, delta_bytes, delta_dur = delta
            extra_pkts = 1 if stat.packet_count == 0 else 0
            extra_bytes = 64 if stat.byte_count == 0 else 0
            record = FeatureExtractor.extract_features(
                datapath.id, stat, extra_packets=extra_pkts, extra_bytes=extra_bytes
            )
            if record.ipv4_src:
                record.src_flow_count = src_flows.get(record.ipv4_src, 0)
                record.src_dst_port_count = len(src_targets.get(record.ipv4_src, ()))
                tracker = self._direction_tracker()
                if tracker is not None and record.ip_proto in (6, 17):
                    sport = record.tcp_src if record.ip_proto == 6 else record.udp_src
                    dport = record.tcp_dst if record.ip_proto == 6 else record.udp_dst
                    record.is_reply = int(tracker.is_reply(
                        record.ipv4_src, record.ipv4_dst, record.ip_proto, sport, dport))
            extracted_records.append(record)
            flow_items.append((record, stat, delta, key))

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
                f"Δpackets={delta_pkts} Δbytes={delta_bytes} "
                f"Δduration={delta_dur:.2f}s"
            )

            if (idx + 1) % self.yield_every == 0:
                hub.sleep(0)

        # Buffered CSV storage in a single write operation
        if extracted_records:
            storage = CSVStorage()
            storage.store_records_batch(extracted_records)

        # Initialize event dispatcher if needed
        if not hasattr(self, 'event_dispatcher'):
            from sdn.controller.event_dispatcher import EventDispatcher
            self.event_dispatcher = EventDispatcher()

        # Emit FLOW events
        for idx, record in enumerate(extracted_records):
            self.event_dispatcher.dispatch("FLOW", record.to_dict())
            if (idx + 1) % self.yield_every == 0:
                hub.sleep(0)

        # Protocol Gating (Only TCP and UDP are supported by the ML model)
        gated_items = []
        for record, stat, delta, key in flow_items:
            if not record.ipv4_src or not record.ipv4_dst:
                logger.debug(
                    f"[PIPELINE] DECISION skipped: non-IPv4 flow "
                    f"{record.eth_src}->{record.eth_dst} (FLOW event only)"
                )
                continue

            gate = self.portal_gate
            if gate is not None and gate.enabled and (gate.is_portal(record.ipv4_src) or gate.is_portal(record.ipv4_dst)):
                logger.debug(
                    f"[PIPELINE] DECISION skipped: {record.ipv4_src}->{record.ipv4_dst} is captive-portal "
                    f"sign-in traffic (FLOW event only)"
                )
                continue

            if record.ip_proto not in (6, 17):
                logger.info(
                    f"[PIPELINE] DECISION skipped: {record.ipv4_src}->{record.ipv4_dst} "
                    f"proto={record.ip_proto} is not TCP/UDP; ML model only evaluates "
                    f"TCP(6)/UDP(17) (FLOW event only)"
                )
                continue

            gated_items.append((record, stat))

        # Batched Zero Trust Evaluation and Self-Healing
        if gated_items:
            try:
                if not hasattr(self, 'risk_engine'):
                    from security.zero_trust.risk_engine import RiskEngine
                    self.risk_engine = RiskEngine()

                if not hasattr(self, 'healing_engine'):
                    from security.self_healing.engine import SelfHealingEngine
                    self.healing_engine = SelfHealingEngine()

                gated_records = [item[0] for item in gated_items]
                cycle_max_risk = {}
                if hasattr(self.risk_engine, 'evaluate_flows_batch'):
                    decisions = self.risk_engine.evaluate_flows_batch(
                        gated_records,
                        cycle_id=self._cycle_id,
                        yield_every=self.yield_every,
                        yield_fn=lambda: hub.sleep(0)
                    )
                else:
                    decisions = [self.risk_engine.evaluate_flow(r, cycle_id=self._cycle_id) for r in gated_records]

                if not isinstance(decisions, (list, tuple)):
                    decisions = [decisions] * len(gated_items)

                for idx, (record, stat) in enumerate(gated_items):
                    decision = decisions[idx]
                    res = self.risk_engine.update_trust_lifecycle(decision)
                    if isinstance(res, tuple) and len(res) == 2:
                        snapshot, lc_changed = res
                    else:
                        snapshot, lc_changed = ({}, False)

                    decision_dict = decision.to_dict()
                    gate = self.portal_gate
                    if gate is not None and gate.enabled:
                        # Identity behind the score (SSE only; not stored in SQLite)
                        decision_dict["user"] = gate.user_for(record.ipv4_src)
                    if record.ipv4_src:
                        prev = cycle_max_risk.get(record.ipv4_src)
                        if prev is None or decision.final_risk_score > prev:
                            cycle_max_risk[record.ipv4_src] = decision.final_risk_score
                    self.event_dispatcher.dispatch("DECISION", decision_dict)
                    logger.info(
                        f"[PIPELINE] DECISION created+dispatched: {record.ipv4_src}->{record.ipv4_dst} "
                        f"proto={record.ip_proto} risk={decision.final_risk_score:.1f} "
                        f"state={getattr(decision.trust_state, 'value', decision.trust_state)} "
                        f"action={getattr(decision.action, 'value', decision.action)} "
                        f"lifecycle={decision.lifecycle_state}"
                    )

                    if lc_changed:
                        self.event_dispatcher.dispatch("LIFECYCLE", snapshot)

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
                            # A duplicate means the rule is already on the switch. Every
                            # later flow of a blocked host produces one, and publishing
                            # them pushed the real APPLIED record out of the dashboard's
                            # newest-50 list, so Active Mitigations read 0 during a block.
                            if mitigation.status != "IGNORED_DUPLICATE":
                                self.event_dispatcher.dispatch("MITIGATION", mitigation_dict)

                            if mitigation.status == "APPLIED":
                                self._portal_revoke(
                                    mitigation.ipv4_src, "BLOCK",
                                    f"Blocked by self-healing (risk {decision.final_risk_score:.1f}); "
                                    f"sign in again after the {mitigation.hard_timeout}s block ends",
                                    decision.final_risk_score)

                            m_snap, m_changed = self.risk_engine.record_mitigation(
                                mitigation.eth_src, mitigation.ipv4_src, mitigation.status,
                                mitigation.hard_timeout, mitigation.timestamp
                            )
                            if m_changed:
                                self.event_dispatcher.dispatch("LIFECYCLE", m_snap)

                    if (idx + 1) % self.yield_every == 0:
                        hub.sleep(0)

                # Step-up re-authentication: suspicious (MONITOR-band) hosts must
                # sign in again instead of being blocked.
                policy = self.reauth_policy
                if policy is not None and self.portal_gate is not None:
                    for ip, risk, streak in policy.observe_cycle(cycle_max_risk, self.portal_gate):
                        self._portal_revoke(
                            ip, "STEP_UP",
                            f"Risk {risk:.1f} stayed in the MONITOR band for {streak} polls; "
                            f"re-authentication required", risk)

            except Exception as e:
                logger.error(f"[STATS] Pipeline execution failed: {e}")

        # --- Cleanup stale tracking entries ---
        stale = [
            k for k in self._prev_stats
            if k.dpid == datapath.id and k not in self._current_reply_keys
        ]
        for k in stale:
            del self._prev_stats[k]
            logger.debug(f"[STATS] Cleaned up tracking for expired flow: {k}")

        tracker = self._direction_tracker()
        if tracker is not None:
            tracker.prune()

        # Record enforcement for the lifecycle state machine
        if hasattr(self, 'risk_engine'):
            changed_snapshots = self.risk_engine.record_enforcement(enforced_ipv4_srcs, time.time())
            for snap in changed_snapshots:
                self.event_dispatcher.dispatch("LIFECYCLE", snap)

        # Check calm transitions for demo mode tiers if active
        if hasattr(self.app, 'demo_mode') and getattr(self.app.demo_mode, 'enabled', False):
            self.app.demo_mode.check_calm_transitions()

        # Log one line per poll
        elapsed = time.time() - t_start
        logger.info(f"[STATS] poll {self._cycle_id}: flows={M} processed={P} seconds={elapsed:.2f}")
        if elapsed > self.interval:
            logger.warning(
                f"[STATS] poll {self._cycle_id}: duration ({elapsed:.2f}s) exceeded stats interval ({self.interval}s)"
            )
