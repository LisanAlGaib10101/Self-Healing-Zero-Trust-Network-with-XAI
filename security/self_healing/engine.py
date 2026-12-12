import time
import logging
from typing import Dict, Any, Optional
from pathlib import Path
import yaml

from sdn.features.schema import FlowFeatureRecord
from security.zero_trust.models import SecurityDecision, Action
from security.self_healing.models import MitigationAction
from sdn.controller.flow_manager import FlowManager

# Define well-known protocol numbers for clarity
IPPROTO_ICMP = 1
IPPROTO_TCP = 6
IPPROTO_UDP = 17

logger = logging.getLogger(__name__)

DEFAULT_CONFIG_PATH = str(Path(__file__).resolve().parent.parent.parent / "config" / "config.yaml")

class SelfHealingEngine:
    VALID_BLOCK_SCOPES = ("five_tuple", "src_dst_service", "src_host")

    def __init__(self, config_path: str = DEFAULT_CONFIG_PATH):
        self.config = self._load_config(config_path)
        sh_config = self.config.get('security', {}).get('self_healing', {})
        
        self.enabled = sh_config.get('enabled', True)
        self.priority = sh_config.get('priority', 10)
        self.hard_timeout = sh_config.get('hard_timeout_seconds', 60)
        self.block_scope = self._validate_block_scope(sh_config.get('block_scope', 'five_tuple'))
        self.dry_run = self._validate_dry_run(sh_config.get('dry_run', False))
        
        # Track active mitigations: "datapath_id|match_hash" -> expiration_timestamp
        self._active_mitigations: Dict[str, float] = {}

    @classmethod
    def _validate_dry_run(cls, value) -> bool:
        if not isinstance(value, bool):
            raise ValueError(f"self_healing.dry_run must be a boolean, got {value!r}")
        return value

    @classmethod
    def _validate_block_scope(cls, value) -> str:
        if not isinstance(value, str) or value not in cls.VALID_BLOCK_SCOPES:
            raise ValueError(f"self_healing.block_scope must be one of {cls.VALID_BLOCK_SCOPES}, got {value!r}")
        return value
        
    def _load_config(self, path: str) -> Dict[str, Any]:
        p = Path(path)
        if not p.exists():
            logger.warning(f"Config file not found at {path}, using defaults.")
            return {}
        with open(p, 'r') as f:
            return yaml.safe_load(f)

    def _cleanup_expired_mitigations(self, current_time: float):
        """Removes expired entries from tracking so new mitigations can be applied if needed."""
        expired = [key for key, exp_time in self._active_mitigations.items() if current_time >= exp_time]
        for key in expired:
            del self._active_mitigations[key]

    def _generate_match_hash(self, match_kwargs: Dict[str, Any]) -> str:
        """Generates a deterministic string key for a set of match kwargs."""
        return str(sorted(match_kwargs.items()))

    def mitigate(self, datapath, decision: SecurityDecision, record: FlowFeatureRecord) -> Optional[MitigationAction]:
        """
        Translates a BLOCK decision into an OpenFlow DROP rule.
        Implements fail-safe validation, granular 5-tuple matching, and duplicate prevention.
        """
        if not self.enabled:
            return None
            
        if decision.action != Action.BLOCK:
            return None

        current_time = time.time()
        self._cleanup_expired_mitigations(current_time)

        # 1. Fail-Safe Validation & Match Construction
        # We only mitigate if we have an IPv4 header
        if getattr(record, 'eth_type', 0x0800) != 0x0800 or not record.ipv4_src or not record.ipv4_dst:
            logger.warning(f"[HEALING] REJECTED: Missing IPv4 information for flow {record.eth_src}->{record.eth_dst}. Rule would be too broad.")
            return self._create_rejected_action(datapath.id, decision, record, "REJECTED_INCOMPLETE", "Missing IPv4 fields")

        match_kwargs = {
            'eth_type': 0x0800,
            'ipv4_src': record.ipv4_src,
            'ipv4_dst': record.ipv4_dst,
            'ip_proto': record.ip_proto
        }

        # Validate L4 fields according to block_scope
        if self.block_scope == "src_host":
            # Quarantine the source host: drop all IPv4 traffic it sends, whatever
            # the destination, protocol or ports. One rule per host, so a flood or
            # scan that rotates source ports cannot get around it, and a host does
            # not collect one rule per connection.
            match_kwargs = {'eth_type': 0x0800, 'ipv4_src': record.ipv4_src}
        elif record.ip_proto == IPPROTO_TCP:
            if self.block_scope == "five_tuple":
                if not record.tcp_src or not record.tcp_dst:
                    logger.warning(f"[HEALING] REJECTED: Missing TCP ports for flow {record.ipv4_src}->{record.ipv4_dst}. Rule would be too broad.")
                    return self._create_rejected_action(datapath.id, decision, record, "REJECTED_INCOMPLETE", "Missing TCP ports")
                match_kwargs['tcp_src'] = record.tcp_src
                match_kwargs['tcp_dst'] = record.tcp_dst
            else:
                if not record.tcp_dst:
                    logger.warning(f"[HEALING] REJECTED: Missing TCP dst port for flow {record.ipv4_src}->{record.ipv4_dst}. Rule would be too broad.")
                    return self._create_rejected_action(datapath.id, decision, record, "REJECTED_INCOMPLETE", "Missing TCP dst port")
                match_kwargs['tcp_dst'] = record.tcp_dst
        elif record.ip_proto == IPPROTO_UDP:
            if self.block_scope == "five_tuple":
                if not record.udp_src or not record.udp_dst:
                    logger.warning(f"[HEALING] REJECTED: Missing UDP ports for flow {record.ipv4_src}->{record.ipv4_dst}. Rule would be too broad.")
                    return self._create_rejected_action(datapath.id, decision, record, "REJECTED_INCOMPLETE", "Missing UDP ports")
                match_kwargs['udp_src'] = record.udp_src
                match_kwargs['udp_dst'] = record.udp_dst
            else:
                if not record.udp_dst:
                    logger.warning(f"[HEALING] REJECTED: Missing UDP dst port for flow {record.ipv4_src}->{record.ipv4_dst}. Rule would be too broad.")
                    return self._create_rejected_action(datapath.id, decision, record, "REJECTED_INCOMPLETE", "Missing UDP dst port")
                match_kwargs['udp_dst'] = record.udp_dst
        elif record.ip_proto == IPPROTO_ICMP:
            # ICMP is fine with just IP + Protocol
            pass
        else:
            logger.warning(f"[HEALING] REJECTED: Unsupported protocol {record.ip_proto} for granular blocking.")
            return self._create_rejected_action(datapath.id, decision, record, "REJECTED_INCOMPLETE", "Unsupported protocol")

        # 2. Dry-Run Handling
        if self.dry_run:
            logger.info(
                f"[HEALING] DRY-RUN: would block {record.ipv4_src} -> {record.ipv4_dst} (Proto {record.ip_proto}) "
                f"on DPID={datapath.id} | Priority={self.priority} | Timeout={self.hard_timeout}s | "
                f"Risk: {decision.final_risk_score:.1f}"
            )
            return MitigationAction(
                timestamp=current_time,
                datapath_id=datapath.id,
                eth_src=record.eth_src,
                ipv4_src=record.ipv4_src,
                **self._scope_fields(record, match_kwargs),
                risk_score=decision.final_risk_score,
                priority=self.priority,
                hard_timeout=self.hard_timeout,
                action="NONE",
                reason="Dry run (enforcement disabled)",
                status="DRY_RUN"
            )

        # 3. Duplicate Prevention
        match_hash = self._generate_match_hash(match_kwargs)
        mitigation_key = f"{datapath.id}|{match_hash}"
        
        if mitigation_key in self._active_mitigations:
            logger.debug(f"[HEALING] IGNORED: Active mitigation already exists for {mitigation_key}")
            return self._create_rejected_action(datapath.id, decision, record, "IGNORED_DUPLICATE", "Quarantine already active")

        # 4. OpenFlow Mitigation Installation
        parser = datapath.ofproto_parser
        match = parser.OFPMatch(**match_kwargs)
        
        flow_mgr = FlowManager(datapath)
        # We use hard_timeout as the primary recovery mechanism
        flow_mgr.drop_flow(priority=self.priority, match=match, hard_timeout=self.hard_timeout)
        
        # 4. State Tracking & Auditing
        expiration_time = current_time + self.hard_timeout
        self._active_mitigations[mitigation_key] = expiration_time
        
        action = MitigationAction(
            timestamp=current_time,
            datapath_id=datapath.id,
            eth_src=record.eth_src,
            ipv4_src=record.ipv4_src,
            **self._scope_fields(record, match_kwargs),
            risk_score=decision.final_risk_score,
            priority=self.priority,
            hard_timeout=self.hard_timeout,
            action="DROP",
            reason="Zero Trust BLOCK (source host quarantined)" if self.block_scope == "src_host" else "Zero Trust BLOCK",
            status="APPLIED"
        )
        
        logger.warning(
            f"[HEALING] APPLIED: Blocked {record.ipv4_src} -> "
            f"{'ALL (source host quarantined)' if self.block_scope == 'src_host' else record.ipv4_dst} (Proto {record.ip_proto}) "
            f"on DPID={datapath.id} | Priority={self.priority} | Timeout={self.hard_timeout}s | "
            f"Risk: {decision.final_risk_score:.1f}"
        )
        
        return action

    def _scope_fields(self, record: FlowFeatureRecord, match_kwargs: Optional[dict] = None) -> dict:
        """Destination/protocol/port fields to report for a mitigation.

        A src_host block drops everything the host sends, so it is reported with
        no destination, protocol or ports (the dashboard shows "All traffic")
        instead of the one flow that happened to trigger it."""
        if self.block_scope == "src_host":
            return dict(eth_dst="", ipv4_dst=None, ip_proto=None,
                        tcp_src=None, tcp_dst=None, udp_src=None, udp_dst=None)
        src = match_kwargs if match_kwargs is not None else {
            'tcp_src': record.tcp_src, 'tcp_dst': record.tcp_dst,
            'udp_src': record.udp_src, 'udp_dst': record.udp_dst}
        return dict(eth_dst=record.eth_dst, ipv4_dst=record.ipv4_dst, ip_proto=record.ip_proto,
                    tcp_src=src.get('tcp_src'), tcp_dst=src.get('tcp_dst'),
                    udp_src=src.get('udp_src'), udp_dst=src.get('udp_dst'))

    def _create_rejected_action(self, datapath_id: int, decision: SecurityDecision, record: FlowFeatureRecord, status: str, reason: str) -> MitigationAction:
        return MitigationAction(
            timestamp=time.time(),
            datapath_id=datapath_id,
            eth_src=record.eth_src,
            ipv4_src=record.ipv4_src,
            **self._scope_fields(record),
            risk_score=decision.final_risk_score,
            priority=self.priority,
            hard_timeout=self.hard_timeout,
            action="NONE",
            reason=reason,
            status=status
        )
