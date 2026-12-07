"""
Demo mode (opt-in, lab only) for the Self-Healing Zero-Trust Network.

PURPOSE
-------
Makes the detection -> OpenFlow DROP -> expiry -> recovery chain reproducible for a
demonstration. It is a DETERMINISTIC, PREDEFINED RULE. It is NOT the trained AI model:

* it never calls the model, the risk engine or SHAP and never alters their output,
* it emits no DECISION events (those are reserved for AI/Zero-Trust decisions),
* every event it creates is labelled "DEMO" and states it is not an AI prediction.

It proves that detection can drive a real flow-mod through the existing controller
connection, FlowManager and MITIGATION event pipeline. It says nothing about the
accuracy of the trained model.

DETECTORS
---------
1. "flood_rate" (default): A sliding-window rate tracker counting new TCP SYN PacketIns
   per source IP inside 10.0.0.0/24. Triggers deterministically on high-rate connection
   attempts (SYN flood or port scan) without blocking normal traffic.
2. "port_trigger": The legacy trigger — a TCP SYN from the configured lab source host
   (default h1, 10.0.0.1) to any other lab host on the reserved TCP port (default 9999).

ISOLATION
---------
A host-level rule: match eth_type=0x0800 + ipv4_src=<source>, empty APPLY_ACTIONS (the
OpenFlow 1.3 way to drop), short hard_timeout, higher priority than ordinary forwarding.
The switch removes it by itself on hard-timeout; no controller restart or unblock needed.

The module is disabled by default and is configured only from config/demo_mode.yaml
(separate from config/config.yaml).
"""

from __future__ import annotations

from collections import OrderedDict, deque
import ipaddress
import logging
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Deque, Dict, List, Optional, Tuple

import yaml

from sdn.controller.flow_manager import FlowManager

logger = logging.getLogger("demo_mode")

DEFAULT_DEMO_CONFIG_PATH = Path(__file__).resolve().parent.parent.parent / "config" / "demo_mode.yaml"

# Cookie stamped on the demo flow so FlowRemoved / stats can recognise it unambiguously.
DEMO_COOKIE = 0xDE00DE00

# Lab scope: only this subnet can ever be isolated.
LAB_SUBNET = ipaddress.ip_network("10.0.0.0/24")

# Ports used by normal services / collection scenarios / the project itself.
# The reserved demo port must never be one of them.
FORBIDDEN_TRIGGER_PORTS = frozenset({
    22, 53, 80, 443, 5001, 5002, 5003, 5004, 5201, 5202, 5203, 8000, 8080, 8081,
    5173, 6633, 6653,
})

TCP_FLAG_SYN = 0x02
TCP_FLAG_ACK = 0x10

# MITIGATION.status values used by demo mode (never "APPLIED", which means a real AI block).
STATUS_APPLIED = "DEMO_APPLIED"
STATUS_FAILED = "DEMO_FAILED"
STATUS_EXPIRED = "DEMO_EXPIRED"

NOT_AI_NOTICE = "predefined demonstration rule, NOT an AI prediction"


class DemoConfigError(ValueError):
    """Raised when config/demo_mode.yaml is present but invalid."""


@dataclass(frozen=True)
class TiersConfig:
    enabled: bool = True
    monitor_new_flows: int = 10
    block_new_flows: int = 30
    window_seconds: float = 3.0
    calm_seconds: float = 10.0
    protocols: tuple = ("TCP", "UDP")


@dataclass(frozen=True)
class FloodRateConfig:
    window_seconds: float = 3.0
    min_new_flows: int = 30
    min_distinct_dst_ports: int = 0
    only_protocols: tuple = ("TCP",)


@dataclass(frozen=True)
class DemoConfig:
    enabled: bool = False
    detector: str = "flood_rate"
    source_ip: str = "10.0.0.1"
    trigger_tcp_port: int = 9999
    datapath_id: int = 1
    priority: int = 20
    hard_timeout_seconds: int = 30
    confirm_timeout_seconds: float = 5.0
    flood_rate: FloodRateConfig = FloodRateConfig()
    tiers: Optional[TiersConfig] = None
    config_path: str = str(DEFAULT_DEMO_CONFIG_PATH)

    def log_line(self) -> str:
        win = (
            self.tiers.window_seconds
            if (self.tiers and self.tiers.enabled)
            else (self.flood_rate.window_seconds if self.detector == "flood_rate" else 0.0)
        )
        win_str = f"{win:g}"

        if self.tiers and self.tiers.enabled:
            block_thresh = self.tiers.block_new_flows
        elif self.detector == "flood_rate":
            block_thresh = self.flood_rate.min_new_flows
        else:
            block_thresh = 1

        tiers_enabled = bool(self.tiers and self.tiers.enabled)
        tiers_str = "true" if tiers_enabled else "false"

        if self.tiers and self.tiers.enabled:
            udp_enabled = "UDP" in self.tiers.protocols
        elif self.detector == "flood_rate":
            udp_enabled = "UDP" in self.flood_rate.only_protocols
        else:
            udp_enabled = False
        udp_str = "true" if udp_enabled else "false"

        return (
            f"[DEMO-CONFIG] enabled={str(self.enabled).lower()} "
            f"detector={self.detector} "
            f"window={win_str} "
            f"block_threshold={block_thresh} "
            f"tiers={tiers_str} "
            f"udp={udp_str} "
            f"config={self.config_path}"
        )

    @classmethod
    def from_dict(cls, raw: Optional[Dict[str, Any]], config_path: str = str(DEFAULT_DEMO_CONFIG_PATH)) -> "DemoConfig":
        """Validate the ``demo_mode`` mapping. Missing/empty means disabled defaults."""
        if raw is None:
            return cls(config_path=config_path)
        if not isinstance(raw, dict):
            raise DemoConfigError(f"demo_mode must be a mapping, got {type(raw).__name__}")

        enabled = raw.get("enabled", False)
        if not isinstance(enabled, bool):
            raise DemoConfigError(f"demo_mode.enabled must be a boolean, got {enabled!r}")

        defaults = cls()
        detector = raw.get("detector", defaults.detector)
        if not isinstance(detector, str) or detector not in ("flood_rate", "port_trigger"):
            raise DemoConfigError(
                f"demo_mode.detector must be 'flood_rate' or 'port_trigger', got {detector!r}"
            )

        trigger = raw.get("trigger") or {}
        isolation = raw.get("isolation") or {}
        flood_rate_raw = raw.get("flood_rate") or {}
        tiers_raw = raw.get("tiers")

        if not isinstance(trigger, dict) or not isinstance(isolation, dict):
            raise DemoConfigError("demo_mode.trigger and demo_mode.isolation must be mappings")
        if not isinstance(flood_rate_raw, dict):
            raise DemoConfigError("demo_mode.flood_rate must be a mapping")
        if tiers_raw is not None and not isinstance(tiers_raw, dict):
            raise DemoConfigError("demo_mode.tiers must be a mapping")

        source_ip = trigger.get("source_ip", defaults.source_ip)
        port = trigger.get("tcp_port", defaults.trigger_tcp_port)
        dpid = isolation.get("datapath_id", defaults.datapath_id)
        priority = isolation.get("priority", defaults.priority)
        timeout = isolation.get("hard_timeout_seconds", defaults.hard_timeout_seconds)
        confirm = isolation.get("confirm_timeout_seconds", defaults.confirm_timeout_seconds)

        def _is_int(v):
            return isinstance(v, int) and not isinstance(v, bool)

        def _is_num(v):
            return isinstance(v, (int, float)) and not isinstance(v, bool)

        # Validate trigger (always validate if trigger section is present or if detector == 'port_trigger')
        if trigger or detector == "port_trigger":
            try:
                src = ipaddress.ip_address(str(source_ip))
            except ValueError:
                raise DemoConfigError(f"demo_mode.trigger.source_ip is not an IP address: {source_ip!r}")
            if src.version != 4 or src not in LAB_SUBNET:
                raise DemoConfigError(
                    f"demo_mode.trigger.source_ip must be an IPv4 address inside the lab subnet {LAB_SUBNET}, got {source_ip!r}"
                )
            if not _is_int(port) or not (1024 <= port <= 65535):
                raise DemoConfigError(f"demo_mode.trigger.tcp_port must be an integer in 1024-65535, got {port!r}")
            if port in FORBIDDEN_TRIGGER_PORTS:
                raise DemoConfigError(f"demo_mode.trigger.tcp_port {port} is used by a normal service; choose a reserved port")
            src_str = str(src)
        else:
            src_str = defaults.source_ip

        if not _is_int(dpid) or dpid < 1:
            raise DemoConfigError(f"demo_mode.isolation.datapath_id must be an integer >= 1, got {dpid!r}")
        if not _is_int(priority) or not (2 <= priority <= 65535):
            raise DemoConfigError(f"demo_mode.isolation.priority must be an integer in 2-65535, got {priority!r}")
        if not _is_int(timeout) or not (1 <= timeout <= 300):
            raise DemoConfigError(
                f"demo_mode.isolation.hard_timeout_seconds must be an integer in 1-300, got {timeout!r}"
            )
        if not _is_num(confirm) or confirm <= 0:
            raise DemoConfigError(f"demo_mode.isolation.confirm_timeout_seconds must be > 0, got {confirm!r}")

        # Validate flood_rate settings
        fr_defaults = defaults.flood_rate
        w_sec = flood_rate_raw.get("window_seconds", fr_defaults.window_seconds)
        min_flows = flood_rate_raw.get("min_new_flows", fr_defaults.min_new_flows)
        min_dst_ports = flood_rate_raw.get("min_distinct_dst_ports", fr_defaults.min_distinct_dst_ports)
        protocols = flood_rate_raw.get("only_protocols", fr_defaults.only_protocols)

        if not _is_num(w_sec) or not (0.1 <= w_sec <= 300):
            raise DemoConfigError(
                f"demo_mode.flood_rate.window_seconds must be a number in 0.1-300, got {w_sec!r}"
            )
        if not _is_int(min_flows) or not (2 <= min_flows <= 100000):
            raise DemoConfigError(
                f"demo_mode.flood_rate.min_new_flows must be an integer in 2-100000, got {min_flows!r}"
            )
        if not _is_int(min_dst_ports) or not (0 <= min_dst_ports <= 65535):
            raise DemoConfigError(
                f"demo_mode.flood_rate.min_distinct_dst_ports must be an integer in 0-65535, got {min_dst_ports!r}"
            )
        if not isinstance(protocols, (list, tuple)) or len(protocols) == 0:
            raise DemoConfigError(
                f"demo_mode.flood_rate.only_protocols must be a non-empty list of protocols, got {protocols!r}"
            )
        clean_protos = tuple(str(p).upper() for p in protocols)
        if "TCP" not in clean_protos:
            raise DemoConfigError(
                f"demo_mode.flood_rate.only_protocols must include 'TCP', got {protocols!r}"
            )

        fr_cfg = FloodRateConfig(
            window_seconds=float(w_sec),
            min_new_flows=int(min_flows),
            min_distinct_dst_ports=int(min_dst_ports),
            only_protocols=clean_protos,
        )

        # Validate tiers settings (if present)
        tiers_cfg = None
        if tiers_raw is not None:
            t_enabled = tiers_raw.get("enabled", False)
            if not isinstance(t_enabled, bool):
                raise DemoConfigError(f"demo_mode.tiers.enabled must be a boolean, got {t_enabled!r}")
            t_mon = tiers_raw.get("monitor_new_flows", 10)
            t_block = tiers_raw.get("block_new_flows", flood_rate_raw.get("min_new_flows", 30))
            t_win = tiers_raw.get("window_seconds", flood_rate_raw.get("window_seconds", 3.0))
            t_calm = tiers_raw.get("calm_seconds", 10.0)
            t_protos = tiers_raw.get("protocols", ("TCP", "UDP"))

            if not _is_int(t_mon) or not (1 <= t_mon <= 100000):
                raise DemoConfigError(
                    f"demo_mode.tiers.monitor_new_flows must be an integer in 1-100000, got {t_mon!r}"
                )
            if not _is_int(t_block) or not (1 <= t_block <= 100000):
                raise DemoConfigError(
                    f"demo_mode.tiers.block_new_flows must be an integer in 1-100000, got {t_block!r}"
                )
            if t_mon >= t_block:
                raise DemoConfigError(
                    f"demo_mode.tiers: monitor_new_flows ({t_mon}) must be strictly less than block_new_flows ({t_block})"
                )
            if not _is_num(t_win) or not (0.1 <= t_win <= 300):
                raise DemoConfigError(
                    f"demo_mode.tiers.window_seconds must be a number in 0.1-300, got {t_win!r}"
                )
            if not _is_num(t_calm) or not (0.1 <= t_calm <= 300):
                raise DemoConfigError(
                    f"demo_mode.tiers.calm_seconds must be a number in 0.1-300, got {t_calm!r}"
                )
            if not isinstance(t_protos, (list, tuple)) or len(t_protos) == 0:
                raise DemoConfigError(
                    f"demo_mode.tiers.protocols must be a non-empty list of protocols, got {t_protos!r}"
                )
            clean_tier_protos = tuple(str(p).upper() for p in t_protos)
            valid_protos = {"TCP", "UDP"}
            for p in clean_tier_protos:
                if p not in valid_protos:
                    raise DemoConfigError(
                        f"demo_mode.tiers.protocols contains invalid protocol {p!r}; must be TCP or UDP"
                    )

            tiers_cfg = TiersConfig(
                enabled=bool(t_enabled),
                monitor_new_flows=int(t_mon),
                block_new_flows=int(t_block),
                window_seconds=float(t_win),
                calm_seconds=float(t_calm),
                protocols=clean_tier_protos,
            )

        return cls(
            enabled=enabled,
            detector=detector,
            source_ip=src_str,
            trigger_tcp_port=port,
            datapath_id=dpid,
            priority=priority,
            hard_timeout_seconds=timeout,
            confirm_timeout_seconds=float(confirm),
            flood_rate=fr_cfg,
            tiers=tiers_cfg,
            config_path=config_path,
        )


def load_demo_config(path: Optional[str | Path] = None) -> DemoConfig:
    """
    Load config/demo_mode.yaml. A missing file means demo mode is disabled.
    An invalid file raises DemoConfigError (callers must treat that as 'disabled').
    """
    p = Path(path) if path is not None else DEFAULT_DEMO_CONFIG_PATH
    cfg_path = str(path) if path is not None else str(DEFAULT_DEMO_CONFIG_PATH)
    if not p.exists():
        cfg = DemoConfig(config_path=cfg_path)
        logger.info(cfg.log_line())
        return cfg
    with open(p, "r", encoding="utf-8") as f:
        data = yaml.safe_load(f) or {}
    if not isinstance(data, dict):
        raise DemoConfigError("demo_mode.yaml must contain a mapping")
    cfg = DemoConfig.from_dict(data.get("demo_mode"), config_path=cfg_path)
    logger.info(cfg.log_line())
    return cfg


@dataclass
class DemoResult:
    outcome: str            # DISABLED | NOT_TRIGGER | WRONG_DATAPATH | DUPLICATE | SENT | SEND_FAILED
    consumed: bool = False  # True -> the controller must not forward this packet normally
    flow_xid: Optional[int] = None
    barrier_xid: Optional[int] = None


@dataclass(frozen=True)
class FlowEvidence:
    flows_counted: int
    window_seconds: float
    threshold: int
    distinct_dst_ports: int
    distinct_dst_ips: int
    first_timestamp: float
    last_timestamp: float

    def to_dict(self) -> Dict[str, Any]:
        return {
            "flows_counted": self.flows_counted,
            "window_seconds": self.window_seconds,
            "threshold": self.threshold,
            "distinct_dst_ports": self.distinct_dst_ports,
            "distinct_dst_ips": self.distinct_dst_ips,
            "first_timestamp": self.first_timestamp,
            "last_timestamp": self.last_timestamp,
        }


class _SourceWindow:
    def __init__(self):
        self.events: Deque[Tuple[float, str, int]] = deque()
        self.port_counts: Dict[int, int] = {}
        self.ip_counts: Dict[str, int] = {}

    def add(self, ts: float, dst_ip: str, dst_port: int):
        self.events.append((ts, dst_ip, dst_port))
        self.port_counts[dst_port] = self.port_counts.get(dst_port, 0) + 1
        self.ip_counts[dst_ip] = self.ip_counts.get(dst_ip, 0) + 1

    def evict_older_than(self, cutoff: float):
        while self.events and self.events[0][0] < cutoff:
            old_ts, old_ip, old_port = self.events.popleft()
            self.port_counts[old_port] -= 1
            if self.port_counts[old_port] == 0:
                del self.port_counts[old_port]
            self.ip_counts[old_ip] -= 1
            if self.ip_counts[old_ip] == 0:
                del self.ip_counts[old_ip]

    @property
    def count(self) -> int:
        return len(self.events)

    @property
    def distinct_ports(self) -> int:
        return len(self.port_counts)

    @property
    def distinct_ips(self) -> int:
        return len(self.ip_counts)

    def first_timestamp(self) -> Optional[float]:
        return self.events[0][0] if self.events else None

    def last_timestamp(self) -> Optional[float]:
        return self.events[-1][0] if self.events else None

    def clear(self):
        self.events.clear()
        self.port_counts.clear()
        self.ip_counts.clear()


class SlidingWindowRateTracker:
    """
    Per-source sliding-window tracker: counts new TCP SYN PacketIns per source IP.
    O(1) amortized per event, bounded memory with LRU eviction of oldest sources.
    """

    def __init__(
        self,
        window_seconds: float = 3.0,
        min_new_flows: int = 30,
        min_distinct_dst_ports: int = 0,
        max_sources: int = 1024,
    ):
        self.window_seconds = float(window_seconds)
        self.min_new_flows = int(min_new_flows)
        self.min_distinct_dst_ports = int(min_distinct_dst_ports)
        self.max_sources = int(max_sources)
        self._sources: OrderedDict[str, _SourceWindow] = OrderedDict()

    def record_syn(
        self,
        src_ip: str,
        dst_ip: str,
        dst_port: int,
        now: float,
    ) -> Optional[FlowEvidence]:
        if src_ip in self._sources:
            window = self._sources[src_ip]
            self._sources.move_to_end(src_ip)
        else:
            if len(self._sources) >= self.max_sources:
                self._sources.popitem(last=False)
            window = _SourceWindow()
            self._sources[src_ip] = window

        cutoff = now - self.window_seconds
        window.evict_older_than(cutoff)
        window.add(now, dst_ip, dst_port)

        if window.count >= self.min_new_flows:
            if self.min_distinct_dst_ports == 0 or window.distinct_ports >= self.min_distinct_dst_ports:
                evidence = FlowEvidence(
                    flows_counted=window.count,
                    window_seconds=self.window_seconds,
                    threshold=self.min_new_flows,
                    distinct_dst_ports=window.distinct_ports,
                    distinct_dst_ips=window.distinct_ips,
                    first_timestamp=window.first_timestamp() or now,
                    last_timestamp=window.last_timestamp() or now,
                )
                window.clear()
                return evidence
        return None

    def reset_source(self, src_ip: str) -> None:
        if src_ip in self._sources:
            self._sources[src_ip].clear()

    def remove_source(self, src_ip: str) -> None:
        self._sources.pop(src_ip, None)


class _SourceTierWindow:
    def __init__(self):
        self.events: Deque[Tuple[float, str, str, int, int]] = deque()
        self.flow_counts: Dict[Tuple[str, str, int, int], int] = {}
        self.tcp_flows: int = 0
        self.udp_flows: int = 0
        self.port_counts: Dict[int, int] = {}
        self.ip_counts: Dict[str, int] = {}
        self.current_tier: str = "TRUSTED"
        self.last_above_monitor_ts: float = 0.0
        self.first_observed: bool = False

    def add(self, ts: float, proto: str, dst_ip: str, dst_port: int, src_port: int):
        self.events.append((ts, proto, dst_ip, dst_port, src_port))
        flow_key = (proto, dst_ip, dst_port, src_port)
        is_new = flow_key not in self.flow_counts
        self.flow_counts[flow_key] = self.flow_counts.get(flow_key, 0) + 1
        if is_new:
            if proto == "TCP":
                self.tcp_flows += 1
            elif proto == "UDP":
                self.udp_flows += 1
        self.port_counts[dst_port] = self.port_counts.get(dst_port, 0) + 1
        self.ip_counts[dst_ip] = self.ip_counts.get(dst_ip, 0) + 1

    def evict_older_than(self, cutoff: float):
        while self.events and self.events[0][0] < cutoff:
            old_ts, old_proto, old_ip, old_dport, old_sport = self.events.popleft()
            flow_key = (old_proto, old_ip, old_dport, old_sport)
            self.flow_counts[flow_key] -= 1
            if self.flow_counts[flow_key] == 0:
                del self.flow_counts[flow_key]
                if old_proto == "TCP":
                    self.tcp_flows -= 1
                elif old_proto == "UDP":
                    self.udp_flows -= 1
            self.port_counts[old_dport] -= 1
            if self.port_counts[old_dport] == 0:
                del self.port_counts[old_dport]
            self.ip_counts[old_ip] -= 1
            if self.ip_counts[old_ip] == 0:
                del self.ip_counts[old_ip]

    @property
    def count(self) -> int:
        return len(self.flow_counts)

    @property
    def distinct_ports(self) -> int:
        return len(self.port_counts)

    @property
    def distinct_ips(self) -> int:
        return len(self.ip_counts)

    def first_timestamp(self) -> Optional[float]:
        return self.events[0][0] if self.events else None

    def last_timestamp(self) -> Optional[float]:
        return self.events[-1][0] if self.events else None

    def clear(self):
        self.events.clear()
        self.flow_counts.clear()
        self.tcp_flows = 0
        self.udp_flows = 0
        self.port_counts.clear()
        self.ip_counts.clear()
        self.current_tier = "TRUSTED"
        self.last_above_monitor_ts = 0.0


class TierRateTracker:
    """
    Three-tier rate tracker (TRUSTED / MONITOR / BLOCK) for TCP and UDP flows.
    Sliding-window flow count with hysteresis for returning to TRUSTED.
    O(1) amortized per event, bounded memory with LRU eviction of oldest sources.
    """

    def __init__(self, config: TiersConfig, max_sources: int = 1024):
        self.config = config
        self.max_sources = int(max_sources)
        self._sources: OrderedDict[str, _SourceTierWindow] = OrderedDict()

    def record_packet(
        self,
        src_ip: str,
        proto: str,
        dst_ip: str,
        dst_port: int,
        src_port: int,
        now: float,
    ) -> Tuple[str, bool, Optional[Dict[str, Any]]]:
        if src_ip in self._sources:
            window = self._sources[src_ip]
            self._sources.move_to_end(src_ip)
        else:
            if len(self._sources) >= self.max_sources:
                self._sources.popitem(last=False)
            window = _SourceTierWindow()
            self._sources[src_ip] = window

        is_first = not window.first_observed
        window.first_observed = True

        cutoff = now - self.config.window_seconds
        window.evict_older_than(cutoff)
        window.add(now, proto, dst_ip, dst_port, src_port)

        count = window.count
        old_tier = window.current_tier

        if count >= self.config.monitor_new_flows:
            window.last_above_monitor_ts = now

        if count >= self.config.block_new_flows:
            new_tier = "BLOCK"
        elif count >= self.config.monitor_new_flows:
            new_tier = "MONITOR"
        else:
            if old_tier == "MONITOR":
                if (now - window.last_above_monitor_ts) >= self.config.calm_seconds:
                    new_tier = "TRUSTED"
                else:
                    new_tier = "MONITOR"
            else:
                new_tier = "TRUSTED"

        tier_changed = (new_tier != old_tier)
        window.current_tier = new_tier

        should_emit = tier_changed or is_first
        evidence = None
        if should_emit:
            thresh = self.config.block_new_flows if new_tier == "BLOCK" else self.config.monitor_new_flows
            evidence = {
                "flows_counted": count,
                "window_seconds": self.config.window_seconds,
                "threshold": thresh,
                "monitor_threshold": self.config.monitor_new_flows,
                "block_threshold": self.config.block_new_flows,
                "tcp_flows": window.tcp_flows,
                "udp_flows": window.udp_flows,
                "distinct_dst_ports": window.distinct_ports,
                "distinct_dst_ips": window.distinct_ips,
                "first_timestamp": window.first_timestamp() or now,
                "last_timestamp": window.last_timestamp() or now,
            }

        return new_tier, should_emit, evidence

    def check_calm_transitions(self, now: float) -> List[Tuple[str, str, Dict[str, Any]]]:
        transitions = []
        for src_ip, window in self._sources.items():
            if window.current_tier == "MONITOR":
                cutoff = now - self.config.window_seconds
                window.evict_older_than(cutoff)
                if window.count < self.config.monitor_new_flows:
                    if (now - window.last_above_monitor_ts) >= self.config.calm_seconds:
                        window.current_tier = "TRUSTED"
                        evidence = {
                            "flows_counted": window.count,
                            "window_seconds": self.config.window_seconds,
                            "threshold": self.config.monitor_new_flows,
                            "monitor_threshold": self.config.monitor_new_flows,
                            "block_threshold": self.config.block_new_flows,
                            "tcp_flows": window.tcp_flows,
                            "udp_flows": window.udp_flows,
                            "distinct_dst_ports": window.distinct_ports,
                            "distinct_dst_ips": window.distinct_ips,
                            "first_timestamp": window.first_timestamp() or now,
                            "last_timestamp": window.last_timestamp() or now,
                        }
                        transitions.append((src_ip, "TRUSTED", evidence))
        return transitions

    def reset_source(self, src_ip: str) -> None:
        if src_ip in self._sources:
            self._sources[src_ip].clear()

    def remove_source(self, src_ip: str) -> None:
        self._sources.pop(src_ip, None)

    def get_tier(self, src_ip: str) -> str:
        if src_ip in self._sources:
            return self._sources[src_ip].current_tier
        return "TRUSTED"


@dataclass
class _ActiveRule:
    source_ip: str
    sent_at: float
    expires_at: float
    flow_xid: Optional[int]
    barrier_xid: Optional[int]
    confirmed: bool = False
    eth_src: str = ""
    eth_dst: str = ""
    trigger_dst_ip: str = ""
    trigger_src_port: Optional[int] = None
    evidence: Optional[Dict[str, Any]] = None
    timeline: List[Dict[str, Any]] = field(default_factory=list)


class DemoIsolation:
    """
    Deterministic demo detector + host isolation. Inert unless ``config.enabled``.

    publish_fn(event_type, data):  forwards events to the existing EventDispatcher.
    spawn_fn(delay, callback):     optional; schedules callback after delay seconds
                                   (the controller passes a hub-based scheduler).
    """

    def __init__(
        self,
        config: Optional[DemoConfig] = None,
        publish_fn: Optional[Callable[[str, Dict[str, Any]], None]] = None,
        clock: Callable[[], float] = time.time,
        spawn_fn: Optional[Callable[[float, Callable[[], None]], Any]] = None,
    ):
        self.config = config or DemoConfig()
        self._publish = publish_fn or (lambda t, d: None)
        self._clock = clock
        self._spawn = spawn_fn
        self._active: Dict[int, _ActiveRule] = {}
        self.suppressed_duplicates = 0

        tiers_enabled = self.config.tiers is not None and getattr(self.config.tiers, "enabled", False)
        if tiers_enabled:
            self.tier_tracker: Optional[TierRateTracker] = TierRateTracker(self.config.tiers)
        else:
            self.tier_tracker = None

        if self.config.detector == "flood_rate" and self.tier_tracker is None:
            fr = self.config.flood_rate
            self.tracker: Optional[SlidingWindowRateTracker] = SlidingWindowRateTracker(
                window_seconds=fr.window_seconds,
                min_new_flows=fr.min_new_flows,
                min_distinct_dst_ports=fr.min_distinct_dst_ports,
            )
        else:
            self.tracker = None

    def config_log_line(self) -> str:
        return self.config.log_line()

    # ------------------------------------------------------------------ state
    @property
    def enabled(self) -> bool:
        return self.config.enabled

    @property
    def cookie(self) -> Optional[int]:
        """Cookie of the demo flow, or None when disabled (so nothing is ever filtered)."""
        return DEMO_COOKIE if self.config.enabled else None

    def is_active(self, dpid: int, source_ip: Optional[str] = None) -> bool:
        self._cleanup(self._clock())
        if dpid not in self._active:
            return False
        if source_ip is not None:
            return self._active[dpid].source_ip == str(source_ip)
        return True

    def _cleanup(self, now: float) -> None:
        # Local safety net in case a FlowRemoved message was lost.
        expired_dpids = [d for d, r in self._active.items() if now >= r.expires_at]
        for dpid in expired_dpids:
            rule = self._active.pop(dpid, None)
            if rule:
                if self.tier_tracker:
                    self.tier_tracker.reset_source(rule.source_ip)
                if self.tracker:
                    self.tracker.remove_source(rule.source_ip)

        # Check calm transitions for tiers
        if self.tier_tracker:
            transitions = self.tier_tracker.check_calm_transitions(now)
            for src_ip, tier, evidence in transitions:
                payload = {
                    "timestamp": now,
                    "source": src_ip,
                    "ipv4_src": src_ip,
                    "tier": tier,
                    "action": "NONE",
                    "status": "RULE_TRUSTED",
                    "reason": f"Rule-based tier: {tier} ({NOT_AI_NOTICE})",
                    "detector": "flood_rate",
                    "evidence": evidence,
                }
                self._publish("RULE_TRUSTED", payload)

    def check_calm_transitions(self, now: Optional[float] = None) -> None:
        current_time = now if now is not None else self._clock()
        self._cleanup(current_time)

    # ---------------------------------------------------------------- trigger
    def is_trigger(self, ipv4_src, ipv4_dst, tcp_dst, tcp_flags) -> bool:
        cfg = self.config
        if ipv4_src != cfg.source_ip or tcp_dst != cfg.trigger_tcp_port:
            return False
        if tcp_flags is None or not (tcp_flags & TCP_FLAG_SYN) or (tcp_flags & TCP_FLAG_ACK):
            return False
        try:
            dst = ipaddress.ip_address(str(ipv4_dst))
        except ValueError:
            return False
        return dst.version == 4 and dst in LAB_SUBNET and str(dst) != cfg.source_ip

    def handle_packet_in(
        self,
        datapath,
        *,
        eth_src: str,
        eth_dst: str,
        ipv4_src: Optional[str],
        ipv4_dst: Optional[str],
        ip_proto: Optional[int] = None,
        tcp_src: Optional[int] = None,
        tcp_dst: Optional[int] = None,
        tcp_flags: Optional[int] = None,
        udp_src: Optional[int] = None,
        udp_dst: Optional[int] = None,
    ) -> DemoResult:
        """Inspect one PacketIn. Does nothing at all when demo mode is disabled."""
        if not self.config.enabled:
            return DemoResult("DISABLED")

        cfg = self.config
        if datapath.id != cfg.datapath_id:
            logger.warning(
                f"[DEMO] trigger seen on dpid={datapath.id} but demo is limited to dpid={cfg.datapath_id}; ignored"
            )
            return DemoResult("WRONG_DATAPATH")

        # Basic IP validation
        if ipv4_src is None or ipv4_dst is None:
            return DemoResult("NOT_TRIGGER")

        try:
            src_addr = ipaddress.ip_address(str(ipv4_src))
            dst_addr = ipaddress.ip_address(str(ipv4_dst))
        except ValueError:
            return DemoResult("NOT_TRIGGER")

        if src_addr.version != 4 or src_addr not in LAB_SUBNET:
            return DemoResult("NOT_TRIGGER")
        if dst_addr.version != 4 or dst_addr not in LAB_SUBNET or src_addr == dst_addr:
            return DemoResult("NOT_TRIGGER")

        # Determine L4 protocol
        if tcp_dst is not None:
            proto_str = "TCP"
            dst_port = tcp_dst
            src_port = tcp_src or 0
            # Must be TCP SYN (SYN set, ACK clear)
            if tcp_flags is None or not (tcp_flags & TCP_FLAG_SYN) or (tcp_flags & TCP_FLAG_ACK):
                return DemoResult("NOT_TRIGGER")
        elif udp_dst is not None:
            proto_str = "UDP"
            dst_port = udp_dst
            src_port = udp_src or 0
        else:
            return DemoResult("NOT_TRIGGER")

        # Check protocol against allowed configuration
        if self.tier_tracker is not None:
            allowed = self.config.tiers.protocols
        elif self.config.flood_rate:
            allowed = self.config.flood_rate.only_protocols
        else:
            allowed = ("TCP",)

        if proto_str not in allowed:
            return DemoResult("NOT_TRIGGER")

        now = self._clock()
        self._cleanup(now)

        # Check if already active on this datapath for this source
        if datapath.id in self._active:
            active_rule = self._active[datapath.id]
            if active_rule.source_ip == str(src_addr):
                self.suppressed_duplicates += 1
                logger.info(
                    f"[DEMO] trigger ignored: isolation of {src_addr} already active/pending on dpid={datapath.id}"
                )
                return DemoResult("DUPLICATE", consumed=True)

        if cfg.detector == "port_trigger":
            if not self.is_trigger(ipv4_src, ipv4_dst, tcp_dst, tcp_flags):
                return DemoResult("NOT_TRIGGER")
            source_to_block = cfg.source_ip
            evidence = {
                "flows_counted": 1,
                "window_seconds": 0.0,
                "threshold": 1,
                "distinct_dst_ports": 1,
                "distinct_dst_ips": 1,
                "first_timestamp": now,
                "last_timestamp": now,
            }
            timeline = [
                {"stage": "ATTACK_OBSERVED", "timestamp": now},
                {"stage": "DETECTED", "timestamp": now},
                {"stage": "RULE_REQUESTED", "timestamp": now},
            ]
            logger.warning(
                f"[DEMO] DEMO_DETECTION: {ipv4_src}:{tcp_src} -> {ipv4_dst}:{tcp_dst} matched the reserved demo trigger "
                f"({NOT_AI_NOTICE}); isolating {cfg.source_ip} for {cfg.hard_timeout_seconds}s"
            )
        elif self.tier_tracker is not None:
            tier, should_emit, evidence_dict = self.tier_tracker.record_packet(
                str(src_addr), proto_str, str(dst_addr), int(dst_port), int(src_port), now
            )
            if tier == "TRUSTED":
                if should_emit:
                    payload = {
                        "timestamp": now,
                        "source": str(src_addr),
                        "ipv4_src": str(src_addr),
                        "tier": "TRUSTED",
                        "action": "NONE",
                        "status": "RULE_TRUSTED",
                        "reason": f"Rule-based tier: TRUSTED ({NOT_AI_NOTICE})",
                        "detector": "flood_rate",
                        "evidence": evidence_dict,
                    }
                    self._publish("RULE_TRUSTED", payload)
                return DemoResult("NOT_TRIGGER", consumed=False)

            elif tier == "MONITOR":
                if should_emit:
                    payload = {
                        "timestamp": now,
                        "source": str(src_addr),
                        "ipv4_src": str(src_addr),
                        "tier": "MONITOR",
                        "action": "NONE",
                        "status": "RULE_MONITOR",
                        "reason": f"Rule-based tier: MONITOR ({NOT_AI_NOTICE})",
                        "detector": "flood_rate",
                        "evidence": evidence_dict,
                    }
                    self._publish("RULE_MONITOR", payload)
                return DemoResult("NOT_TRIGGER", consumed=False)

            elif tier == "BLOCK":
                source_to_block = str(src_addr)
                evidence = evidence_dict or {}
                timeline = [
                    {"stage": "ATTACK_OBSERVED", "timestamp": evidence.get("first_timestamp", now)},
                    {"stage": "DETECTED", "timestamp": now},
                    {"stage": "RULE_REQUESTED", "timestamp": now},
                ]
                if should_emit:
                    detection_payload = {
                        "timestamp": now,
                        "source": source_to_block,
                        "ipv4_src": source_to_block,
                        "tier": "BLOCK",
                        "action": "BLOCK",
                        "status": "DEMO_DETECTION",
                        "reason": f"Rule-based tier: BLOCK threshold reached ({NOT_AI_NOTICE})",
                        "detector": "flood_rate",
                        "evidence": evidence,
                        "timeline": timeline,
                    }
                    self._publish("DEMO_DETECTION", detection_payload)
                logger.warning(
                    f"[DEMO] DEMO_DETECTION: {source_to_block} reached flood block threshold "
                    f"({evidence.get('flows_counted')} new flows in {evidence.get('window_seconds', 3):.1f}s >= {evidence.get('threshold')}, "
                    f"distinct_ports={evidence.get('distinct_dst_ports')}) ({NOT_AI_NOTICE}); "
                    f"isolating {source_to_block} for {cfg.hard_timeout_seconds}s"
                )
            else:
                return DemoResult("NOT_TRIGGER")

        elif cfg.detector == "flood_rate":
            if self.tracker is None:
                return DemoResult("NOT_TRIGGER")
            evidence_obj = self.tracker.record_syn(str(src_addr), str(dst_addr), int(tcp_dst), now)
            if evidence_obj is None:
                return DemoResult("NOT_TRIGGER")
            source_to_block = str(src_addr)
            evidence = evidence_obj.to_dict()
            timeline = [
                {"stage": "ATTACK_OBSERVED", "timestamp": evidence_obj.first_timestamp},
                {"stage": "DETECTED", "timestamp": now},
                {"stage": "RULE_REQUESTED", "timestamp": now},
            ]
            logger.warning(
                f"[DEMO] DEMO_DETECTION: {source_to_block} reached flood threshold "
                f"({evidence['flows_counted']} new flows in {evidence['window_seconds']:.1f}s >= {evidence['threshold']}, "
                f"distinct_ports={evidence['distinct_dst_ports']}) ({NOT_AI_NOTICE}); "
                f"isolating {source_to_block} for {cfg.hard_timeout_seconds}s"
            )
        else:
            return DemoResult("NOT_TRIGGER")

        try:
            parser = datapath.ofproto_parser
            ofproto = datapath.ofproto
            match = parser.OFPMatch(eth_type=0x0800, ipv4_src=source_to_block)
            fm = FlowManager(datapath)
            mod = fm.drop_flow(
                priority=cfg.priority,
                match=match,
                hard_timeout=cfg.hard_timeout_seconds,
                cookie=DEMO_COOKIE,
                flags=ofproto.OFPFF_SEND_FLOW_REM,
            )
            barrier = fm.send_barrier()
        except Exception as exc:  # the rule was NOT (fully) sent: report honestly
            logger.error(f"[DEMO] failed to send demo DROP flow-mod: {exc}")
            self._publish("MITIGATION", self._mitigation_dict(
                datapath.id, STATUS_FAILED, f"DEMO RULE ({NOT_AI_NOTICE}): flow-mod could not be sent: {exc}",
                eth_src, eth_dst, now, action="NONE", source_ip=source_to_block,
                evidence=evidence, timeline=timeline))
            return DemoResult("SEND_FAILED", consumed=True)

        rule = _ActiveRule(
            source_ip=source_to_block,
            sent_at=now,
            expires_at=now + cfg.hard_timeout_seconds,
            flow_xid=getattr(mod, "xid", None),
            barrier_xid=getattr(barrier, "xid", None),
            eth_src=eth_src,
            eth_dst=eth_dst,
            trigger_dst_ip=str(ipv4_dst),
            trigger_src_port=tcp_src,
            evidence=evidence,
            timeline=timeline,
        )
        self._active[datapath.id] = rule
        logger.info(
            f"[DEMO] DROP flow-mod SENT dpid={datapath.id} match=eth_type=0x0800,ipv4_src={source_to_block} "
            f"priority={cfg.priority} hard_timeout={cfg.hard_timeout_seconds}s xid={rule.flow_xid}; "
            f"awaiting barrier reply xid={rule.barrier_xid} to confirm installation"
        )
        if self._spawn is not None:
            self._spawn(cfg.confirm_timeout_seconds,
                        lambda: self.on_confirm_timeout(datapath.id, rule.barrier_xid))
        return DemoResult("SENT", consumed=True, flow_xid=rule.flow_xid, barrier_xid=rule.barrier_xid)

    # ------------------------------------------------- switch feedback handlers
    def on_barrier_reply(self, dpid: int, xid: int) -> bool:
        """Barrier reply => the switch processed the flow-mod. Publish the demo MITIGATION event now."""
        rule = self._active.get(dpid)
        if rule is None or rule.confirmed or rule.barrier_xid is None or xid != rule.barrier_xid:
            return False
        rule.confirmed = True
        now = self._clock()
        rule.timeline.append({"stage": "RULE_CONFIRMED", "timestamp": now})
        cfg = self.config
        if cfg.detector == "flood_rate":
            reason = (
                f"DEMO_DETECTION: Rate-based detector identified {rule.source_ip} "
                f"({rule.evidence.get('flows_counted')} new flows in {rule.evidence.get('window_seconds')}s >= {rule.evidence.get('threshold')}) "
                f"({NOT_AI_NOTICE}). Host-level DROP of all IPv4 from {rule.source_ip} installed and confirmed by the switch "
                f"(barrier reply); expires by hard_timeout={cfg.hard_timeout_seconds}s."
            )
        else:
            reason = (
                f"DEMO_DETECTION: TCP SYN {rule.source_ip}:{rule.trigger_src_port} -> {rule.trigger_dst_ip}:{cfg.trigger_tcp_port} "
                f"matched the reserved demo trigger ({NOT_AI_NOTICE}). Host-level DROP of all IPv4 from {rule.source_ip} "
                f"installed and confirmed by the switch (barrier reply); expires by hard_timeout={cfg.hard_timeout_seconds}s."
            )
        logger.warning(f"[DEMO] APPLIED: {rule.source_ip} isolated on dpid={dpid} (confirmed by barrier reply)")
        self._publish("MITIGATION", self._mitigation_dict(
            dpid, STATUS_APPLIED, reason, rule.eth_src, rule.eth_dst, rule.sent_at,
            action="DROP", source_ip=rule.source_ip, evidence=rule.evidence, timeline=list(rule.timeline)))
        return True

    def on_error(self, dpid: int, xid: int, detail: str = "") -> bool:
        """OpenFlow error for the demo flow-mod => rule NOT installed."""
        rule = self._active.get(dpid)
        if rule is None or rule.flow_xid is None or xid != rule.flow_xid:
            return False
        del self._active[dpid]
        if self.tier_tracker:
            self.tier_tracker.reset_source(rule.source_ip)
        if self.tracker:
            self.tracker.remove_source(rule.source_ip)
        now = self._clock()
        logger.error(f"[DEMO] switch rejected the demo DROP flow-mod: {detail}")
        self._publish("MITIGATION", self._mitigation_dict(
            dpid, STATUS_FAILED, f"DEMO RULE ({NOT_AI_NOTICE}): switch rejected the flow-mod: {detail}",
            rule.eth_src, rule.eth_dst, now, action="NONE", source_ip=rule.source_ip,
            evidence=rule.evidence, timeline=list(rule.timeline)))
        return True

    def on_confirm_timeout(self, dpid: int, barrier_xid: Optional[int]) -> bool:
        """No barrier reply in time => installation unconfirmed. Report it, do not claim success."""
        rule = self._active.get(dpid)
        if rule is None or rule.confirmed or rule.barrier_xid != barrier_xid:
            return False
        del self._active[dpid]
        if self.tier_tracker:
            self.tier_tracker.reset_source(rule.source_ip)
        if self.tracker:
            self.tracker.remove_source(rule.source_ip)
        now = self._clock()
        logger.error(f"[DEMO] installation NOT confirmed within {self.config.confirm_timeout_seconds}s on dpid={dpid}")
        self._publish("MITIGATION", self._mitigation_dict(
            dpid, STATUS_FAILED,
            f"DEMO RULE ({NOT_AI_NOTICE}): installation was not confirmed by the switch within "
            f"{self.config.confirm_timeout_seconds}s",
            rule.eth_src, rule.eth_dst, now, action="NONE", source_ip=rule.source_ip,
            evidence=rule.evidence, timeline=list(rule.timeline)))
        return True

    def on_flow_removed(self, datapath, cookie: int, reason: int) -> bool:
        """FlowRemoved for the demo cookie => the rule is gone (normally hard-timeout)."""
        if cookie != DEMO_COOKIE:
            return False
        rule = self._active.pop(datapath.id, None)
        if rule is None:
            return False
        now = self._clock()
        rule.timeline.append({"stage": "EXPIRED/RESTORED", "timestamp": now})
        if self.tier_tracker:
            self.tier_tracker.reset_source(rule.source_ip)
        if self.tracker:
            self.tracker.remove_source(rule.source_ip)
        ofproto = datapath.ofproto
        why = "hard_timeout elapsed" if reason == ofproto.OFPRR_HARD_TIMEOUT else f"removed (reason code {reason})"
        logger.warning(f"[DEMO] EXPIRED: isolation of {rule.source_ip} ended on dpid={datapath.id}: {why}")
        self._publish("MITIGATION", self._mitigation_dict(
            datapath.id, STATUS_EXPIRED,
            f"DEMO RULE ({NOT_AI_NOTICE}): DROP rule for {rule.source_ip} {why}; traffic allowed again.",
            rule.eth_src, rule.eth_dst, now, action="NONE",
            source_ip=rule.source_ip, evidence=rule.evidence, timeline=list(rule.timeline)))
        return True

    # ---------------------------------------------------------------- helpers
    def _mitigation_dict(
        self, dpid, status, reason, eth_src, eth_dst, ts, action,
        source_ip=None, evidence=None, timeline=None, detector=None,
    ) -> Dict[str, Any]:
        """
        Same shape as the AI pipeline's MITIGATION payload. Host-level rule => no ports/proto.
        risk_score is 0.0 because no risk was computed: this is not an AI decision.
        """
        cfg = self.config
        src = source_ip or cfg.source_ip
        payload = {
            "timestamp": ts,
            "datapath_id": dpid,
            "eth_src": eth_src,
            "eth_dst": eth_dst,
            "ipv4_src": src,
            "ipv4_dst": None,
            "ip_proto": None,
            "tcp_src": None,
            "tcp_dst": None,
            "udp_src": None,
            "udp_dst": None,
            "risk_score": 0.0,
            "priority": cfg.priority,
            "hard_timeout": cfg.hard_timeout_seconds,
            "action": action,
            "reason": reason,
            "status": status,
        }
        if evidence is not None:
            payload["evidence"] = evidence
        if timeline is not None:
            payload["timeline"] = timeline
        payload["detector"] = detector or cfg.detector
        return payload
