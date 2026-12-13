"""
Live topology tracking for the dashboard map.

The controller learns the topology from the switches themselves instead of a
fixed host list in config.yaml:

* switch ports come from the OpenFlow port description (sent when a switch
  connects) and from port-status messages (ports added/removed later), so a
  Mininet run with 2 hosts shows 2 hosts and one with 3 hosts shows 3, even
  before the hosts send any traffic;
* each port's MAC and IP come from the packets the controller sees on it
  (packet-in of IPv4 or ARP traffic).

Scope: one switch per host port, as in this project's single-switch Mininet
topology. A port that links two switches would show up as a host port.

This module has no os-ken imports so it can be unit tested directly.
"""

import time
from typing import Dict, Optional

# OpenFlow 1.3 constants (kept local so tests need no os-ken)
OFPP_MAX = 0xffffff00          # ports above this are reserved (LOCAL, CONTROLLER, ...)
OFPPS_LINK_DOWN = 1 << 0
OFPPC_PORT_DOWN = 1 << 0


class TopologyTracker:
    def __init__(self):
        # dpid -> {port_no: {"name": str, "up": bool, "mac": str|None, "ip": str|None}}
        self.switches: Dict[int, Dict[int, dict]] = {}

    # ---- switch lifecycle -------------------------------------------------
    def switch_connected(self, dpid: int) -> bool:
        if dpid in self.switches:
            return False
        self.switches[dpid] = {}
        return True

    def switch_disconnected(self, dpid: int) -> bool:
        return self.switches.pop(dpid, None) is not None

    # ---- ports -------------------------------------------------------------
    @staticmethod
    def _is_up(state: int, config: int) -> bool:
        return not (state & OFPPS_LINK_DOWN) and not (config & OFPPC_PORT_DOWN)

    @staticmethod
    def _name(name) -> str:
        if isinstance(name, bytes):
            name = name.decode(errors="ignore")
        return (name or "").rstrip("\x00")

    def set_ports(self, dpid: int, ports) -> bool:
        """Replace the port list of a switch from a port-description reply.

        ``ports`` is an iterable of objects with port_no, name, state, config.
        Learned MAC/IP for ports that still exist are kept.
        """
        old = self.switches.setdefault(dpid, {})
        new = {}
        for p in ports:
            if p.port_no >= OFPP_MAX:
                continue
            prev = old.get(p.port_no, {})
            new[p.port_no] = {
                "name": self._name(p.name),
                "up": self._is_up(p.state, p.config),
                "mac": prev.get("mac"),
                "ip": prev.get("ip"),
            }
        changed = new != old
        self.switches[dpid] = new
        return changed

    def port_added_or_modified(self, dpid: int, port) -> bool:
        if port.port_no >= OFPP_MAX:
            return False
        ports = self.switches.setdefault(dpid, {})
        prev = ports.get(port.port_no, {})
        entry = {
            "name": self._name(port.name),
            "up": self._is_up(port.state, port.config),
            "mac": prev.get("mac"),
            "ip": prev.get("ip"),
        }
        if not entry["up"]:
            # A host that went away: forget what we learned on this port.
            entry["mac"] = entry["ip"] = None
        changed = ports.get(port.port_no) != entry
        ports[port.port_no] = entry
        return changed

    def port_deleted(self, dpid: int, port_no: int) -> bool:
        return self.switches.get(dpid, {}).pop(port_no, None) is not None

    # ---- hosts -------------------------------------------------------------
    def learn_host(self, dpid: int, port_no: int, mac: Optional[str], ip: Optional[str],
                   authoritative: bool = False) -> bool:
        """Record the MAC/IP seen as the source of a packet on a port.

        An ARP sender address is ``authoritative`` and always wins. An IPv4
        source address only fills in a port whose IP is still unknown, so a
        flood with spoofed source addresses cannot relabel a host.
        """
        if port_no is None or port_no >= OFPP_MAX:
            return False
        ports = self.switches.setdefault(dpid, {})
        entry = ports.get(port_no)
        if entry is None:
            entry = {"name": "", "up": True, "mac": None, "ip": None}
            ports[port_no] = entry
        changed = False
        if mac and entry.get("mac") != mac:
            entry["mac"] = mac
            changed = True
        if ip and ip != "0.0.0.0" and entry.get("ip") != ip and (authoritative or not entry.get("ip")):
            entry["ip"] = ip
            changed = True
        return changed

    # ---- output ------------------------------------------------------------
    def snapshot(self) -> dict:
        switches = []
        hosts = []
        single = len(self.switches) <= 1
        for dpid in sorted(self.switches):
            sw_id = f"s{dpid}"
            switches.append({"id": sw_id, "dpid": dpid})
            for port_no in sorted(self.switches[dpid]):
                p = self.switches[dpid][port_no]
                if not p.get("up", True):
                    continue
                hosts.append({
                    # In this project's Mininet topology hN is linked to port N.
                    "id": f"h{port_no}" if single else f"{sw_id}-h{port_no}",
                    "switch": sw_id,
                    "port": port_no,
                    "port_name": p.get("name") or None,
                    "mac": p.get("mac"),
                    "ip": p.get("ip"),
                })
        return {
            "source": "live",
            "timestamp": time.time(),
            "switch": switches[0]["id"] if switches else None,
            "switches": switches,
            "hosts": hosts,
        }
