"""Tracks which side of a connection spoke first.

OpenFlow flow statistics are one-directional and carry no TCP flags, so a
victim's replies (SYN-ACK/RST for every SYN of a flood) look, flow by flow, just
like the attacker's packets. The controller does know the order in which it
installed forwarding rules: the initiator's first packet reaches the controller
before the responder's. A flow whose reverse 5-tuple was installed earlier is a
reply.
"""
import time
from typing import Dict, Optional, Tuple

FlowTuple = Tuple[str, str, int, int, int]  # src_ip, dst_ip, proto, src_port, dst_port


class ConnectionDirectionTracker:
    def __init__(self, max_age_seconds: float = 300.0, clock=time.time):
        self.max_age_seconds = max_age_seconds
        self._clock = clock
        self._first_seen: Dict[FlowTuple, float] = {}

    @staticmethod
    def _key(src, dst, proto, sport, dport) -> FlowTuple:
        return (str(src), str(dst), int(proto or 0), int(sport or 0), int(dport or 0))

    def note_flow(self, src, dst, proto, sport, dport, now: Optional[float] = None) -> None:
        """Record the first time a forwarding rule for this 5-tuple was installed."""
        key = self._key(src, dst, proto, sport, dport)
        if key not in self._first_seen:
            self._first_seen[key] = self._clock() if now is None else now

    def is_reply(self, src, dst, proto, sport, dport) -> bool:
        """True if the reverse 5-tuple was installed before this one."""
        me = self._first_seen.get(self._key(src, dst, proto, sport, dport))
        rev = self._first_seen.get(self._key(dst, src, proto, dport, sport))
        if rev is None:
            return False
        return me is None or rev < me

    def prune(self, now: Optional[float] = None) -> None:
        now = self._clock() if now is None else now
        cutoff = now - self.max_age_seconds
        stale = [k for k, t in self._first_seen.items() if t < cutoff]
        for k in stale:
            del self._first_seen[k]

    def __len__(self) -> int:
        return len(self._first_seen)
