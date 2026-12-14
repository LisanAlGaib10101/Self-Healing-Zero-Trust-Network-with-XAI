"""
Captive portal: identity for the zero trust network.

A host gets no network access until a user signs in from it. The sign-in page
is served by the FastAPI backend (see backend/api/portal_routes.py); the
os-ken controller only forwards traffic between hosts that hold a valid
session (see sdn/controller/controller.py).

    new host ----> can reach only the portal (10.0.0.254 by default)
        | sign in (username + password)
        v
    session (user, ip, expires_at) ----> controller allows its flows
        | session expires                 -> sign in again
        | self-healing block              -> session revoked; after the DROP
        |                                    rule expires the host must sign in again
        | risk in the MONITOR band for     -> session revoked (step-up
        | reauth_after_cycles polls           re-authentication) instead of a block

This module has no os-ken or FastAPI imports so it can be unit tested directly.

Pieces:
  PortalSettings  - the security.captive_portal section of config.yaml
  hash_password / verify_password - PBKDF2-SHA256 for the user list
  SessionStore    - backend side: users, sign-in, sessions, expiry, revocation
  PortalGate      - controller side: mirror of the backend's sessions, decides
                    which packets may be forwarded, revokes sessions locally
  ReauthPolicy    - controller side: when a suspicious host must sign in again
"""

from __future__ import annotations

import hashlib
import hmac
import ipaddress
import logging
import os
import secrets
import time
from dataclasses import dataclass, field
from typing import Callable, Dict, Iterable, List, Optional, Set, Tuple

logger = logging.getLogger(__name__)

PBKDF2_ITERATIONS = 200_000

# Cookies on the flow entries the controller installs, so they can be found and
# removed again without touching the self-healing DROP rules (cookie 0).
FORWARD_COOKIE = 0x5A7F_0001        # normal forwarding flows for IPv4 traffic
PORTAL_DROP_COOKIE = 0x5A7F_0002    # short drop rules for traffic of hosts not signed in
COOKIE_MASK = 0xFFFF_FFFF_FFFF_FFFF


# ---------------------------------------------------------------------------
# Passwords
# ---------------------------------------------------------------------------
def hash_password(password: str, salt: Optional[str] = None, iterations: int = PBKDF2_ITERATIONS) -> str:
    """Return 'pbkdf2_sha256$<iterations>$<salt hex>$<hash hex>'."""
    salt = salt or secrets.token_hex(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode(), bytes.fromhex(salt), iterations)
    return f"pbkdf2_sha256${iterations}${salt}${digest.hex()}"


def verify_password(password: str, encoded: str) -> bool:
    try:
        algo, iterations, salt, expected = encoded.split("$")
        if algo != "pbkdf2_sha256":
            return False
        digest = hashlib.pbkdf2_hmac("sha256", password.encode(), bytes.fromhex(salt), int(iterations))
    except (ValueError, AttributeError, TypeError):
        return False
    return hmac.compare_digest(digest.hex(), expected)


# ---------------------------------------------------------------------------
# Settings
# ---------------------------------------------------------------------------
@dataclass
class PortalSettings:
    enabled: bool = False
    portal_ip: str = "10.0.0.254"
    portal_port: int = 8000
    host_subnet: str = "10.0.0.0/24"
    backend_url: str = "http://127.0.0.1:8000"
    session_ttl_seconds: float = 300.0
    sync_interval_seconds: float = 2.0
    revoke_on_block: bool = True
    reauth_enabled: bool = True
    reauth_after_cycles: int = 2
    reauth_grace_seconds: float = 30.0
    # username -> PBKDF2 hash
    users: Dict[str, str] = field(default_factory=dict)

    @classmethod
    def from_config(cls, config: Optional[dict]) -> "PortalSettings":
        sec = ((config or {}).get("security") or {}).get("captive_portal") or {}
        if not isinstance(sec, dict):
            raise ValueError("security.captive_portal must be a mapping")
        s = cls()
        s.enabled = cls._bool(sec, "enabled", s.enabled)
        s.portal_ip = str(sec.get("portal_ip", s.portal_ip))
        ipaddress.ip_address(s.portal_ip)
        s.portal_port = int(sec.get("portal_port", s.portal_port))
        s.host_subnet = str(sec.get("host_subnet", s.host_subnet))
        ipaddress.ip_network(s.host_subnet, strict=False)
        s.backend_url = str(sec.get("backend_url", s.backend_url)).rstrip("/")
        s.session_ttl_seconds = cls._positive(sec, "session_ttl_seconds", s.session_ttl_seconds)
        s.sync_interval_seconds = cls._positive(sec, "sync_interval_seconds", s.sync_interval_seconds)
        s.revoke_on_block = cls._bool(sec, "revoke_on_block", s.revoke_on_block)
        reauth = sec.get("reauth") or {}
        s.reauth_enabled = cls._bool(reauth, "enabled", s.reauth_enabled)
        cycles = reauth.get("after_cycles", s.reauth_after_cycles)
        if isinstance(cycles, bool) or not isinstance(cycles, int) or cycles < 1:
            raise ValueError(f"captive_portal.reauth.after_cycles must be an integer >= 1, got {cycles!r}")
        s.reauth_after_cycles = cycles
        grace = reauth.get("grace_seconds", s.reauth_grace_seconds)
        if isinstance(grace, bool) or not isinstance(grace, (int, float)) or grace < 0:
            raise ValueError(f"captive_portal.reauth.grace_seconds must be a number >= 0, got {grace!r}")
        s.reauth_grace_seconds = float(grace)
        users = {}
        for u in sec.get("users") or []:
            name, pw = (u or {}).get("username"), (u or {}).get("password_hash")
            if not name or not pw:
                raise ValueError("each captive_portal.users entry needs username and password_hash")
            users[str(name)] = str(pw)
        s.users = users
        return s

    @staticmethod
    def _bool(sec: dict, key: str, default: bool) -> bool:
        v = sec.get(key, default)
        if not isinstance(v, bool):
            raise ValueError(f"captive_portal.{key} must be true or false, got {v!r}")
        return v

    @staticmethod
    def _positive(sec: dict, key: str, default: float) -> float:
        v = sec.get(key, default)
        if isinstance(v, bool) or not isinstance(v, (int, float)) or v <= 0:
            raise ValueError(f"captive_portal.{key} must be a number > 0, got {v!r}")
        return float(v)

    def in_host_subnet(self, ip: Optional[str]) -> bool:
        try:
            return ip is not None and ipaddress.ip_address(ip) in ipaddress.ip_network(self.host_subnet, strict=False)
        except ValueError:
            return False


def load_portal_settings(config: Optional[dict] = None) -> PortalSettings:
    """Settings from config.yaml (or the given dict). Any error disables the portal."""
    if config is None:
        try:
            from config.config import load_config
            config = load_config()
        except Exception as e:  # pragma: no cover - only when config.yaml is unreadable
            logger.error(f"[PORTAL] could not load config, captive portal DISABLED: {e}")
            return PortalSettings()
    try:
        settings = PortalSettings.from_config(config)
    except (ValueError, TypeError) as e:
        logger.error(f"[PORTAL] invalid captive_portal settings, captive portal DISABLED: {e}")
        return PortalSettings()
    env = os.environ.get("CAPTIVE_PORTAL", "").strip().lower()
    if env in ("off", "0", "false", "no"):
        settings.enabled = False
    elif env in ("on", "1", "true", "yes"):
        settings.enabled = True
    # Short sessions for a demo, e.g. CAPTIVE_PORTAL_TTL=60 on the backend.
    ttl = os.environ.get("CAPTIVE_PORTAL_TTL", "").strip()
    if ttl:
        try:
            if float(ttl) > 0:
                settings.session_ttl_seconds = float(ttl)
        except ValueError:
            logger.error(f"[PORTAL] ignoring CAPTIVE_PORTAL_TTL={ttl!r} (not a number)")
    return settings


# ---------------------------------------------------------------------------
# Backend side: sign-in and sessions
# ---------------------------------------------------------------------------
@dataclass
class Session:
    session_id: str
    ip: str
    user: str
    created_at: float
    expires_at: float
    mac: Optional[str] = None

    def to_dict(self) -> dict:
        return {
            "session_id": self.session_id,
            "ip": self.ip,
            "user": self.user,
            "created_at": self.created_at,
            "expires_at": self.expires_at,
            "mac": self.mac,
        }


class SessionStore:
    """One session per host IP. Signing in again replaces the old session."""

    MAX_EVENTS = 200

    def __init__(self, settings: PortalSettings, clock: Optional[Callable[[], float]] = None):
        self.settings = settings
        self._clock = clock or time.time
        self._sessions: Dict[str, Session] = {}
        self.events: List[dict] = []

    def now(self) -> float:
        return self._clock()

    def _event(self, kind: str, ip: str, user: Optional[str], reason: str, session_id: Optional[str] = None) -> dict:
        ev = {
            "id": f"portal-{kind}-{ip}-{self.now():.3f}",
            "timestamp": self.now(),
            "event": kind,
            "ip": ip,
            "user": user,
            "reason": reason,
            "session_id": session_id,
        }
        self.events.append(ev)
        del self.events[:-self.MAX_EVENTS]
        logger.info(f"[PORTAL] {kind} ip={ip} user={user} | {reason}")
        return ev

    def login(self, ip: str, username: str, password: str) -> Tuple[Optional[Session], dict]:
        """Returns (session or None, event)."""
        stored = self.settings.users.get(username)
        if not stored or not verify_password(password, stored):
            return None, self._event("LOGIN_FAILED", ip, username, "Wrong username or password")
        now = self.now()
        old = self._sessions.get(ip)
        s = Session(
            session_id=secrets.token_hex(8),
            ip=ip,
            user=username,
            created_at=now,
            expires_at=now + self.settings.session_ttl_seconds,
        )
        self._sessions[ip] = s
        reason = f"Signed in, session valid for {self.settings.session_ttl_seconds:.0f}s"
        if old and old.expires_at > now:
            reason += f" (replaces session of {old.user})"
        return s, self._event("SIGNED_IN", ip, username, reason, s.session_id)

    def logout(self, ip: str) -> Optional[dict]:
        s = self._sessions.pop(ip, None)
        if s is None:
            return None
        return self._event("SIGNED_OUT", ip, s.user, "Signed out", s.session_id)

    def revoke(self, ip: str, reason: str, session_id: Optional[str] = None) -> Optional[dict]:
        """Revoke the host's session. With session_id, only that session (a newer
        sign-in that raced the revocation is kept)."""
        s = self._sessions.get(ip)
        if s is None or (session_id and s.session_id != session_id):
            return None
        del self._sessions[ip]
        return self._event("REVOKED", ip, s.user, reason, s.session_id)

    def expire(self) -> List[dict]:
        now = self.now()
        out = []
        for ip, s in list(self._sessions.items()):
            if s.expires_at <= now:
                del self._sessions[ip]
                out.append(self._event("EXPIRED", ip, s.user, "Session expired; sign in again", s.session_id))
        return out

    def get(self, ip: str) -> Optional[Session]:
        s = self._sessions.get(ip)
        if s and s.expires_at > self.now():
            return s
        return None

    def active(self) -> List[Session]:
        now = self.now()
        return [s for s in self._sessions.values() if s.expires_at > now]

    def clear(self):
        self._sessions.clear()
        self.events.clear()


# ---------------------------------------------------------------------------
# Controller side: who may send traffic
# ---------------------------------------------------------------------------
class PortalGate:
    """Controller's copy of the backend's sessions.

    The backend is the authority for sign-ins; the controller polls it every
    sync_interval_seconds. Revocations made by the controller (block, step-up)
    take effect here at once and are remembered by session id, so a poll that
    still lists the session before the backend has processed the revocation
    does not let the host back in.
    """

    def __init__(self, settings: PortalSettings, clock: Optional[Callable[[], float]] = None):
        self.settings = settings
        self._clock = clock or time.time
        # ip -> {"session_id", "user", "expires_at", "created_at"}
        self.sessions: Dict[str, dict] = {}
        self._revoked_ids: Set[str] = set()
        self.last_sync_ok: Optional[float] = None

    @property
    def enabled(self) -> bool:
        return self.settings.enabled

    def now(self) -> float:
        return self._clock()

    # -- queries -------------------------------------------------------------
    def is_portal(self, ip: Optional[str]) -> bool:
        return ip is not None and ip == self.settings.portal_ip

    def session_for(self, ip: Optional[str]) -> Optional[dict]:
        if ip is None:
            return None
        s = self.sessions.get(ip)
        if s and s["expires_at"] > self.now():
            return s
        return None

    def user_for(self, ip: Optional[str]) -> Optional[str]:
        s = self.session_for(ip)
        return s["user"] if s else None

    def is_authorized(self, ip: Optional[str]) -> bool:
        return self.session_for(ip) is not None

    def allow(self, src_ip: Optional[str], dst_ip: Optional[str]) -> bool:
        """May an IPv4 packet src -> dst be forwarded?

        Traffic to and from the portal is always allowed (that is how a host
        signs in). Otherwise both ends must hold a session: an unsigned host
        can neither send nor receive. Non-IPv4 traffic (ARP) is not gated here.
        """
        if not self.enabled:
            return True
        if self.is_portal(src_ip) or self.is_portal(dst_ip):
            return True
        return self.is_authorized(src_ip) and self.is_authorized(dst_ip)

    # -- updates -------------------------------------------------------------
    def sync(self, backend_sessions: Iterable[dict]) -> Tuple[Set[str], Dict[str, str]]:
        """Replace the session list with the backend's.

        Returns (newly_authorized_ips, revoked_ips -> reason): the controller
        clears drop rules for the first and removes forwarding flows of the second.
        """
        now = self.now()
        fresh: Dict[str, dict] = {}
        for s in backend_sessions or []:
            try:
                ip, sid = s["ip"], s["session_id"]
                exp = float(s["expires_at"])
            except (KeyError, TypeError, ValueError):
                continue
            if sid in self._revoked_ids or exp <= now:
                continue
            fresh[ip] = {"session_id": sid, "user": s.get("user"), "expires_at": exp,
                         "created_at": float(s.get("created_at") or now)}

        added = {ip for ip, s in fresh.items()
                 if ip not in self.sessions or self.sessions[ip]["session_id"] != s["session_id"]}
        removed: Dict[str, str] = {}
        for ip, s in self.sessions.items():
            if ip in fresh and fresh[ip]["session_id"] == s["session_id"]:
                continue
            if ip in fresh:
                continue  # replaced by a new session for the same host; still allowed
            removed[ip] = "Session expired" if s["expires_at"] <= now else "Session ended"
        self.sessions = fresh
        self.last_sync_ok = now
        # Revoked ids can be forgotten once the backend no longer lists them.
        listed = {s.get("session_id") for s in (backend_sessions or []) if isinstance(s, dict)}
        self._revoked_ids &= listed
        return added, removed

    def expire_local(self) -> Dict[str, str]:
        """Drop sessions past their expiry even if the backend is unreachable."""
        now = self.now()
        out = {}
        for ip, s in list(self.sessions.items()):
            if s["expires_at"] <= now:
                del self.sessions[ip]
                out[ip] = "Session expired"
        return out

    def revoke(self, ip: str) -> Optional[dict]:
        """Revoke locally. Returns the revoked session (None if the host had none)."""
        s = self.sessions.pop(ip, None)
        if s is None:
            return None
        self._revoked_ids.add(s["session_id"])
        return dict(s, ip=ip)


class ReauthPolicy:
    """Step-up re-authentication: a host whose risk stays in the MONITOR band
    (monitor <= risk < block) for reauth_after_cycles consecutive polls loses
    its session and has to sign in again, instead of being blocked.

    A poll in which the host's highest risk reaches the block threshold is left
    to the block confirmation path (the self-healing engine) and does not count.
    A host is not asked again within reauth_grace_seconds of signing in.
    """

    def __init__(self, settings: PortalSettings, monitor_threshold: float, block_threshold: float,
                 clock: Optional[Callable[[], float]] = None):
        self.settings = settings
        self.t_monitor = float(monitor_threshold)
        self.t_block = float(block_threshold)
        self._clock = clock or time.time
        self._streak: Dict[str, int] = {}

    def observe_cycle(self, max_risk_by_ip: Dict[str, float], gate: PortalGate) -> List[Tuple[str, float, int]]:
        """Feed one poll's highest risk per source IP. Returns [(ip, risk, streak)]
        for hosts that must re-authenticate now."""
        if not (self.settings.enabled and self.settings.reauth_enabled):
            return []
        now = self._clock()
        out = []
        for ip, risk in max_risk_by_ip.items():
            if self.t_monitor <= risk < self.t_block:
                n = self._streak.get(ip, 0) + 1
                self._streak[ip] = n
                s = gate.session_for(ip)
                if (s is not None and n >= self.settings.reauth_after_cycles
                        and now - s["created_at"] >= self.settings.reauth_grace_seconds):
                    out.append((ip, risk, n))
                    self._streak[ip] = 0
            elif risk < self.t_monitor:
                self._streak[ip] = 0
            # risk >= block: the block confirmation path owns this host; keep the streak
        return out

    def reset(self, ip: str):
        self._streak.pop(ip, None)


def make_users_yaml(pairs: Iterable[Tuple[str, str]]) -> str:
    """YAML snippet for config.yaml from (username, password) pairs."""
    lines = ["    users:"]
    for name, pw in pairs:
        lines.append(f"      - username: \"{name}\"")
        lines.append(f"        password_hash: \"{hash_password(pw)}\"")
    return "\n".join(lines)


if __name__ == "__main__":  # pragma: no cover
    # python -m security.zero_trust.captive_portal alice:secret bob:secret2
    import sys
    pairs = [a.split(":", 1) for a in sys.argv[1:] if ":" in a]
    if not pairs:
        print("usage: python -m security.zero_trust.captive_portal user:password [user:password ...]")
        sys.exit(1)
    print(make_users_yaml(pairs))
