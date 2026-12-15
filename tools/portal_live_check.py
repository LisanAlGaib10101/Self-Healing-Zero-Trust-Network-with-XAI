#!/usr/bin/env python3
"""
tools/portal_live_check.py

Live check of the captive portal on Mininet. Starts its own 3-host network
with the portal node (same as sdn/topology/basic_topology.py), then:

  1. no sign-in        -> h1 cannot reach h2, but can reach the portal
  2. h1 + h2 sign in   -> h1 <-> h2 works (ping and TCP), h3 still cut off
  3. h2 signs out      -> h1 -> h2 stops again
  4. session expiry    -> (only with --ttl, see below) access ends by itself
  5. block             -> h3 signs in and SYN-floods h2; the self-healing block
                          also ends h3's session, so when the DROP rule expires
                          h3 is still cut off until it signs in again
  6. step-up re-auth   -> h1 sends slow UDP (risk in the MONITOR band, 40-70):
                          its session is revoked and it must sign in again,
                          without a block (model-dependent, see the output)

BEFORE running, start the controller and the backend (as in RUN.md). For step 4
start the backend with a short session, e.g. CAPTIVE_PORTAL_TTL=40, and pass
--ttl 40 here.

    sudo python3 tools/portal_live_check.py [--datapath user] [--ttl 40] [--skip-block] [--skip-step-up]

Prints PASS/FAIL per step. Needs root (Mininet) and hping3 for steps 5 and 6.
Takes about 3 minutes (plus the TTL wait with --ttl).
"""

import argparse
import json
import os
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..'))

from mininet.net import Mininet                      # noqa: E402
from mininet.node import RemoteController            # noqa: E402
from mininet.log import setLogLevel                  # noqa: E402

from sdn.topology.basic_topology import (            # noqa: E402
    BasicTopology, switch_class, prepare_hosts, PORTAL_IP,
)

PORTAL = f"http://{PORTAL_IP}:8000/portal"
results = []


def check(name, ok, detail=""):
    results.append((name, ok))
    print(f"[{'PASS' if ok else 'FAIL'}] {name}" + (f"  ({detail})" if detail else ""), flush=True)


def ping(src, dst_ip, count=2):
    out = src.cmd(f"ping -c {count} -W 1 {dst_ip}")
    return " 0% packet loss" in out


def tcp(src, dst, port=5001):
    dst.cmd(f"pkill -f 'nc -l' ; nc -l -k {port} > /dev/null 2>&1 &")
    time.sleep(0.5)
    out = src.cmd(f"echo hi | nc -w 2 {dst.IP()} {port} && echo TCP_OK")
    dst.cmd("pkill -f 'nc -l'")
    return "TCP_OK" in out


def curl(host, path="/status", data=None):
    cmd = f"curl -s -m 5 {PORTAL}{path}"
    if data:
        cmd = f"curl -s -m 5 -X POST " + " ".join(f"-d {k}={v}" for k, v in data.items()) + f" {PORTAL}{path}"
    out = host.cmd(cmd).strip()
    try:
        return json.loads(out[out.index("{"):])
    except ValueError:
        return {"raw": out}


def login(host, user, pw):
    return curl(host, "/login", {"username": user, "password": pw})


def wait_access(src, dst_ip, want=True, timeout=12):
    end = time.time() + timeout
    while time.time() < end:
        if ping(src, dst_ip, 1) == want:
            return True
        time.sleep(1)
    return False


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--datapath", choices=["auto", "kernel", "user"], default="auto")
    ap.add_argument("--ttl", type=float, default=0, help="backend session TTL, to test expiry")
    ap.add_argument("--skip-block", action="store_true")
    ap.add_argument("--skip-step-up", action="store_true")
    ap.add_argument("--block-timeout", type=float, default=60, help="self_healing.hard_timeout_seconds")
    args = ap.parse_args()

    setLogLevel("warning")
    net = Mininet(topo=BasicTopology(portal=True), controller=RemoteController("c0", ip="127.0.0.1", port=6633),
                  switch=switch_class(args.datapath))
    net.start()
    try:
        prepare_hosts(net, args.datapath)
        h1, h2, h3 = net.get("h1", "h2", "h3")
        time.sleep(3)

        print("== 1. Before sign-in", flush=True)
        for h in (h1, h2, h3):          # start clean (a previous run may have left sessions)
            curl(h, "/logout", {"x": "1"})
        time.sleep(3)
        st = curl(h1)
        check("h1 reaches the portal", st.get("signed_in") is False, st)
        check("h1 cannot reach h2 before sign-in", not ping(h1, "10.0.0.2"))

        print("== 2. Sign in h1 (alice) and h2 (bob)", flush=True)
        r1, r2 = login(h1, "alice", "alice123"), login(h2, "bob", "bob123")
        check("h1 signs in", r1.get("ok") is True, r1)
        check("h2 signs in", r2.get("ok") is True, r2)
        bad = login(h3, "alice", "wrong")
        check("wrong password refused", bad.get("ok") is False, bad)
        check("h1 -> h2 ping after sign-in", wait_access(h1, "10.0.0.2", True))
        check("h1 -> h2 TCP after sign-in", tcp(h1, h2))
        check("h3 (not signed in) cannot reach h2", not ping(h3, "10.0.0.2"))
        api = h1.cmd(f"curl -s -m 5 -o /dev/null -w '%{{http_code}}' http://{PORTAL_IP}:8000/api/stats").strip()
        check("hosts cannot use the dashboard API", api == "403", api)

        print("== 3. h2 signs out", flush=True)
        curl(h2, "/logout", {"x": "1"})
        check("h1 -> h2 cut after h2 signs out", wait_access(h1, "10.0.0.2", False))
        login(h2, "bob", "bob123")
        check("h1 -> h2 back after h2 signs in again", wait_access(h1, "10.0.0.2", True))

        if args.ttl:
            print(f"== 4. Session expiry (TTL {args.ttl:g}s)", flush=True)
            login(h1, "alice", "alice123")
            login(h2, "bob", "bob123")
            wait_access(h1, "10.0.0.2", True)
            time.sleep(args.ttl + 3)
            check("access ends when the session expires", wait_access(h1, "10.0.0.2", False))
            st = curl(h1)
            check("portal shows h1 signed out after expiry", st.get("signed_in") is False, st)
            login(h1, "alice", "alice123")
            login(h2, "bob", "bob123")
            check("access back after signing in again", wait_access(h1, "10.0.0.2", True))

        if not args.skip_block:
            print("== 5. Block ends the session", flush=True)
            r3 = login(h3, "alice", "alice123")
            check("h3 signs in", r3.get("ok") is True, r3)
            check("h3 -> h2 after sign-in", wait_access(h3, "10.0.0.2", True))
            h3.cmd("timeout 40s hping3 -S -p 80 -i u2000 10.0.0.2 > /dev/null 2>&1 &")
            revoked = False
            end = time.time() + 45
            while time.time() < end:
                time.sleep(2)
                if not signed_in_on_backend("10.0.0.3"):
                    revoked = True
                    break
            h3.cmd("pkill hping3")
            check("block revoked h3's session", revoked)
            print(f"   waiting {args.block_timeout:g}s for the DROP rule to expire...", flush=True)
            time.sleep(args.block_timeout + 8)
            login(h2, "bob", "bob123")   # h2 may have expired meanwhile with a short --ttl
            time.sleep(3)
            check("h3 still cut off after the block expires (must sign in)", not ping(h3, "10.0.0.2"))
            login(h3, "alice", "alice123")
            check("h3 back after signing in again", wait_access(h3, "10.0.0.2", True))
        if not args.skip_step_up:
            print("== 6. Step-up re-authentication (MONITOR-band risk)", flush=True)
            print("   slow UDP (10 packets/s) from h1; in the cloud run its risk sat at ~63,", flush=True)
            print("   between the monitor (40) and block (70) thresholds. Depends on the model.", flush=True)
            login(h1, "alice", "alice123")
            login(h2, "bob", "bob123")
            wait_access(h1, "10.0.0.2", True)
            print("   waiting 32s (no step-up within grace_seconds of a sign-in)...", flush=True)
            time.sleep(32)
            h1.cmd("timeout 25s hping3 --udp -p 5002 -i u100000 10.0.0.2 > /dev/null 2>&1 &")
            cause = None
            end = time.time() + 30
            while time.time() < end and cause is None:
                time.sleep(2)
                cause = last_revoke_cause("10.0.0.1")
            h1.cmd("pkill hping3")
            check("suspicious host must sign in again (step-up)", cause == "STEP_UP",
                  f"revocation cause: {cause}" + (" (blocked instead: risk reached 70)" if cause == "BLOCK" else ""))
    finally:
        net.stop()

    failed = [n for n, ok in results if not ok]
    print(f"\n{len(results) - len(failed)}/{len(results)} checks passed")
    for n in failed:
        print(f"  FAILED: {n}")
    sys.exit(1 if failed else 0)


def last_revoke_cause(ip):
    """Cause of the newest revocation of ip's session (None if none since this step began)."""
    import urllib.request
    try:
        with urllib.request.urlopen("http://127.0.0.1:8000/api/portal/sessions", timeout=3) as r:
            data = json.load(r)
    except Exception:
        return None
    for ev in data.get("events", []):          # newest first
        if ev.get("ip") != ip:
            continue
        if ev.get("event") == "SIGNED_IN":
            return None
        if ev.get("event") == "REVOKED":
            return ev.get("cause")
    return None


def signed_in_on_backend(ip):
    """Is `ip` signed in? Asked on the backend directly (this script runs on the same machine)."""
    import urllib.request
    try:
        with urllib.request.urlopen(f"http://127.0.0.1:8000/api/portal/sessions", timeout=3) as r:
            data = json.load(r)
        return any(s["ip"] == ip for s in data.get("sessions", []))
    except Exception:
        return True


if __name__ == "__main__":
    main()
