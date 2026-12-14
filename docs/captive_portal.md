# Captive portal (identity for zero trust)

Before this change the network trusted every host that plugged in: the
controller forwarded any traffic and only the AI pipeline could take access
away. With the captive portal, **access starts at zero and is granted to an
identity**:

* A new host can reach nothing except the sign-in portal.
* A user signs in from the host (username + password). The controller then
  forwards that host's traffic, but only to other signed-in hosts.
* Sessions expire (`session_ttl_seconds`, default 300 s). The host has to sign
  in again.
* A self-healing block also ends the host's session. When the DROP rule
  expires (`hard_timeout_seconds`, 60 s) the host is **not** trusted again
  automatically: it is still cut off until a user signs in again.
* **Step-up re-authentication**: a host whose risk stays in the MONITOR band
  (between the monitor and block thresholds, 40 to 70) for 2 consecutive polls
  loses its session and must sign in again, instead of being blocked. This is
  how the risk score is tied to identity: a suspicious host has to prove who it
  is again; a clearly malicious one (risk >= 70, confirmed 3 times) is blocked.

## How it works

```
 h1 h2 h3 ── s1 (OVS) ── portal node 10.0.0.254 (root namespace) ── backend :8000
               │                                                       │
         os-ken controller ◀── polls sessions every 2 s ───────────────┘
                           ──▶ PORTAL_REVOKE (block / step-up) ────────▶
```

| Piece | File | Role |
|---|---|---|
| Sign-in page and session API | `backend/api/portal_routes.py` | `GET /portal`, `POST /portal/login`, `POST /portal/logout`, `GET /portal/status`; sessions live in the backend's memory |
| Sessions, passwords, policy | `security/zero_trust/captive_portal.py` | `SessionStore` (backend), `PortalGate` (controller's copy), `ReauthPolicy` (step-up), PBKDF2 passwords |
| Enforcement | `sdn/controller/controller.py` | Packet-in: IPv4 is forwarded only between signed-in hosts and to/from the portal. Others get a 5 s drop rule (priority 2). Ending a session deletes that host's forwarding flows. |
| Risk link | `sdn/controller/stats_monitor.py` | Block → revoke session; MONITOR-band streak → step-up; each decision carries the signed-in `user` |
| Portal node | `sdn/topology/basic_topology.py` | Adds `portal` (10.0.0.254) in the root namespace on switch port 4, so hosts reach the backend |
| Dashboard | `frontend/src/components/PortalPanel.jsx`, `TopologyMap.jsx` | Identity & Sessions card; each host on the map shows its user or `[NOT SIGNED IN]` |

Details worth knowing:

* The controller's flow rules carry cookies: forwarding flows `0x5A7F0001`,
  portal drop rules `0x5A7F0002`. A session ending deletes only cookie
  `0x5A7F0001` flows of that host, so the self-healing DROP rule (cookie 0)
  stays in place for its full timeout.
* ARP is never gated (a host needs it to find the portal). Traffic to and from
  10.0.0.254 is not scored by the AI model; it is sign-in traffic.
* Hosts on 10.0.0.0/24 can use `/portal` on the backend and nothing else: the
  dashboard API, `/api/reset` and the ingest endpoint answer 403.
* If the backend is down, the controller keeps the sessions it has until they
  expire and accepts no new sign-ins (fails closed).
* Restarting the backend signs every host out (sessions are in memory).

## Settings (`config/config.yaml`, `security.captive_portal`)

| Key | Default | Meaning |
|---|---|---|
| `enabled` | `true` | Turn the portal on/off. `CAPTIVE_PORTAL=off` in the environment turns it off for one run. |
| `portal_ip`, `portal_port` | `10.0.0.254`, `8000` | Where hosts reach the sign-in page |
| `session_ttl_seconds` | `300` | Session length. `CAPTIVE_PORTAL_TTL=40` on the **backend** gives short sessions for a demo. |
| `revoke_on_block` | `true` | A self-healing block also ends the session |
| `reauth.enabled`, `after_cycles`, `grace_seconds` | `true`, `2`, `30` | Step-up re-authentication: MONITOR-band polls in a row before it triggers, and no step-up within this many seconds of a sign-in |
| `users` | alice / alice123, bob / bob123 | Lab accounts, stored as PBKDF2 hashes. New hash: `python -m security.zero_trust.captive_portal carol:secret` |

`tools/collect_and_train.sh` turns the portal off while it collects training
traffic (its hosts do not sign in) and restores the setting afterwards.

## Running it

Start the controller and backend as usual, then the topology (it now adds the
portal node; this works with both datapaths):

```bash
sudo PYTHONPATH=. python3 sdn/topology/basic_topology.py --datapath user
```

In the Mininet CLI:

```
mininet> h1 ping -c 2 h2                      # fails: nobody signed in
mininet> h1 curl -s http://10.0.0.254:8000/portal/status
mininet> h1 curl -s -d username=alice -d password=alice123 http://10.0.0.254:8000/portal/login
mininet> h2 curl -s -d username=bob -d password=bob123 http://10.0.0.254:8000/portal/login
mininet> h1 ping -c 2 h2                      # works (allow ~2 s for the controller to sync)
mininet> h3 ping -c 2 h2                      # still fails: h3 has not signed in
mininet> h1 curl -s -X POST http://10.0.0.254:8000/portal/logout
```

A browser works too: `h1 xterm`, then open `http://10.0.0.254:8000/portal`
(the page has a sign-in form and a sign-out button).

### Scripted check

`tools/portal_live_check.py` builds its own network and checks every rule above
(17 checks, about 4 minutes; with `--ttl` it also checks expiry):

```bash
# backend started with CAPTIVE_PORTAL_TTL=40 for the expiry step
sudo python3 tools/portal_live_check.py --datapath user --ttl 40
```

Results of the cloud run (userspace OVS, live-trained Random Forest):

| Step | Result |
|---|---|
| No sign-in: h1 → h2 blocked, h1 → portal works | PASS |
| h1 + h2 sign in: ping and TCP work, h3 still cut off, wrong password refused, hosts get 403 on `/api` | PASS |
| h2 signs out → cut; signs in → back | PASS |
| Session expiry (40 s) → cut; sign in → back | PASS |
| h3 SYN flood → blocked (risk 85.6) and session revoked; after the 60 s block h3 still cut off; signs in → back | PASS |
| h1 slow UDP (10 pps), risk ~63 → session revoked as STEP_UP, no block | PASS |

The step-up step depends on the model: slow UDP scored ~63 with the cloud
model. With a different model that traffic may be blocked (risk >= 70) or
trusted (< 40); the script then reports the cause it saw.

## Scope

Not included yet: per-user or per-role access rules (least privilege), HTTP
redirection of arbitrary web requests to the portal (hosts open the portal
URL directly), and multi-switch topologies.
