import React from 'react';
import { KeyRound, LogIn, LogOut, Timer, UserX, ShieldAlert } from 'lucide-react';

// Captive portal: who is signed in on which host, and the latest sign-in /
// expiry / revocation events. Data from /api/portal/sessions (App.jsx polls it
// and refreshes on the SSE "portal" event).

const EVENT_STYLE = {
  SIGNED_IN: { label: 'Signed in', color: '#34d399', Icon: LogIn },
  SIGNED_OUT: { label: 'Signed out', color: '#94a3b8', Icon: LogOut },
  EXPIRED: { label: 'Session expired', color: '#a78bfa', Icon: Timer },
  LOGIN_FAILED: { label: 'Sign-in failed', color: '#f59e0b', Icon: UserX },
  REVOKED: { label: 'Session revoked', color: '#ef4444', Icon: ShieldAlert },
};

function causeLabel(ev) {
  if (ev.event !== 'REVOKED') return null;
  if (ev.cause === 'BLOCK') return 'Self-healing block';
  if (ev.cause === 'STEP_UP') return 'Step-up re-auth';
  return ev.cause || null;
}

export default function PortalPanel({ portal, now }) {
  if (!portal) {
    return <div className="portal-empty">Waiting for the backend...</div>;
  }
  if (!portal.enabled) {
    return (
      <div className="portal-empty">
        Captive portal is off: hosts are forwarded without signing in.
      </div>
    );
  }
  const sessions = [...(portal.sessions || [])].sort((a, b) => a.ip.localeCompare(b.ip, undefined, { numeric: true }));
  const events = (portal.events || []).slice(0, 12);

  return (
    <div className="portal-panel">
      <p className="portal-url">
        <KeyRound size={13} /> Hosts sign in at <span className="mono">{portal.portal_url}</span>
      </p>

      <div className="portal-sessions">
        {sessions.length === 0 ? (
          <div className="portal-empty">No host is signed in. Every host is cut off except from the portal.</div>
        ) : sessions.map(s => {
          const left = Math.max(0, s.expires_at - now);
          const pct = portal.session_ttl_seconds > 0 ? Math.min(100, (left / portal.session_ttl_seconds) * 100) : 0;
          return (
            <div key={s.session_id} className="portal-session">
              <div className="portal-session-head">
                <span className="mono">{s.ip}</span>
                <span className="portal-user">{s.user}</span>
                <span className="portal-left"><Timer size={11} /> {Math.ceil(left)}s</span>
              </div>
              <div className="portal-bar"><div style={{ width: `${pct}%` }} /></div>
            </div>
          );
        })}
      </div>

      <h4 className="portal-subhead">Recent portal events</h4>
      <div className="portal-events">
        {events.length === 0 && <div className="portal-empty">None yet.</div>}
        {events.map(ev => {
          const st = EVENT_STYLE[ev.event] || { label: ev.event, color: '#94a3b8', Icon: KeyRound };
          const cause = causeLabel(ev);
          return (
            <div key={ev.id} className="portal-event" title={ev.reason || ''}>
              <st.Icon size={12} style={{ color: st.color, flexShrink: 0 }} />
              <span style={{ color: st.color }}>{st.label}</span>
              <span className="mono">{ev.ip}</span>
              {ev.user && <span className="portal-user">{ev.user}</span>}
              {cause && <span className="chip">{cause}</span>}
              <span className="portal-time mono">{new Date(ev.timestamp * 1000).toLocaleTimeString()}</span>
            </div>
          );
        })}
      </div>
    </div>
  );
}
