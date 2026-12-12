import React, { useState, useEffect } from 'react';
import { ShieldCheck, ShieldAlert, Timer, History } from 'lucide-react';

const PROTO_MAP = { 1: 'ICMP', 6: 'TCP', 17: 'UDP' };

function isActiveAt(m, now, allMits = []) {
  // Active = APPLIED (AI block) or DEMO_APPLIED (demo-mode rule) and the hard timeout has not yet elapsed
  if (m.status !== 'APPLIED' && m.status !== 'DEMO_APPLIED') return false;
  if (now >= (m.timestamp + m.hard_timeout)) return false;
  const hasExpired = allMits.some(
    other => (other.status === 'EXPIRED' || other.status === 'DEMO_EXPIRED') &&
             other.ipv4_src === m.ipv4_src &&
             other.timestamp >= m.timestamp
  );
  return !hasExpired;
}

function portsLabel(m) {
  if (m.ip_proto === 6 && (m.tcp_src != null || m.tcp_dst != null)) {
    return `${m.tcp_src ?? '*'} → ${m.tcp_dst ?? '*'}`;
  }
  if (m.ip_proto === 17 && (m.udp_src != null || m.udp_dst != null)) {
    return `${m.udp_src ?? '*'} → ${m.udp_dst ?? '*'}`;
  }
  return null;
}

export default function MitigationPanel({ mitigations = [], now: nowProp }) {
  // Fallback local clock if the parent does not supply a shared one
  const [localNow, setLocalNow] = useState(() => Date.now() / 1000);
  const hasSharedClock = typeof nowProp === 'number';

  useEffect(() => {
    if (hasSharedClock) return undefined;
    const timer = setInterval(() => setLocalNow(Date.now() / 1000), 1000);
    return () => clearInterval(timer);
  }, [hasSharedClock]);

  const now = hasSharedClock ? nowProp : localNow;

  // Historical records are never removed; they are only partitioned for display.
  const active = mitigations.filter(m => isActiveAt(m, now, mitigations));
  const expiredCount = mitigations.filter(
    m => (m.status === 'APPLIED' || m.status === 'DEMO_APPLIED') && !isActiveAt(m, now, mitigations)
  ).length;
  const otherCount = mitigations.length - active.length - expiredCount;

  return (
    <div className="mitigation-panel">
      <div className="mitigation-list">
        {active.length === 0 ? (
          <div className="recovered-state">
            <ShieldCheck size={28} className="text-green" />
            <h4>Network recovered</h4>
            <p>No active OpenFlow blocks are currently enforced.</p>
          </div>
        ) : (
          active.map((m, i) => {
            const remaining = Math.max(0, m.timestamp + m.hard_timeout - now);
            const progress = m.hard_timeout > 0
              ? Math.min(100, (remaining / m.hard_timeout) * 100)
              : 0;
            const proto = PROTO_MAP[m.ip_proto] || (m.ip_proto != null ? `Proto ${m.ip_proto}` : null);
            const ports = portsLabel(m);
            // src_host quarantine: no destination, protocol or ports recorded.
            const hostDrop = !m.ipv4_dst && m.ip_proto == null && !ports;

            return (
              <div key={m.id ?? `${m.timestamp}-${i}`} className="mitigation-item active">
                <div className="mitigation-head">
                  <h4>
                    <ShieldAlert size={14} />
                    {m.status === 'DEMO_APPLIED' ? 'DEMO RULE (not AI)' : 'ACTIVE BLOCK'}
                  </h4>
                  <span className="mitigation-remaining">
                    <Timer size={12} />
                    {Math.ceil(remaining)}s
                  </span>
                </div>

                <p className="mitigation-flow mono">
                  {m.ipv4_src || m.eth_src} → {m.ipv4_dst || m.eth_dst || 'All (Host Drop)'}
                </p>

                <div className="mitigation-meta">
                  {hostDrop && <span className="chip">All traffic from host</span>}
                  {proto && <span className="chip">{proto}</span>}
                  {ports && <span className="chip mono">Ports {ports}</span>}
                  <span className="chip">Timeout {m.hard_timeout}s</span>
                </div>

                {m.reason && <p className="mitigation-reason">{m.reason}</p>}

                {/* Evidence line */}
                {m.evidence && (
                  <div className="mitigation-evidence" style={{ fontSize: '12px', color: '#93c5fd', background: 'rgba(30, 58, 138, 0.25)', border: '1px solid rgba(59, 130, 246, 0.3)', padding: '6px 8px', borderRadius: '4px', margin: '6px 0' }}>
                    <div style={{ fontWeight: 600, color: '#60a5fa', marginBottom: '2px' }}>Detection Evidence:</div>
                    <span>{m.evidence.flows_counted} flows in {m.evidence.window_seconds}s (threshold: {m.evidence.threshold})</span>
                    {m.evidence.distinct_dst_ports > 0 && <span> · {m.evidence.distinct_dst_ports} dst ports</span>}
                    {m.evidence.distinct_dst_ips > 0 && <span> · {m.evidence.distinct_dst_ips} dst IPs</span>}
                  </div>
                )}

                {/* Event Timeline */}
                {m.timeline && m.timeline.length > 0 && (
                  <div className="mitigation-timeline" style={{ fontSize: '11px', background: 'rgba(17, 24, 39, 0.6)', border: '1px solid rgba(75, 85, 99, 0.4)', borderRadius: '4px', padding: '6px 8px', margin: '6px 0' }}>
                    <div style={{ fontWeight: 600, color: '#d1d5db', marginBottom: '4px' }}>Timeline:</div>
                    <div style={{ display: 'flex', flexDirection: 'column', gap: '3px' }}>
                      {m.timeline.map((step, idx) => (
                        <div key={idx} style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                          <span style={{ color: step.stage.includes('CONFIRMED') ? '#34d399' : step.stage.includes('EXPIRED') ? '#a78bfa' : '#93c5fd' }}>
                            • {step.stage}
                          </span>
                          <span className="mono" style={{ color: '#9ca3af', fontSize: '10px' }}>
                            {new Date(step.timestamp * 1000).toLocaleTimeString()}
                          </span>
                        </div>
                      ))}
                    </div>
                  </div>
                )}

                <div className="countdown-track">
                  <div className="countdown-bar" style={{ width: `${progress}%` }} />
                </div>
              </div>
            );
          })
        )}
      </div>

      <div className="mitigation-history">
        <div className="mitigation-history-head">
          <History size={14} />
          <span>Mitigation History</span>
          <span className="history-count">
            {expiredCount} expired
            {otherCount > 0 && ` · ${otherCount} other`}
          </span>
        </div>
        <p>
          Expired rules remain recorded for audit/history; they are no longer
          enforced on the switch.
        </p>
      </div>
    </div>
  );
}