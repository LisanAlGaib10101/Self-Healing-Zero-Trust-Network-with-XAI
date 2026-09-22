import React, { useState, useEffect } from 'react';
import { ShieldCheck, ShieldAlert, Timer } from 'lucide-react';

export default function MitigationPanel({ mitigations }) {
  const [now, setNow] = useState(Date.now() / 1000);

  useEffect(() => {
    const timer = setInterval(() => setNow(Date.now() / 1000), 1000);
    return () => clearInterval(timer);
  }, []);

  if (mitigations.length === 0) {
    return (
      <div style={{ padding: '20px', textAlign: 'center', color: 'var(--text-muted)' }}>
        No mitigations have been deployed.
      </div>
    );
  }

  return (
    <div className="mitigation-list">
      {mitigations.map((m, i) => {
        // Calculate remaining time
        const elapsed = now - m.timestamp;
        const remaining = Math.max(0, m.hard_timeout - elapsed);
        const progress = Math.min(100, (remaining / m.hard_timeout) * 100);
        const isActive = remaining > 0;

        return (
          <div 
            key={i} 
            className="mitigation-item"
            style={{
              background: isActive ? 'var(--red-dim)' : 'var(--bg-card)',
              borderColor: isActive ? 'var(--red)' : 'var(--border)',
              opacity: isActive ? 1 : 0.6
            }}
          >
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', marginBottom: '8px' }}>
              <div>
                <h4 style={{ color: isActive ? 'var(--red)' : 'var(--text-muted)', display: 'flex', alignItems: 'center', gap: '6px' }}>
                  {isActive ? <ShieldAlert size={14} /> : <ShieldCheck size={14} />}
                  {isActive ? 'ACTIVE BLOCK' : 'EXPIRED'}
                </h4>
                <p style={{ fontFamily: 'monospace', fontSize: '0.8rem', color: 'var(--text-main)' }}>
                  {m.ipv4_src || m.eth_src} → {m.ipv4_dst || m.eth_dst}
                </p>
                {m.ip_proto === 6 && <p style={{ fontSize: '0.75rem', marginTop: '4px' }}>TCP Ports: {m.tcp_src} → {m.tcp_dst}</p>}
                {m.ip_proto === 17 && <p style={{ fontSize: '0.75rem', marginTop: '4px' }}>UDP Ports: {m.udp_src} → {m.udp_dst}</p>}
                {m.ip_proto === 1 && <p style={{ fontSize: '0.75rem', marginTop: '4px' }}>ICMP</p>}
              </div>
              <div style={{ textAlign: 'right' }}>
                <span style={{ fontSize: '0.75rem', fontWeight: 600, color: isActive ? 'var(--red)' : 'var(--text-muted)' }}>
                  {isActive ? `${Math.ceil(remaining)}s` : '0s'}
                </span>
              </div>
            </div>
            
            <p style={{ fontSize: '0.75rem', fontStyle: 'italic', color: 'var(--text-muted)' }}>
              {m.reason}
            </p>

            {isActive && (
              <div 
                className="countdown-bar" 
                style={{ width: `${progress}%` }} 
              />
            )}
          </div>
        );
      })}
    </div>
  );
}
