import React from 'react';
import { Shield, ShieldAlert, ShieldCheck } from 'lucide-react';

export default function TrafficTable({ flows, events }) {
  // Merge flows with their security events if they exist
  const displayData = flows.map(f => {
    // Exact match for prototype
    const event = events.find(e => e.eth_src === f.eth_src && e.eth_dst === f.eth_dst && Math.abs(e.timestamp - f.timestamp) < 5);
    return { ...f, event };
  });

  return (
    <div className="table-container">
      <table>
        <thead>
          <tr>
            <th>Time</th>
            <th>Source</th>
            <th>Destination</th>
            <th>Proto</th>
            <th>Bytes</th>
            <th>Trust State</th>
            <th>Action</th>
          </tr>
        </thead>
        <tbody>
          {displayData.map((d, i) => {
            const time = new Date(d.timestamp * 1000).toLocaleTimeString();
            let stateClass = 'trusted';
            let stateText = 'TRUSTED';
            let icon = <ShieldCheck size={16} className="text-green" />;
            
            if (d.event) {
              if (d.event.trust_state === 'MONITOR') {
                stateClass = 'monitor';
                stateText = 'MONITOR';
                icon = <Shield size={16} className="text-yellow" />;
              } else if (d.event.trust_state === 'BLOCKED') {
                stateClass = 'blocked';
                stateText = 'BLOCKED';
                icon = <ShieldAlert size={16} className="text-red" />;
              }
            }

            const protoMap = { 1: 'ICMP', 6: 'TCP', 17: 'UDP' };
            const protoStr = protoMap[d.ip_proto] || 'OTHER';

            return (
              <tr key={i}>
                <td>{time}</td>
                <td style={{ fontFamily: 'monospace' }}>{d.ipv4_src || d.eth_src}</td>
                <td style={{ fontFamily: 'monospace' }}>{d.ipv4_dst || d.eth_dst}</td>
                <td>{protoStr}</td>
                <td>{d.byte_count}</td>
                <td>
                  <div style={{ display: 'flex', alignItems: 'center', gap: '6px' }}>
                    {icon}
                    <span className={`badge ${stateClass}`}>{stateText}</span>
                  </div>
                </td>
                <td style={{ fontWeight: 600, color: stateClass === 'blocked' ? 'var(--red)' : 'var(--text-main)' }}>
                  {d.event ? d.event.action : 'ALLOW'}
                </td>
              </tr>
            );
          })}
          {displayData.length === 0 && (
            <tr>
              <td colSpan="7" style={{ textAlign: 'center', color: 'var(--text-muted)' }}>Waiting for traffic...</td>
            </tr>
          )}
        </tbody>
      </table>
    </div>
  );
}
