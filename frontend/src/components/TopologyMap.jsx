import React, { useState, useEffect, useMemo } from 'react';
import ReactFlow, { Background, Controls, MarkerType } from 'reactflow';
import 'reactflow/dist/style.css';

export default function TopologyMap({ mitigations, lifecycles = {}, now: nowProp }) {
  const [topologyConfig, setTopologyConfig] = useState(null);

  useEffect(() => {
    fetch('http://127.0.0.1:8000/api/topology')
      .then(r => r.json())
      .then(d => setTopologyConfig(d))
      .catch(e => console.error("Failed to load topology:", e));
  }, []);

  // Sorted, comma-joined list of currently blocked IPs. Using a string key keeps
  // the node memo stable while the shared clock ticks, and refreshes it as soon
  // as a mitigation expires.
  const now = nowProp ?? Date.now() / 1000;
  const blockedKey = mitigations
    // Active mitigations only: status must be APPLIED (AI) or DEMO_APPLIED (demo rule) and not expired
    .filter(m => (m.status === 'APPLIED' || m.status === 'DEMO_APPLIED') && (now < m.timestamp + m.hard_timeout))
    .map(m => m.ipv4_src)
    .filter(Boolean)
    .sort()
    .join(',');

  const activeBlockedIps = useMemo(
    () => new Set(blockedKey ? blockedKey.split(',') : []),
    [blockedKey]
  );

  const { nodes, edges } = useMemo(() => {
    if (!topologyConfig || !topologyConfig.hosts) {
      return { nodes: [], edges: [] };
    }

    const switchId = topologyConfig.switch || 's1';
    const numHosts = topologyConfig.hosts.length;
    
    const generatedNodes = [];
    const generatedEdges = [];

    // Add switch (center)
    generatedNodes.push({
      id: switchId,
      position: { x: 250, y: 150 },
      data: { label: `OVS (${switchId})` },
      style: { background: '#1e293b', color: '#fff', border: '1px solid #3b82f6', borderRadius: '8px', padding: '10px' }
    });

    // Add hosts around the switch
    topologyConfig.hosts.forEach((host, index) => {
      // Get state from the lifecycle map. Fallback to older mitigation logic if absent.
      const state = lifecycles[host.ip] || (activeBlockedIps.has(host.ip) ? 'BLOCKED' : 'TRUSTED');
      const isBlocked = state === 'BLOCKED';
      const isRecovery = state === 'RECOVERY_MONITORING';
      
      // Simple horizontal layout: switch at x=250.
      // Hosts placed evenly across x axis
      const spacing = 400 / Math.max(numHosts - 1, 1);
      const xPos = 50 + (index * spacing);
      const yPos = index % 2 === 0 ? 50 : 250; // Alternate top/bottom
      
      let bg = '#0f172a';
      let border = '1px solid #475569';
      let statusLabel = '';
      
      if (isBlocked) {
        bg = '#450a0a';
        border = '2px solid #ef4444';
        statusLabel = '\n[BLOCKED BY POLICY]';
      } else if (isRecovery) {
        bg = '#422006';
        border = '2px solid #f59e0b';
        statusLabel = '\n[RECOVERY]';
      } else if (state === 'MONITORING') {
        border = '1px solid #eab308';
      } else if (state === 'RECOVERED') {
        border = '1px solid #10b981';
      }

      generatedNodes.push({
        id: host.id,
        position: { x: xPos, y: yPos },
        data: { label: `Host ${host.id.replace('h', '')}\n(${host.ip})${statusLabel}` },
        style: { background: bg, color: '#fff', border, borderRadius: '4px' }
      });

      generatedEdges.push({
        id: `e-${host.id}-${switchId}`,
        source: host.id,
        target: switchId,
        type: 'smoothstep',
        animated: !isBlocked,
        style: { stroke: isBlocked ? '#ef4444' : (isRecovery ? '#f59e0b' : '#10b981'), strokeWidth: 2 },
        markerEnd: {
          type: MarkerType.ArrowClosed,
          color: isBlocked ? '#ef4444' : (isRecovery ? '#f59e0b' : '#10b981'),
        }
      });
    });

    return { nodes: generatedNodes, edges: generatedEdges };
  }, [topologyConfig, activeBlockedIps, lifecycles]);

  if (!topologyConfig) {
    return <div style={{ padding: '20px', textAlign: 'center', color: '#aaa' }}>Loading topology...</div>;
  }

  return (
    <ReactFlow 
      nodes={nodes} 
      edges={edges} 
      fitView
      attributionPosition="bottom-left"
    >
      <Background color="#333" gap={16} />
      <Controls />
    </ReactFlow>
  );
}
