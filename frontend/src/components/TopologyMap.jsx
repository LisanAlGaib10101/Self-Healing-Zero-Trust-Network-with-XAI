import React, { useState, useEffect, useMemo } from 'react';
import ReactFlow, { Background, Controls, MarkerType, useNodesState, useEdgesState } from 'reactflow';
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

    // Hosts from config, plus any host the controller has reported on
    // (lifecycle or mitigation) that the config does not list, so a new
    // attacker such as h3 still shows up on the map.
    const hosts = [...topologyConfig.hosts];
    const known = new Set(hosts.map(h => h.ip));
    const seen = [...Object.keys(lifecycles), ...mitigations.map(m => m.ipv4_src)]
      .filter(ip => ip && !known.has(ip));
    [...new Set(seen)].sort().forEach(ip => {
      const last = ip.split('.').pop();
      hosts.push({ id: `h${last}`, ip });
      known.add(ip);
    });
    const numHosts = hosts.length;
    
    const generatedNodes = [];
    const generatedEdges = [];

    // Add switch (center)
    generatedNodes.push({
      id: switchId,
      position: { x: 250, y: 150 },
      data: { label: `OVS (${switchId})` },
      targetPosition: 'bottom',
      style: { background: '#1e293b', color: '#fff', border: '1px solid #3b82f6', borderRadius: '8px', padding: '10px' }
    });

    // Add hosts around the switch
    hosts.forEach((host, index) => {
      // A host with a live DROP rule on the switch is shown as blocked even
      // though its lifecycle has already moved on to RECOVERY_MONITORING
      // (the engine does that as soon as the rule is installed). Otherwise
      // use the lifecycle state.
      const state = activeBlockedIps.has(host.ip) ? 'BLOCKED' : (lifecycles[host.ip] || 'TRUSTED');
      const isBlocked = state === 'BLOCKED';
      const isRecovery = state === 'RECOVERY_MONITORING';
      
      // Hosts spread evenly in a row below the switch.
      const spacing = 180;
      const xPos = 250 + (index - (numHosts - 1) / 2) * spacing;
      const yPos = 300;
      
      let bg = '#0f172a';
      let border = '1px solid #475569';
      let statusLabel = '';
      
      if (isBlocked) {
        bg = '#450a0a';
        border = '2px solid #ef4444';
        statusLabel = '\n[BLOCKED]';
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
        sourcePosition: 'top',
        targetPosition: 'bottom',
        style: { background: bg, color: '#fff', border, borderRadius: '4px', whiteSpace: 'pre-line' }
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
  }, [topologyConfig, activeBlockedIps, lifecycles, mitigations]);

  // React Flow hides a node until it has measured its size, and it measures
  // again only when the size changes. Passing freshly built node objects on
  // every update would drop the measured size and hide the whole map (this
  // happened as soon as a block was applied). Keep the nodes in React Flow
  // state and carry the measured size over to each rebuilt node.
  const [rfNodes, setRfNodes, onNodesChange] = useNodesState([]);
  const [rfEdges, setRfEdges, onEdgesChange] = useEdgesState([]);

  useEffect(() => {
    setRfNodes(prev => {
      const byId = new Map(prev.map(n => [n.id, n]));
      return nodes.map(n => {
        const old = byId.get(n.id);
        return old ? { ...n, width: old.width, height: old.height } : n;
      });
    });
    setRfEdges(edges);
  }, [nodes, edges, setRfNodes, setRfEdges]);

  if (!topologyConfig) {
    return <div style={{ padding: '20px', textAlign: 'center', color: '#aaa' }}>Loading topology...</div>;
  }

  return (
    <ReactFlow
      // Re-fit the view when the set of hosts changes (e.g. h3 appears).
      key={nodes.map(n => n.id).join(',')}
      nodes={rfNodes}
      edges={rfEdges}
      onNodesChange={onNodesChange}
      onEdgesChange={onEdgesChange}
      nodesDraggable={false}
      fitView
      fitViewOptions={{ padding: 0.25 }}
      attributionPosition="bottom-right"
    >
      <Background color="#333" gap={16} />
      <Controls />
    </ReactFlow>
  );
}
