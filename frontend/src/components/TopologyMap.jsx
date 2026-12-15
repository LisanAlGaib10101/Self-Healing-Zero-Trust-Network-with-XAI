import React, { useState, useEffect, useMemo } from 'react';
import ReactFlow, { Background, Controls, MarkerType, Panel, useNodesState, useEdgesState } from 'reactflow';
import 'reactflow/dist/style.css';

export default function TopologyMap({ mitigations, lifecycles = {}, now: nowProp, portal = null }) {
  const [topologyConfig, setTopologyConfig] = useState(null);

  // Poll the topology so the map follows Mininet: the controller reports the
  // switch's ports and the hosts seen on them (source "live"); while no
  // controller is reporting, the backend falls back to config.yaml.
  useEffect(() => {
    let lastKey = null;
    const load = () => fetch('http://127.0.0.1:8000/api/topology')
      .then(r => r.json())
      .then(d => {
        const { timestamp, ...rest } = d || {};
        const key = JSON.stringify(rest);
        if (key !== lastKey) {
          lastKey = key;
          setTopologyConfig(d);
        }
      })
      .catch(e => console.error("Failed to load topology:", e));
    load();
    const timer = setInterval(load, 3000);
    return () => clearInterval(timer);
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

  // ip -> user for hosts signed in at the captive portal ('' key keeps the memo stable)
  const portalOn = !!(portal && portal.enabled);
  const sessionsKey = portalOn
    ? (portal.sessions || []).map(s => `${s.ip}=${s.user}`).sort().join(',')
    : '';
  const usersByIp = useMemo(() => {
    const m = {};
    sessionsKey.split(',').filter(Boolean).forEach(pair => {
      const [ip, user] = pair.split('=');
      m[ip] = user;
    });
    return m;
  }, [sessionsKey]);

  const { nodes, edges } = useMemo(() => {
    if (!topologyConfig || !topologyConfig.hosts) {
      return { nodes: [], edges: [] };
    }

    const isLive = topologyConfig.source === 'live';
    const switchId = topologyConfig.switch || 's1';
    if (isLive && !topologyConfig.switch) {
      return { nodes: [], edges: [] };
    }

    // The captive-portal node (root namespace, 10.0.0.254) is drawn apart from the hosts.
    const portalHost = topologyConfig.hosts.find(h => h.role === 'portal');
    const hosts = topologyConfig.hosts.filter(h => h.role !== 'portal');
    if (!isLive) {
      // Config fallback only: also show any host the controller has reported
      // on that config.yaml does not list. In live mode the switch's own port
      // list is the source of truth.
      const known = new Set(hosts.map(h => h.ip));
      const seen = [...Object.keys(lifecycles), ...mitigations.map(m => m.ipv4_src)]
        .filter(ip => ip && !known.has(ip));
      [...new Set(seen)].sort().forEach(ip => {
        const last = ip.split('.').pop();
        hosts.push({ id: `h${last}`, ip });
        known.add(ip);
      });
    }
    const numHosts = hosts.length;
    
    const generatedNodes = [];
    const generatedEdges = [];

    // Add switch (center)
    generatedNodes.push({
      id: switchId,
      position: { x: 250, y: 150 },
      data: { label: `OVS (${switchId})` },
      targetPosition: 'bottom',
      sourcePosition: 'top',
      style: { background: '#1e293b', color: '#fff', border: '1px solid #3b82f6', borderRadius: '8px', padding: '10px' }
    });

    // Add hosts around the switch
    hosts.forEach((host, index) => {
      // A host with a live DROP rule on the switch is shown as blocked even
      // though its lifecycle has already moved on to RECOVERY_MONITORING
      // (the engine does that as soon as the rule is installed). Otherwise
      // use the lifecycle state.
      const state = !host.ip ? 'UNKNOWN'
        : activeBlockedIps.has(host.ip) ? 'BLOCKED' : (lifecycles[host.ip] || 'TRUSTED');
      const isBlocked = state === 'BLOCKED';
      const isRecovery = state === 'RECOVERY_MONITORING';
      // With the captive portal on, a host without a session has no access.
      const signedOut = portalOn && host.ip && !usersByIp[host.ip];
      const idle = state === 'UNKNOWN' || signedOut;
      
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
      let userLabel = '';
      if (portalOn && host.ip) {
        userLabel = usersByIp[host.ip] ? `\n👤 ${usersByIp[host.ip]}` : '\n[NOT SIGNED IN]';
        if (signedOut && !isBlocked) border = '1px dashed #64748b';
      }

      generatedNodes.push({
        id: host.id,
        position: { x: xPos, y: yPos },
        data: { label: `Host ${host.id.replace(/^.*h/, '')}\n(${host.ip || 'no traffic yet'})${statusLabel}${userLabel}` },
        sourcePosition: 'top',
        targetPosition: 'bottom',
        style: { background: bg, color: '#fff', border, borderRadius: '4px', whiteSpace: 'pre-line' }
      });

      generatedEdges.push({
        id: `e-${host.id}-${switchId}`,
        source: host.id,
        target: switchId,
        type: 'smoothstep',
        animated: !isBlocked && !idle,
        style: { stroke: isBlocked ? '#ef4444' : (isRecovery ? '#f59e0b' : (idle ? '#64748b' : '#10b981')), strokeWidth: 2 },
        markerEnd: {
          type: MarkerType.ArrowClosed,
          color: isBlocked ? '#ef4444' : (isRecovery ? '#f59e0b' : (idle ? '#64748b' : '#10b981')),
        }
      });
    });

    if (portalHost) {
      generatedNodes.push({
        id: 'portal',
        position: { x: 250, y: 20 },
        data: { label: `Sign-in portal\n(${portalHost.ip})` },
        targetPosition: 'bottom',
        style: { background: '#1e1b4b', color: '#c7d2fe', border: '1px solid #6366f1', borderRadius: '8px', whiteSpace: 'pre-line' }
      });
      generatedEdges.push({
        id: `e-portal-${switchId}`,
        source: switchId,
        target: 'portal',
        type: 'straight',
        style: { stroke: '#6366f1', strokeWidth: 1.5, strokeDasharray: '4 3' },
      });
    }

    return { nodes: generatedNodes, edges: generatedEdges };
  }, [topologyConfig, activeBlockedIps, lifecycles, mitigations, portalOn, usersByIp]);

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
  if (topologyConfig.source === 'live' && !topologyConfig.switch) {
    return (
      <div style={{ padding: '20px', textAlign: 'center', color: '#aaa' }}>
        Controller is running, waiting for the Mininet switch to connect...
      </div>
    );
  }
  const hostCount = topologyConfig.hosts.filter(h => h.role !== 'portal').length;
  const sourceNote = topologyConfig.source === 'live'
    ? `Live from switch · ${hostCount} host${hostCount === 1 ? '' : 's'}`
    : 'From config.yaml (controller not reporting)';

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
      <Panel position="top-right" style={{ color: '#94a3b8', fontSize: '12px' }}>{sourceNote}</Panel>
    </ReactFlow>
  );
}
