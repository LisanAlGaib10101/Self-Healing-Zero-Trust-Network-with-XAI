import React, { useMemo } from 'react';
import ReactFlow, { Background, Controls, MarkerType } from 'reactflow';
import 'reactflow/dist/style.css';

// For prototype, we use the known Mininet basic_topology.py layout
// (h1 - s1 - h2, h3)

const initialNodes = [
  { id: 's1', position: { x: 250, y: 150 }, data: { label: 'OVS (s1)' }, style: { background: '#1e293b', color: '#fff', border: '1px solid #3b82f6', borderRadius: '8px', padding: '10px' } },
  { id: 'h1', position: { x: 50, y: 50 }, data: { label: 'Host 1\n(10.0.0.1)' }, style: { background: '#0f172a', color: '#fff', border: '1px solid #475569', borderRadius: '4px' } },
  { id: 'h2', position: { x: 450, y: 50 }, data: { label: 'Host 2\n(10.0.0.2)' }, style: { background: '#0f172a', color: '#fff', border: '1px solid #475569', borderRadius: '4px' } },
  { id: 'h3', position: { x: 250, y: 300 }, data: { label: 'Host 3\n(10.0.0.3)' }, style: { background: '#0f172a', color: '#fff', border: '1px solid #475569', borderRadius: '4px' } },
];

const initialEdges = [
  { id: 'e1-s1', source: 'h1', target: 's1', type: 'smoothstep' },
  { id: 'e2-s1', source: 'h2', target: 's1', type: 'smoothstep' },
  { id: 'e3-s1', source: 'h3', target: 's1', type: 'smoothstep' },
];

export default function TopologyMap({ mitigations }) {
  // If there is an active mitigation involving an IP, we turn the edge red to indicate it is blocked
  const activeBlockedIps = useMemo(() => {
    const now = Date.now() / 1000;
    const active = mitigations.filter(m => (now - m.timestamp) < m.hard_timeout);
    
    const blockedSet = new Set();
    active.forEach(m => {
      if (m.ipv4_src) blockedSet.add(m.ipv4_src);
      if (m.ipv4_dst) blockedSet.add(m.ipv4_dst);
    });
    return blockedSet;
  }, [mitigations]);

  const edges = useMemo(() => {
    return initialEdges.map(edge => {
      const isBlocked = 
        (edge.source === 'h1' && activeBlockedIps.has('10.0.0.1')) ||
        (edge.source === 'h2' && activeBlockedIps.has('10.0.0.2')) ||
        (edge.source === 'h3' && activeBlockedIps.has('10.0.0.3'));
        
      return {
        ...edge,
        animated: !isBlocked,
        style: { stroke: isBlocked ? '#ef4444' : '#10b981', strokeWidth: 2 },
        markerEnd: {
          type: MarkerType.ArrowClosed,
          color: isBlocked ? '#ef4444' : '#10b981',
        },
      };
    });
  }, [activeBlockedIps]);

  const nodes = useMemo(() => {
    return initialNodes.map(node => {
      let isBlocked = false;
      if (node.id === 'h1' && activeBlockedIps.has('10.0.0.1')) isBlocked = true;
      if (node.id === 'h2' && activeBlockedIps.has('10.0.0.2')) isBlocked = true;
      if (node.id === 'h3' && activeBlockedIps.has('10.0.0.3')) isBlocked = true;
      
      if (isBlocked) {
        return {
          ...node,
          style: { ...node.style, border: '2px solid #ef4444', background: '#450a0a' }
        };
      }
      return node;
    });
  }, [activeBlockedIps]);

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
