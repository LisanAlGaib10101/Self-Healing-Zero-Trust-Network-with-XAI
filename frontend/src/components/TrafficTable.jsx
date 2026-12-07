import React, { useState } from 'react';
import { Shield, ShieldAlert, ShieldCheck } from 'lucide-react';
import { aggregateNotEvaluatedFlows } from '../utils/flowAggregation';

export { aggregateNotEvaluatedFlows };

export default function TrafficTable({
  flows = [],
  events = [],
  mitigations = [],
  demoEvents = [],
  activeBlockedHosts = [],
  selectedEventId,
  onSelectEvent,
}) {
  const [showAiRows, setShowAiRows] = useState(true);
  const [showIndividualNotEvaluated, setShowIndividualNotEvaluated] = useState(false);
  const protoMap = { 1: 'ICMP', 6: 'TCP', 17: 'UDP' };

  // Lifecycle badge styling (lifecycle_state is an optional additive DECISION field)
  const lifecycleClass = {
    UNKNOWN: 'unknown', TRUSTED: 'trusted', MONITORING: 'monitor',
    BLOCKED: 'blocked', RECOVERY_MONITORING: 'monitor', RECOVERED: 'trusted',
  };

  const formatEvidence = (ev) => {
    if (!ev) return 'Rule-based rate measurement (not AI)';
    const flows = ev.flows_counted ?? '—';
    const thresh = ev.threshold ?? (ev.monitor_threshold || ev.block_threshold || '—');
    const win = ev.window_seconds ?? 3;
    const tcp = ev.tcp_flows ?? 0;
    const udp = ev.udp_flows ?? 0;
    const ports = ev.distinct_dst_ports ?? 0;
    const ips = ev.distinct_dst_ips ?? 0;
    return `Evidence: ${flows}/${thresh} flows in ${win}s (TCP: ${tcp}, UDP: ${udp}, Dst ports: ${ports}, Dst IPs: ${ips}) · not AI`;
  };

  // Filter out ARP and non-IPv4 flows. Only keep ICMP, TCP, UDP (1, 6, 17)
  const validFlows = flows.filter(f => f.ipv4_src && f.ipv4_dst && [1, 6, 17].includes(f.ip_proto));

  const displayItems = validFlows.map(flow => {
    // Find matching decision event precisely using deterministic flow_id
    const event = flow.flow_id 
      ? events.find(e => e.flow_id === flow.flow_id)
      : events.find(e => 
          e.ipv4_src === flow.ipv4_src && 
          e.ipv4_dst === flow.ipv4_dst && 
          e.ip_proto === flow.ip_proto &&
          e.timestamp >= flow.timestamp
        );

    return {
      id: `flow-${flow.id}`,
      timestamp: flow.timestamp,
      ipv4_src: flow.ipv4_src,
      ipv4_dst: flow.ipv4_dst,
      ip_proto: flow.ip_proto,
      ai_probability: event ? event.ai_probability : null,
      final_risk_score: event ? event.final_risk_score : null,
      trust_state: event ? event.trust_state : 'NOT EVALUATED',
      action: event ? event.action : '—',
      shap_explanation: event ? event.shap_explanation : null,
      lifecycle_state: event ? event.lifecycle_state : null,
      clean_streak: event ? event.clean_streak : null,
      eventId: event ? event.id : null,
      isDemo: false,
      isRule: false,
    };
  });

  // Separate evaluated AI items from not-evaluated / ICMP items
  const evaluatedAiItems = [];
  const notEvaluatedItems = [];
  for (const item of displayItems) {
    if (item.trust_state === 'NOT EVALUATED' || item.ip_proto === 1) {
      notEvaluatedItems.push(item);
    } else {
      evaluatedAiItems.push(item);
    }
  }

  // Collapse NOT EVALUATED flow rows into 5-second buckets unless toggle is enabled
  const flowRows = showIndividualNotEvaluated
    ? displayItems
    : [...evaluatedAiItems, ...aggregateNotEvaluatedFlows(notEvaluatedItems, protoMap)];

  // Demo events from mitigations (rule-based deterministic blocks/expiries)
  const demoItems = (mitigations || [])
    .filter(m => m && (m.status === 'DEMO_APPLIED' || m.status === 'DEMO_EXPIRED'))
    .map(m => {
      const isBlock = m.status === 'DEMO_APPLIED';
      const eventKey = `demo-${m.id ?? m.timestamp}`;
      return {
        id: eventKey,
        timestamp: m.timestamp,
        ipv4_src: m.ipv4_src,
        ipv4_dst: m.ipv4_dst || 'All (Host Drop)',
        ip_proto: m.ip_proto || 6,
        ai_probability: null,
        final_risk_score: null,
        trust_state: isBlock ? 'RULE-BASED BLOCK (not AI)' : 'RULE-BASED EXPIRED (not AI)',
        action: isBlock ? 'BLOCK' : 'ALLOW',
        shap_explanation: null,
        lifecycle_state: null,
        clean_streak: null,
        eventId: eventKey,
        isDemo: true,
        isRule: true,
        status: m.status,
        evidence: m.evidence,
        stateClass: isBlock ? 'blocked' : 'expired',
      };
    });

  // Rule tier events (RULE_TRUSTED, RULE_MONITOR, DEMO_DETECTION)
  const ruleItems = (demoEvents || []).map(d => {
    const eventKey = `demo-${d.id ?? (d.source || d.ipv4_src) + '-' + d.timestamp}`;
    const tier = d.tier || (d.status === 'RULE_MONITOR' ? 'MONITOR' : d.status === 'DEMO_DETECTION' ? 'BLOCK' : 'TRUSTED');
    let trustLabel = 'RULE-BASED TRUSTED (not AI)';
    let action = 'ALLOW';
    let statusClass = 'trusted';
    if (tier === 'MONITOR') {
      trustLabel = 'RULE-BASED MONITOR (not AI)';
      action = 'MONITOR';
      statusClass = 'monitor';
    } else if (tier === 'BLOCK') {
      trustLabel = 'RULE-BASED BLOCK (not AI)';
      action = 'BLOCK';
      statusClass = 'blocked';
    }

    return {
      id: eventKey,
      timestamp: d.timestamp,
      ipv4_src: d.source || d.ipv4_src,
      ipv4_dst: d.ipv4_dst || 'All (Lab Subnet)',
      ip_proto: d.ip_proto || (d.evidence && d.evidence.udp_flows > 0 ? 17 : 6),
      ai_probability: null,
      final_risk_score: null,
      trust_state: trustLabel,
      action: action,
      shap_explanation: null,
      lifecycle_state: null,
      clean_streak: null,
      eventId: eventKey,
      isDemo: true,
      isRule: true,
      status: d.status,
      evidence: d.evidence,
      stateClass: statusClass,
    };
  });

  // Sort all items by timestamp descending
  const allItems = [...flowRows, ...demoItems, ...ruleItems];
  allItems.sort((a, b) => b.timestamp - a.timestamp);
  const filteredItems = showAiRows ? allItems : allItems.filter(item => item.isRule);
  const finalDisplay = filteredItems.slice(0, 50);

  return (
    <div className="table-container">
      <div className="table-header-controls">
        <label className="table-toggle-label ai-toggle-label">
          <input
            type="checkbox"
            checked={showIndividualNotEvaluated}
            onChange={(e) => setShowIndividualNotEvaluated(e.target.checked)}
          />
          <span>Show individual not-evaluated flows</span>
        </label>
        <label className="table-toggle-label ai-toggle-label">
          <input
            type="checkbox"
            checked={showAiRows}
            onChange={(e) => setShowAiRows(e.target.checked)}
          />
          <span>Show AI rows</span>
        </label>
      </div>
      <table>
        <thead>
          <tr>
            <th>Time</th>
            <th>Source</th>
            <th>Src IP</th>
            <th>Dst IP</th>
            <th>Proto</th>
            <th>AI Prob</th>
            <th>Risk</th>
            <th>Trust State</th>
            <th>Action</th>
          </tr>
        </thead>
        <tbody>
          {finalDisplay.map((evt, index) => {
            const time = new Date(evt.timestamp * 1000).toLocaleTimeString();

            let stateClass = evt.stateClass || 'trusted';
            let icon = <ShieldCheck size={16} className="text-green" />;
            
            if (evt.isRule) {
              if (evt.stateClass === 'blocked' || evt.status === 'DEMO_APPLIED') {
                stateClass = 'blocked';
                icon = <ShieldAlert size={16} className="text-red" />;
              } else if (evt.stateClass === 'monitor' || evt.status === 'RULE_MONITOR') {
                stateClass = 'monitor';
                icon = <Shield size={16} className="text-yellow" />;
              } else if (evt.stateClass === 'expired' || evt.status === 'DEMO_EXPIRED') {
                stateClass = 'expired';
                icon = <ShieldCheck size={16} className="text-blue" />;
              } else {
                stateClass = 'trusted';
                icon = <ShieldCheck size={16} className="text-green" />;
              }
            } else if (evt.isSummary || evt.trust_state === 'NOT EVALUATED') {
              stateClass = 'na';
              icon = <Shield size={16} className="text-gray-500" />;
            } else if (evt.trust_state === 'MONITOR') {
              stateClass = 'monitor';
              icon = <Shield size={16} className="text-yellow" />;
            } else if (evt.trust_state === 'BLOCKED') {
              stateClass = 'blocked';
              icon = <ShieldAlert size={16} className="text-red" />;
            }

            const proto = protoMap[evt.ip_proto] || (evt.ip_proto ? String(evt.ip_proto) : '—');
            const isSelected = evt.eventId != null && evt.eventId === selectedEventId;
            const hasShap = evt.shap_explanation != null;
            const aiProbability = Number(evt.ai_probability) || 0;
            const risk = Number(evt.final_risk_score) || 0;

            const isDimmed = !evt.isRule && (
              activeBlockedHosts.includes(evt.ipv4_src) || activeBlockedHosts.includes(evt.ipv4_dst)
            );

            const evidenceTooltip = evt.isRule ? formatEvidence(evt.evidence) : (evt.isSummary ? evt.trust_state : undefined);

            return (
              <tr 
                key={evt.id} 
                className={`security-event-row row-${stateClass} ${isSelected ? 'selected-row' : ''} ${isDimmed ? 'dimmed-row' : ''} ${index === 0 ? 'latest-event' : ''}`}
                title={isDimmed ? `Host ${evt.ipv4_src || evt.ipv4_dst} is under active rule-based block` : undefined}
                onClick={() => {
                  if (evt.eventId != null && onSelectEvent) {
                    onSelectEvent(evt.eventId);
                  }
                }}
              >
                <td className="event-time">
                  {index === 0 && <span className="new-event-dot" />}
                  {time}
                </td>
                <td>
                  <span className={`source-badge ${evt.isRule ? 'source-rule' : evt.isSummary ? 'source-na' : 'source-ai'}`}>
                    {evt.isRule ? 'RULE' : evt.isSummary ? 'FLOW' : 'AI'}
                  </span>
                </td>
                <td className="ip-cell mono">{evt.ipv4_src || evt.eth_src || '—'}</td>
                <td className="ip-cell mono">{evt.ipv4_dst || evt.eth_dst || '—'}</td>
                <td>
                  <span className="protocol-badge">{proto}</span>
                </td>
                <td>
                  {evt.ai_probability === null ? 'N/A' : `${(aiProbability * 100).toFixed(1)}%`}
                </td>
                <td className={`risk-value ${stateClass}`}>
                  {evt.final_risk_score === null ? 'N/A' : risk.toFixed(1)}
                </td>
                <td>
                  <div className="state-cell" title={evidenceTooltip}>
                    {icon}
                    <span className={`badge ${stateClass}`} title={evidenceTooltip}>
                      {evt.trust_state}
                    </span>
                    {evt.isRule && evt.evidence && (
                      <span className="evidence-pill" title={evidenceTooltip}>
                        {evt.evidence.flows_counted}/{evt.evidence.threshold ?? (evt.evidence.monitor_threshold || evt.evidence.block_threshold || '—')}
                      </span>
                    )}
                    {evt.lifecycle_state && (
                      <span
                        className={`badge lifecycle-badge ${lifecycleClass[evt.lifecycle_state] || 'na'}`}
                        title={`Endpoint lifecycle: ${evt.lifecycle_state} (clean streak ${evt.clean_streak ?? 0})`}
                      >
                        {evt.lifecycle_state.replace('_', ' ')}
                      </span>
                    )}
                    {hasShap && <span className="shap-indicator" title="SHAP explanation available">◆</span>}
                  </div>
                </td>
                <td className={stateClass === 'blocked' ? 'action-block' : 'action-normal'}>
                  {evt.action}
                </td>
              </tr>
            );
          })}
          {finalDisplay.length === 0 && (
            <tr>
              <td colSpan="9" className="table-empty">
                <Shield size={22} />
                <span>Waiting for network traffic...</span>
              </td>
            </tr>
          )}
        </tbody>
      </table>
    </div>
  );
}