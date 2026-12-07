import React from 'react';
import { Brain, ShieldCheck, Shield, ShieldAlert, BarChart3 } from 'lucide-react';

const PROTO_MAP = { 1: 'ICMP', 6: 'TCP', 17: 'UDP' };

function trustClass(state) {
  if (state === 'BLOCKED') return 'blocked';
  if (state === 'MONITOR') return 'monitor';
  return 'trusted';
}

function TrustIcon({ state }) {
  if (state === 'BLOCKED') return <ShieldAlert size={14} className="text-red" />;
  if (state === 'MONITOR') return <Shield size={14} className="text-yellow" />;
  return <ShieldCheck size={14} className="text-green" />;
}

export default function ShapPanel({ selectedEvent }) {
  // No event selected at all — never fall back to another event's explanation
  if (!selectedEvent) {
    return (
      <div className="panel-empty">
        Select an event from the traffic table to view
        its AI prediction and SHAP explanation.
      </div>
    );
  }

  if (selectedEvent.isDemo) {
    const proto = PROTO_MAP[selectedEvent.ip_proto] || (selectedEvent.ip_proto != null ? `${selectedEvent.ip_proto}` : 'TCP');
    const tier = selectedEvent.tier || (
      selectedEvent.status === 'DEMO_EXPIRED' ? 'EXPIRED' :
      selectedEvent.status === 'RULE_MONITOR' ? 'MONITOR' :
      selectedEvent.status === 'RULE_TRUSTED' ? 'TRUSTED' : 'BLOCK'
    );
    const tierColor = tier === 'BLOCK' ? '#f87171' : tier === 'MONITOR' ? '#facc15' : tier === 'EXPIRED' ? '#818cf8' : '#4ade80';

    return (
      <div className="shap-panel">
        <div className="shap-context">
          <span className="mono">{selectedEvent.ipv4_src || selectedEvent.eth_src || '—'}</span>
          <span className="text-muted">→</span>
          <span className="mono">{selectedEvent.ipv4_dst || 'All (Host Drop)'}</span>
          <span className="chip">{proto}</span>
          <span className="text-muted shap-time">
            #{selectedEvent.id ?? 'RULE'} · {new Date(selectedEvent.timestamp * 1000).toLocaleTimeString()}
          </span>
        </div>
        <div className="demo-notice-block" style={{ padding: '24px 16px', textAlign: 'center', background: '#1c1917', border: '1px solid #7f1d1d', borderRadius: '8px', marginTop: '16px' }}>
          <ShieldAlert size={36} className="text-red" style={{ margin: '0 auto 12px' }} />
          <h3 style={{ margin: '0 0 8px', color: '#f87171', fontSize: '15px' }}>Rule-Based Detection</h3>
          <p style={{ margin: '0 0 12px', color: '#fca5a5', fontWeight: 600, fontSize: '13px' }}>
            Rule-based detection: no AI model or SHAP explanation involved
          </p>
          <p style={{ margin: '0 0 12px', color: '#9ca3af', fontSize: '12px', lineHeight: 1.5 }}>
            State: <strong style={{ color: tierColor }}>{tier}</strong> · 
            Measured rates on switch PacketIns. The AI / ML pipeline was not invoked for this event.
          </p>
          {selectedEvent.evidence && (
            <div style={{ textAlign: 'left', background: '#292524', padding: '10px 14px', borderRadius: '6px', fontSize: '11px', color: '#d6d3d1', marginTop: '8px', border: '1px solid #44403c' }}>
              <div style={{ marginBottom: '4px' }}>
                <strong>Flows counted:</strong> {selectedEvent.evidence.flows_counted} in {selectedEvent.evidence.window_seconds}s (Threshold: {selectedEvent.evidence.threshold})
              </div>
              <div style={{ marginBottom: '4px' }}>
                <strong>Thresholds:</strong> Monitor: {selectedEvent.evidence.monitor_threshold ?? 10} · Block: {selectedEvent.evidence.block_threshold ?? 30}
              </div>
              <div style={{ marginBottom: '4px' }}>
                <strong>Breakdown:</strong> TCP: {selectedEvent.evidence.tcp_flows ?? 0} flows · UDP: {selectedEvent.evidence.udp_flows ?? 0} flows
              </div>
              <div>
                <strong>Endpoints:</strong> {selectedEvent.evidence.distinct_dst_ports} distinct dst port(s) · {selectedEvent.evidence.distinct_dst_ips} distinct dst IP(s)
              </div>
            </div>
          )}
        </div>
      </div>
    );
  }

  const evt = selectedEvent;
  const explanation = evt.shap_explanation || null;
  const proto = PROTO_MAP[evt.ip_proto] || (evt.ip_proto != null ? `${evt.ip_proto}` : '—');

  // AI assessment: prediction comes from the SHAP explanation when present.
  const prediction = explanation?.prediction;
  const isAttack = typeof prediction === 'string' && prediction.toLowerCase() === 'attack';
  const confidence = explanation?.confidence;
  const aiProb = typeof evt.ai_probability === 'number' ? evt.ai_probability : null;

  const topFeatures = Array.isArray(explanation?.top_features) ? explanation.top_features : [];
  const maxAbs = topFeatures.reduce(
    (acc, tf) => Math.max(acc, Math.abs(Number(tf.contribution) || 0)),
    0
  );

  const tClass = trustClass(evt.trust_state);

  return (
    <div className="shap-panel">
      <div className="shap-context">
        <span className="mono">{evt.ipv4_src || evt.eth_src}</span>
        <span className="text-muted">→</span>
        <span className="mono">{evt.ipv4_dst || evt.eth_dst}</span>
        <span className="chip">{proto}</span>
        <span className="text-muted shap-time">
          #{evt.id} · {new Date(evt.timestamp * 1000).toLocaleTimeString()}
        </span>
      </div>

      {/* --- AI assessment (ML model output) --- */}
      <div className="decision-block ai">
        <div className="decision-title">
          <Brain size={14} className="text-blue" />
          AI Assessment
          <span className="decision-hint">Random Forest output</span>
        </div>
        <div className="decision-grid">
          <div>
            <span className="label">Prediction</span>
            <span className={`value ${explanation ? (isAttack ? 'text-red' : 'text-green') : 'text-muted'}`}>
              {explanation ? (isAttack ? 'ATTACK' : 'NORMAL') : 'N/A'}
            </span>
          </div>
          <div>
            <span className="label">AI Probability (attack)</span>
            <span className="value">
              {aiProb !== null ? `${(aiProb * 100).toFixed(1)}%` : 'N/A'}
            </span>
          </div>
          {typeof confidence === 'number' && (
            <div>
              <span className="label">Model confidence</span>
              <span className="value">{(confidence * 100).toFixed(1)}%</span>
            </div>
          )}
        </div>
      </div>

      {/* --- Zero-Trust decision (risk engine output) --- */}
      <div className={`decision-block zt ${tClass}`}>
        <div className="decision-title">
          <TrustIcon state={evt.trust_state} />
          Zero-Trust Decision
          <span className="decision-hint">AI + context + history</span>
        </div>
        <div className="decision-grid">
          <div>
            <span className="label">Risk Score</span>
            <span className="value">
              {typeof evt.final_risk_score === 'number' ? evt.final_risk_score.toFixed(1) : 'N/A'}
            </span>
          </div>
          <div>
            <span className="label">Trust State</span>
            <span className={`badge ${tClass}`}>{evt.trust_state}</span>
          </div>
          <div>
            <span className="label">Action</span>
            <span className={`value ${tClass === 'blocked' ? 'text-red' : ''}`}>{evt.action}</span>
          </div>
        </div>
      </div>

      {/* --- SHAP explanation --- */}
      <div className="decision-block shap">
        <div className="decision-title">
          <BarChart3 size={14} className="text-blue" />
          SHAP Explanation
          <span className="decision-hint">Why the AI made this prediction</span>
        </div>

        {!explanation ? (
          <div className="panel-empty small">No SHAP explanation available for this event.</div>
        ) : (
          <>
            {explanation.human_explanation && (
              <p className="shap-human">{explanation.human_explanation}</p>
            )}

            {topFeatures.length > 0 && (
              <>
                <div className="shap-legend">
                  <span className="text-green">← Normal</span>
                  <span className="text-red">Attack →</span>
                </div>
                <div className="shap-list">
                  {topFeatures.map((tf, i) => {
                    const contribution = Number(tf.contribution) || 0;
                    const isPositive = contribution > 0;
                    // Half-width scale: the largest |contribution| spans 50% (one side)
                    const half = maxAbs > 0 ? (Math.abs(contribution) / maxAbs) * 50 : 0;

                    return (
                      <div key={`${tf.feature}-${i}`} className="shap-item">
                        <div className="shap-feature" title={tf.feature}>{tf.feature}</div>
                        <div className="shap-bar-container">
                          <div className="shap-zero" />
                          <div
                            className={`shap-bar ${isPositive ? 'pos' : 'neg'}`}
                            style={{
                              width: `${half}%`,
                              left: isPositive ? '50%' : `${50 - half}%`
                            }}
                          />
                        </div>
                        <div className={`shap-value ${isPositive ? 'text-red' : 'text-green'}`}>
                          {isPositive ? '+' : ''}{contribution.toFixed(4)}
                        </div>
                      </div>
                    );
                  })}
                </div>
              </>
            )}
          </>
        )}
      </div>
    </div>
  );
}