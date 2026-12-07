export function aggregateNotEvaluatedFlows(items, protoMap = { 1: 'ICMP', 6: 'TCP', 17: 'UDP' }) {
  const groups = new Map();

  for (const item of items) {
    const src = item.ipv4_src || item.eth_src || '—';
    const dst = item.ipv4_dst || item.eth_dst || '—';
    const protoNum = item.ip_proto || 0;
    const bucket = Math.floor((Number(item.timestamp) || 0) / 5) * 5;
    const key = `${src}|${dst}|${protoNum}|${bucket}`;

    if (!groups.has(key)) {
      groups.set(key, {
        src,
        dst,
        protoNum,
        bucket,
        count: 0,
        maxTimestamp: Number(item.timestamp) || 0,
      });
    }

    const g = groups.get(key);
    g.count += 1;
    if ((Number(item.timestamp) || 0) > g.maxTimestamp) {
      g.maxTimestamp = Number(item.timestamp) || 0;
    }
  }

  const summaries = [];
  for (const [key, g] of groups.entries()) {
    const protoName = protoMap[g.protoNum] || (g.protoNum ? String(g.protoNum) : '—');
    const countStr = g.count === 1 ? '1 flow' : `${g.count} flows`;
    summaries.push({
      id: `summary-${g.src}-${g.dst}-${g.protoNum}-${g.bucket}`,
      timestamp: g.maxTimestamp,
      ipv4_src: g.src,
      ipv4_dst: g.dst,
      ip_proto: g.protoNum,
      ai_probability: null,
      final_risk_score: null,
      trust_state: `${countStr} not evaluated (${protoName}, ${g.src} -> ${g.dst})`,
      action: '—',
      shap_explanation: null,
      lifecycle_state: null,
      clean_streak: null,
      eventId: null,
      isDemo: false,
      isRule: false,
      isSummary: true,
      summaryCount: g.count,
      stateClass: 'na',
    });
  }

  return summaries;
}
