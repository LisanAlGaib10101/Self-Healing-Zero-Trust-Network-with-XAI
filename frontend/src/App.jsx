import React, { useState, useEffect } from 'react';
import { Shield, ShieldAlert, ShieldCheck, Activity } from 'lucide-react';
import {
  LineChart, Line, XAxis, YAxis, CartesianGrid, Tooltip, ResponsiveContainer
} from 'recharts';

// Use exact paths to child components when we create them
import TopologyMap from './components/TopologyMap';
import TrafficTable from './components/TrafficTable';
import ShapPanel from './components/ShapPanel';
import MitigationPanel from './components/MitigationPanel';
import PortalPanel from './components/PortalPanel';
import './App.css';

const MAX_ITEMS = 50;

const tsOf = (x) => {
  const t = Number(x && x.timestamp);
  return Number.isFinite(t) ? t : -Infinity;
};
const idOf = (x) => {
  const n = Number(x && x.id);
  return Number.isFinite(n) ? n : -Infinity;
};

// Canonical ordering for every record list (flows, events, mitigations):
// timestamp DESC, then id DESC as a deterministic tie-breaker, capped at MAX_ITEMS.
function sortEvents(items, limit = MAX_ITEMS) {
  return [...items]
    .sort((a, b) => (tsOf(b) - tsOf(a)) || (idOf(b) - idOf(a)))
    .slice(0, limit);
}

// Merge any number of record arrays, de-duplicate by id (later arrays win so a
// fresh SSE payload replaces a stale copy), then apply the canonical ordering.
// De-duplication matters: TrafficTable keys rows by id, and duplicate keys make
// React leave stale rows stuck in the DOM.
function mergeEvents(...lists) {
  const byId = new Map();
  const noId = [];
  for (const list of lists) {
    if (!Array.isArray(list)) continue;
    for (const item of list) {
      if (!item) continue;
      if (item.id === undefined || item.id === null) noId.push(item);
      else byId.set(item.id, item);
    }
  }
  return sortEvents([...byId.values(), ...noId]);
}

function App() {
  const [flows, setFlows] = useState([]);
  const [events, setEvents] = useState([]);
  const [mitigations, setMitigations] = useState([]);
  const [demoEvents, setDemoEvents] = useState([]);
  const [lifecycles, setLifecycles] = useState({});
  const [connectionStatus, setConnectionStatus] = useState('Connecting...');
  const [selectedEventId, setSelectedEventId] = useState(null);
  // Shared wall-clock (seconds) so time-dependent values (active mitigations,
  // countdowns, topology block state) re-evaluate every second even when no
  // new SSE data arrives.
  const [now, setNow] = useState(() => Date.now() / 1000);
  // Whole-database counters from /api/stats. The flow/event lists above only
  // hold the newest 50 records, so their lengths are not real totals.
  const [stats, setStats] = useState(null);
  // Captive portal sessions and events (/api/portal/sessions)
  const [portal, setPortal] = useState(null);

  useEffect(() => {
    const load = () => fetch('http://127.0.0.1:8000/api/portal/sessions')
      .then(r => r.json())
      .then(setPortal)
      .catch(() => {});
    load();
    const timer = setInterval(load, 2000);
    window.addEventListener('portal-event', load);
    return () => { clearInterval(timer); window.removeEventListener('portal-event', load); };
  }, []);

  useEffect(() => {
    const load = () => fetch('http://127.0.0.1:8000/api/stats')
      .then(r => r.json())
      .then(setStats)
      .catch(() => {});
    load();
    const timer = setInterval(load, 2000);
    return () => clearInterval(timer);
  }, []);

  useEffect(() => {
    const timer = setInterval(() => setNow(Date.now() / 1000), 1000);
    return () => clearInterval(timer);
  }, []);

  useEffect(() => {
    // Initial history fetch. Merge (never replace) so that any SSE records that
    // arrived before the fetch resolved are preserved, and the result is
    // globally ordered by the same helper as the live path.
    fetch('http://127.0.0.1:8000/api/flows')
      .then(r => r.json())
      .then(d => setFlows(prev => mergeEvents(d, prev)))
      .catch(e => console.error(e));

    fetch('http://127.0.0.1:8000/api/events')
      .then(r => r.json())
      .then(d => setEvents(prev => mergeEvents(d, prev)))
      .catch(e => console.error(e));

    fetch('http://127.0.0.1:8000/api/mitigations')
      .then(r => r.json())
      .then(d => setMitigations(prev => mergeEvents(d, prev)))
      .catch(e => console.error(e));

    fetch('http://127.0.0.1:8000/api/demo/events')
      .then(r => r.json())
      .then(d => setDemoEvents(prev => mergeEvents(d, prev)))
      .catch(e => console.error(e));

    // Setup SSE
    const evtSource = new EventSource("http://127.0.0.1:8000/api/stream");
    
    evtSource.onopen = () => setConnectionStatus('Connected');
    evtSource.onerror = () => setConnectionStatus('Disconnected');
    
    evtSource.addEventListener("flow", (e) => {
      const data = JSON.parse(e.data);
      setFlows(prev => mergeEvents(prev, [data]));
    });

    evtSource.addEventListener("decision", (e) => {
      const data = JSON.parse(e.data);
      setEvents(prev => mergeEvents(prev, [data]));
      // Auto-focus the newest decision so its SHAP explanation is shown immediately
      if (data && data.id !== undefined && data.id !== null) {
        setSelectedEventId(data.id);
      }
    });

    evtSource.addEventListener("mitigation", (e) => {
      const data = JSON.parse(e.data);
      setMitigations(prev => mergeEvents(prev, [data]));
    });

    evtSource.addEventListener("demo", (e) => {
      const data = JSON.parse(e.data);
      setDemoEvents(prev => mergeEvents(prev, [data]));
    });

    evtSource.addEventListener("portal", () => {
      // Sign-in, expiry or revocation: refresh the session list now.
      window.dispatchEvent(new Event('portal-event'));
    });

    evtSource.addEventListener("lifecycle", (e) => {
      const data = JSON.parse(e.data);
      if (data.ipv4_src) {
        setLifecycles(prev => ({ ...prev, [data.ipv4_src]: data.state }));
      }
    });

    return () => {
      evtSource.close();
    };
  }, []);

  // Compute metrics (Phase 5: KPI Correctness + Demo Mode v2 & v3)
  // Active = APPLIED (AI block) or DEMO_APPLIED (demo-mode rule) and timeout not elapsed
  const isMitigationActive = (m) => {
    if (m.status !== 'APPLIED' && m.status !== 'DEMO_APPLIED') return false;
    if (now >= (m.timestamp + m.hard_timeout)) return false;
    const hasExpiredRecord = mitigations.some(
      other => (other.status === 'EXPIRED' || other.status === 'DEMO_EXPIRED') &&
               other.ipv4_src === m.ipv4_src &&
               other.timestamp >= m.timestamp
    );
    return !hasExpiredRecord;
  };

  const activeMitigations = mitigations.filter(isMitigationActive).length;
  const isEnforcing = activeMitigations > 0;

  // Active blocked hosts for dimming AI rows in the traffic table
  const activeBlockedHosts = mitigations
    .filter(m => m.status === 'DEMO_APPLIED' && isMitigationActive(m))
    .map(m => m.ipv4_src)
    .filter(Boolean);

  // Threats blocked in current session: AI BLOCK decisions + active demo blocks (expire consistently)
  const activeDemoBlocks = mitigations.filter(m => m.status === 'DEMO_APPLIED' && isMitigationActive(m)).length;
  const recentThreats = events.filter(e => e.action === 'BLOCK').length + activeDemoBlocks;
  
  // Aggregate Risk over Time (last 20 events)
  const riskTimeline = [...events].reverse().map(e => ({
    time: new Date(e.timestamp * 1000).toLocaleTimeString(),
    risk: e.final_risk_score
  }));

  const selectedEvent = (() => {
    if (selectedEventId === null) return null;
    if (typeof selectedEventId === 'string' && selectedEventId.startsWith('demo-')) {
      const d = demoEvents.find(item => `demo-${item.id ?? (item.source || item.ipv4_src) + '-' + item.timestamp}` === selectedEventId || `demo-${item.id ?? item.timestamp}` === selectedEventId);
      if (d) {
        return {
          id: d.id ?? d.timestamp,
          timestamp: d.timestamp,
          ipv4_src: d.source || d.ipv4_src,
          ipv4_dst: d.ipv4_dst || 'All (Lab Subnet)',
          ip_proto: d.ip_proto || (d.evidence && d.evidence.udp_flows > 0 ? 17 : 6),
          isDemo: true,
          status: d.status,
          tier: d.tier,
          evidence: d.evidence,
          timeline: d.timeline,
          reason: d.reason,
        };
      }
      const m = mitigations.find(item => `demo-${item.id ?? item.timestamp}` === selectedEventId);
      if (!m) return null;
      return {
        id: m.id,
        timestamp: m.timestamp,
        ipv4_src: m.ipv4_src,
        ipv4_dst: m.ipv4_dst,
        ip_proto: m.ip_proto || 6,
        isDemo: true,
        status: m.status,
        evidence: m.evidence,
        timeline: m.timeline,
        reason: m.reason,
      };
    }
    return events.find(e => e.id === selectedEventId) || null;
  })();

  return (
    <div className="dashboard">
      <header className="header">
        <div className="brand">
          <ShieldAlert size={28} className="text-red" />
          <h1>Zero-Trust Self-Healing Dashboard</h1>
        </div>
        <div className="status-badge">
          <span className={`dot ${connectionStatus === 'Connected' ? 'green' : 'red'}`}></span>
          {connectionStatus}
        </div>
      </header>

      <main className="grid-layout">
        
        {/* KPI Cards */}
        <section className="kpi-row">
          <div className="card kpi">
            <Activity className="icon text-blue" />
            <div className="kpi-info">
              <h3>Active Flows</h3>
              <p>{stats ? stats.active_flows : flows.length}</p>
            </div>
          </div>
          <div className="card kpi">
            <Shield className="icon text-yellow" />
            <div className="kpi-info">
              <h3>Analyzed Events</h3>
              <p>{stats ? stats.analyzed_events : events.length}</p>
            </div>
          </div>
          <div className="card kpi">
            <ShieldAlert className="icon text-red" />
            <div className="kpi-info">
              <h3>Blocks Applied</h3>
              <p>{stats ? stats.blocks_applied + activeDemoBlocks : recentThreats}</p>
            </div>
          </div>
          <div
            id="kpi-active-mitigations"
            className={`card kpi ${isEnforcing ? 'kpi-enforcing' : 'kpi-clear'}`}
          >
            {isEnforcing
              ? <ShieldAlert className="icon text-red" />
              : <ShieldCheck className="icon text-green" />}
            <div className="kpi-info">
              <h3>Active Mitigations</h3>
              <p>{activeMitigations}</p>
              <span className="kpi-sub">
                {isEnforcing ? 'Block enforced on switch' : 'No active blocks'}
              </span>
            </div>
          </div>
        </section>

        <div className="middle-row">
          {/* Topology */}
          <section className="card map-card">
            <h2>Network Topology</h2>
            <div className="map-container">
              <TopologyMap mitigations={mitigations} lifecycles={lifecycles} now={now} portal={portal} />
            </div>
          </section>

          {/* Captive portal */}
          <section className="card portal-card">
            <h2>Identity &amp; Sessions</h2>
            <PortalPanel portal={portal} now={now} />
          </section>

          {/* Risk Chart */}
          <section className="card chart-card">
            <h2>Risk Timeline</h2>
            <div className="chart-container">
              <ResponsiveContainer width="100%" height="100%">
                <LineChart data={riskTimeline}>
                  <CartesianGrid strokeDasharray="3 3" stroke="#333" />
                  <XAxis dataKey="time" stroke="#aaa" minTickGap={24} tick={{ fontSize: 11 }} />
                  <YAxis domain={[0, 100]} stroke="#aaa" width={32} tick={{ fontSize: 11 }} />
                  <Tooltip contentStyle={{ backgroundColor: '#1e1e1e', borderColor: '#333' }} />
                  <Line type="monotone" dataKey="risk" stroke="#ff4d4d" strokeWidth={2} dot={false} isAnimationActive={false} />
                </LineChart>
              </ResponsiveContainer>
            </div>
          </section>
        </div>

        <div className="bottom-row">
           <section className="card flex-2">
             <h2>Live Traffic &amp; Security Events</h2>
             <TrafficTable
               flows={flows}
               events={events}
               mitigations={mitigations}
               demoEvents={demoEvents}
               activeBlockedHosts={activeBlockedHosts}
               selectedEventId={selectedEventId}
               onSelectEvent={setSelectedEventId}
             />
           </section>
           
           <section className="card flex-1">
             <h2>AI Decision &amp; SHAP Explanation</h2>
             <ShapPanel selectedEvent={selectedEvent} />
           </section>
           
           <section className="card flex-1">
             <h2>Self-Healing Mitigations</h2>
             <MitigationPanel mitigations={mitigations} now={now} />
           </section>
        </div>

      </main>
    </div>
  );
}

export default App;