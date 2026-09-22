import React, { useState, useEffect } from 'react';
import { Shield, ShieldAlert, ShieldCheck, Activity, Network, Clock } from 'lucide-react';
import { 
  LineChart, Line, XAxis, YAxis, CartesianGrid, Tooltip, Legend, ResponsiveContainer,
  BarChart, Bar, Cell
} from 'recharts';

// Use exact paths to child components when we create them
import TopologyMap from './components/TopologyMap';
import TrafficTable from './components/TrafficTable';
import ShapPanel from './components/ShapPanel';
import MitigationPanel from './components/MitigationPanel';
import './App.css';

function App() {
  const [flows, setFlows] = useState([]);
  const [events, setEvents] = useState([]);
  const [mitigations, setMitigations] = useState([]);
  const [connectionStatus, setConnectionStatus] = useState('Connecting...');

  useEffect(() => {
    // Initial fetch
    fetch('http://127.0.0.1:8000/api/flows')
      .then(r => r.json())
      .then(d => setFlows(d))
      .catch(e => console.error(e));

    fetch('http://127.0.0.1:8000/api/events')
      .then(r => r.json())
      .then(d => setEvents(d))
      .catch(e => console.error(e));

    fetch('http://127.0.0.1:8000/api/mitigations')
      .then(r => r.json())
      .then(d => setMitigations(d))
      .catch(e => console.error(e));

    // Setup SSE
    const evtSource = new EventSource("http://127.0.0.1:8000/api/stream");
    
    evtSource.onopen = () => setConnectionStatus('Connected');
    evtSource.onerror = () => setConnectionStatus('Disconnected');
    
    evtSource.addEventListener("flow", (e) => {
      const data = JSON.parse(e.data);
      setFlows(prev => [data, ...prev].slice(0, 50));
    });

    evtSource.addEventListener("decision", (e) => {
      const data = JSON.parse(e.data);
      setEvents(prev => [data, ...prev].slice(0, 50));
    });

    evtSource.addEventListener("mitigation", (e) => {
      const data = JSON.parse(e.data);
      setMitigations(prev => [data, ...prev].slice(0, 50));
    });

    return () => {
      evtSource.close();
    };
  }, []);

  // Compute metrics
  const activeMitigations = mitigations.filter(m => m.status === 'APPLIED').length;
  const recentThreats = events.filter(e => e.action === 'BLOCK').length;
  
  // Aggregate Risk over Time (last 20 events)
  const riskTimeline = [...events].reverse().map(e => ({
    time: new Date(e.timestamp * 1000).toLocaleTimeString(),
    risk: e.final_risk_score
  }));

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
              <h3>Active Flows (50)</h3>
              <p>{flows.length}</p>
            </div>
          </div>
          <div className="card kpi">
            <Shield className="icon text-yellow" />
            <div className="kpi-info">
              <h3>Analyzed Events</h3>
              <p>{events.length}</p>
            </div>
          </div>
          <div className="card kpi">
            <ShieldAlert className="icon text-red" />
            <div className="kpi-info">
              <h3>Threats Blocked</h3>
              <p>{recentThreats}</p>
            </div>
          </div>
          <div className="card kpi">
            <Network className="icon text-green" />
            <div className="kpi-info">
              <h3>Active Mitigations</h3>
              <p>{activeMitigations}</p>
            </div>
          </div>
        </section>

        <div className="middle-row">
          {/* Topology */}
          <section className="card map-card">
            <h2>Network Topology</h2>
            <div className="map-container">
              <TopologyMap mitigations={mitigations} />
            </div>
          </section>

          {/* Risk Chart */}
          <section className="card chart-card">
            <h2>Risk Timeline</h2>
            <div className="chart-container">
              <ResponsiveContainer width="100%" height="100%">
                <LineChart data={riskTimeline}>
                  <CartesianGrid strokeDasharray="3 3" stroke="#333" />
                  <XAxis dataKey="time" stroke="#aaa" />
                  <YAxis domain={[0, 100]} stroke="#aaa" />
                  <Tooltip contentStyle={{ backgroundColor: '#1e1e1e', borderColor: '#333' }} />
                  <Line type="monotone" dataKey="risk" stroke="#ff4d4d" strokeWidth={2} dot={false} />
                </LineChart>
              </ResponsiveContainer>
            </div>
          </section>
        </div>

        <div className="bottom-row">
           <section className="card flex-2">
             <h2>Live Traffic & Security Events</h2>
             <TrafficTable flows={flows} events={events} />
           </section>
           
           <section className="card flex-1">
             <h2>SHAP Explanation</h2>
             <ShapPanel events={events} />
           </section>
           
           <section className="card flex-1">
             <h2>Active Mitigations</h2>
             <MitigationPanel mitigations={mitigations} />
           </section>
        </div>

      </main>
    </div>
  );
}

export default App;
