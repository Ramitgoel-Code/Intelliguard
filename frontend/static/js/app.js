/**
 * IntelliGuard Frontend Application
 * Connects to the Flask/SocketIO backend and renders real-time threat data
 */

// ── State ──────────────────────────────────────────────────────────────────
let threats = [];
let selectedThreat = null;
let socket = null;
let trafficChart = null;
let donutChart = null;
let startTime = Date.now();
let packetCountStart = 0;
let lastPacketCount = 0;
let sevBreakdown = { critical: 0, high: 0, medium: 0, low: 0 };

const FEATURES = [
  'packet_size','ttl','src_port','dst_port','payload_length',
  'packets_per_second','bytes_per_second','connection_duration',
  'same_src_count','failed_auth_count','payload_entropy'
];
const FEATURE_DEFAULTS = {
  packet_size:512, ttl:64, src_port:45000, dst_port:80, payload_length:400,
  packets_per_second:10, bytes_per_second:5000, connection_duration:5,
  same_src_count:3, failed_auth_count:0, payload_entropy:4.5,
  protocol_tcp:1, protocol_udp:0, protocol_icmp:0,
  flags_syn:0, flags_ack:1, flags_fin:0, flags_rst:0,
  unique_ports_scanned:1, same_dst_count:5
};

// ── Init ───────────────────────────────────────────────────────────────────
window.addEventListener('DOMContentLoaded', () => {
  startClock();
  initSocket();
  initCharts();
  buildFeatureGrid();
  loadInitialData();
  startUptimeCounter();
  startSystemPoller();
});

// ── Clock ──────────────────────────────────────────────────────────────────
function startClock() {
  const el = document.getElementById('clock');
  setInterval(() => {
    el.textContent = new Date().toTimeString().slice(0, 8) + ' UTC';
  }, 1000);
}

// ── Uptime ─────────────────────────────────────────────────────────────────
function startUptimeCounter() {
  setInterval(() => {
    const s = Math.floor((Date.now() - startTime) / 1000);
    const h = String(Math.floor(s / 3600)).padStart(2, '0');
    const m = String(Math.floor((s % 3600) / 60)).padStart(2, '0');
    const sec = String(s % 60).padStart(2, '0');
    document.getElementById('stat-uptime').textContent = `${h}:${m}:${sec}`;
  }, 1000);
}

// ── System poller ─────────────────────────────────────────────────────────
function startSystemPoller() {
  const poll = async () => {
    try {
      const r = await fetch('/api/system');
      const d = await r.json();
      document.getElementById('stat-cpu').textContent = d.cpu_percent.toFixed(0) + '%';
      document.getElementById('stat-mem').textContent = d.memory_percent.toFixed(0) + '%';
    } catch (_) {}
  };
  poll();
  setInterval(poll, 5000);
}

// ── Socket ─────────────────────────────────────────────────────────────────
function initSocket() {
  socket = io({ transports: ['websocket', 'polling'] });

  socket.on('connect', () => {
    setConnStatus(true);
    addLog('g', '[WS] Connected to IntelliGuard server');
  });

  socket.on('disconnect', () => {
    setConnStatus(false);
    addLog('c', '[WS] Disconnected from server — reconnecting...');
  });

  socket.on('initial_data', (data) => {
    if (data.threats) {
      threats = data.threats;
      renderThreats();
    }
    if (data.stats) updateStats(data.stats);
    addLog('i', `[AI] Engine loaded — model accuracy ${data.model?.accuracy || 98.7}%`);
    addLog('g', `[INFO] ${data.threats?.length || 0} historical threats loaded`);
  });

  socket.on('new_threat', (threat) => {
    threats.unshift(threat);
    if (threats.length > 200) threats.pop();
    renderThreats();
    updateSevBreakdown(threat);
    updateDonut();
    addLog(sevToLogClass(threat.severity), `[${threat.severity.toUpperCase()}] ${threat.attack_type} from ${threat.src_ip} (${threat.confidence}% confidence)`);
    
    if (threat.severity === 'critical') {
      flashHeader();
    }
  });

  socket.on('stats_update', updateStats);
  socket.on('threats_cleared', () => { threats = []; renderThreats(); updateDonut(); });
}

function setConnStatus(connected) {
  const el = document.getElementById('conn-status');
  if (connected) {
    el.innerHTML = '<span class="dot green"></span>CONNECTED';
    el.classList.add('connected');
  } else {
    el.innerHTML = '<span class="dot red"></span>DISCONNECTED';
    el.classList.remove('connected');
  }
}

// ── Load Initial Data ──────────────────────────────────────────────────────
async function loadInitialData() {
  try {
    const [threatsRes, trafficRes] = await Promise.all([
      fetch('/api/threats?limit=50'),
      fetch('/api/traffic')
    ]);
    const threatsData = await threatsRes.json();
    const trafficData = await trafficRes.json();

    if (threatsData.threats?.length) {
      threats = threatsData.threats;
      threats.forEach(t => updateSevBreakdown(t));
      renderThreats();
      updateDonut();
    }

    if (trafficData.traffic) updateTrafficChart(trafficData.traffic);
    addLog('g', '[INFO] IntelliGuard AI-IDS initialized and monitoring');
    addLog('i', '[AI] Random Forest + Isolation Forest models active');
  } catch (e) {
    addLog('w', '[WARN] Could not load initial data from API');
  }
}

// ── Stats Update ───────────────────────────────────────────────────────────
function updateStats(data) {
  const pEl = document.getElementById('stat-packets');
  const tEl = document.getElementById('stat-threats');
  
  animateNumber(pEl, parseInt(pEl.textContent.replace(/,/g, '') || 0), data.packets_analyzed, true);
  animateNumber(tEl, parseInt(tEl.textContent || 0), data.threats_detected);

  const pps = data.packets_analyzed - lastPacketCount;
  lastPacketCount = data.packets_analyzed;
  document.getElementById('stat-pps').textContent = `▲ ${Math.max(0, pps).toLocaleString()} pkt/sec`;
  document.getElementById('stat-tph').textContent = `${data.threats_last_hour || 0} in last hour`;
  document.getElementById('header-threat-count').textContent = data.threats_detected;
}

function animateNumber(el, from, to, formatted = false) {
  if (from === to) return;
  const diff = to - from;
  const steps = 20;
  let i = 0;
  const iv = setInterval(() => {
    i++;
    const val = Math.round(from + diff * (i / steps));
    el.textContent = formatted ? val.toLocaleString() : val;
    if (i >= steps) clearInterval(iv);
  }, 30);
}

// ── Render Threats Table ───────────────────────────────────────────────────
function renderThreats() {
  const sevF = document.getElementById('sev-filter').value;
  const typeF = document.getElementById('type-filter').value;
  const tbody = document.getElementById('threat-tbody');

  let filtered = threats.filter(t => {
    if (sevF !== 'all' && t.severity !== sevF) return false;
    if (typeF !== 'all' && t.attack_type !== typeF) return false;
    return true;
  });

  if (!filtered.length) {
    tbody.innerHTML = '<tr class="empty-row"><td colspan="6">No threats match current filters.</td></tr>';
    return;
  }

  tbody.innerHTML = filtered.slice(0, 100).map((t, idx) => {
    const confColor = t.confidence >= 90 ? 'var(--red)' : t.confidence >= 75 ? 'var(--amber)' : 'var(--cyan)';
    const confWidth = Math.round(t.confidence * 0.7);
    const selected = selectedThreat?.id === t.id ? 'selected' : '';
    const isNew = idx === 0 ? 'new' : '';
    return `<tr class="threat-row ${selected} ${isNew}" onclick="selectThreat(${t.id})">
      <td style="color:var(--text3)">${t.time}</td>
      <td><span class="ip">${t.src_ip}</span><span class="flag">${t.country}</span></td>
      <td style="color:var(--text)">${t.attack_type}</td>
      <td><span class="sev ${t.severity}">${t.severity.toUpperCase()}</span></td>
      <td><div class="conf-wrap">
        <div class="conf-bar" style="width:${confWidth}px;background:${confColor}"></div>
        <span class="conf-pct">${t.confidence}%</span>
      </div></td>
      <td><span class="status-text" style="color:${statusColor(t.status)}">${t.status}</span></td>
    </tr>`;
  }).join('');
}

function filterThreats() { renderThreats(); }

function statusColor(s) {
  return s === 'BLOCKED' ? 'var(--green)' :
         s === 'MITIGATING' ? 'var(--amber)' :
         s === 'INVESTIGATING' ? 'var(--red)' :
         s === 'FLAGGED' ? 'var(--amber)' : 'var(--text3)';
}

// ── Select Threat → AI Panel ───────────────────────────────────────────────
function selectThreat(id) {
  selectedThreat = threats.find(t => t.id === id);
  if (!selectedThreat) return;
  renderThreats(); // re-render to show selection
  renderAIPanel(selectedThreat);
}

function renderAIPanel(t) {
  const riskColor = t.severity === 'critical' ? 'var(--red)' :
                    t.severity === 'high' ? 'var(--amber)' :
                    t.severity === 'medium' ? 'var(--cyan)' : 'var(--green)';
  const riskVal = { critical: 95, high: 72, medium: 45, low: 18 }[t.severity] || 50;

  const recHtml = (t.recommendations || []).map(r => `<li>${r}</li>`).join('');

  document.getElementById('ai-panel').innerHTML = `
    <div style="display:flex;gap:6px;align-items:center;margin-bottom:4px">
      <div class="ai-dots"><div class="ai-dot"></div><div class="ai-dot"></div><div class="ai-dot"></div></div>
      <span style="font-size:9px;letter-spacing:2px;color:var(--purple);font-family:var(--mono);text-transform:uppercase">Analysis Complete</span>
    </div>

    <div>
      <div class="ai-threat-name">${t.attack_type}</div>
      <div class="ai-threat-ip">${t.src_ip} <span style="color:var(--text3)">→</span> ${t.dst_ip || '10.0.0.1'}</div>
    </div>

    <div class="ai-section">
      <div class="ai-section-title">Risk Score</div>
      <div class="risk-row">
        <span class="risk-label">Overall risk</span>
        <div class="risk-track"><div class="risk-fill" style="width:${riskVal}%;background:${riskColor}"></div></div>
        <span class="risk-val" style="color:${riskColor}">${riskVal}</span>
      </div>
      <div class="risk-row">
        <span class="risk-label">AI confidence</span>
        <div class="risk-track"><div class="risk-fill" style="width:${t.confidence}%;background:var(--purple)"></div></div>
        <span class="risk-val" style="color:var(--purple)">${t.confidence}%</span>
      </div>
      <div class="risk-row">
        <span class="risk-label">Anomaly score</span>
        <div class="risk-track"><div class="risk-fill" style="width:${t.anomaly_score || 50}%;background:var(--cyan)"></div></div>
        <span class="risk-val" style="color:var(--cyan)">${t.anomaly_score || 50}</span>
      </div>
    </div>

    <div class="ai-section">
      <div class="ai-section-title">Threat Summary</div>
      <div class="ai-body" style="color:var(--text2)">${t.description || 'AI-detected network anomaly'}</div>
    </div>

    <div class="ai-section">
      <div class="ai-section-title">Attack Vector</div>
      <div class="ai-body" style="color:var(--amber)">${t.vector || 'Unknown vector'}</div>
    </div>

    <div class="ai-section">
      <div class="ai-section-title">Recommendations</div>
      <ul class="rec-list">${recHtml}</ul>
    </div>

    <div class="action-row">
      <button class="btn-action block" onclick="blockIP('${t.src_ip}')">⊗ Block IP</button>
      <button class="btn-action" onclick="openAnalyzeModal()">★ Re-Analyze</button>
    </div>
  `;
}

// ── Block IP ───────────────────────────────────────────────────────────────
async function blockIP(ip) {
  try {
    const r = await fetch('/api/block_ip', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ ip, reason: 'Manual block from dashboard' })
    });
    const d = await r.json();
    if (d.success) {
      addLog('g', `[BLOCK] IP ${ip} has been blocked`);
      alert(`✓ IP ${ip} blocked successfully`);
    }
  } catch (e) {
    addLog('c', `[ERROR] Failed to block IP ${ip}`);
  }
}

// ── Clear Threats ──────────────────────────────────────────────────────────
async function clearThreats() {
  if (!confirm('Clear all threats from the feed?')) return;
  await fetch('/api/clear_threats', { method: 'POST' });
  sevBreakdown = { critical: 0, high: 0, medium: 0, low: 0 };
  addLog('w', '[WARN] Threat log cleared by operator');
}

// ── Flash Header ───────────────────────────────────────────────────────────
function flashHeader() {
  const pill = document.getElementById('threat-pill');
  pill.style.borderColor = 'var(--red)';
  pill.style.color = 'var(--red)';
  setTimeout(() => {
    pill.style.borderColor = '';
    pill.style.color = '';
  }, 2000);
}

// ── Severity Tracking ──────────────────────────────────────────────────────
function updateSevBreakdown(t) {
  if (t.severity && t.severity !== 'none') {
    sevBreakdown[t.severity] = (sevBreakdown[t.severity] || 0) + 1;
  }
}

// ── Charts ─────────────────────────────────────────────────────────────────
function initCharts() {
  // Traffic bar chart
  const tCtx = document.getElementById('traffic-chart').getContext('2d');
  trafficChart = new Chart(tCtx, {
    type: 'bar',
    data: {
      labels: Array.from({ length: 24 }, (_, i) => `${String(i).padStart(2, '0')}h`),
      datasets: [{
        label: 'Traffic',
        data: new Array(24).fill(0),
        backgroundColor: new Array(24).fill('rgba(0,151,204,0.5)'),
        borderColor: new Array(24).fill('#0097cc'),
        borderWidth: 1,
        borderRadius: 2,
      }]
    },
    options: {
      responsive: true, maintainAspectRatio: false,
      plugins: { legend: { display: false } },
      scales: {
        x: { ticks: { color: '#304a66', font: { size: 9, family: "'Share Tech Mono'" } }, grid: { color: 'rgba(26,40,64,.4)' } },
        y: { ticks: { color: '#304a66', font: { size: 9, family: "'Share Tech Mono'" } }, grid: { color: 'rgba(26,40,64,.4)' } }
      }
    }
  });

  // Donut chart
  const dCtx = document.getElementById('donut-chart').getContext('2d');
  donutChart = new Chart(dCtx, {
    type: 'doughnut',
    data: {
      labels: ['Critical', 'High', 'Medium', 'Low'],
      datasets: [{
        data: [0, 0, 0, 0],
        backgroundColor: ['rgba(255,51,102,.7)', 'rgba(255,170,0,.7)', 'rgba(0,212,255,.7)', 'rgba(0,255,136,.7)'],
        borderColor: ['#ff3366', '#ffaa00', '#00d4ff', '#00ff88'],
        borderWidth: 1,
      }]
    },
    options: {
      responsive: true, maintainAspectRatio: false, cutout: '68%',
      plugins: { legend: { display: false } }
    }
  });

  renderLegend();
  // Periodic chart refresh
  setInterval(refreshTrafficChart, 15000);
}

function updateTrafficChart(traffic) {
  if (!trafficChart || !traffic) return;
  const vals = traffic.map(h => Math.round(h.packets / 100));
  const colors = traffic.map(h => h.anomaly ? 'rgba(255,51,102,.6)' : 'rgba(0,151,204,.5)');
  const borders = traffic.map(h => h.anomaly ? '#ff3366' : '#0097cc');
  trafficChart.data.labels = traffic.map(h => h.hour.slice(0, 5));
  trafficChart.data.datasets[0].data = vals;
  trafficChart.data.datasets[0].backgroundColor = colors;
  trafficChart.data.datasets[0].borderColor = borders;
  trafficChart.update();
}

async function refreshTrafficChart() {
  try {
    const r = await fetch('/api/traffic');
    const d = await r.json();
    if (d.traffic) updateTrafficChart(d.traffic);
  } catch (_) {}
}

function updateDonut() {
  if (!donutChart) return;
  donutChart.data.datasets[0].data = [
    sevBreakdown.critical, sevBreakdown.high, sevBreakdown.medium, sevBreakdown.low
  ];
  donutChart.update();
  renderLegend();
}

function renderLegend() {
  const items = [
    { label: 'Critical', count: sevBreakdown.critical, color: '#ff3366' },
    { label: 'High', count: sevBreakdown.high, color: '#ffaa00' },
    { label: 'Medium', count: sevBreakdown.medium, color: '#00d4ff' },
    { label: 'Low', count: sevBreakdown.low, color: '#00ff88' },
  ];
  document.getElementById('donut-legend').innerHTML = items.map(i =>
    `<div class="legend-item">
      <div class="legend-dot" style="background:${i.color}"></div>
      <span class="legend-label">${i.label}</span>
      <span class="legend-count">${i.count}</span>
    </div>`
  ).join('');
}

// ── Log Feed ───────────────────────────────────────────────────────────────
function addLog(cls, msg) {
  const feed = document.getElementById('log-feed');
  const time = new Date().toTimeString().slice(0, 8);
  const entry = document.createElement('div');
  entry.className = 'log-entry new';
  entry.innerHTML = `<span class="log-time">${time}</span><span class="log-msg"><span class="${cls}">${msg.split(']')[0]}]</span>${msg.includes(']') ? msg.slice(msg.indexOf(']') + 1) : ''}</span>`;
  feed.insertBefore(entry, feed.firstChild);
  if (feed.children.length > 50) feed.removeChild(feed.lastChild);
}

function sevToLogClass(sev) {
  return sev === 'critical' ? 'c' : sev === 'high' ? 'w' : sev === 'medium' ? 'i' : 'g';
}

// ── Analyze Modal ──────────────────────────────────────────────────────────
function buildFeatureGrid() {
  const grid = document.getElementById('feature-grid');
  grid.innerHTML = FEATURES.map(f => `
    <div class="feature-input">
      <label>${f.replace(/_/g, ' ')}</label>
      <input type="number" id="feat-${f}" value="${FEATURE_DEFAULTS[f] || 0}" step="0.1">
    </div>
  `).join('');
}

function openAnalyzeModal() {
  document.getElementById('modal-overlay').classList.add('open');
  document.getElementById('modal-result').style.display = 'none';
}

function closeModal() {
  document.getElementById('modal-overlay').classList.remove('open');
}

async function runAnalysis() {
  const features = { ...FEATURE_DEFAULTS };
  FEATURES.forEach(f => {
    const el = document.getElementById(`feat-${f}`);
    if (el) features[f] = parseFloat(el.value) || 0;
  });

  try {
    const r = await fetch('/api/analyze', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(features)
    });
    const result = await r.json();
    const resultEl = document.getElementById('modal-result');
    resultEl.style.display = 'block';
    const sevColor = result.severity === 'critical' ? 'var(--red)' :
                     result.severity === 'high' ? 'var(--amber)' :
                     result.severity === 'medium' ? 'var(--cyan)' : 'var(--green)';
    resultEl.innerHTML = `
      <span style="color:var(--purple)">[AI RESULT]</span><br>
      Label: <span style="color:${sevColor}">${result.label}</span><br>
      Confidence: <span style="color:var(--cyan)">${result.confidence}%</span><br>
      Severity: <span style="color:${sevColor}">${result.severity}</span><br>
      Anomaly Score: <span style="color:var(--amber)">${result.anomaly_score}</span><br>
      <br><span style="color:var(--text3)">Top Probabilities:</span><br>
      ${Object.entries(result.probabilities || {})
        .sort(([,a],[,b]) => b-a).slice(0,4)
        .map(([k,v]) => `  ${k}: ${v}%`).join('<br>')}
    `;
  } catch (e) {
    document.getElementById('modal-result').textContent = 'Error connecting to AI engine.';
    document.getElementById('modal-result').style.display = 'block';
  }
}

// Keyboard shortcut: Escape to close modal
document.addEventListener('keydown', e => { if (e.key === 'Escape') closeModal(); });
