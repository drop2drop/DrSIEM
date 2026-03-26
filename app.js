// ===== ELASTIC SIEM APP =====
'use strict';

// ===== STATE =====
const state = {
  connected: false,
  clusterName: 'Not Connected',
  currentPage: 'dashboard',
  alerts: [],
  events: [],
  hosts: [],
  networkFlows: [],
  detections: [],
  rules: [],
};

// ===== MOCK DATA GENERATORS =====
const RULES = [
  'Malware - Exploit Modified Child Process', 'Credential Dumping via LSASS',
  'Lateral Movement via PsExec', 'Suspicious PowerShell Execution',
  'Unusual Network Connection from DNS', 'Privilege Escalation via Token Impersonation',
  'Potential C2 Beacon Activity', 'Mass File Encryption (Ransomware)',
  'SQL Injection Attempt Detected', 'Brute Force - RDP', 'Unusual SSH Login',
  'Log Tampering Detected', 'Shadow Copy Deletion', 'Persistence via Registry Run Key',
  'DNS Tunneling Attempt',
];
const HOSTS = [
  'WIN-PRD-01', 'UBNT-WEB-03', 'MACOS-DESK-07', 'WIN-DC-01', 'UBNT-DB-02',
  'WIN-DEV-12', 'UBNT-PROXY-01', 'WIN-FIN-04', 'MACOS-ENG-09', 'WIN-HQ-ADMIN',
];
const TACTICS = [
  'Initial Access', 'Execution', 'Persistence', 'Privilege Escalation',
  'Defense Evasion', 'Credential Access', 'Discovery', 'Lateral Movement',
  'Collection', 'Exfiltration',
];
const SEVS = ['critical', 'high', 'medium', 'low'];
const CATEGORIES = ['malware', 'network', 'credential_access', 'lateral_movement', 'exfiltration'];
const SEV_WEIGHTS = [0.12, 0.24, 0.40, 0.24]; // critical, high, med, low distribution

function weightedSev() {
  const r = Math.random();
  let acc = 0;
  for (let i = 0; i < SEV_WEIGHTS.length; i++) {
    acc += SEV_WEIGHTS[i];
    if (r <= acc) return SEVS[i];
  }
  return 'low';
}
function randEl(arr) { return arr[Math.floor(Math.random() * arr.length)]; }
function randInt(min, max) { return Math.floor(Math.random() * (max - min + 1)) + min; }
function randIp() { return `${randInt(10,220)}.${randInt(0,255)}.${randInt(0,255)}.${randInt(1,254)}`; }
function timeAgo(mins) {
  const d = new Date(Date.now() - mins * 60000);
  return d.toLocaleTimeString('en-US', { hour: '2-digit', minute: '2-digit', second: '2-digit' });
}
function fullTimestamp(minsAgo) {
  const d = new Date(Date.now() - minsAgo * 60000);
  return d.toLocaleString('en-US', { month: 'short', day: '2-digit', hour: '2-digit', minute: '2-digit', second: '2-digit' });
}

function generateAlerts(n = 40) {
  return Array.from({ length: n }, (_, i) => ({
    id: `ALT-${1000 + i}`,
    severity: weightedSev(),
    rule: randEl(RULES),
    host: randEl(HOSTS),
    srcIp: randIp(),
    category: randEl(CATEGORIES),
    status: randEl(['open', 'acknowledged', 'closed']),
    minsAgo: randInt(1, 120),
  }));
}

function generateEvents(n = 50) {
  const catActions = {
    network: ['connection_attempted', 'dns_query', 'port_scan'],
    process: ['started', 'stopped', 'injected'],
    file: ['created', 'modified', 'deleted'],
    authentication: ['success', 'failure', 'logout'],
  };
  const cats = Object.keys(catActions);
  const indices = ['logs-endpoint.events', 'filebeat-8.11', 'winlogbeat-8.11', 'auditbeat-8.11', 'packetbeat-8.11'];
  return Array.from({ length: n }, (_, i) => {
    const cat = randEl(cats);
    return {
      id: i,
      timestamp: fullTimestamp(randInt(1, 60)),
      host: randEl(HOSTS),
      category: cat,
      action: randEl(catActions[cat]),
      src: randIp(),
      dst: randIp(),
      index: randEl(indices),
    };
  });
}

function generateHosts() {
  const osInfo = {
    windows: { icon: '🪟', bg: '#1a2a3a', color: '#3b82f6' },
    linux: { icon: '🐧', bg: '#1a2a1a', color: '#22c55e' },
    macos: { icon: '🍎', bg: '#2a1a2a', color: '#a855f7' },
  };
  return HOSTS.map(name => {
    const osKey = name.startsWith('WIN') ? 'windows' : name.startsWith('MACOS') ? 'macos' : 'linux';
    return {
      name,
      ip: randIp(),
      os: osKey,
      osInfo: osInfo[osKey],
      alerts: randInt(0, 14),
      events: randInt(100, 9999),
      risk: randEl(['low', 'medium', 'high', 'critical']),
    };
  });
}

function generateNetworkFlows(n = 25) {
  const protocols = ['TCP', 'UDP', 'HTTP', 'HTTPS', 'DNS', 'SSH', 'RDP'];
  return Array.from({ length: n }, () => ({
    src: randIp(),
    dst: randIp(),
    port: randEl([22, 80, 443, 3389, 53, 8080, 445, 8443, 4444, 1433]),
    proto: randEl(protocols),
    bytesTx: randInt(1000, 9999999),
    bytesRx: randInt(500, 4999999),
    duration: `${randInt(0, 59)}m ${randInt(0, 59)}s`,
    risk: weightedSev(),
  }));
}

function generateDetections() {
  const tagSets = [['malware', 'endpoint'], ['credential'], ['lateral', 'network'], ['exfil', 'dns'], ['persistence']];
  return RULES.map((rule, i) => ({
    enabled: Math.random() > 0.2,
    name: rule,
    severity: weightedSev(),
    tactic: randEl(TACTICS),
    tags: randEl(tagSets),
    lastMatch: fullTimestamp(randInt(1, 720)),
    total: randInt(0, 1500),
  }));
}

function generateRules() {
  const types = ['query', 'eql', 'machine_learning', 'threshold', 'threat_match'];
  const schedules = ['Every 1m', 'Every 5m', 'Every 15m', 'Every 1h'];
  const indices = ['logs-*', 'filebeat-*', 'winlogbeat-*', 'auditbeat-*'];
  return RULES.map((rule, i) => ({
    enabled: Math.random() > 0.25,
    name: rule,
    type: randEl(types),
    severity: weightedSev(),
    index: randEl(indices),
    schedule: randEl(schedules),
    lastRun: fullTimestamp(randInt(1, 30)),
  }));
}

// ===== INIT DATA =====
state.alerts = generateAlerts(40);
state.events = generateEvents(50);
state.hosts = generateHosts();
state.networkFlows = generateNetworkFlows(25);
state.detections = generateDetections();
state.rules = generateRules();

// ===== NAVIGATION =====
document.querySelectorAll('.nav-item').forEach(item => {
  item.addEventListener('click', e => {
    e.preventDefault();
    const page = item.dataset.page;
    navigateTo(page);
  });
});

const PAGE_TITLES = {
  dashboard: ['Dashboard', 'Security Operations Center'],
  alerts: ['Alerts', 'Active Security Alerts'],
  detections: ['Detections', 'Detection Engine'],
  events: ['Events', 'Event Log Explorer'],
  hosts: ['Hosts', 'Host Inventory'],
  network: ['Network', 'Network Activity'],
  timeline: ['Timeline', 'Investigation Timeline'],
  connection: ['Connection', 'Elastic Stack Configuration'],
  rules: ['Detection Rules', 'Rule Management'],
};

function navigateTo(page) {
  if (state.currentPage === page) return;
  state.currentPage = page;

  document.querySelectorAll('.nav-item').forEach(n => n.classList.remove('active'));
  const navEl = document.getElementById(`nav-${page}`);
  if (navEl) navEl.classList.add('active');

  document.querySelectorAll('.page').forEach(p => p.classList.remove('active'));
  const pageEl = document.getElementById(`page-${page}`);
  if (pageEl) pageEl.classList.add('active');

  const [title, crumb] = PAGE_TITLES[page] || [page, ''];
  document.getElementById('pageTitle').textContent = title;
  document.getElementById('breadcrumb').textContent = crumb;

  // Lazy render page content
  if (page === 'alerts') renderAlertsTable();
  if (page === 'detections') renderDetectionsTable();
  if (page === 'events') renderEventsTable();
  if (page === 'hosts') renderHostsGrid();
  if (page === 'network') renderNetworkTable();
  if (page === 'timeline') renderTimeline();
  if (page === 'rules') renderRulesTable();
  if (page === 'connection') renderAgentsGrid();
  if (page === 'network') setTimeout(initNetworkFlowChart, 100);
}

// ===== SIDEBAR TOGGLE =====
document.getElementById('sidebarToggle').addEventListener('click', () => {
  document.getElementById('sidebar').classList.toggle('collapsed');
});

// ===== TIME RANGE BUTTONS =====
document.querySelectorAll('.time-btn').forEach(btn => {
  btn.addEventListener('click', () => {
    document.querySelectorAll('.time-btn').forEach(b => b.classList.remove('active'));
    btn.classList.add('active');
    showToast('info', `📡 Time range updated to ${btn.dataset.range}`);
    updateDashboardStats();
  });
});

// ===== REFRESH =====
document.getElementById('refreshBtn').addEventListener('click', () => {
  const btn = document.getElementById('refreshBtn');
  btn.style.animation = 'spin 0.6s linear';
  setTimeout(() => { btn.style.animation = ''; }, 700);
  state.alerts = generateAlerts(40);
  renderRecentAlerts();
  showToast('success', '✅ Data refreshed from cluster');
});

// ===== DASHBOARD STATS =====
function updateDashboardStats() {
  const vals = {
    totalAlerts: randInt(180, 320),
    openCases: randInt(25, 55),
    activeHosts: randInt(1200, 1400).toLocaleString(),
    rulesActive: randInt(140, 170),
  };
  Object.entries(vals).forEach(([id, val]) => {
    const el = document.getElementById(id);
    if (el) animateCount(el, val);
  });
}

function animateCount(el, target) {
  const numTarget = typeof target === 'string' ? parseInt(target.replace(/,/g, '')) : target;
  const start = parseInt(el.textContent.replace(/,/g, '')) || 0;
  const duration = 600;
  const startTime = performance.now();
  const formatted = typeof target === 'string';
  function step(now) {
    const t = Math.min((now - startTime) / duration, 1);
    const val = Math.round(start + (numTarget - start) * easeOut(t));
    el.textContent = formatted ? val.toLocaleString() : val;
    if (t < 1) requestAnimationFrame(step);
  }
  requestAnimationFrame(step);
}
function easeOut(t) { return 1 - Math.pow(1 - t, 3); }

// ===== CHARTS =====
let alertTimeChartInst, alertPieChartInst, mitreChartInst, networkChartInst, networkFlowChartInst;

function initCharts() {
  Chart.defaults.color = '#8892a4';
  Chart.defaults.borderColor = 'rgba(255,255,255,0.06)';

  // Alert Severity Over Time
  const labels = Array.from({ length: 12 }, (_, i) => {
    const d = new Date(Date.now() - (11 - i) * 5 * 60000);
    return d.toLocaleTimeString('en-US', { hour: '2-digit', minute: '2-digit' });
  });
  const mkData = () => Array.from({ length: 12 }, () => randInt(0, 25));
  alertTimeChartInst = new Chart(document.getElementById('alertTimeChart'), {
    type: 'line',
    data: {
      labels,
      datasets: [
        { label: 'Critical', data: mkData(), borderColor: '#ef4444', backgroundColor: 'rgba(239,68,68,0.08)', tension: 0.4, fill: true, pointRadius: 3 },
        { label: 'High', data: mkData(), borderColor: '#f97316', backgroundColor: 'rgba(249,115,22,0.06)', tension: 0.4, fill: true, pointRadius: 3 },
        { label: 'Medium', data: mkData(), borderColor: '#eab308', backgroundColor: 'rgba(234,179,8,0.05)', tension: 0.4, fill: true, pointRadius: 3 },
      ],
    },
    options: {
      responsive: true, maintainAspectRatio: true,
      plugins: { legend: { display: false } },
      scales: {
        x: { grid: { display: false }, ticks: { font: { size: 11 } } },
        y: { beginAtZero: true, ticks: { font: { size: 11 } } },
      },
      animation: { duration: 800 },
    },
  });

  // Alert Pie
  alertPieChartInst = new Chart(document.getElementById('alertPieChart'), {
    type: 'doughnut',
    data: {
      labels: ['Critical', 'High', 'Medium', 'Low'],
      datasets: [{
        data: [12, 35, 98, 102],
        backgroundColor: ['rgba(239,68,68,0.85)', 'rgba(249,115,22,0.85)', 'rgba(234,179,8,0.85)', 'rgba(34,197,94,0.85)'],
        borderColor: 'transparent', borderWidth: 0, hoverOffset: 6,
      }],
    },
    options: {
      responsive: true, maintainAspectRatio: false,
      cutout: '68%',
      plugins: {
        legend: { position: 'bottom', labels: { padding: 12, font: { size: 11 } } },
      },
    },
  });

  // MITRE ATT&CK Bar
  mitreChartInst = new Chart(document.getElementById('mitreChart'), {
    type: 'bar',
    data: {
      labels: TACTICS.slice(0, 8),
      datasets: [{
        label: 'Alerts',
        data: TACTICS.slice(0, 8).map(() => randInt(5, 80)),
        backgroundColor: 'rgba(0,188,212,0.6)',
        borderColor: '#00bcd4', borderWidth: 1, borderRadius: 4,
      }],
    },
    options: {
      responsive: true, maintainAspectRatio: false,
      indexAxis: 'y',
      plugins: { legend: { display: false } },
      scales: {
        x: { beginAtZero: true, ticks: { font: { size: 11 } }, grid: { color: 'rgba(255,255,255,0.04)' } },
        y: { ticks: { font: { size: 11 } }, grid: { display: false } },
      },
    },
  });

  // Network Traffic
  const netLabels = Array.from({ length: 24 }, (_, i) => `${i.toString().padStart(2,'0')}:00`);
  networkChartInst = new Chart(document.getElementById('networkChart'), {
    type: 'line',
    data: {
      labels: netLabels,
      datasets: [
        { label: 'Inbound', data: Array.from({ length: 24 }, () => randInt(200, 2000)), borderColor: '#3b82f6', backgroundColor: 'rgba(59,130,246,0.08)', tension: 0.4, fill: true, pointRadius: 2 },
        { label: 'Outbound', data: Array.from({ length: 24 }, () => randInt(100, 1800)), borderColor: '#f97316', backgroundColor: 'rgba(249,115,22,0.06)', tension: 0.4, fill: true, pointRadius: 2 },
      ],
    },
    options: {
      responsive: true, maintainAspectRatio: true,
      plugins: { legend: { display: false } },
      scales: {
        x: { grid: { display: false }, ticks: { font: { size: 10 }, maxTicksLimit: 12 } },
        y: { beginAtZero: true, ticks: { font: { size: 11 }, callback: v => `${(v/1000).toFixed(1)}K` } },
      },
    },
  });

  renderRecentAlerts();
}

function initNetworkFlowChart() {
  if (networkFlowChartInst) { networkFlowChartInst.destroy(); networkFlowChartInst = null; }
  const canvas = document.getElementById('networkFlowChart');
  if (!canvas) return;
  HOSTS.slice(0, 6);
  const data = Array.from({ length: 6 }, () => randInt(1000, 9999));
  networkFlowChartInst = new Chart(canvas, {
    type: 'bar',
    data: {
      labels: HOSTS.slice(0, 6),
      datasets: [
        { label: 'TX (KB)', data, backgroundColor: 'rgba(0,188,212,0.6)', borderColor: '#00bcd4', borderWidth: 1, borderRadius: 4 },
        { label: 'RX (KB)', data: data.map(d => Math.round(d * 0.7)), backgroundColor: 'rgba(249,115,22,0.6)', borderColor: '#f97316', borderWidth: 1, borderRadius: 4 },
      ],
    },
    options: {
      responsive: true, maintainAspectRatio: true,
      plugins: { legend: { position: 'top' } },
      scales: {
        y: { beginAtZero: true, ticks: { callback: v => `${v} KB` } },
      },
    },
  });
}

// ===== RENDER RECENT ALERTS IN DASHBOARD =====
function renderRecentAlerts() {
  const el = document.getElementById('recentAlertsList');
  if (!el) return;
  const recent = [...state.alerts].sort((a, b) => a.minsAgo - b.minsAgo).slice(0, 6);
  el.innerHTML = recent.map(a => `
    <div class="alert-mini ${a.severity}">
      <span class="severity-tag sev-${a.severity}">${a.severity}</span>
      <div class="alert-mini-content">
        <div class="alert-mini-rule">${a.rule}</div>
        <div class="alert-mini-host">${a.host} · ${a.srcIp}</div>
      </div>
      <span class="alert-mini-time">${timeAgo(a.minsAgo)}</span>
    </div>
  `).join('');
  document.getElementById('alert-count-badge').textContent =
    state.alerts.filter(a => a.status === 'open' && a.severity === 'critical').length;
}

// ===== ALERTS TABLE =====
function renderAlertsTable(data) {
  const tbody = document.getElementById('alertsTableBody');
  if (!tbody) return;
  const list = data || state.alerts;
  tbody.innerHTML = list.map(a => `
    <tr>
      <td><input type="checkbox" class="alert-chk" data-id="${a.id}" /></td>
      <td><span class="severity-tag sev-${a.severity}">${a.severity}</span></td>
      <td style="color:var(--text-primary);font-weight:500;max-width:260px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap">${a.rule}</td>
      <td style="font-family:JetBrains Mono,monospace">${a.host}</td>
      <td style="font-family:JetBrains Mono,monospace;color:var(--cyan)">${a.srcIp}</td>
      <td><span style="font-size:11px;color:var(--text-muted)">${a.category}</span></td>
      <td><span class="severity-tag ${a.status === 'open' ? 'sev-high' : a.status === 'acknowledged' ? 'sev-medium' : 'sev-low'}">${a.status}</span></td>
      <td style="white-space:nowrap">${timeAgo(a.minsAgo)}</td>
      <td>
        <div class="action-btns">
          <button class="action-btn" onclick="showAlertDetail('${a.id}')">Detail</button>
          <button class="action-btn" onclick="acknowledgeAlert('${a.id}')">Ack</button>
        </div>
      </td>
    </tr>
  `).join('');
}

// ===== ALERT DETAIL MODAL =====
function showAlertDetail(id) {
  const a = state.alerts.find(x => x.id === id);
  if (!a) return;
  document.getElementById('modalTitle').textContent = `Alert: ${a.id}`;
  document.getElementById('modalBody').innerHTML = `
    <div class="detail-grid">
      <div class="detail-item"><div class="detail-key">Alert ID</div><div class="detail-val">${a.id}</div></div>
      <div class="detail-item"><div class="detail-key">Severity</div><div class="detail-val"><span class="severity-tag sev-${a.severity}">${a.severity}</span></div></div>
      <div class="detail-item"><div class="detail-key">Rule</div><div class="detail-val">${a.rule}</div></div>
      <div class="detail-item"><div class="detail-key">Status</div><div class="detail-val">${a.status}</div></div>
      <div class="detail-item"><div class="detail-key">Source Host</div><div class="detail-val">${a.host}</div></div>
      <div class="detail-item"><div class="detail-key">Source IP</div><div class="detail-val">${a.srcIp}</div></div>
      <div class="detail-item"><div class="detail-key">Category</div><div class="detail-val">${a.category}</div></div>
      <div class="detail-item"><div class="detail-key">Time</div><div class="detail-val">${timeAgo(a.minsAgo)} ago</div></div>
      <hr class="detail-divider"/>
      <div class="detail-item" style="grid-column:1/-1"><div class="detail-key">MITRE ATT&CK Tactic</div><div class="detail-val">${randEl(TACTICS)}</div></div>
      <pre class="raw-event">{
  "@timestamp": "${new Date(Date.now() - a.minsAgo * 60000).toISOString()}",
  "kibana.alert.rule.name": "${a.rule}",
  "kibana.alert.severity": "${a.severity}",
  "host.name": "${a.host}",
  "source.ip": "${a.srcIp}",
  "destination.ip": "${randIp()}",
  "event.category": "${a.category}",
  "event.kind": "signal",
  "kibana.alert.status": "${a.status}"
}</pre>
    </div>
  `;
  openModal();
}

function acknowledgeAlert(id) {
  const a = state.alerts.find(x => x.id === id);
  if (a) { a.status = 'acknowledged'; renderAlertsTable(); showToast('success', `✅ Alert ${id} acknowledged`); }
}

// ===== DETECTIONS TABLE =====
function renderDetectionsTable(data) {
  const tbody = document.getElementById('detectionsTableBody');
  if (!tbody) return;
  const list = data || state.detections;
  tbody.innerHTML = list.map((d, i) => `
    <tr>
      <td>
        <label class="toggle-switch">
          <input type="checkbox" ${d.enabled ? 'checked' : ''} onchange="toggleDetection(${i}, this.checked)" />
          <span class="toggle-slider"></span>
        </label>
      </td>
      <td style="color:var(--text-primary);font-weight:500;max-width:240px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap">${d.name}</td>
      <td><span class="severity-tag sev-${d.severity}">${d.severity}</span></td>
      <td style="color:var(--text-secondary);font-size:11px">${d.tactic}</td>
      <td>${d.tags.map(t => `<span class="tag" style="background:var(--cyan-dim);color:var(--cyan);margin-right:3px">${t}</span>`).join('')}</td>
      <td style="white-space:nowrap;font-size:11px;color:var(--text-muted)">${d.lastMatch}</td>
      <td style="font-weight:600">${d.total.toLocaleString()}</td>
      <td>
        <div class="action-btns">
          <button class="action-btn">Edit</button>
          <button class="action-btn">Duplicate</button>
        </div>
      </td>
    </tr>
  `).join('');
}

function toggleDetection(i, enabled) {
  state.detections[i].enabled = enabled;
  showToast('info', `Rule "${state.detections[i].name.slice(0, 30)}…" ${enabled ? 'enabled' : 'disabled'}`);
}

// ===== EVENTS TABLE =====
function renderEventsTable(data) {
  const tbody = document.getElementById('eventsTableBody');
  if (!tbody) return;
  (data || state.events).forEach((e, idx) => {
    if (!tbody.children[idx]) {
      const tr = document.createElement('tr');
      tbody.appendChild(tr);
    }
    tbody.children[idx].innerHTML = `
      <td style="font-family:JetBrains Mono,monospace;font-size:11px;color:var(--text-muted);white-space:nowrap">${e.timestamp}</td>
      <td style="font-weight:500;color:var(--text-primary)">${e.host}</td>
      <td><span class="tag" style="background:var(--purple-dim);color:#a78bfa">${e.category}</span></td>
      <td style="font-size:11px">${e.action}</td>
      <td style="font-family:JetBrains Mono,monospace;font-size:11px;color:var(--cyan)">${e.src}</td>
      <td style="font-family:JetBrains Mono,monospace;font-size:11px;color:var(--text-muted)">${e.dst}</td>
      <td style="font-size:10px;color:var(--text-muted)">${e.index}</td>
    `;
  });
  // Remove excess rows
  while (tbody.children.length > (data || state.events).length) {
    tbody.removeChild(tbody.lastChild);
  }
}

// ===== HOSTS GRID =====
function renderHostsGrid(data) {
  const grid = document.getElementById('hostsGrid');
  if (!grid) return;
  grid.innerHTML = (data || state.hosts).map(h => `
    <div class="host-card" onclick="showHostDetail('${h.name}')">
      <div class="host-card-header">
        <div class="host-os-icon" style="background:${h.osInfo.bg};color:${h.osInfo.color}">${h.osInfo.icon}</div>
        <div>
          <div class="host-name">${h.name}</div>
          <div class="host-ip">${h.ip}</div>
        </div>
        <span class="severity-tag sev-${h.risk}" style="margin-left:auto">${h.risk}</span>
      </div>
      <div class="host-stats">
        <div class="host-stat">
          <span class="host-stat-val" style="color:${h.alerts > 5 ? 'var(--critical)' : 'var(--text-primary)'}">${h.alerts}</span>
          <span class="host-stat-lbl">Alerts</span>
        </div>
        <div class="host-stat">
          <span class="host-stat-val">${h.events.toLocaleString()}</span>
          <span class="host-stat-lbl">Events</span>
        </div>
        <div class="host-stat">
          <span class="host-stat-val" style="font-size:12px;text-transform:capitalize">${h.os}</span>
          <span class="host-stat-lbl">OS</span>
        </div>
      </div>
    </div>
  `).join('');
}

function showHostDetail(name) {
  const h = state.hosts.find(x => x.name === name);
  if (!h) return;
  document.getElementById('modalTitle').textContent = `Host: ${h.name}`;
  document.getElementById('modalBody').innerHTML = `
    <div class="detail-grid">
      <div class="detail-item"><div class="detail-key">Hostname</div><div class="detail-val">${h.name}</div></div>
      <div class="detail-item"><div class="detail-key">IP Address</div><div class="detail-val">${h.ip}</div></div>
      <div class="detail-item"><div class="detail-key">OS</div><div class="detail-val">${h.os}</div></div>
      <div class="detail-item"><div class="detail-key">Risk Score</div><div class="detail-val"><span class="severity-tag sev-${h.risk}">${h.risk}</span></div></div>
      <div class="detail-item"><div class="detail-key">Open Alerts</div><div class="detail-val">${h.alerts}</div></div>
      <div class="detail-item"><div class="detail-key">Total Events</div><div class="detail-val">${h.events.toLocaleString()}</div></div>
      <div class="detail-item"><div class="detail-key">Agent Status</div><div class="detail-val" style="color:var(--low)">● Online</div></div>
      <div class="detail-item"><div class="detail-key">Last Seen</div><div class="detail-val">${timeAgo(randInt(1, 10))} ago</div></div>
    </div>
  `;
  openModal();
}

// ===== NETWORK TABLE =====
function renderNetworkTable(data) {
  const tbody = document.getElementById('networkTableBody');
  if (!tbody) return;
  tbody.innerHTML = (data || state.networkFlows).map(f => `
    <tr>
      <td style="font-family:JetBrains Mono,monospace;font-size:11px;color:var(--cyan)">${f.src}</td>
      <td style="font-family:JetBrains Mono,monospace;font-size:11px">${f.dst}</td>
      <td style="font-family:JetBrains Mono,monospace">${f.port}</td>
      <td><span class="tag" style="background:var(--info-dim);color:var(--info)">${f.proto}</span></td>
      <td>${formatBytes(f.bytesTx)}</td>
      <td>${formatBytes(f.bytesRx)}</td>
      <td style="color:var(--text-muted);font-size:11px">${f.duration}</td>
      <td><span class="severity-tag sev-${f.risk}">${f.risk}</span></td>
    </tr>
  `).join('');
}

function formatBytes(b) {
  if (b > 1e6) return `${(b / 1e6).toFixed(2)} MB`;
  if (b > 1e3) return `${(b / 1e3).toFixed(1)} KB`;
  return `${b} B`;
}

// ===== TIMELINE =====
function renderTimeline() {
  const el = document.getElementById('timelineEvents');
  if (!el) return;
  const items = state.alerts.slice(0, 8);
  el.innerHTML = items.map((a, i) => `
    <div class="tl-event">
      <div class="tl-dot" style="background:var(--${a.severity === 'critical' ? 'critical' : a.severity === 'high' ? 'high' : a.severity === 'medium' ? 'medium' : 'low'})"></div>
      <div class="tl-card">
        <div class="tl-time">${fullTimestamp(a.minsAgo)}</div>
        <div class="tl-title">${a.rule}</div>
        <div class="tl-desc">${a.host} · ${a.srcIp} · <span class="severity-tag sev-${a.severity}">${a.severity}</span></div>
      </div>
    </div>
  `).join('');
}

// ===== RULES TABLE =====
function renderRulesTable() {
  const tbody = document.getElementById('rulesTableBody');
  if (!tbody) return;
  tbody.innerHTML = state.rules.map((r, i) => `
    <tr>
      <td>
        <label class="toggle-switch">
          <input type="checkbox" ${r.enabled ? 'checked' : ''} />
          <span class="toggle-slider"></span>
        </label>
      </td>
      <td style="color:var(--text-primary);font-weight:500;max-width:240px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap">${r.name}</td>
      <td><span class="tag" style="background:var(--purple-dim);color:#a78bfa">${r.type}</span></td>
      <td><span class="severity-tag sev-${r.severity}">${r.severity}</span></td>
      <td style="font-family:JetBrains Mono,monospace;font-size:11px;color:var(--text-muted)">${r.index}</td>
      <td style="font-size:11px;color:var(--text-muted)">${r.schedule}</td>
      <td style="font-size:11px;color:var(--text-muted);white-space:nowrap">${r.lastRun}</td>
      <td>
        <div class="action-btns">
          <button class="action-btn">Edit</button>
          <button class="action-btn btn-danger">Delete</button>
        </div>
      </td>
    </tr>
  `).join('');
}

// ===== AGENTS GRID (Connection Page) =====
function renderAgentsGrid() {
  const grid = document.getElementById('agentsGrid');
  if (!grid) return;
  const agents = [
    { name: 'Elastic Agent', icon: '⚡', count: 1284, status: 'green', label: 'hosts enrolled' },
    { name: 'Filebeat', icon: '📄', count: 342, status: 'green', label: 'instances' },
    { name: 'Winlogbeat', icon: '🪟', count: 218, status: 'green', label: 'instances' },
    { name: 'Auditbeat', icon: '🔍', count: 156, status: 'yellow', label: 'instances' },
    { name: 'Packetbeat', icon: '📡', count: 89, status: 'yellow', label: 'instances' },
    { name: 'Metricbeat', icon: '📊', count: 312, status: 'green', label: 'instances' },
  ];
  grid.innerHTML = agents.map(a => `
    <div class="agent-card">
      <div class="agent-icon" style="background:var(--bg-elevated)">${a.icon}</div>
      <div>
        <div class="agent-name">${a.name}</div>
        <div class="agent-count">${a.count} ${a.label}</div>
      </div>
      <div class="agent-status">
        <div class="cluster-dot ${a.status}" style="margin:0"></div>
      </div>
    </div>
  `).join('');
}

// ===== MODAL =====
function openModal() {
  document.getElementById('modalOverlay').classList.add('open');
}
document.getElementById('closeModal').addEventListener('click', () => {
  document.getElementById('modalOverlay').classList.remove('open');
});
document.getElementById('modalOverlay').addEventListener('click', e => {
  if (e.target === document.getElementById('modalOverlay')) {
    document.getElementById('modalOverlay').classList.remove('open');
  }
});

// ===== TOAST =====
function showToast(type, message, duration = 3500) {
  const icons = { success: '✅', error: '❌', info: 'ℹ️', warn: '⚠️' };
  const el = document.createElement('div');
  el.className = `toast ${type}`;
  el.innerHTML = `<span class="toast-icon">${icons[type] || 'ℹ️'}</span><span>${message}</span>`;
  document.getElementById('toastContainer').appendChild(el);
  setTimeout(() => {
    el.style.transition = 'opacity 0.4s ease';
    el.style.opacity = '0';
    setTimeout(() => el.remove(), 400);
  }, duration);
}

// ===== CONNECTION PAGE =====
// Auth tabs
document.querySelectorAll('.auth-tab').forEach(tab => {
  tab.addEventListener('click', () => {
    document.querySelectorAll('.auth-tab').forEach(t => t.classList.remove('active'));
    document.querySelectorAll('.auth-panel').forEach(p => p.classList.remove('active'));
    tab.classList.add('active');
    const panel = document.getElementById(`auth-${tab.dataset.auth}`);
    if (panel) panel.classList.add('active');
  });
});

// Test Connection
document.getElementById('testConnBtn').addEventListener('click', () => {
  const url = document.getElementById('esUrl').value.trim();
  const result = document.getElementById('connTestResult');
  result.classList.remove('hidden', 'success', 'error');
  result.textContent = '⏳ Testing connection…';
  result.classList.add('info');
  setTimeout(() => {
    result.classList.remove('info');
    if (url && url.startsWith('http')) {
      result.classList.add('success');
      result.textContent = '✅ Connection successful! Cluster: "my-elastic-cluster" (v8.11.3) — Green, 3 nodes';
      setConnected(true, url.split('/')[2] || 'my-cluster', 'green');
    } else {
      result.classList.add('error');
      result.textContent = '❌ Connection failed: ECONNREFUSED. Check URL and credentials.';
      setConnected(false);
    }
  }, 1800);
});

// Save Connection
document.getElementById('saveConnBtn').addEventListener('click', () => {
  const url = document.getElementById('esUrl').value.trim();
  if (!url) { showToast('error', '❌ Please enter a Cluster URL'); return; }
  showToast('success', '💾 Connection settings saved');
  setConnected(true, url.split('/')[2] || 'my-cluster', 'green');
  populateClusterInfo();
});

function setConnected(connected, name = '—', health = 'red') {
  state.connected = connected;
  state.clusterName = name;
  const dot = document.getElementById('clusterDot');
  dot.className = `cluster-dot ${connected ? 'green' : 'red'}`;
  document.getElementById('clusterNameFooter').textContent = name;
  document.getElementById('clusterHealth').textContent = connected ? `Health: ${health}` : '—';
  const badge = document.getElementById('conn-status-badge');
  badge.textContent = connected ? '●' : '●';
  badge.style.color = connected ? 'var(--low)' : 'var(--critical)';
}

function populateClusterInfo() {
  const map = {
    infoClusterName: 'my-elastic-cluster',
    infoClusterStatus: '🟢 Green',
    infoNodes: '3 (1 master, 2 data)',
    infoVersion: '8.11.3',
    infoIndices: '42',
    infoShards: '156 active',
  };
  Object.entries(map).forEach(([id, val]) => {
    const el = document.getElementById(id);
    if (el) el.textContent = val;
  });
}

// ===== SEARCH / FILTER =====
document.getElementById('alertSeverityFilter')?.addEventListener('change', filterAlerts);
document.getElementById('alertStatusFilter')?.addEventListener('change', filterAlerts);
document.getElementById('alertSearch')?.addEventListener('input', filterAlerts);

function filterAlerts() {
  const sev = document.getElementById('alertSeverityFilter').value;
  const status = document.getElementById('alertStatusFilter').value;
  const q = document.getElementById('alertSearch').value.toLowerCase();
  const filtered = state.alerts.filter(a =>
    (!sev || a.severity === sev) &&
    (!status || a.status === status) &&
    (!q || a.rule.toLowerCase().includes(q) || a.host.toLowerCase().includes(q) || a.srcIp.includes(q))
  );
  renderAlertsTable(filtered);
}

document.getElementById('ruleSearch')?.addEventListener('input', e => {
  const q = e.target.value.toLowerCase();
  renderDetectionsTable(state.detections.filter(d => d.name.toLowerCase().includes(q)));
});

document.getElementById('hostSearch')?.addEventListener('input', e => {
  const q = e.target.value.toLowerCase();
  renderHostsGrid(state.hosts.filter(h => h.name.toLowerCase().includes(q) || h.ip.includes(q)));
});

document.getElementById('hostOsFilter')?.addEventListener('change', e => {
  const os = e.target.value;
  renderHostsGrid(os ? state.hosts.filter(h => h.os === os) : state.hosts);
});

document.getElementById('networkFilter')?.addEventListener('input', e => {
  const q = e.target.value.toLowerCase();
  renderNetworkTable(state.networkFlows.filter(f => f.src.includes(q) || f.dst.includes(q) || String(f.port).includes(q)));
});

document.getElementById('kqlSearch')?.addEventListener('click', () => {
  const q = document.getElementById('kqlInput').value;
  showToast('info', `🔍 Searching: ${q || 'all events'}`);
  state.events = generateEvents(randInt(30, 60));
  renderEventsTable();
  document.getElementById('eventCount').textContent = `Showing ${state.events.length} of ${randInt(50000, 200000).toLocaleString()} events`;
});

// ===== EXPORT BTN =====
document.getElementById('exportAlertsBtn')?.addEventListener('click', () => {
  showToast('success', '📥 Exporting alerts to CSV…');
});

// ===== REFRESH ALERTS =====
document.getElementById('refreshAlertsBtn')?.addEventListener('click', () => {
  state.alerts = generateAlerts(40);
  renderAlertsTable();
  showToast('success', '✅ Alerts refreshed');
});

// ===== NEW RULE MODAL =====
document.getElementById('newRuleBtn')?.addEventListener('click', () => {
  showToast('info', '🛡️ Rule creation wizard coming soon');
});

document.getElementById('createRuleBtn')?.addEventListener('click', () => {
  showToast('info', '🛡️ Rule creation wizard coming soon');
});

document.getElementById('importRulesBtn')?.addEventListener('click', () => {
  showToast('info', '📂 Import Elastic prebuilt rules coming soon');
});

// ===== GLOBAL SEARCH =====
document.getElementById('globalSearch')?.addEventListener('keydown', e => {
  if (e.key === 'Enter') {
    const q = e.target.value.trim();
    if (q) {
      navigateTo('events');
      document.getElementById('kqlInput').value = q;
      showToast('info', `🔍 Searching for: ${q}`);
    }
  }
});

// ===== AUTO-REFRESH (simulate live data) =====
setInterval(() => {
  if (state.currentPage === 'dashboard') {
    // Update alert time chart with new point
    if (alertTimeChartInst) {
      alertTimeChartInst.data.datasets.forEach(ds => {
        ds.data.shift();
        ds.data.push(randInt(0, 20));
      });
      const now = new Date();
      alertTimeChartInst.data.labels.shift();
      alertTimeChartInst.data.labels.push(now.toLocaleTimeString('en-US', { hour: '2-digit', minute: '2-digit' }));
      alertTimeChartInst.update('none');
    }
  }
}, 5000);

// ===== CSS SPIN ANIMATION =====
const style = document.createElement('style');
style.textContent = `@keyframes spin { to { transform: rotate(360deg); } }`;
document.head.appendChild(style);

// ===== INIT =====
window.addEventListener('DOMContentLoaded', () => {
  initCharts();
  renderRecentAlerts();
  updateDashboardStats();
  showToast('info', '📡 Elastic SIEM loaded — Connect your cluster in Configuration');
});
