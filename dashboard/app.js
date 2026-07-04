const COLORS = [
  '#39bae6', '#ff8f40', '#7fd962', '#f07178', '#d2a6ff',
  '#e6b450', '#95e6cb', '#f28779', '#5ccfe6', '#bfadff',
  '#87d96c', '#faa575', '#73d0ff', '#ffd173', '#a6c977',
];

const chartDefaults = {
  responsive: true,
  maintainAspectRatio: false,
  plugins: { legend: { labels: { color: '#6b7a8d', font: { family: 'IBM Plex Mono', size: 10 } } } },
  scales: {
    x: { ticks: { color: '#6b7a8d', font: { size: 9 } }, grid: { color: '#1e2a3a' } },
    y: { ticks: { color: '#6b7a8d', font: { size: 9 } }, grid: { color: '#1e2a3a' } },
  },
};

let data = null;
const charts = {};

async function load() {
  const resp = await fetch('data/analytics.json');
  data = await resp.json();
  document.getElementById('load-status').textContent =
    `${data.summary.total_events.toLocaleString()} events loaded`;
  renderAll();
}

function renderAll() {
  renderHeader();
  renderMetrics();
  renderDaily();
  renderHoneypot();
  renderGeo();
  renderHourly();
  renderPeriod();
  renderRateStats();
  renderEntropy();
  renderGini();
  renderBenford();
  renderProtocol();
  renderPorts();
  renderSeverity();
  renderTopIPs();
  renderMatrix();
  renderSources();
  setupTabs();
}

function renderHeader() {
  const s = data.summary;
  document.getElementById('header-stats').innerHTML = `
    <div><span class="stat-val">${s.total_events.toLocaleString()}</span> events</div>
    <div><span class="stat-val">${s.honeypot_types}</span> honeypots</div>
    <div><span class="stat-val">${s.countries}</span> countries</div>
    <div><span class="stat-val">${(s.malicious_rate * 100).toFixed(1)}%</span> malicious</div>
  `;
}

function renderMetrics() {
  const s = data.summary;
  const r = data.rate_statistics;
  document.getElementById('metric-grid').innerHTML = [
    ['Total Events', s.total_events.toLocaleString(), 'unified telemetry records'],
    ['Unique Source IPs', s.unique_source_ips.toLocaleString(), 'anonymized attacker addresses'],
    ['Destination Ports', s.unique_dest_ports.toLocaleString(), 'distinct target ports'],
    ['Mean Daily Rate', r.mean_daily_events.toLocaleString(), `σ = ${r.std_daily_events.toLocaleString()}`],
    ['Peak Daily Volume', r.peak_daily.toLocaleString(), `CV = ${r.cv_daily}`],
    ['Date Range', '357 days', `${s.date_range.start.slice(0,10)} → ${s.date_range.end.slice(0,10)}`],
  ].map(([l, v, sub]) => `
    <div class="metric">
      <div class="metric-label">${l}</div>
      <div class="metric-value">${v}</div>
      <div class="metric-sub">${sub}</div>
    </div>
  `).join('');
}

function makeChart(id, config) {
  if (charts[id]) charts[id].destroy();
  const ctx = document.getElementById(id);
  charts[id] = new Chart(ctx, { ...config, options: { ...chartDefaults, ...config.options } });
}

function renderDaily() {
  const entries = Object.entries(data.daily_timeline);
  makeChart('daily-chart', {
    type: 'line',
    data: {
      labels: entries.map(e => e[0]),
      datasets: [{
        data: entries.map(e => e[1]),
        borderColor: COLORS[0], backgroundColor: 'rgba(57,186,230,0.08)',
        fill: true, tension: 0.3, pointRadius: 0, borderWidth: 1.5,
      }],
    },
    options: { plugins: { legend: { display: false } } },
  });
}

function renderHoneypot() {
  const entries = Object.entries(data.honeypot_distribution);
  makeChart('honeypot-chart', {
    type: 'doughnut',
    data: {
      labels: entries.map(e => e[0]),
      datasets: [{ data: entries.map(e => e[1]), backgroundColor: COLORS }],
    },
  });
}

function renderGeo() {
  const entries = Object.entries(data.geo_distribution).slice(0, 15);
  makeChart('geo-chart', {
    type: 'bar',
    data: {
      labels: entries.map(e => e[0]),
      datasets: [{ data: entries.map(e => e[1]), backgroundColor: COLORS[1] }],
    },
    options: { indexAxis: 'y', plugins: { legend: { display: false } } },
  });
}

function renderHourly() {
  const entries = Object.entries(data.hourly_timeline);
  const step = Math.max(1, Math.floor(entries.length / 200));
  const sampled = entries.filter((_, i) => i % step === 0);
  makeChart('hourly-chart', {
    type: 'line',
    data: {
      labels: sampled.map(e => e[0].slice(5, 16)),
      datasets: [{
        data: sampled.map(e => e[1]),
        borderColor: COLORS[2], backgroundColor: 'rgba(127,217,98,0.06)',
        fill: true, tension: 0.2, pointRadius: 0, borderWidth: 1,
      }],
    },
    options: { plugins: { legend: { display: false } } },
  });
}

function renderPeriod() {
  const entries = Object.entries(data.period_distribution);
  makeChart('period-chart', {
    type: 'bar',
    data: {
      labels: entries.map(e => e[0]),
      datasets: [{ data: entries.map(e => e[1]), backgroundColor: COLORS[3] }],
    },
    options: { plugins: { legend: { display: false } } },
  });
}

function renderRateStats() {
  const r = data.rate_statistics;
  document.getElementById('rate-stats').innerHTML = [
    ['Mean daily events', r.mean_daily_events.toLocaleString()],
    ['Std deviation (σ)', r.std_daily_events.toLocaleString()],
    ['Coefficient of variation', r.cv_daily],
    ['Peak daily volume', r.peak_daily.toLocaleString()],
    ['Minimum daily volume', r.min_daily.toLocaleString()],
    ['Range (peak − min)', (r.peak_daily - r.min_daily).toLocaleString()],
  ].map(([l, v]) => `<div><span class="label">${l}</span><span class="val">${v}</span></div>`).join('');
}

function renderEntropy() {
  const e = data.entropy;
  document.getElementById('entropy-grid').innerHTML = Object.entries(e).map(([k, v]) => `
    <div class="metric">
      <div class="metric-label">H(${k})</div>
      <div class="metric-value">${v}</div>
      <div class="metric-sub">Shannon entropy (bits)</div>
    </div>
  `).join('');

  makeChart('entropy-chart', {
    type: 'radar',
    data: {
      labels: Object.keys(e),
      datasets: [{
        data: Object.values(e),
        borderColor: COLORS[4], backgroundColor: 'rgba(210,166,255,0.1)',
        borderWidth: 1.5, pointRadius: 3,
      }],
    },
    options: {
      scales: { r: { ticks: { color: '#6b7a8d', backdropColor: 'transparent' }, grid: { color: '#1e2a3a' }, pointLabels: { color: '#6b7a8d', font: { size: 9 } } } },
    },
  });
}

function renderGini() {
  const g = data.concentration;
  makeChart('gini-chart', {
    type: 'bar',
    data: {
      labels: Object.keys(g).map(k => k.replace('_gini', '')),
      datasets: [{ data: Object.values(g), backgroundColor: [COLORS[5], COLORS[6], COLORS[7]] }],
    },
    options: {
      plugins: { legend: { display: false } },
      scales: { y: { max: 1, ...chartDefaults.scales.y } },
    },
  });
}

function renderBenford() {
  const b = data.benford_port_deviation;
  const expected = {};
  for (let d = 1; d <= 9; d++) expected[d] = Math.round(Math.log10(1 + 1 / d) * 10000) / 10000;
  makeChart('benford-chart', {
    type: 'bar',
    data: {
      labels: Object.keys(b).map(String),
      datasets: [
        { label: 'Observed − Expected', data: Object.values(b), backgroundColor: COLORS[8] },
        { label: 'Expected (Benford)', data: Object.keys(b).map(d => expected[d]), backgroundColor: 'rgba(107,122,141,0.3)', type: 'line', borderColor: '#6b7a8d', borderWidth: 1, pointRadius: 2 },
      ],
    },
  });
}

function renderProtocol() {
  const entries = Object.entries(data.protocol_distribution).slice(0, 12);
  makeChart('protocol-chart', {
    type: 'polarArea',
    data: {
      labels: entries.map(e => e[0]),
      datasets: [{ data: entries.map(e => e[1]), backgroundColor: COLORS.map(c => c + '99') }],
    },
  });
}

function renderPorts() {
  const entries = Object.entries(data.top_dest_ports).slice(0, 15);
  makeChart('ports-chart', {
    type: 'bar',
    data: {
      labels: entries.map(e => e[0]),
      datasets: [{ data: entries.map(e => e[1]), backgroundColor: COLORS[9] }],
    },
    options: { plugins: { legend: { display: false } } },
  });
}

function renderSeverity() {
  const entries = Object.entries(data.severity_distribution).sort((a, b) => a[0] - b[0]);
  makeChart('severity-chart', {
    type: 'bar',
    data: {
      labels: entries.map(e => `Sev ${e[0]}`),
      datasets: [{ data: entries.map(e => e[1]), backgroundColor: entries.map((_, i) => COLORS[i % COLORS.length]) }],
    },
    options: { plugins: { legend: { display: false } } },
  });
}

function renderTopIPs() {
  const entries = Object.entries(data.top_source_ips).slice(0, 20);
  document.getElementById('top-ips').innerHTML = entries.map(([ip, count], i) => `
    <div class="rank-item">
      <span>${String(i + 1).padStart(2, '0')}. ${ip}</span>
      <span class="count">${count.toLocaleString()}</span>
    </div>
  `).join('');
}

function renderMatrix() {
  const matrix = data.honeypot_geo_matrix;
  const allGeos = [...new Set(Object.values(matrix).flatMap(g => Object.keys(g)))].slice(0, 12);
  const maxVal = Math.max(...Object.values(matrix).flatMap(g => Object.values(g)));
  let html = '<table><tr><th>Honeypot</th>';
  allGeos.forEach(g => html += `<th>${g}</th>`);
  html += '</tr>';
  for (const [hp, geos] of Object.entries(matrix)) {
    html += `<tr><td>${hp}</td>`;
    allGeos.forEach(g => {
      const v = geos[g] || 0;
      const intensity = maxVal ? v / maxVal : 0;
      html += `<td class="${v ? 'heat' : ''}" style="opacity:${0.3 + intensity * 0.7}">${v ? v.toLocaleString() : '·'}</td>`;
    });
    html += '</tr>';
  }
  html += '</table>';
  document.getElementById('matrix-table').innerHTML = html;
}

function renderSources() {
  const sources = [
    { name: 'Conpot2025 / Copot-2025', url: 'https://github.com/ymlwww/Conpot2025', desc: 'Multi-honeypot T-Pot dataset (Cowrie, Dionaea, Heralding, Tanner, Conpot, Elasticpot, Adbhoney, Mailoney, Redis, Sentrypeer, H0neytr4p) collected Apr–Jul 2025 on AWS.' },
    { name: 'Suricata Honeypot Analysis', url: 'https://github.com/MaxHagl/suricata-honeypot-analysis', desc: '24-hour T-Pot Suricata IDS flow analysis with 165K network events, geo-enriched metadata, and alert classifications.' },
    { name: 'suReader Demo Logs', url: 'https://github.com/TheVoidThatConsumes/suReader', desc: 'Suricata EVE JSON honeypot and security conference traffic captures for SIEM analysis research.' },
    { name: 'T-Pot Honeypot Framework', url: 'https://github.com/dtag-dev-sec/tpotce', desc: 'Deutsche Telekom\'s all-in-one honeypot platform — the underlying infrastructure for most collected datasets.' },
    { name: 'Cowrie SSH/Telnet Honeypot', url: 'https://github.com/cowrie/cowrie', desc: 'Medium-interaction SSH/Telnet honeypot used across multiple datasets in this collection.' },
  ];
  document.getElementById('source-list').innerHTML = sources.map(s => `
    <div class="source-item">
      <h4>${s.name}</h4>
      <p>${s.desc}</p>
      <p><a href="${s.url}" target="_blank">${s.url}</a></p>
    </div>
  `).join('');
}

function setupTabs() {
  document.querySelectorAll('.tab').forEach(tab => {
    tab.addEventListener('click', () => {
      document.querySelectorAll('.tab').forEach(t => t.classList.remove('active'));
      document.querySelectorAll('.panel').forEach(p => p.classList.remove('active'));
      tab.classList.add('active');
      document.getElementById(tab.dataset.panel).classList.add('active');
    });
  });
}

load();
