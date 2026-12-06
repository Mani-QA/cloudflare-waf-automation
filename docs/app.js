const timelineEl = document.getElementById('timeline');
const intelPanelEl = document.getElementById('intel-panel');
const searchInput = document.getElementById('search-input');
const dateInput = document.getElementById('date-input');
const lastUpdatedEl = document.getElementById('last-updated');

let historyData = [];
let intelData = null;
let activeTab = 'ips';

function escapeHtml(str) {
  return String(str)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

function renderChips(title, items) {
  if (!items || items.length === 0) return '';
  const chips = items.map((item) => `<span class="chip">${escapeHtml(item)}</span>`).join('');
  return `
    <div class="chip-group">
      <div class="chip-title">${escapeHtml(title)} (${items.length})</div>
      <div class="chips">${chips}</div>
    </div>
  `;
}

function renderTimeline() {
  const q = searchInput.value.trim().toLowerCase();
  const dateFilter = dateInput.value.trim();

  const filtered = historyData.filter((entry) => {
    if (dateFilter && entry.date !== dateFilter) return false;
    if (!q) return true;
    const haystack = JSON.stringify(entry).toLowerCase();
    return haystack.includes(q);
  });

  if (filtered.length === 0) {
    timelineEl.innerHTML = '<p class="empty">No matching runs found.</p>';
    return;
  }

  timelineEl.innerHTML = filtered
    .map((entry) => {
      const r = entry.wafRollout ?? {};
      const rollSummary = `Created ${r.created ?? 0} · Updated ${r.updated ?? 0} · Unchanged ${r.unchanged ?? 0} · Failed ${r.failed ?? 0}`;
      return `
        <article class="run-card">
          <div class="run-header">
            <div class="run-date">${escapeHtml(entry.date)} <span class="badge">${escapeHtml(entry.model || 'n/a')}</span></div>
            <div class="run-meta">
              <span class="badge blue">${Number(entry.totalRequests || 0).toLocaleString()} reqs (${entry.windowHours}h)</span>
              <span class="badge green">+${(entry.addedIps || []).length} IPs</span>
              <span class="badge yellow">+${(entry.addedPaths || []).length} Paths</span>
              <span class="badge yellow">+${(entry.addedUas || []).length} UAs</span>
              ${(entry.expiredIps || []).length ? `<span class="badge red">-${entry.expiredIps.length} Expired</span>` : ''}
            </div>
          </div>
          <p class="run-summary">${escapeHtml(entry.summary || '')}</p>
          <div class="chip-title">WAF Rollout (${entry.zonesAnalyzed ?? 0} zones): ${escapeHtml(rollSummary)}</div>
          ${renderChips('Added IPs', entry.addedIps)}
          ${renderChips('Added Paths', entry.addedPaths)}
          ${renderChips('Added User-Agents', entry.addedUas)}
          ${renderChips('Expired IPs', entry.expiredIps)}
          ${renderChips('Safety Gate Rejected', entry.rejected)}
        </article>
      `;
    })
    .join('');
}

function renderIntelTab() {
  if (!intelData) {
    intelPanelEl.innerHTML = '<p class="empty">Threat intel data not loaded.</p>';
    return;
  }

  if (activeTab === 'ips') {
    const rows = (intelData.ips ?? [])
      .map(
        (x) => `
        <tr>
          <td><code>${escapeHtml(x.ip)}</code></td>
          <td><span class="badge">${escapeHtml(x.source || 'baseline')}</span></td>
          <td>${x.hits ? Number(x.hits).toLocaleString() : '-'}</td>
          <td>${escapeHtml(x.expiresAt ? x.expiresAt.slice(0, 10) : 'Never (baseline)')}</td>
          <td>${escapeHtml(x.reason || '')}</td>
        </tr>`
      )
      .join('');
    intelPanelEl.innerHTML = `
      <table>
        <thead><tr><th>IP Address</th><th>Source</th><th>Hits</th><th>Expires</th><th>Reason</th></tr></thead>
        <tbody>${rows}</tbody>
      </table>
    `;
  } else if (activeTab === 'paths') {
    const all = [
      ...(intelData.pathContains ?? []).map((x) => ({ ...x, match: 'contains' })),
      ...(intelData.pathSuffixes ?? []).map((x) => ({ ...x, match: 'ends_with' })),
    ];
    const rows = all
      .map(
        (x) => `
        <tr>
          <td><code>${escapeHtml(x.value)}</code></td>
          <td>${escapeHtml(x.match)}</td>
          <td><span class="badge">${escapeHtml(x.source || 'baseline')}</span></td>
          <td>${escapeHtml(x.reason || '')}</td>
        </tr>`
      )
      .join('');
    intelPanelEl.innerHTML = `
      <table>
        <thead><tr><th>Path Pattern</th><th>Match Type</th><th>Source</th><th>Reason</th></tr></thead>
        <tbody>${rows}</tbody>
      </table>
    `;
  } else if (activeTab === 'uas') {
    const all = [
      ...(intelData.userAgentExact ?? []).map((v) => ({ value: v === '' ? '<EMPTY>' : v, match: 'exact', source: 'baseline', reason: 'Empty or spoofed UA' })),
      ...(intelData.userAgentStartsWith ?? []).map((v) => ({ value: v, match: 'starts_with', source: 'baseline', reason: 'URL-in-User-Agent' })),
      ...(intelData.userAgentContains ?? []).map((x) => ({ ...x, match: 'contains' })),
    ];
    const rows = all
      .map(
        (x) => `
        <tr>
          <td><code>${escapeHtml(x.value)}</code></td>
          <td>${escapeHtml(x.match)}</td>
          <td><span class="badge">${escapeHtml(x.source || 'baseline')}</span></td>
          <td>${escapeHtml(x.reason || '')}</td>
        </tr>`
      )
      .join('');
    intelPanelEl.innerHTML = `
      <table>
        <thead><tr><th>User-Agent Pattern</th><th>Match Type</th><th>Source</th><th>Reason</th></tr></thead>
        <tbody>${rows}</tbody>
      </table>
    `;
  } else if (activeTab === 'countries') {
    const chips = (intelData.countries ?? [])
      .map((c) => `<span class="chip">${escapeHtml(c)}</span>`)
      .join('');
    intelPanelEl.innerHTML = `<div class="chips">${chips}</div>`;
  }
}

async function init() {
  const [histRes, intelRes] = await Promise.all([
    fetch('./data/history.json'),
    fetch('./data/threat-intel.json'),
  ]);
  historyData = await histRes.json();
  intelData = await intelRes.json();

  document.getElementById('stat-runs').textContent = historyData.length;
  document.getElementById('stat-ips').textContent = (intelData.ips ?? []).length;
  document.getElementById('stat-paths').textContent =
    (intelData.pathContains ?? []).length + (intelData.pathSuffixes ?? []).length;
  document.getElementById('stat-uas').textContent =
    (intelData.userAgentExact ?? []).length +
    (intelData.userAgentStartsWith ?? []).length +
    (intelData.userAgentContains ?? []).length;

  const latest = historyData[0];
  lastUpdatedEl.textContent = latest ? `Last run: ${latest.date}` : 'No runs yet';

  renderTimeline();
  renderIntelTab();
}

searchInput.addEventListener('input', renderTimeline);
dateInput.addEventListener('input', renderTimeline);
for (const btn of document.querySelectorAll('.tab-btn')) {
  btn.addEventListener('click', () => {
    for (const b of document.querySelectorAll('.tab-btn')) {
      b.classList.remove('active');
      b.setAttribute('aria-selected', 'false');
    }
    btn.classList.add('active');
    btn.setAttribute('aria-selected', 'true');
    activeTab = btn.dataset.tab;
    renderIntelTab();
  });
}

init().catch((err) => {
  timelineEl.innerHTML = `<p class="empty">Failed to load dashboard data: ${escapeHtml(err.message)}</p>`;
});
