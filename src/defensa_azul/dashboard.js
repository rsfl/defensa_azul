const byId = id => document.getElementById(id);
const blockColors = {automatic: '#3ca995', agent_policy: '#b93694'};

function renderBlockChart(categories) {
  const total = categories.reduce((sum, item) => sum + item.count, 0);
  const chart = byId('block-chart');
  const legend = byId('block-legend');
  byId('block-chart-total').textContent = total;
  chart.setAttribute('aria-label', total ? `${total} verified blocks` : 'No verified blocks yet');
  let position = 0;
  const slices = categories.filter(item => item.count > 0).map(item => {
    const start = position;
    position += item.count / total * 100;
    return `${blockColors[item.id]} ${start}% ${position}%`;
  });
  chart.style.background = slices.length ? `conic-gradient(${slices.join(', ')})` : '#28516a';
  legend.replaceChildren();
  for (const item of categories) {
    const row = document.createElement('li');
    const name = document.createElement('span');
    name.className = 'legend-name';
    const dot = document.createElement('span');
    dot.className = 'swatch';
    dot.style.background = blockColors[item.id];
    name.append(dot, document.createTextNode(item.label));
    const count = document.createElement('strong');
    count.textContent = item.count;
    row.append(name, count);
    legend.append(row);
  }
}

function fillBlockRows(blocks) {
  const body = byId('blocks-body');
  body.replaceChildren();
  if (!blocks.length) {
    const row = document.createElement('tr');
    const cell = document.createElement('td');
    cell.colSpan = 8;
    cell.className = 'muted';
    cell.textContent = 'No verified blocks yet';
    row.append(cell);
    body.append(row);
    return;
  }
  for (const block of blocks) {
    const row = document.createElement('tr');
    for (const field of ['time', 'source_ip', 'target_id', 'decision', 'result', 'access', 'origin']) {
      const cell = document.createElement('td');
      cell.textContent = String(block[field] ?? '—');
      row.append(cell);
    }
    const evidence = document.createElement('td');
    const link = document.createElement('a');
    link.href = block.incident_id ? `/evidence?incident_id=${encodeURIComponent(block.incident_id)}` : '/evidence';
    link.textContent = 'Evidence →';
    evidence.append(link);
    row.append(evidence);
    body.append(row);
  }
}

function fillRows(id, rows, fields, pillIndex = -1) {
  const body = byId(id);
  body.replaceChildren();
  if (!rows.length) {
    const row = document.createElement('tr');
    const cell = document.createElement('td');
    cell.colSpan = fields.length;
    cell.className = 'muted';
    cell.textContent = 'No records yet';
    row.append(cell);
    body.append(row);
    return;
  }
  for (const item of rows) {
    const row = document.createElement('tr');
    fields.forEach((field, index) => {
      const cell = document.createElement('td');
      if (index === pillIndex) {
        const pill = document.createElement('span');
        pill.className = 'pill ' + String(item[field] || '').toLowerCase();
        pill.textContent = String(item[field] ?? '—');
        cell.append(pill);
      } else {
        cell.textContent = String(item[field] ?? '—');
      }
      row.append(cell);
    });
    body.append(row);
  }
}

async function refresh() {
  try {
    const response = await fetch(`${window.location.origin}/api/summary`, {cache: 'no-store'});
    if (!response.ok) throw new Error(`HTTP ${response.status}`);
    const data = await response.json();
    byId('hosts-count').textContent = data.counts.discovered_hosts;
    byId('policies-count').textContent = data.counts.configured_policies;
    byId('risks-count').textContent = data.counts.risk_signals;
    byId('auto-count').textContent = data.counts.automatic_blocks;
    byId('agent-count').textContent = data.counts.agent_policy_blocks;
    byId('review-count').textContent = data.counts.review_monitor;
    renderBlockChart(data.block_categories);
    fillBlockRows(data.recent_blocks);
    byId('mode-summary').textContent = Object.entries(data.policy_modes).map(([mode, count]) => `${mode}: ${count}`).join(' · ');
    byId('action-summary').textContent = `${data.counts.actions_succeeded} succeeded · ${data.counts.rollbacks_completed} rollbacks · ${data.counts.policy_candidates} candidate hosts`;
    fillRows('hosts-body', data.hosts, ['target_id', 'inventory_state', 'os', 'role', 'cis_benchmark', 'policy_mode', 'risk_signals', 'actions', 'last_discovery'], 5);
    fillRows('risks-body', data.recent_risks, ['time', 'target_id', 'type', 'severity_or_status', 'origin'], 4);
    fillRows('actions-body', data.recent_actions, ['time', 'target_id', 'type', 'severity_or_status']);
    byId('status').textContent = `Live · audit sequence ${data.last_sequence}`;
  } catch (error) {
    byId('status').textContent = `Unavailable · ${error.message}`;
  }
}

refresh();
setInterval(refresh, 15000);
