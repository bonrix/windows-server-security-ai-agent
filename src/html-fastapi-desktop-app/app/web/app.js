/* Windows Server Security Audit & Remediation Agent — Frontend Controller */
const state = {
  settings: null,
  providerModels: {},
  currentSession: null,
  staticScripts: [],
  activeStaticRunId: null,
  staticTimerHandle: null,
  staticStartedAtMs: null,
};

const $ = (id) => document.getElementById(id);

function showToast(msg) {
  const el = $('toast');
  el.textContent = msg;
  el.classList.remove('hidden');
  clearTimeout(showToast._t);
  showToast._t = setTimeout(() => el.classList.add('hidden'), 3200);
}

function escapeHtml(str) {
  return String(str ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

function formatBytes(bytes) {
  if (!bytes) return '—';
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

async function api(url, opts = {}) {
  const res = await fetch(url, {
    headers: { 'Content-Type': 'application/json', ...(opts.headers || {}) },
    ...opts,
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    throw new Error(data.detail || `Request failed (${res.status})`);
  }
  return data;
}

/* --- Initialization --- */

async function init() {
  bindUIEvents();
  await Promise.all([loadSystemInfo(), loadSettings(), loadSessionsList(), loadStaticCatalog(), loadStaticRuns()]);
  connectSSE();
}

async function loadSystemInfo() {
  try {
    const info = await api('/api/system/info');
    const host = info.host || {};
    $('host-summary').textContent = `${host.hostname || 'LOCALHOST'} • ${host.os || 'Windows'} • v${info.version}`;
    if (info.has_previous_session) {
      $('btn-resume-last').disabled = false;
    }
  } catch (err) {
    $('host-summary').textContent = 'Local Agent Connected';
  }
}

async function loadSettings() {
  const data = await api('/api/settings');
  state.settings = data.settings;
  state.providerModels = data.provider_models || {};
  applySettingsToUI();
}

function applySettingsToUI() {
  const s = state.settings;
  if (!s) return;

  $('sb-ps-version').value = s.powershell_version || '5.1';
  document.querySelectorAll('input[name="exec_mode"]').forEach((r) => {
    r.checked = r.value === s.execution_mode;
  });
  $('sb-readonly-auto').checked = Boolean(s.read_only_auto_run);
  $('sb-auto-approve-all').checked = Boolean(s.auto_approve_all);
  $('sb-emulator-mode').checked = Boolean(s.emulator_mode);

  document.querySelectorAll('.seg-control[data-policy-key]').forEach((group) => {
    const key = group.getAttribute('data-policy-key');
    const val = s[key] || 'manual';
    group.querySelectorAll('button').forEach((btn) => {
      btn.classList.toggle('active', btn.getAttribute('data-val') === val);
    });
  });

  $('emulator-pill').classList.toggle('hidden', !s.emulator_mode);

  const providerLabels = {
    demo_simulator: 'Built-In Simulator',
    openai_inference: 'OpenAI Inference',
    openai_websocket: 'OpenAI WebSocket',
    claude: 'Anthropic Claude',
    gemini: 'Google Gemini',
  };
  const thinkingTxt = s.thinking_enabled ? `Thinking: ${s.thinking_level.toUpperCase()}` : 'Thinking: OFF';
  $('active-provider-summary').textContent = `${providerLabels[s.provider] || s.provider} • ${s.model} • ${thinkingTxt}`;
}

async function patchSettings(patchObj) {
  const data = await api('/api/settings', {
    method: 'PUT',
    body: JSON.stringify(patchObj),
  });
  state.settings = data.settings;
  applySettingsToUI();
}

/* --- Sessions & AI Agent Workspace --- */

async function loadSessionsList() {
  const data = await api('/api/sessions');
  const sel = $('session-history-select');
  sel.innerHTML = '';
  const sessions = data.sessions || [];
  if (!sessions.length) {
    sel.innerHTML = '<option value="">-- No saved sessions --</option>';
    return;
  }
  const placeholder = document.createElement('option');
  placeholder.value = '';
  placeholder.textContent = `Select saved session (${sessions.length})...`;
  sel.appendChild(placeholder);
  sessions.forEach((s) => {
    const opt = document.createElement('option');
    opt.value = s.id;
    opt.textContent = `[${s.status}] ${s.title.slice(0, 38)} (${s.id.slice(0, 10)})`;
    if (state.currentSession && state.currentSession.id === s.id) opt.selected = true;
    sel.appendChild(opt);
  });
}

function renderSession(session) {
  state.currentSession = session;
  const pill = $('session-status-pill');

  if (!session || !session.id) {
    pill.textContent = 'Session: Idle';
    pill.className = 'status-badge status-idle';
    $('pause-banner').classList.add('hidden');
    $('plan-panel').classList.add('hidden');
    $('summary-panel').classList.add('hidden');
    $('btn-pause-agent').disabled = true;
    $('btn-stop-agent').disabled = true;
    $('step-count-label').textContent = '0 steps';
    $('session-log-downloads').innerHTML = '';
    $('steps-feed').innerHTML = `
      <div class="empty-state">
        <h4>Ready for Windows Server Security Audit</h4>
        <p>Enter an audit prompt above and click <strong>Start / Send</strong>, or open the <strong>Static Audit Scripts (No AI Key)</strong> tab.</p>
      </div>`;
    return;
  }

  const st = session.status || 'idle';
  const statusMap = {
    active: ['Session: Active', 'status-active'],
    resumed: ['Session: Resumed', 'status-active'],
    waiting_approval: ['Awaiting Approval', 'status-waiting'],
    paused_action_required: ['Paused — Action Required', 'status-paused'],
    completed: ['Session: Completed', 'status-completed'],
    stopped: ['Session: Stopped', 'status-idle'],
    error: ['Session: Error', 'status-paused'],
  };
  const [label, cls] = statusMap[st] || [`Session: ${st}`, 'status-idle'];
  pill.textContent = label;
  pill.className = `status-badge ${cls}`;

  const isRunning = ['active', 'resumed', 'waiting_approval'].includes(st);
  $('btn-pause-agent').disabled = !isRunning;
  $('btn-stop-agent').disabled = !isRunning && st !== 'paused_action_required';

  // Pause Banner (SRD 2.6)
  if (st === 'paused_action_required') {
    $('pause-reason-text').textContent =
      session.pause_reason || 'Manual step required (e.g., VM snapshot or server reboot). Click Resume when ready.';
    $('pause-banner').classList.remove('hidden');
  } else {
    $('pause-banner').classList.add('hidden');
  }

  // Plan Panel
  const plan = session.plan || [];
  if (plan.length) {
    $('plan-panel').classList.remove('hidden');
    $('plan-list').innerHTML = plan.map((p) => `<li>${escapeHtml(p)}</li>`).join('');
    $('plan-progress-label').textContent = `${(session.steps || []).length} / ${plan.length} steps queued`;
  } else {
    $('plan-panel').classList.add('hidden');
  }

  // Final Summary
  if (session.final_summary) {
    $('summary-panel').classList.remove('hidden');
    $('summary-text').textContent = session.final_summary;
  } else {
    $('summary-panel').classList.add('hidden');
  }

  // Session Log Download Links (SRD 2.7)
  const logDiv = $('session-log-downloads');
  const logFiles = session.log_files || [];
  if (logFiles.length) {
    logDiv.innerHTML =
      '<div class="field-label" style="margin-top:8px;">Session Plain-Text Logs</div>' +
      logFiles
        .map(
          (f) =>
            `<a href="/api/sessions/${encodeURIComponent(session.id)}/logs/${encodeURIComponent(f.name)}" download>&#128196; ${escapeHtml(f.name)} (${formatBytes(f.size_bytes)})</a>`
        )
        .join('');
  } else {
    logDiv.innerHTML = '';
  }

  // Steps Feed (SRD 3.2C)
  const steps = session.steps || [];
  $('step-count-label').textContent = `${steps.length} step${steps.length === 1 ? '' : 's'}`;
  if (!steps.length) {
    $('steps-feed').innerHTML = '<div class="empty-state"><h4>Generating Audit Plan...</h4><p>Waiting for AI provider JSON response.</p></div>';
    return;
  }

  $('steps-feed').innerHTML = steps.map((step) => renderStepCard(session.id, step)).join('');
  bindStepCardButtons();
}

function renderStepCard(sessionId, step) {
  const isRO = step.access_mode === 'Read-Only';
  const crit = (step.criticality || 'Low').toLowerCase();
  let borderCls = 'risk-border-readonly';
  let critPill = '<span class="pill pill-low">LOW</span>';
  if (!isRO) {
    if (crit.includes('high') || crit.includes('crit')) {
      borderCls = 'risk-border-critical';
      critPill = '<span class="pill pill-crit">HIGH / CRITICAL</span>';
    } else if (crit.includes('med')) {
      borderCls = 'risk-border-medium';
      critPill = '<span class="pill pill-med">MEDIUM</span>';
    } else {
      borderCls = '';
    }
  }

  const accessPill = isRO
    ? '<span class="pill pill-ro">READ-ONLY</span>'
    : '<span class="pill pill-write">WRITE / EDIT</span>';

  const typePill = `<span class="pill pill-status">${escapeHtml(step.execution_type)}</span>`;
  const statusPill = `<span class="pill pill-status">${escapeHtml(step.status.replace(/_/g, ' '))}</span>`;
  const pauseBadge = step.requires_pause ? '<span class="pill pill-med">PAUSE / REBOOT STEP</span>' : '';

  const approvalButtons =
    step.status === 'pending_approval'
      ? `<div class="step-actions">
           <button type="button" class="btn btn-primary btn-sm" data-decision="approve" data-step-id="${step.id}">&#10003; Apply / Approve</button>
           <button type="button" class="btn btn-secondary btn-sm" data-decision="skip" data-step-id="${step.id}">Skip Step</button>
           <button type="button" class="btn btn-danger-soft btn-sm" data-decision="stop" data-step-id="${step.id}">Stop Agent</button>
         </div>`
      : '';

  const outputBlock =
    step.stdout || step.stderr || step.exit_code !== null
      ? `<details class="output-details" ${step.stderr ? 'open' : ''}>
           <summary>Execution Output (Exit Code: ${step.exit_code ?? '—'}${step.script_path ? ' • Saved .ps1' : ''})</summary>
           ${step.stdout ? `<pre class="output-pre">${escapeHtml(step.stdout)}</pre>` : ''}
           ${step.stderr ? `<div class="stderr-box">${escapeHtml(step.stderr)}</div>` : ''}
         </details>`
      : '';

  return `
    <article class="step-card ${borderCls}">
      <div class="step-top">
        <div class="step-badges">
          <strong>Step #${step.step_number}</strong>
          ${accessPill}
          ${critPill}
          ${typePill}
          ${pauseBadge}
        </div>
        <div>${statusPill}</div>
      </div>
      <div class="step-desc">${escapeHtml(step.description)}</div>
      ${step.analysis ? `<div class="step-analysis">${escapeHtml(step.analysis)}</div>` : ''}
      <pre class="code-preview">${escapeHtml(step.payload)}</pre>
      ${approvalButtons}
      ${outputBlock}
    </article>
  `;
}

function bindStepCardButtons() {
  document.querySelectorAll('[data-decision][data-step-id]').forEach((btn) => {
    btn.addEventListener('click', async () => {
      if (!state.currentSession) return;
      const stepId = btn.getAttribute('data-step-id');
      const action = btn.getAttribute('data-decision');
      btn.disabled = true;
      try {
        const res = await api(`/api/sessions/${state.currentSession.id}/steps/${stepId}/decision`, {
          method: 'POST',
          body: JSON.stringify({ action }),
        });
        renderSession(res.session);
      } catch (err) {
        showToast(`Decision error: ${err.message}`);
        btn.disabled = false;
      }
    });
  });
}

function appendTerminalLine(stream, line) {
  const term = $('live-terminal');
  const prefix = stream === 'stderr' ? '[ERR] ' : stream === 'info' ? '[*] ' : '';
  term.textContent += `\n${prefix}${line}`;
  term.scrollTop = term.scrollHeight;
}

/* --- Static Read-Only Audit Scripts View --- */

async function loadStaticCatalog() {
  const data = await api('/api/static-audits/scripts');
  state.staticScripts = data.scripts || [];
  if (!$('sa-output-dir').value && data.default_output_dir) {
    $('sa-output-dir').value = data.default_output_dir;
  }
  const grid = $('static-scripts-grid');
  grid.innerHTML = state.staticScripts
    .map(
      (s) => `
      <article class="static-script-card">
        <div>
          <div class="step-badges">
            <span class="pill pill-ro">100% READ-ONLY</span>
            <span class="pill pill-low">${escapeHtml(s.runtime_estimate)}</span>
            <span class="pill pill-status">${s.total_stages} Stages</span>
          </div>
          <h3>${escapeHtml(s.title)}</h3>
          <p>${escapeHtml(s.description)}</p>
          <div class="muted-label" style="margin-top:8px;">Script: <code class="inline">${escapeHtml(s.filename)}</code></div>
        </div>
        <div style="display:flex; gap:10px; align-items:center; flex-wrap:wrap;">
          <button type="button" class="btn btn-primary" data-run-static="${escapeHtml(s.id)}" ${!s.available ? 'disabled' : ''}>
            &#9654; Run ${escapeHtml(s.id === 'level1_triage' ? 'Level 1 Audit' : 'Level 2 Deep Search')}
          </button>
          <span class="muted-label">${s.available ? 'Ready locally' : 'Script file missing'}</span>
        </div>
      </article>`
    )
    .join('');

  document.querySelectorAll('[data-run-static]').forEach((btn) => {
    btn.addEventListener('click', () => startStaticAudit(btn.getAttribute('data-run-static')));
  });
}

async function startStaticAudit(scriptId) {
  try {
    const payload = {
      script_id: scriptId,
      output_dir: $('sa-output-dir').value.trim(),
      since_date: $('sa-since-date').value || '2026-12-01',
      lookback_days: Number($('sa-lookback-days').value || 30),
      max_events_per_log: Number($('sa-max-events').value || 300),
    };
    const res = await api('/api/static-audits/run', {
      method: 'POST',
      body: JSON.stringify(payload),
    });
    state.activeStaticRunId = res.run.id;
    state.staticStartedAtMs = Date.now();
    startElapsedTimer();
    renderActiveStaticRun(res.run);
    await loadStaticRuns();
    showToast(`Started ${res.run.script_name}`);
  } catch (err) {
    showToast(`Failed to start script: ${err.message}`);
  }
}

function startElapsedTimer() {
  clearInterval(state.staticTimerHandle);
  state.staticTimerHandle = setInterval(() => {
    if (!state.staticStartedAtMs) return;
    const secs = Math.floor((Date.now() - state.staticStartedAtMs) / 1000);
    const mm = String(Math.floor(secs / 60)).padStart(2, '0');
    const ss = String(secs % 60).padStart(2, '0');
    $('sa-elapsed-timer').textContent = `Elapsed: ${mm}:${ss}`;
  }, 500);
}

function renderActiveStaticRun(run) {
  if (!run) return;
  $('static-active-panel').classList.remove('hidden');
  $('sa-active-title').textContent = `${run.script_name}${run.emulator_mode ? ' (Safe Emulator)' : ''}`;
  $('sa-stage-text').textContent = run.current_stage || 'Running...';
  $('sa-pct-text').textContent = `${run.progress_pct || 0}%`;
  $('sa-progress-fill').style.width = `${run.progress_pct || 0}%`;
  $('sa-live-log').textContent = run.log_tail || 'Starting script...';
  $('sa-live-log').scrollTop = $('sa-live-log').scrollHeight;

  const badge = $('sa-active-status');
  const dlBtn = $('btn-download-static');
  const prevBtn = $('btn-preview-static');
  const cancelBtn = $('btn-cancel-static');
  const infoEl = $('sa-report-file-info');

  if (run.status === 'completed') {
    clearInterval(state.staticTimerHandle);
    badge.textContent = 'Completed';
    badge.className = 'status-badge status-completed';
    dlBtn.disabled = false;
    prevBtn.disabled = false;
    cancelBtn.disabled = true;
    infoEl.textContent = `Ready: ${run.report_path} (${formatBytes(run.file_size_bytes)})`;
  } else if (run.status === 'failed' || run.status === 'cancelled') {
    clearInterval(state.staticTimerHandle);
    badge.textContent = run.status === 'cancelled' ? 'Cancelled' : 'Failed';
    badge.className = 'status-badge status-paused';
    dlBtn.disabled = true;
    prevBtn.disabled = true;
    cancelBtn.disabled = true;
    infoEl.textContent = run.error_message || 'Audit did not complete.';
  } else {
    badge.textContent = 'Running...';
    badge.className = 'status-badge status-active';
    dlBtn.disabled = true;
    prevBtn.disabled = true;
    cancelBtn.disabled = false;
    infoEl.textContent = `Waiting for completion (${run.completed_stages}/${run.total_stages} stages)... Download unlocks automatically when finished.`;
  }
}

async function loadStaticRuns() {
  const data = await api('/api/static-audits/runs');
  const runs = data.runs || [];
  const tbody = $('static-runs-tbody');
  if (!runs.length) {
    tbody.innerHTML = '<tr><td colspan="6" class="muted-center">No static audit runs yet. Click a script card above to start.</td></tr>';
    return;
  }
  tbody.innerHTML = runs
    .map((r) => {
      const done = r.status === 'completed';
      return `
        <tr>
          <td><strong>${escapeHtml(r.script_name)}</strong>${r.emulator_mode ? ' <span class="pill pill-ro">Emulator</span>' : ''}</td>
          <td><span class="pill ${done ? 'pill-ro' : r.status === 'running' ? 'pill-low' : 'pill-crit'}">${escapeHtml(r.status)}</span></td>
          <td>${r.progress_pct}%</td>
          <td>${formatBytes(r.file_size_bytes)}</td>
          <td>${escapeHtml(r.started_at)}</td>
          <td>
            <div style="display:flex; gap:6px;">
              <button type="button" class="btn btn-secondary btn-sm" data-prev-run="${r.id}" ${done ? '' : 'disabled'}>Preview</button>
              <a class="btn btn-success btn-sm ${done ? '' : 'hidden'}" href="/api/static-audits/runs/${encodeURIComponent(r.id)}/download" download>Download .txt</a>
            </div>
          </td>
        </tr>`;
    })
    .join('');

  document.querySelectorAll('[data-prev-run]').forEach((btn) => {
    btn.addEventListener('click', () => openReportPreview(btn.getAttribute('data-prev-run')));
  });
}

async function openReportPreview(runId) {
  try {
    const data = await api(`/api/static-audits/runs/${encodeURIComponent(runId)}/preview`);
    $('preview-modal-title').textContent = `Report Preview — ${data.filename}`;
    $('preview-modal-content').textContent = data.content;
    $('preview-modal-meta').textContent = `${formatBytes(data.size_bytes)}${data.truncated ? ' (showing first 30,000 chars — download full .txt for complete report)' : ''}`;
    $('preview-modal').classList.remove('hidden');
  } catch (err) {
    showToast(`Preview failed: ${err.message}`);
  }
}

/* --- Settings Modal --- */

function populateProviderModels(provider, selectedModel) {
  const sel = $('cfg-model');
  const models = state.providerModels[provider] || [];
  sel.innerHTML = models
    .map((m) => `<option value="${escapeHtml(m.id)}">${escapeHtml(m.label || m.id)}</option>`)
    .join('');
  if (selectedModel && models.some((m) => m.id === selectedModel)) {
    sel.value = selectedModel;
    $('cfg-model-custom').value = '';
  } else if (selectedModel) {
    $('cfg-model-custom').value = selectedModel;
  }
}

function openSettingsModal() {
  const s = state.settings;
  if (!s) return;
  $('cfg-provider').value = s.provider;
  populateProviderModels(s.provider, s.model);
  $('cfg-thinking-enabled').checked = Boolean(s.thinking_enabled);
  $('cfg-thinking-level').value = s.thinking_level || 'medium';
  $('cfg-openai-key').value = '';
  $('cfg-claude-key').value = '';
  $('cfg-gemini-key').value = '';
  $('hint-openai-key').textContent = s.openai_api_key_set ? `Saved (${s.openai_api_key_masked})` : 'Not set';
  $('hint-claude-key').textContent = s.claude_api_key_set ? `Saved (${s.claude_api_key_masked})` : 'Not set';
  $('hint-gemini-key').textContent = s.gemini_api_key_set ? `Saved (${s.gemini_api_key_masked})` : 'Not set';
  $('cfg-openai-base').value = s.openai_base_url || 'https://api.openai.com/v1';
  $('cfg-openai-ws').value = s.openai_ws_url || 'wss://api.openai.com/v1/realtime';
  $('settings-save-status').textContent = '';
  $('settings-modal').classList.remove('hidden');
}

/* --- SSE Live Connection --- */

function connectSSE() {
  const es = new EventSource('/api/events');
  es.addEventListener('session_updated', (e) => {
    const snap = JSON.parse(e.data);
    if (!state.currentSession || state.currentSession.id === snap.id) {
      renderSession(snap);
    }
    loadSessionsList();
  });
  es.addEventListener('terminal_line', (e) => {
    const msg = JSON.parse(e.data);
    if (!state.currentSession || state.currentSession.id === msg.session_id) {
      appendTerminalLine(msg.stream, msg.line);
    }
  });
  es.addEventListener('static_audit_updated', (e) => {
    const run = JSON.parse(e.data);
    if (state.activeStaticRunId === run.id) {
      renderActiveStaticRun(run);
    }
    if (run.status === 'completed' || run.status === 'failed' || run.status === 'cancelled') {
      loadStaticRuns();
      if (run.status === 'completed') {
        showToast(`Audit finished! Download unlocked for ${run.script_name}`);
      }
    }
  });
  es.addEventListener('settings_updated', (e) => {
    state.settings = JSON.parse(e.data);
    applySettingsToUI();
  });
}

/* --- Event Bindings --- */

function bindUIEvents() {
  // View Switcher
  document.querySelectorAll('.view-tab[data-view]').forEach((btn) => {
    btn.addEventListener('click', () => {
      const target = btn.getAttribute('data-view');
      document.querySelectorAll('.view-tab').forEach((b) => b.classList.remove('active'));
      document.querySelectorAll('.workspace-view').forEach((v) => v.classList.remove('active'));
      btn.classList.add('active');
      $(`view-${target}`).classList.add('active');
    });
  });

  // Quick Prompts
  document.querySelectorAll('.chip[data-prompt]').forEach((chip) => {
    chip.addEventListener('click', () => {
      $('prompt-input').value = chip.getAttribute('data-prompt');
      $('prompt-input').focus();
    });
  });

  // Sidebar live setting bindings
  $('sb-ps-version').addEventListener('change', (e) => patchSettings({ powershell_version: e.target.value }));
  document.querySelectorAll('input[name="exec_mode"]').forEach((r) => {
    r.addEventListener('change', (e) => patchSettings({ execution_mode: e.target.value }));
  });
  $('sb-readonly-auto').addEventListener('change', (e) => patchSettings({ read_only_auto_run: e.target.checked }));
  $('sb-auto-approve-all').addEventListener('change', (e) => patchSettings({ auto_approve_all: e.target.checked }));
  $('sb-emulator-mode').addEventListener('change', (e) => {
    patchSettings({ emulator_mode: e.target.checked });
    showToast(e.target.checked ? 'Safe Emulator Mode ON (no host PowerShell)' : 'Live Local PowerShell Mode ON');
  });

  document.querySelectorAll('.seg-control[data-policy-key]').forEach((group) => {
    const key = group.getAttribute('data-policy-key');
    group.querySelectorAll('button').forEach((btn) => {
      btn.addEventListener('click', () => patchSettings({ [key]: btn.getAttribute('data-val') }));
    });
  });

  // Start / Pause / Stop / Resume
  $('btn-start-audit').addEventListener('click', async () => {
    const prompt = $('prompt-input').value.trim();
    if (!prompt) {
      showToast('Please enter an audit or remediation prompt first.');
      return;
    }
    try {
      const payload = { prompt };
      if (state.currentSession && !['completed', 'stopped'].includes(state.currentSession.status)) {
        payload.session_id = state.currentSession.id;
      }
      const res = await api('/api/sessions/start', { method: 'POST', body: JSON.stringify(payload) });
      $('prompt-input').value = '';
      renderSession(res.session);
      await loadSessionsList();
    } catch (err) {
      showToast(`Error: ${err.message}`);
    }
  });

  $('btn-pause-agent').addEventListener('click', async () => {
    if (!state.currentSession) return;
    const res = await api(`/api/sessions/${state.currentSession.id}/pause`, { method: 'POST' });
    renderSession(res.session);
  });

  $('btn-stop-agent').addEventListener('click', async () => {
    if (!state.currentSession) return;
    const res = await api(`/api/sessions/${state.currentSession.id}/stop`, { method: 'POST' });
    renderSession(res.session);
  });

  $('btn-resume-paused').addEventListener('click', async () => {
    if (!state.currentSession) return;
    const res = await api(`/api/sessions/${state.currentSession.id}/resume`, {
      method: 'POST',
      body: JSON.stringify({ note: 'Administrator completed manual action and clicked Resume.' }),
    });
    renderSession(res.session);
    showToast('Session resumed — continuing audit plan.');
  });

  $('btn-new-session').addEventListener('click', () => {
    renderSession(null);
    $('live-terminal').textContent = 'PS> Started clean workspace. Ready for a new audit prompt.';
  });

  $('btn-resume-last').addEventListener('click', async () => {
    try {
      const data = await api('/api/sessions/latest');
      if (!data.session) {
        showToast('No previous session found on disk.');
        return;
      }
      renderSession(data.session);
      showToast(`Loaded session ${data.session.id} (${data.session.status})`);
    } catch (err) {
      showToast(`Resume failed: ${err.message}`);
    }
  });

  $('session-history-select').addEventListener('change', async (e) => {
    const id = e.target.value;
    if (!id) return;
    const data = await api(`/api/sessions/${encodeURIComponent(id)}`);
    renderSession(data.session);
  });

  $('btn-open-logs').addEventListener('click', async () => {
    const res = await api('/api/utilities/open-folder', { method: 'POST', body: JSON.stringify({ kind: 'logs' }) });
    showToast(`Logs folder: ${res.path}`);
  });

  $('btn-open-reports-folder').addEventListener('click', async () => {
    const res = await api('/api/utilities/open-folder', { method: 'POST', body: JSON.stringify({ kind: 'reports' }) });
    showToast(`Reports folder: ${res.path}`);
  });

  $('btn-clear-terminal').addEventListener('click', () => {
    $('live-terminal').textContent = 'PS> Terminal cleared.';
  });

  // Static Audit Action Buttons
  $('btn-download-static').addEventListener('click', () => {
    if (!state.activeStaticRunId) return;
    window.location.href = `/api/static-audits/runs/${encodeURIComponent(state.activeStaticRunId)}/download`;
  });
  $('btn-preview-static').addEventListener('click', () => {
    if (state.activeStaticRunId) openReportPreview(state.activeStaticRunId);
  });
  $('btn-cancel-static').addEventListener('click', async () => {
    if (!state.activeStaticRunId) return;
    const res = await api(`/api/static-audits/runs/${encodeURIComponent(state.activeStaticRunId)}/cancel`, { method: 'POST' });
    renderActiveStaticRun(res.run);
  });
  $('btn-refresh-static-runs').addEventListener('click', loadStaticRuns);

  // Settings Modal
  $('btn-open-settings').addEventListener('click', openSettingsModal);
  $('btn-close-settings').addEventListener('click', () => $('settings-modal').classList.add('hidden'));
  $('btn-cancel-settings').addEventListener('click', () => $('settings-modal').classList.add('hidden'));
  $('cfg-provider').addEventListener('change', (e) => populateProviderModels(e.target.value, ''));

  $('btn-refresh-models').addEventListener('click', async () => {
    try {
      await patchSettings({ provider: $('cfg-provider').value });
      const data = await api('/api/providers/models');
      state.providerModels[data.provider] = data.models;
      populateProviderModels(data.provider, state.settings.model);
      showToast(`Loaded ${data.models.length} models.`);
    } catch (err) {
      showToast(`Model refresh failed: ${err.message}`);
    }
  });

  $('btn-save-settings').addEventListener('click', async () => {
    const customModel = $('cfg-model-custom').value.trim();
    const patch = {
      provider: $('cfg-provider').value,
      model: customModel || $('cfg-model').value,
      thinking_enabled: $('cfg-thinking-enabled').checked,
      thinking_level: $('cfg-thinking-level').value,
      openai_api_key: $('cfg-openai-key').value.trim(),
      claude_api_key: $('cfg-claude-key').value.trim(),
      gemini_api_key: $('cfg-gemini-key').value.trim(),
      openai_base_url: $('cfg-openai-base').value.trim(),
      openai_ws_url: $('cfg-openai-ws').value.trim(),
    };
    try {
      await patchSettings(patch);
      $('settings-modal').classList.add('hidden');
      showToast('Settings saved locally to data/settings.json');
    } catch (err) {
      $('settings-save-status').textContent = `Save failed: ${err.message}`;
    }
  });

  // Preview modal close
  $('btn-close-preview').addEventListener('click', () => $('preview-modal').classList.add('hidden'));
  $('btn-close-preview-2').addEventListener('click', () => $('preview-modal').classList.add('hidden'));
}

document.addEventListener('DOMContentLoaded', init);
