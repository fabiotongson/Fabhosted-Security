(function () {
  if (typeof window.fabhostedSecConfig === 'undefined') return;
  const cfg = window.fabhostedSecConfig;

  let currentJob = cfg.latestScan || null;
  let currentFindings = Array.isArray(cfg.latestFindings) ? cfg.latestFindings : [];
  let recentScans = Array.isArray(cfg.recentScans) ? cfg.recentScans : [];
  let baselineFindings = null;
  let baselineScanId = '';
  let healthTimer = null;

  const $ = (id) => document.getElementById(id);

  function postAjax(action, payload) {
    const body = new URLSearchParams({ action: action, nonce: cfg.nonce });
    Object.keys(payload || {}).forEach((k) => {
      if (payload[k] !== undefined && payload[k] !== null) {
        body.set(k, String(payload[k]));
      }
    });
    return fetch(cfg.ajaxUrl, {
      method: 'POST',
      credentials: 'same-origin',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded; charset=UTF-8' },
      body: body.toString(),
    }).then((r) => r.json());
  }

  function formatBytes(bytes) {
    if (typeof bytes !== 'number' || !Number.isFinite(bytes)) return 'Unavailable';
    const units = ['B', 'KB', 'MB', 'GB', 'TB'];
    let idx = 0;
    let val = bytes;
    while (val >= 1024 && idx < units.length - 1) {
      val /= 1024;
      idx++;
    }
    return val.toFixed(idx === 0 ? 0 : 2) + ' ' + units[idx];
  }

  function renderHealth(health) {
    const container = $('fhsec-health-summary');
    if (!container || !health) return;
    const diskText = health.disk && health.disk.total_bytes
      ? formatBytes(health.disk.used_bytes) + ' / ' + formatBytes(health.disk.total_bytes) + ' (' + health.disk.used_percent + '%)'
      : 'Unavailable';
    const ramText = health.memory && health.memory.total_bytes
      ? formatBytes(health.memory.available_bytes) + ' free / ' + formatBytes(health.memory.total_bytes)
      : 'PHP limit: ' + (health.memory ? health.memory.php_memory_limit : 'n/a');
    const phpText = health.php ? 'PHP ' + health.php.version + ' (' + health.php.sapi + ')' : 'Unknown';

    container.innerHTML = '';
    [
      ['Disk Usage', diskText],
      ['RAM Availability', ramText],
      ['PHP Runtime', phpText],
    ].forEach(([label, val]) => {
      const box = document.createElement('div');
      const lEl = document.createElement('div');
      lEl.className = 'fhsec-metric-label';
      lEl.textContent = label;
      const vEl = document.createElement('div');
      vEl.className = 'fhsec-metric-value';
      vEl.textContent = val;
      box.appendChild(lEl);
      box.appendChild(vEl);
      container.appendChild(box);
    });
  }

  function keyForFinding(f) {
    return [f.category, f.rule_id, f.file_path, f.line_number == null ? '' : String(f.line_number)].join('|');
  }

  function renderCompareOptions() {
    const sel = $('fhsec-compare-select');
    if (!sel) return;
    const activeId = currentJob ? currentJob.scan_id : '';
    sel.innerHTML = '<option value="">Compare against previous scan...</option>';
    recentScans
      .filter((s) => s.scan_id !== activeId)
      .forEach((s) => {
        const opt = document.createElement('option');
        opt.value = s.scan_id;
        opt.textContent = s.scan_id + ' (' + s.total_threats + ' finding(s))';
        if (s.scan_id === baselineScanId) opt.selected = true;
        sel.appendChild(opt);
      });
  }

  function renderFindings() {
    const tbody = $('fhsec-findings-body');
    const diffCol = $('fhsec-diff-col');
    const diffSummary = $('fhsec-diff-summary');
    if (!tbody) return;

    let rows = currentFindings.map((f) => Object.assign({}, f, { diff_status: null }));
    if (Array.isArray(baselineFindings) && baselineScanId) {
      const baseKeys = new Set(baselineFindings.map(keyForFinding));
      const currKeys = new Set(currentFindings.map(keyForFinding));
      const newItems = [];
      const sameItems = [];
      const resolvedItems = [];
      currentFindings.forEach((f) => {
        if (baseKeys.has(keyForFinding(f))) {
          sameItems.push(Object.assign({}, f, { diff_status: 'unchanged' }));
        } else {
          newItems.push(Object.assign({}, f, { diff_status: 'new' }));
        }
      });
      baselineFindings.forEach((f) => {
        if (!currKeys.has(keyForFinding(f))) {
          resolvedItems.push(Object.assign({}, f, { diff_status: 'resolved' }));
        }
      });
      rows = newItems.concat(sameItems, resolvedItems);
      if (diffCol) diffCol.hidden = false;
      if (diffSummary) {
        diffSummary.hidden = false;
        diffSummary.textContent =
          'Baseline ' + baselineScanId + ' — New: ' + newItems.length +
          ' · Resolved: ' + resolvedItems.length +
          ' · Unchanged: ' + sameItems.length;
      }
    } else {
      if (diffCol) diffCol.hidden = true;
      if (diffSummary) diffSummary.hidden = true;
    }

    const q = ($('fhsec-search') ? $('fhsec-search').value : '').trim().toLowerCase();
    const sevFilter = $('fhsec-severity-filter') ? $('fhsec-severity-filter').value : 'all';

    const filtered = rows.filter((f) => {
      if (sevFilter !== 'all' && f.severity !== sevFilter) return false;
      if (!q) return true;
      return [f.file_path, f.rule_id, f.title, f.detail].join('\n').toLowerCase().includes(q);
    });

    tbody.innerHTML = '';
    if (filtered.length === 0) {
      const tr = document.createElement('tr');
      const td = document.createElement('td');
      td.colSpan = 6;
      td.textContent = 'No findings match the active criteria.';
      tr.appendChild(td);
      tbody.appendChild(tr);
      return;
    }

    filtered.forEach((f) => {
      const tr = document.createElement('tr');
      const tdSev = document.createElement('td');
      const badge = document.createElement('span');
      badge.className = 'fhsec-badge fhsec-sev-' + (f.severity || 'info');
      badge.textContent = (f.severity || 'info').toUpperCase();
      tdSev.appendChild(badge);
      tr.appendChild(tdSev);

      if (f.diff_status) {
        const tdDiff = document.createElement('td');
        const db = document.createElement('span');
        db.className = 'fhsec-badge fhsec-diff-' + f.diff_status;
        db.textContent = f.diff_status.charAt(0).toUpperCase() + f.diff_status.slice(1);
        tdDiff.appendChild(db);
        tr.appendChild(tdDiff);
      }

      [f.category, f.rule_id, f.file_path + (f.line_number ? ':' + f.line_number : ''), f.title].forEach((val, idx) => {
        const td = document.createElement('td');
        if (idx === 1 || idx === 2) td.className = 'fhsec-mono';
        td.textContent = String(val || '');
        tr.appendChild(td);
      });
      tbody.appendChild(tr);
    });
  }

  function updateProgress(job) {
    if (!job) return;
    const statusEl = $('fhsec-scan-status');
    const countsEl = $('fhsec-scan-counts');
    const barEl = $('fhsec-progress-bar');
    if (statusEl) {
      statusEl.textContent = job.status === 'completed'
        ? 'Completed ' + job.scan_id + ' in ' + job.batch_number + ' chunk(s)'
        : 'Scanning batch #' + (job.batch_number + 1) + '...';
    }
    if (countsEl) {
      countsEl.textContent = job.processed_files + ' / ' + job.total_files + ' files (' + job.progress_percent + '%)';
    }
    if (barEl) {
      barEl.style.width = job.progress_percent + '%';
    }
  }

  async function runChunkedScan() {
    const startBtn = $('fhsec-start-scan');
    const batchInput = $('fhsec-batch-size');
    const batchSize = batchInput ? Number(batchInput.value) || 150 : 150;
    if (startBtn) startBtn.disabled = true;
    try {
      const startRes = await postAjax('fabhosted_sec_start_scan', { batch_size: batchSize });
      if (!startRes.success) return;
      currentJob = startRes.data.job;
      currentFindings = startRes.data.findings || [];
      recentScans = startRes.data.recentScans || recentScans;
      updateProgress(currentJob);
      renderFindings();

      while (currentJob && currentJob.status === 'running') {
        const chunkRes = await postAjax('fabhosted_sec_process_chunk', { scan_id: currentJob.scan_id });
        if (!chunkRes.success) break;
        currentJob = chunkRes.data.job;
        currentFindings = chunkRes.data.findings || [];
        recentScans = chunkRes.data.recentScans || recentScans;
        updateProgress(currentJob);
        renderFindings();
      }
      renderCompareOptions();
    } finally {
      if (startBtn) startBtn.disabled = false;
    }
  }

  function refreshHealth() {
    postAjax('fabhosted_sec_system_health', {}).then((res) => {
      if (res.success && res.data && res.data.system_health) {
        renderHealth(res.data.system_health);
      }
    });
  }

  document.addEventListener('DOMContentLoaded', () => {
    renderHealth(cfg.capabilities ? cfg.capabilities.system_health : null);
    updateProgress(currentJob);
    renderCompareOptions();
    renderFindings();

    $('fhsec-start-scan')?.addEventListener('click', runChunkedScan);
    $('fhsec-refresh-health')?.addEventListener('click', refreshHealth);
    $('fhsec-build-baseline')?.addEventListener('click', () => {
      postAjax('fabhosted_sec_build_baseline', {}).then((res) => {
        const st = $('fhsec-settings-status');
        if (st && res.success) {
          st.textContent = 'SHA-256 baseline updated (' + res.data.meta.file_count + ' files).';
        }
      });
    });

    $('fhsec-auto-refresh')?.addEventListener('change', (e) => {
      if (healthTimer) {
        clearInterval(healthTimer);
        healthTimer = null;
      }
      if (e.target.checked) {
        healthTimer = setInterval(() => {
          if (document.visibilityState !== 'hidden') refreshHealth();
        }, 30000);
      }
    });

    $('fhsec-search')?.addEventListener('input', renderFindings);
    $('fhsec-severity-filter')?.addEventListener('change', renderFindings);
    $('fhsec-compare-select')?.addEventListener('change', (e) => {
      const targetId = e.target.value;
      if (!targetId) {
        baselineScanId = '';
        baselineFindings = null;
        renderFindings();
        return;
      }
      postAjax('fabhosted_sec_get_scan', { scan_id: targetId }).then((res) => {
        if (res.success) {
          baselineScanId = targetId;
          baselineFindings = res.data.findings || [];
          renderFindings();
        }
      });
    });

    $('fhsec-export-json')?.addEventListener('click', () => {
      if (!currentJob) return;
      const blob = new Blob([JSON.stringify({ job: currentJob, findings: currentFindings }, null, 2)], { type: 'application/json' });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = 'fabhosted-security-' + currentJob.scan_id + '.json';
      a.click();
      URL.revokeObjectURL(url);
    });

    $('fhsec-settings-form')?.addEventListener('submit', (e) => {
      e.preventDefault();
      postAjax('fabhosted_sec_save_settings', {
        batch_size: $('fhsec-batch-size')?.value,
        alerts_enabled: $('fhsec-alerts-enabled')?.checked ? 1 : 0,
        alert_recipient: $('fhsec-alert-recipient')?.value,
        alert_notify_on: $('fhsec-alert-scope')?.value,
        exclusion_patterns: $('fhsec-exclusions')?.value,
      }).then((res) => {
        const st = $('fhsec-settings-status');
        if (st) st.textContent = res.success ? 'Settings saved.' : 'Failed to save settings.';
      });
    });

    $('fhsec-save-schedule')?.addEventListener('click', () => {
      postAjax('fabhosted_sec_save_schedule', {
        recurrence: $('fhsec-cron-recurrence')?.value || 'disabled',
      }).then((res) => {
        const st = $('fhsec-settings-status');
        if (st && res.success) {
          st.textContent = 'WP-Cron schedule updated: ' + res.data.recurrence;
        }
      });
    });
  });
})();
