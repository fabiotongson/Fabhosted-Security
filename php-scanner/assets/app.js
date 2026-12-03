(() => {
  const shell = document.querySelector('.app-shell');
  if (!shell) return;

  const csrfToken = shell.getAttribute('data-csrf') || '';
  const btnScan = document.getElementById('btn-start-scan');
  const btnBaseline = document.getElementById('btn-baseline');
  const batchInput = document.getElementById('batch-size');
  const clamToggle = document.getElementById('toggle-clamav');
  const statusText = document.getElementById('scan-status-text');
  const counterEl = document.getElementById('scan-counter');
  const progressBar = document.getElementById('scan-progress-bar');
  const findingsBody = document.getElementById('findings-tbody');
  const findingsSummary = document.getElementById('findings-summary');
  const filterSelect = document.getElementById('filter-category');
  const exportJsonLink = document.getElementById('export-json');
  const exportCsvLink = document.getElementById('export-csv');

  let allFindings = [];
  let activeScanId = '';

  async function apiPost(action, body) {
    const res = await fetch(`?action=${encodeURIComponent(action)}`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-CSRF-Token': csrfToken,
      },
      body: JSON.stringify(body || {}),
    });
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || 'Request failed');
    return data;
  }

  function escapeHtml(str) {
    return String(str ?? '')
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;');
  }

  function renderFindings() {
    const filter = filterSelect ? filterSelect.value : 'all';
    const visible = filter === 'all'
      ? allFindings
      : allFindings.filter((f) => f.category === filter);

    if (findingsSummary) {
      findingsSummary.textContent = `${visible.length} displayed (${allFindings.length} total findings)`;
    }

    if (!findingsBody) return;
    if (visible.length === 0) {
      findingsBody.innerHTML = '<tr><td colspan="5" class="empty-cell">No findings match the current filter.</td></tr>';
      return;
    }

    findingsBody.innerHTML = visible.map((f) => `
      <tr>
        <td class="sev-${escapeHtml(f.severity)}">${escapeHtml(String(f.severity).toUpperCase())}</td>
        <td>${escapeHtml(f.category)}</td>
        <td class="mono">${escapeHtml(f.rule_id)}</td>
        <td class="mono">${escapeHtml(f.file_path)}${f.line_number ? ':' + escapeHtml(f.line_number) : ''}</td>
        <td>
          <strong>${escapeHtml(f.title)}</strong><br>
          <span class="muted small">${escapeHtml(f.detail)}</span>
        </td>
      </tr>
    `).join('');
  }

  function updateProgress(job) {
    if (!job) return;
    const total = Number(job.total_files || 0);
    const done = Number(job.processed_files || 0);
    const pct = Number(job.progress_percent || 0);
    if (progressBar) progressBar.style.width = `${pct}%`;
    if (counterEl) counterEl.textContent = `${done} / ${total} files (${pct}%)`;
    if (statusText) {
      statusText.textContent = job.status === 'completed'
        ? `Scan ${job.scan_id} completed`
        : `Scanning batch at cursor ${job.cursor_offset}...`;
    }
    const mailStatusEl = document.getElementById('mail-alert-status');
    if (mailStatusEl && job.alert_notification && job.alert_notification.triggered) {
      mailStatusEl.textContent = `Email Alert: ${job.alert_notification.message}`;
    }
    if (exportJsonLink) exportJsonLink.href = `?action=export_json&scan_id=${encodeURIComponent(job.scan_id)}`;
    if (exportCsvLink) exportCsvLink.href = `?action=export_csv&scan_id=${encodeURIComponent(job.scan_id)}`;
  }

  async function runChunkedScan() {
    if (!btnScan) return;
    btnScan.disabled = true;
    allFindings = [];
    renderFindings();

    try {
      const batchSize = Number(batchInput ? batchInput.value : 150) || 150;
      const useClam = Boolean(clamToggle && !clamToggle.disabled && clamToggle.checked);
      const startRes = await apiPost('scan_start', { batch_size: batchSize, use_clamav: useClam });
      let job = startRes.job;
      activeScanId = job.scan_id;
      updateProgress(job);

      while (job.status === 'running') {
        const chunkRes = await apiPost('scan_chunk', { scan_id: activeScanId });
        job = chunkRes.job;
        allFindings = chunkRes.findings || [];
        updateProgress(job);
        renderFindings();
      }
    } catch (err) {
      if (statusText) statusText.textContent = `Error: ${err.message}`;
    } finally {
      btnScan.disabled = false;
    }
  }

  async function updateBaseline() {
    if (!btnBaseline) return;
    btnBaseline.disabled = true;
    try {
      const res = await apiPost('baseline_create', {});
      if (statusText && res.baseline) {
        statusText.textContent = `SHA-256 baseline saved (${res.baseline.file_count} files)`;
      }
    } catch (err) {
      if (statusText) statusText.textContent = `Baseline error: ${err.message}`;
    } finally {
      btnBaseline.disabled = false;
    }
  }

  if (btnScan) btnScan.addEventListener('click', runChunkedScan);
  if (btnBaseline) btnBaseline.addEventListener('click', updateBaseline);
  if (filterSelect) filterSelect.addEventListener('change', renderFindings);
})();
