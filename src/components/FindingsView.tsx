import React, { useMemo, useState } from 'react';
import {
  AlertCircle,
  AlertTriangle,
  Download,
  GitCompare,
  Info,
  Search,
  ShieldAlert,
  X,
} from 'lucide-react';
import {
  compareScanFindings,
  getDiffStatusVisualConfig,
} from '../scanner/findingsDiff';
import {
  countFindingsBySeverity,
  filterFindings,
  getSeverityVisualConfig,
} from '../scanner/findingsFilter';
import type {
  AnnotatedFinding,
  FindingCategory,
  FindingDiffStatus,
  FindingSeverity,
  ScanFinding,
  ScanHistoryItem,
  ScanJobSummary,
} from '../scanner/types';

interface FindingsViewProps {
  findings: ScanFinding[];
  scanJob: ScanJobSummary | null;
  recentScans: ScanHistoryItem[];
  compareBaseline: { scanId: string; findings: ScanFinding[] } | null;
  loadingCompare: boolean;
  compareError: string | null;
  onCompareScan: (baselineScanId: string | null) => void;
  onExport: (format: 'json' | 'csv') => void;
  onStartScan: () => void;
  scanning: boolean;
}

function renderSeverityIcon(severity: FindingSeverity, className: string): React.ReactNode {
  switch (severity) {
    case 'critical':
      return <ShieldAlert className={`w-3.5 h-3.5 shrink-0 ${className}`} aria-hidden="true" />;
    case 'high':
      return <AlertTriangle className={`w-3.5 h-3.5 shrink-0 ${className}`} aria-hidden="true" />;
    case 'medium':
      return <AlertCircle className={`w-3.5 h-3.5 shrink-0 ${className}`} aria-hidden="true" />;
    case 'info':
    default:
      return <Info className={`w-3.5 h-3.5 shrink-0 ${className}`} aria-hidden="true" />;
  }
}

export const FindingsView: React.FC<FindingsViewProps> = ({
  findings,
  scanJob,
  recentScans,
  compareBaseline,
  loadingCompare,
  compareError,
  onCompareScan,
  onExport,
  onStartScan,
  scanning,
}) => {
  const [category, setCategory] = useState<'all' | FindingCategory>('all');
  const [severity, setSeverity] = useState<'all' | FindingSeverity>('all');
  const [diffFilter, setDiffFilter] = useState<'all' | FindingDiffStatus>('all');
  const [query, setQuery] = useState('');
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [manualScanId, setManualScanId] = useState('');

  const comparableScans = useMemo(
    () => recentScans.filter((s) => s.scan_id !== scanJob?.scan_id),
    [recentScans, scanJob?.scan_id],
  );

  const comparison = useMemo(() => {
    if (!compareBaseline) return null;
    return compareScanFindings(findings, compareBaseline.findings, {
      currentScanId: scanJob?.scan_id ?? null,
      baselineScanId: compareBaseline.scanId,
    });
  }, [findings, compareBaseline, scanJob?.scan_id]);

  const sourceEntries: Array<ScanFinding | AnnotatedFinding> = useMemo(
    () => (comparison ? comparison.entries : findings),
    [comparison, findings],
  );

  const severityCounts = useMemo(
    () => countFindingsBySeverity(sourceEntries, category),
    [sourceEntries, category],
  );

  const filtered = useMemo(
    () =>
      filterFindings(sourceEntries, {
        category,
        severity,
        query,
        diffStatus: comparison ? diffFilter : 'all',
      }),
    [sourceEntries, category, severity, query, comparison, diffFilter],
  );

  const hasActiveFilters =
    category !== 'all' ||
    severity !== 'all' ||
    query.trim() !== '' ||
    (comparison !== null && diffFilter !== 'all');

  const resetFilters = () => {
    setCategory('all');
    setSeverity('all');
    setDiffFilter('all');
    setQuery('');
  };

  const handleSelectBaseline = (scanIdValue: string) => {
    setDiffFilter('all');
    setManualScanId(scanIdValue);
    onCompareScan(scanIdValue || null);
  };

  const handleManualCompareSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    const target = manualScanId.trim();
    if (!target) {
      handleSelectBaseline('');
      return;
    }
    setDiffFilter('all');
    onCompareScan(target);
  };

  const selectedFinding = useMemo(
    () => filtered.find((f) => f.id === selectedId) ?? filtered[0] ?? null,
    [filtered, selectedId],
  );

  return (
    <div className="space-y-6">
      <section className="bg-white border border-slate-200 rounded-xl p-6">
        <div className="flex flex-col md:flex-row md:items-center md:justify-between gap-4 pb-5 border-b border-slate-200">
          <div>
            <h1 className="text-xl font-display font-bold text-slate-900">
              Security Findings &amp; Reports
            </h1>
            <p className="mt-1 text-sm text-slate-600">
              {scanJob
                ? `Showing ${filtered.length} of ${sourceEntries.length} ${
                    comparison ? 'compared entries' : 'findings'
                  } from ${scanJob.scan_id}`
                : 'No completed scan loaded yet.'}
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-2.5">
            <button
              type="button"
              onClick={() => onExport('json')}
              disabled={!scanJob}
              className="inline-flex items-center gap-2 rounded-lg border border-slate-300 bg-white px-3.5 py-2 text-xs font-semibold text-slate-800 hover:bg-slate-50 disabled:opacity-50 whitespace-nowrap shrink-0 cursor-pointer"
            >
              <Download className="w-3.5 h-3.5" aria-hidden="true" />
              <span>Export JSON</span>
            </button>
            <button
              type="button"
              onClick={() => onExport('csv')}
              disabled={!scanJob}
              className="inline-flex items-center gap-2 rounded-lg border border-slate-300 bg-white px-3.5 py-2 text-xs font-semibold text-slate-800 hover:bg-slate-50 disabled:opacity-50 whitespace-nowrap shrink-0 cursor-pointer"
            >
              <Download className="w-3.5 h-3.5" aria-hidden="true" />
              <span>Export CSV</span>
            </button>
          </div>
        </div>

        {/* Remediation Comparison Toolbar */}
        <div className="py-4 border-b border-slate-200 space-y-3">
          <div className="flex flex-col xl:flex-row xl:items-center xl:justify-between gap-3">
            <div className="flex flex-wrap items-center gap-2.5">
              <label
                htmlFor="compare-scan-select"
                className="inline-flex items-center gap-1.5 text-xs font-semibold text-slate-700 whitespace-nowrap"
              >
                <GitCompare className="w-3.5 h-3.5 text-slate-600 shrink-0" aria-hidden="true" />
                <span>Compare Against Scan:</span>
              </label>

              <select
                id="compare-scan-select"
                value={compareBaseline?.scanId ?? ''}
                disabled={loadingCompare || !scanJob}
                onChange={(e) => handleSelectBaseline(e.target.value)}
                className="rounded-lg border border-slate-300 bg-white px-3 py-1.5 font-mono text-xs text-slate-900 focus:border-slate-900 focus:outline-none disabled:opacity-60 max-w-xs sm:max-w-md"
              >
                <option value="">
                  {comparableScans.length > 0
                    ? 'Current scan only (No comparison)'
                    : 'No prior scan jobs available'}
                </option>
                {comparableScans.map((item) => (
                  <option key={item.scan_id} value={item.scan_id}>
                    {item.scan_id} · {item.total_threats} finding(s) ({new Date(item.started_at).toLocaleString()})
                  </option>
                ))}
              </select>
            </div>

            <form
              onSubmit={handleManualCompareSubmit}
              className="flex flex-wrap items-center gap-2"
            >
              <label htmlFor="compare-scan-id-input" className="sr-only">
                Compare with specific scan_id
              </label>
              <input
                id="compare-scan-id-input"
                type="text"
                value={manualScanId}
                onChange={(e) => setManualScanId(e.target.value)}
                placeholder="Or enter baseline scan_id..."
                disabled={loadingCompare || !scanJob}
                className="w-60 rounded-lg border border-slate-300 bg-white px-3 py-1.5 font-mono text-xs text-slate-900 placeholder:text-slate-400 focus:border-slate-900 focus:outline-none disabled:opacity-60"
              />
              <button
                type="submit"
                disabled={loadingCompare || !scanJob || !manualScanId.trim()}
                className="rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs font-semibold text-slate-800 hover:bg-slate-50 disabled:opacity-50 transition-colors cursor-pointer whitespace-nowrap shrink-0"
              >
                {loadingCompare ? 'Comparing...' : 'Compare'}
              </button>
              {compareBaseline && (
                <button
                  type="button"
                  onClick={() => handleSelectBaseline('')}
                  className="rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50 transition-colors cursor-pointer whitespace-nowrap shrink-0"
                >
                  Clear Comparison
                </button>
              )}
            </form>
          </div>

          {compareError && (
            <p className="text-xs text-red-700" role="alert">
              {compareError}
            </p>
          )}

          {comparison && (
            <div className="flex flex-col lg:flex-row lg:items-center lg:justify-between gap-3 pt-1">
              <div className="flex flex-wrap items-center gap-3 text-xs text-slate-600">
                <span>
                  Baseline:{' '}
                  <span className="font-mono font-medium text-slate-900">
                    {comparison.baseline_scan_id}
                  </span>
                </span>
                <span aria-hidden="true">·</span>
                <span className="font-mono tabular-nums font-semibold text-rose-700">
                  New: {comparison.new_count}
                </span>
                <span aria-hidden="true">·</span>
                <span className="font-mono tabular-nums font-semibold text-emerald-700">
                  Resolved: {comparison.resolved_count}
                </span>
                <span aria-hidden="true">·</span>
                <span className="font-mono tabular-nums font-semibold text-slate-700">
                  Unchanged: {comparison.unchanged_count}
                </span>
              </div>

              <div
                className="flex flex-wrap items-center gap-1 p-1 bg-slate-100 rounded-lg self-start"
                role="group"
                aria-label="Filter findings by remediation status"
              >
                {(
                  [
                    { id: 'all', label: 'All Diff', count: comparison.entries.length },
                    { id: 'new', label: 'New', count: comparison.new_count },
                    { id: 'resolved', label: 'Resolved', count: comparison.resolved_count },
                    { id: 'unchanged', label: 'Unchanged', count: comparison.unchanged_count },
                  ] as const
                ).map((opt) => (
                  <button
                    key={opt.id}
                    type="button"
                    aria-pressed={diffFilter === opt.id}
                    onClick={() => setDiffFilter(opt.id)}
                    className={`inline-flex items-center gap-1.5 px-2.5 py-1 text-xs font-medium rounded-md transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                      diffFilter === opt.id
                        ? 'bg-white text-slate-900 shadow-sm'
                        : 'text-slate-600 hover:text-slate-900'
                    }`}
                  >
                    <span>{opt.label}</span>
                    <span className="font-mono tabular-nums text-xs text-slate-500">
                      ({opt.count})
                    </span>
                  </button>
                ))}
              </div>
            </div>
          )}
        </div>

        {/* Filter & Search Toolbar */}
        <div className="space-y-3 py-4">
          <div className="flex flex-col lg:flex-row lg:items-center lg:justify-between gap-3">
            <div
              className="flex flex-wrap items-center gap-1 p-1 bg-slate-100 rounded-lg self-start"
              role="group"
              aria-label="Filter findings by detection module"
            >
              {(
                [
                  { id: 'all', label: 'All Modules' },
                  { id: 'malware', label: 'Malware' },
                  { id: 'integrity', label: 'SHA-256 Integrity' },
                  { id: 'permissions', label: 'Permissions' },
                  { id: 'exposed', label: 'Exposed Files' },
                  { id: 'clamav', label: 'ClamAV' },
                ] as const
              ).map((tab) => (
                <button
                  key={tab.id}
                  type="button"
                  aria-pressed={category === tab.id}
                  onClick={() => setCategory(tab.id)}
                  className={`px-3 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                    category === tab.id
                      ? 'bg-white text-slate-900 shadow-sm'
                      : 'text-slate-600 hover:text-slate-900'
                  }`}
                >
                  {tab.label}
                </button>
              ))}
            </div>

            <div className="relative w-full lg:w-80">
              <Search
                className="w-4 h-4 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none"
                aria-hidden="true"
              />
              <label htmlFor="findings-search" className="sr-only">
                Search findings by file path, rule ID, title, detail, or snippet
              </label>
              <input
                id="findings-search"
                type="search"
                value={query}
                onChange={(e) => setQuery(e.target.value)}
                placeholder="Search path, rule ID, title, or snippet..."
                className="w-full rounded-lg border border-slate-300 bg-white pl-9 pr-8 py-2 text-sm text-slate-900 placeholder:text-slate-400 focus:border-slate-900 focus:outline-none"
              />
              {query && (
                <button
                  type="button"
                  onClick={() => setQuery('')}
                  aria-label="Clear search query"
                  className="absolute right-2.5 top-1/2 -translate-y-1/2 text-slate-400 hover:text-slate-700 p-0.5 rounded cursor-pointer"
                >
                  <X className="w-3.5 h-3.5" aria-hidden="true" />
                </button>
              )}
            </div>
          </div>

          <div className="flex flex-wrap items-center justify-between gap-3">
            <div
              className="flex flex-wrap items-center gap-1 p-1 bg-slate-100 rounded-lg self-start"
              role="group"
              aria-label="Filter findings by severity level"
            >
              {(
                [
                  { id: 'all', label: 'All Severities' },
                  { id: 'critical', label: 'Critical' },
                  { id: 'high', label: 'High' },
                  { id: 'medium', label: 'Medium' },
                  { id: 'info', label: 'Info' },
                ] as const
              ).map((sevOpt) => {
                const count = severityCounts[sevOpt.id];
                const active = severity === sevOpt.id;
                const visual = sevOpt.id === 'all' ? null : getSeverityVisualConfig(sevOpt.id);
                return (
                  <button
                    key={sevOpt.id}
                    type="button"
                    aria-pressed={active}
                    onClick={() => setSeverity(sevOpt.id)}
                    className={`inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                      active
                        ? 'bg-white text-slate-900 shadow-sm'
                        : 'text-slate-600 hover:text-slate-900'
                    }`}
                  >
                    {visual && renderSeverityIcon(visual.severity, visual.iconClass)}
                    <span>{sevOpt.label}</span>
                    <span
                      className={`font-mono tabular-nums text-xs ${
                        active ? 'text-slate-600' : 'text-slate-500'
                      }`}
                    >
                      ({count})
                    </span>
                  </button>
                );
              })}
            </div>

            {hasActiveFilters && (
              <button
                type="button"
                onClick={resetFilters}
                className="text-xs font-medium text-slate-600 hover:text-slate-900 underline whitespace-nowrap shrink-0 cursor-pointer"
              >
                Reset Filters
              </button>
            )}
          </div>
        </div>

        {sourceEntries.length === 0 ? (
          <div className="py-14 text-center border-t border-slate-200">
            <p className="text-sm text-slate-600 mb-4">
              Run a chunked scan to inspect files for obfuscated malware, 0777 permissions, exposed secrets, and integrity changes.
            </p>
            <button
              type="button"
              onClick={onStartScan}
              disabled={scanning}
              className="inline-flex items-center gap-2 rounded-lg bg-slate-900 px-4 py-2 text-sm font-semibold text-white hover:bg-slate-800 disabled:opacity-60 cursor-pointer"
            >
              {scanning ? 'Scanning...' : 'Start Chunked Scan'}
            </button>
          </div>
        ) : filtered.length === 0 ? (
          <div className="py-12 text-center border-t border-slate-200 space-y-3">
            <p className="text-sm text-slate-500">
              No findings match the current search or filter criteria.
            </p>
            <button
              type="button"
              onClick={resetFilters}
              className="inline-flex items-center gap-1.5 rounded-lg border border-slate-300 bg-white px-3.5 py-1.5 text-xs font-semibold text-slate-800 hover:bg-slate-50 cursor-pointer whitespace-nowrap shrink-0"
            >
              Reset Filters
            </button>
          </div>
        ) : (
          <div className="overflow-x-auto border-t border-slate-200">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="border-b border-slate-200 bg-slate-50 text-xs font-semibold text-slate-600">
                  <th className="py-2.5 px-3">Severity</th>
                  {comparison && <th className="py-2.5 px-3">Remediation</th>}
                  <th className="py-2.5 px-3">Module</th>
                  <th className="py-2.5 px-3">Rule</th>
                  <th className="py-2.5 px-3">File Path</th>
                  <th className="py-2.5 px-3">Finding</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200 text-sm">
                {filtered.map((f) => {
                  const sev = getSeverityVisualConfig(f.severity);
                  const diffStatus = (f as AnnotatedFinding).diff_status as
                    | FindingDiffStatus
                    | undefined;
                  const diffVisual = diffStatus ? getDiffStatusVisualConfig(diffStatus) : null;
                  const isSelected = selectedFinding?.id === f.id;

                  const rowClass = isSelected
                    ? f.severity === 'critical' && diffStatus !== 'resolved'
                      ? 'bg-red-50/75'
                      : 'bg-slate-100/75'
                    : diffVisual && diffVisual.rowTintClass
                      ? diffVisual.rowTintClass
                      : sev.rowHighlightClass;

                  return (
                    <tr
                      key={`${diffStatus ?? 'cur'}-${f.id}`}
                      data-severity={f.severity}
                      data-diff-status={diffStatus ?? 'current'}
                      className={`transition-colors ${rowClass}`}
                    >
                      <td className="py-2.5 px-3 whitespace-nowrap">
                        <span
                          data-testid="severity-badge"
                          data-severity={f.severity}
                          className={`inline-flex items-center gap-1.5 rounded-md px-2 py-0.5 text-xs font-semibold whitespace-nowrap ${sev.badgeClass}`}
                        >
                          {renderSeverityIcon(sev.severity, sev.iconClass)}
                          <span>{sev.label}</span>
                        </span>
                      </td>
                      {comparison && diffVisual && (
                        <td className="py-2.5 px-3 whitespace-nowrap">
                          <span
                            data-testid="diff-status-badge"
                            data-diff-status={diffVisual.status}
                            className={`inline-flex items-center rounded-md px-2 py-0.5 text-xs font-semibold whitespace-nowrap ${diffVisual.badgeClass}`}
                          >
                            {diffVisual.label}
                          </span>
                        </td>
                      )}
                      <td className="py-2.5 px-3 text-xs text-slate-600 capitalize whitespace-nowrap">
                        {f.category}
                      </td>
                      <td className="py-2.5 px-3 font-mono tabular-nums text-xs text-slate-700 whitespace-nowrap">
                        {f.rule_id}
                      </td>
                      <td className="py-2.5 px-3 font-mono text-xs text-slate-900">
                        <button
                          type="button"
                          onClick={() => setSelectedId(f.id)}
                          className="text-left hover:underline cursor-pointer"
                        >
                          {f.file_path}
                          {f.line_number ? `:${f.line_number}` : ''}
                        </button>
                      </td>
                      <td className="py-2.5 px-3 text-xs text-slate-700">
                        <div className="font-medium text-slate-900">{f.title}</div>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </section>

      {/* Evidence Inspector */}
      {selectedFinding && (() => {
        const selectedSev = getSeverityVisualConfig(selectedFinding.severity);
        const selectedDiffStatus = (selectedFinding as AnnotatedFinding).diff_status as
          | FindingDiffStatus
          | undefined;
        const selectedDiffVisual = selectedDiffStatus
          ? getDiffStatusVisualConfig(selectedDiffStatus)
          : null;

        return (
          <section className="bg-white border border-slate-200 rounded-xl p-6 space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-2 pb-3 border-b border-slate-200">
              <div className="flex flex-wrap items-center gap-2.5">
                <span
                  className={`inline-flex items-center gap-1.5 rounded-md px-2 py-0.5 text-xs font-semibold whitespace-nowrap ${selectedSev.badgeClass}`}
                >
                  {renderSeverityIcon(selectedSev.severity, selectedSev.iconClass)}
                  <span>{selectedSev.label}</span>
                </span>
                {selectedDiffVisual && (
                  <span
                    className={`inline-flex items-center rounded-md px-2 py-0.5 text-xs font-semibold whitespace-nowrap ${selectedDiffVisual.badgeClass}`}
                  >
                    {selectedDiffVisual.label}
                  </span>
                )}
                <h2 className="text-base font-display font-bold text-slate-900">
                  Evidence Details: <span className="font-mono">{selectedFinding.file_path}</span>
                </h2>
              </div>
              <span className="font-mono text-xs text-slate-500">
                {selectedFinding.rule_id} · {selectedFinding.detected_at}
              </span>
            </div>

            <p className="text-sm text-slate-700">{selectedFinding.detail}</p>

            <div className="grid grid-cols-1 sm:grid-cols-3 gap-4 text-xs">
              <div>
                <span className="text-slate-500 block">Line Number</span>
                <span className="font-mono tabular-nums font-medium text-slate-900">
                  {selectedFinding.line_number ?? 'N/A'}
                </span>
              </div>
              <div>
                <span className="text-slate-500 block">File Permissions</span>
                <span className="font-mono tabular-nums font-medium text-slate-900">
                  {selectedFinding.file_perms ?? 'Checked'}
                </span>
              </div>
              <div>
                <span className="text-slate-500 block">SHA-256 Digest</span>
                <span className="font-mono text-slate-900 break-all">
                  {selectedFinding.sha256 ?? 'N/A'}
                </span>
              </div>
            </div>

            {selectedFinding.snippet && (
              <div>
                <div className="text-xs font-medium text-slate-500 mb-1.5">
                  Matched Pattern Snippet
                </div>
                <pre className="rounded-lg bg-slate-900 text-slate-100 p-3.5 font-mono text-xs overflow-x-auto">
                  {selectedFinding.snippet}
                </pre>
              </div>
            )}
          </section>
        );
      })()}
    </div>
  );
};
