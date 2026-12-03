import React, { useEffect, useMemo, useState } from 'react';
import { AlertTriangle, CheckCircle2, FolderX, Mail, RotateCcw, ScanSearch, Server, ShieldAlert } from 'lucide-react';
import { ConfigureAlertsSection } from './ConfigureAlertsSection';
import { SystemHealthPanel } from './SystemHealthPanel';
import { DEFAULT_EXCLUSION_PATTERNS, parseExclusionPatterns } from '../scanner/glob';
import {
  createHealthPoller,
  HEALTH_AUTO_REFRESH_INTERVAL_MS,
  shouldPollHealthStatus,
} from '../scanner/healthPolling';
import type {
  AlertNotificationConfig,
  BaselineMeta,
  EnvironmentProfile,
  HostCapabilities,
  ScanFinding,
  ScanJobSummary,
  SystemHealthReport,
} from '../scanner/types';

interface OverviewScanViewProps {
  capabilities: HostCapabilities | null;
  systemHealth: SystemHealthReport | null;
  refreshingHealth: boolean;
  autoRefreshHealth: boolean;
  onToggleAutoRefreshHealth: (enabled: boolean) => void;
  onRefreshHealth: () => void;
  profile: EnvironmentProfile;
  onChangeProfile: (profile: EnvironmentProfile) => void;
  batchSize: number;
  onChangeBatchSize: (size: number) => void;
  useClamAv: boolean;
  onToggleClamAv: (checked: boolean) => void;
  notificationConfig: AlertNotificationConfig;
  onSaveNotificationConfig: (config: AlertNotificationConfig) => Promise<{ ok: boolean; error?: string }>;
  exclusionPatterns: string[];
  onSaveExclusionPatterns: (patterns: string | string[]) => Promise<{ ok: boolean; patterns?: string[]; error?: string }>;
  scanJob: ScanJobSummary | null;
  scanning: boolean;
  findings: ScanFinding[];
  baseline: BaselineMeta | null;
  excludedSelfDir: string;
  defaultScanRoot: string;
  onNavigateFindings: () => void;
}

export const OverviewScanView: React.FC<OverviewScanViewProps> = ({
  capabilities,
  systemHealth,
  refreshingHealth,
  autoRefreshHealth,
  onToggleAutoRefreshHealth,
  onRefreshHealth,
  profile,
  onChangeProfile,
  batchSize,
  onChangeBatchSize,
  useClamAv,
  onToggleClamAv,
  notificationConfig,
  onSaveNotificationConfig,
  exclusionPatterns,
  onSaveExclusionPatterns,
  scanJob,
  scanning,
  findings,
  baseline,
  excludedSelfDir,
  defaultScanRoot,
  onNavigateFindings,
}) => {
  const [showReportPreview, setShowReportPreview] = useState(false);

  const [exclusionsText, setExclusionsText] = useState(exclusionPatterns.join('\n'));
  const [exclusionsSaving, setExclusionsSaving] = useState(false);
  const [exclusionsFeedback, setExclusionsFeedback] = useState<{ ok: boolean; message: string } | null>(null);

  useEffect(() => {
    setExclusionsText(exclusionPatterns.join('\n'));
  }, [exclusionPatterns]);

  useEffect(() => {
    if (!autoRefreshHealth) {
      return;
    }

    const isPageVisible = () =>
      typeof document === 'undefined' ||
      shouldPollHealthStatus({
        autoRefreshEnabled: autoRefreshHealth,
        isOverviewActive: true,
        visibilityState: document.visibilityState,
      });

    const poller = createHealthPoller({
      intervalMs: HEALTH_AUTO_REFRESH_INTERVAL_MS,
      onPoll: onRefreshHealth,
      isActive: isPageVisible,
      setIntervalFn: (fn, ms) => window.setInterval(fn, ms),
      clearIntervalFn: (id) => window.clearInterval(id as number),
    });

    const handleVisibilityChange = () => {
      if (isPageVisible()) {
        poller.start();
      } else {
        poller.stop();
      }
    };

    poller.start();
    document.addEventListener('visibilitychange', handleVisibilityChange);

    return () => {
      poller.stop();
      document.removeEventListener('visibilitychange', handleVisibilityChange);
    };
  }, [autoRefreshHealth, onRefreshHealth]);

  const parsedExclusions = useMemo(
    () => parseExclusionPatterns(exclusionsText),
    [exclusionsText],
  );

  const handleSaveExclusions = async (e: React.FormEvent) => {
    e.preventDefault();
    if (parsedExclusions.error) {
      setExclusionsFeedback({ ok: false, message: parsedExclusions.error });
      return;
    }
    setExclusionsSaving(true);
    setExclusionsFeedback(null);
    const res = await onSaveExclusionPatterns(parsedExclusions.patterns);
    setExclusionsSaving(false);
    if (res.ok) {
      setExclusionsFeedback({
        ok: true,
        message: `Saved ${parsedExclusions.patterns.length} exclusion pattern(s) for future scans.`,
      });
    } else {
      setExclusionsFeedback({
        ok: false,
        message: res.error || 'Failed to save exclusion patterns.',
      });
    }
  };

  const handleAddPresetPattern = (preset: string) => {
    const current = parsedExclusions.error ? [] : parsedExclusions.patterns;
    if (current.includes(preset)) return;
    const next = [...current, preset];
    setExclusionsText(next.join('\n'));
    setExclusionsFeedback(null);
  };

  const handleResetDefaultExclusions = async () => {
    setExclusionsText(DEFAULT_EXCLUSION_PATTERNS.join('\n'));
    setExclusionsSaving(true);
    setExclusionsFeedback(null);
    const res = await onSaveExclusionPatterns(DEFAULT_EXCLUSION_PATTERNS);
    setExclusionsSaving(false);
    setExclusionsFeedback(
      res.ok
        ? { ok: true, message: 'Restored default exclusion glob patterns.' }
        : { ok: false, message: res.error || 'Failed to restore default exclusions.' },
    );
  };
  const criticalOrHigh = findings.filter(
    (f) => f.severity === 'critical' || f.severity === 'high',
  ).length;
  const integrityIssues = findings.filter((f) => f.category === 'integrity').length;
  const permOrExposed = findings.filter(
    (f) => f.category === 'permissions' || f.category === 'exposed',
  ).length;

  const isVpsMode = capabilities?.active_mode === 'VPS/Elevated Mode';
  const clamReady = Boolean(capabilities?.clamav_hook_ready);

  return (
    <div className="space-y-6">
      {/* Environment Capability Detector */}
      <section className="bg-white border border-slate-200 rounded-xl p-6">
        <div className="flex flex-col md:flex-row md:items-center md:justify-between gap-4 pb-5 border-b border-slate-200">
          <div>
            <h1 className="text-xl font-display font-bold text-slate-900">
              Environment Capability Detector
            </h1>
            <p className="mt-1 text-sm text-slate-600 flex flex-wrap items-center gap-2">
              <span
                className={`inline-flex items-center gap-1.5 font-semibold ${
                  isVpsMode ? 'text-emerald-700' : 'text-amber-700'
                }`}
              >
                <Server className="w-4 h-4" aria-hidden="true" />
                <span>{capabilities?.active_mode ?? 'Detecting...'}</span>
              </span>
              <span aria-hidden="true">·</span>
              <span>Storage: {capabilities?.storage_driver ?? 'Probing...'}</span>
              <span aria-hidden="true">·</span>
              <span>{capabilities?.php_version ?? 'PHP 8.2+'}</span>
            </p>
          </div>

          <div
            className="flex flex-wrap sm:inline-flex items-center gap-1 p-1 bg-slate-100 rounded-lg self-start max-w-full"
            role="group"
            aria-label="Environment capability profile"
          >
            {(
              [
                { id: 'live', label: 'Live Host Probe' },
                { id: 'shared_sim', label: 'Shared/Safe Sim' },
                { id: 'vps_sim', label: 'VPS/Elevated Sim' },
              ] as const
            ).map((opt) => (
              <button
                key={opt.id}
                type="button"
                onClick={() => onChangeProfile(opt.id)}
                className={`px-3 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                  profile === opt.id
                    ? 'bg-white text-slate-900 shadow-sm'
                    : 'text-slate-600 hover:text-slate-900'
                }`}
              >
                {opt.label}
              </button>
            ))}
          </div>
        </div>

        <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-6 pt-5">
          <div>
            <div className="text-xs font-medium text-slate-500 mb-1">
              OS User &amp; Privileges
            </div>
            <div className="font-mono tabular-nums text-sm font-semibold text-slate-900">
              {capabilities?.privileges.user ?? '—'} (UID {capabilities?.privileges.uid ?? 'n/a'})
            </div>
            <div className="mt-1 text-xs text-slate-500">
              {capabilities?.privileges.is_root
                ? 'Root privileges detected'
                : 'Non-privileged web user'}
            </div>
          </div>

          <div>
            <div className="text-xs font-medium text-slate-500 mb-1">
              disable_functions Probe
            </div>
            <div className="font-mono tabular-nums text-sm font-semibold text-slate-900">
              shell_exec: {capabilities?.functions.shell_exec ? 'enabled' : 'blocked'}
            </div>
            <div className="mt-1 font-mono text-xs text-slate-500">
              proc_open: {capabilities?.functions.proc_open ? 'enabled' : 'blocked'}
            </div>
          </div>

          <div>
            <div className="text-xs font-medium text-slate-500 mb-1">
              Memory &amp; Timeout Limits
            </div>
            <div className="font-mono tabular-nums text-sm font-semibold text-slate-900">
              {capabilities?.limits.memory_limit ?? '—'} ·{' '}
              {capabilities?.limits.max_execution_time ?? '—'}s max_exec
            </div>
            <div className="mt-1 text-xs text-slate-500">
              Chunked batches prevent PHP timeouts
            </div>
          </div>

          <div>
            <div className="text-xs font-medium text-slate-500 mb-1">
              CLI Tool Availability
            </div>
            <div className="font-mono text-sm font-semibold text-slate-900">
              clamscan: {capabilities?.cli_tools.clamscan.available ? 'available' : 'unavailable'}
            </div>
            <div className="mt-1 font-mono text-xs text-slate-500">
              wp-cli: {capabilities?.cli_tools.wp.available ? 'available' : 'unavailable'}
            </div>
          </div>
        </div>
      </section>

      <SystemHealthPanel
        health={systemHealth}
        refreshing={refreshingHealth}
        autoRefresh={autoRefreshHealth}
        onToggleAutoRefresh={onToggleAutoRefreshHealth}
        onRefresh={onRefreshHealth}
      />

      {/* Chunked AJAX Scanner Controls & Live Progress */}
      <section className="bg-white border border-slate-200 rounded-xl p-6">
        <div className="flex flex-col md:flex-row md:items-start md:justify-between gap-4 pb-5 border-b border-slate-200">
          <div>
            <h2 className="text-lg font-display font-bold text-slate-900">
              Chunked AJAX Scanner Engine
            </h2>
            <div className="mt-1 text-xs text-slate-500 space-y-1">
              <div>
                Target Root:{' '}
                <span className="font-mono text-slate-700">{defaultScanRoot}</span>
              </div>
              <div className="flex items-center gap-1.5">
                <FolderX className="w-3.5 h-3.5 text-slate-500 shrink-0" aria-hidden="true" />
                <span>
                  Excluded Self Directory:{' '}
                  <span className="font-mono text-slate-700">{excludedSelfDir}</span>
                </span>
              </div>
            </div>
          </div>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-2 gap-6 py-5">
          <div>
            <label
              htmlFor="batch-size-input"
              className="block text-sm font-medium text-slate-700 mb-1.5"
            >
              Files Per Request (Batch Cursor Size)
            </label>
            <div className="flex flex-wrap items-center gap-2">
              <input
                id="batch-size-input"
                type="number"
                min={5}
                max={1000}
                value={batchSize}
                onChange={(e) => onChangeBatchSize(Number(e.target.value) || 150)}
                className="w-28 rounded-lg border border-slate-300 bg-white px-3 py-2 font-mono tabular-nums text-sm text-slate-900 focus:border-slate-900 focus:outline-none"
              />
              <div className="flex items-center gap-1 bg-slate-100 p-1 rounded-lg">
                {[5, 50, 150, 300].map((preset) => (
                  <button
                    key={preset}
                    type="button"
                    onClick={() => onChangeBatchSize(preset)}
                    className={`px-2.5 py-1 text-xs font-mono tabular-nums rounded-md transition-colors cursor-pointer whitespace-nowrap ${
                      batchSize === preset
                        ? 'bg-white text-slate-900 font-semibold shadow-sm'
                        : 'text-slate-600 hover:text-slate-900'
                    }`}
                  >
                    {preset}
                  </button>
                ))}
              </div>
            </div>
            <p className="mt-1.5 text-xs text-slate-500">
              Default 150 files per AJAX chunk; select 5 to observe multi-batch cursor resumption on the sample site.
            </p>
          </div>

          <div className="flex flex-col justify-center">
            <label className="flex items-start gap-3 cursor-pointer">
              <input
                type="checkbox"
                checked={useClamAv && clamReady}
                disabled={!clamReady || scanning}
                onChange={(e) => onToggleClamAv(e.target.checked)}
                className="mt-1 h-4 w-4 rounded border-slate-300 text-slate-900 focus:ring-slate-900 disabled:opacity-50"
              />
              <div>
                <span className="flex items-center gap-1.5 text-sm font-medium text-slate-900">
                  <ScanSearch className="w-4 h-4 text-slate-600" aria-hidden="true" />
                  <span>Enable ClamAV Sweep on Flagged Directories</span>
                </span>
                <span className="block mt-1 text-xs text-slate-500">
                  {clamReady
                    ? `Available via ${capabilities?.cli_tools.clamscan.path ?? 'clamscan'}. Runs after chunked heuristic pass.`
                    : 'Unavailable in Shared/Safe Mode (requires shell_exec and clamscan binary).'}
                </span>
              </div>
            </label>
          </div>
        </div>

        {/* Progress Bar */}
        <div className="pt-4 border-t border-slate-200">
          <div className="flex flex-wrap items-center justify-between gap-2 text-xs mb-2">
            <span className="font-medium text-slate-700" data-testid="scan-status-label">
              {scanJob
                ? scanJob.status === 'completed'
                  ? `Completed ${scanJob.scan_id} in ${scanJob.batch_number} chunk(s)`
                  : `Processing batch #${scanJob.batch_number + 1} from cursor offset ${scanJob.cursor_offset}...`
                : 'Ready to run chunked scan'}
            </span>
            <span className="font-mono tabular-nums text-slate-600">
              {scanJob
                ? `${scanJob.processed_files} / ${scanJob.total_files} files (${scanJob.progress_percent}%)`
                : '0 / 0 files (0%)'}
            </span>
          </div>
          <div className="w-full h-2.5 bg-slate-100 rounded-full overflow-hidden">
            <div
              className="h-full bg-slate-900 transition-all duration-200"
              style={{ width: `${scanJob?.progress_percent ?? 0}%` }}
            />
          </div>
          {scanJob?.clamav_summary?.executed && (
            <p className="mt-2.5 text-xs text-slate-600 font-mono">
              ClamAV Hook: {scanJob.clamav_summary.raw_exit_notes}
            </p>
          )}
          {scanJob?.alert_notification?.triggered && (
            <div className="mt-3 pt-3 border-t border-slate-200 flex flex-wrap items-center justify-between gap-2 text-xs">
              <span className="inline-flex items-center gap-1.5 font-medium text-slate-800">
                <Mail className="w-3.5 h-3.5 text-slate-600 shrink-0" aria-hidden="true" />
                <span>{scanJob.alert_notification.message}</span>
              </span>
              {scanJob.alert_notification.report_preview && (
                <button
                  type="button"
                  onClick={() => setShowReportPreview((v) => !v)}
                  className="text-xs font-medium text-slate-700 underline hover:text-slate-900 cursor-pointer"
                >
                  {showReportPreview ? 'Hide Email Report' : 'View Email Report'}
                </button>
              )}
            </div>
          )}
          {showReportPreview && scanJob?.alert_notification?.report_preview && (
            <pre className="mt-3 rounded-lg bg-slate-950 text-slate-100 p-3.5 font-mono text-xs overflow-x-auto max-h-60">
              {`Subject: ${scanJob.alert_notification.subject}\nTo: ${scanJob.alert_notification.recipient}\n\n${scanJob.alert_notification.report_preview}`}
            </pre>
          )}
        </div>
      </section>

      {/* 4-Column KPI Summary Strip */}
      <section className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-4">
        <div className="bg-white border border-slate-200 rounded-xl p-5">
          <div className="text-xs font-medium text-slate-500">Files Scanned</div>
          <div className="mt-2 text-2xl font-mono tabular-nums font-bold text-slate-900">
            {scanJob?.processed_files ?? 0}
          </div>
          <div className="mt-1 text-xs text-slate-500">
            {scanJob ? `Batch size ${scanJob.batch_size}` : 'No scan run yet'}
          </div>
        </div>

        <div className="bg-white border border-slate-200 rounded-xl p-5">
          <div className="text-xs font-medium text-slate-500">Critical &amp; High Alerts</div>
          <div className="mt-2 flex items-center gap-2 text-2xl font-mono tabular-nums font-bold text-red-700">
            <ShieldAlert className="w-5 h-5 shrink-0" aria-hidden="true" />
            <span>{criticalOrHigh}</span>
          </div>
          <div className="mt-1 text-xs text-slate-500">
            {findings.length > 0 ? (
              <button
                type="button"
                onClick={onNavigateFindings}
                className="underline hover:text-slate-900 cursor-pointer"
              >
                Inspect all {findings.length} findings
              </button>
            ) : (
              'Obfuscation & exposure checks'
            )}
          </div>
        </div>

        <div className="bg-white border border-slate-200 rounded-xl p-5">
          <div className="text-xs font-medium text-slate-500">SHA-256 Integrity Drift</div>
          <div className="mt-2 flex items-center gap-2 text-2xl font-mono tabular-nums font-bold text-slate-900">
            {integrityIssues > 0 ? (
              <AlertTriangle className="w-5 h-5 text-amber-600 shrink-0" aria-hidden="true" />
            ) : (
              <CheckCircle2 className="w-5 h-5 text-emerald-600 shrink-0" aria-hidden="true" />
            )}
            <span>{integrityIssues}</span>
          </div>
          <div className="mt-1 text-xs text-slate-500">
            {baseline
              ? `Baseline: ${baseline.file_count} files tracked`
              : 'No SHA-256 baseline saved'}
          </div>
        </div>

        <div className="bg-white border border-slate-200 rounded-xl p-5">
          <div className="text-xs font-medium text-slate-500">Permissions &amp; Exposed</div>
          <div className="mt-2 text-2xl font-mono tabular-nums font-bold text-slate-900">
            {permOrExposed}
          </div>
          <div className="mt-1 text-xs text-slate-500">
            0777 modes, .env, .git, backups
          </div>
        </div>
      </section>

      {/* Scanner Settings Area: Configure Alerts & Exclusion Glob Rules */}
      <section
        id="settings"
        aria-labelledby="settings-heading"
        className="bg-white border border-slate-200 rounded-xl p-6 space-y-6"
      >
        <div className="pb-4 border-b border-slate-200">
          <h2 id="settings-heading" className="text-lg font-display font-bold text-slate-900">
            Scanner Settings
          </h2>
          <p className="mt-1 text-xs text-slate-500">
            Configure automated scan completion alerts and filesystem exclusion patterns applied to future scans.
          </p>
        </div>

        <ConfigureAlertsSection
          notificationConfig={notificationConfig}
          onSaveNotificationConfig={onSaveNotificationConfig}
        />

        {/* Custom Scan Exclusion Glob Patterns */}
        <form onSubmit={handleSaveExclusions} className="pt-6 border-t border-slate-200 space-y-3.5">
          <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-2">
            <div>
              <label htmlFor="exclusion-globs-input" className="block text-sm font-medium text-slate-900">
                Scan Exclusion Patterns (Glob Rules)
              </label>
              <p className="text-xs text-slate-500 mt-0.5">
                Enter one glob pattern per line (or comma-separated) to skip directories or file types in future scans and baselines. The scanner directory remains always excluded.
              </p>
            </div>
            <span className="font-mono tabular-nums text-xs text-slate-600 whitespace-nowrap shrink-0">
              {parsedExclusions.error ? 'Invalid syntax' : `${parsedExclusions.patterns.length} rule(s)`}
            </span>
          </div>

          <textarea
            id="exclusion-globs-input"
            rows={4}
            value={exclusionsText}
            onChange={(e) => {
              setExclusionsText(e.target.value);
              setExclusionsFeedback(null);
            }}
            placeholder={'node_modules/*\ncache/*.tmp\n*.log'}
            spellCheck={false}
            className="w-full rounded-lg border border-slate-300 bg-white px-3 py-2 font-mono text-xs leading-relaxed text-slate-900 focus:border-slate-900 focus:outline-none"
          />

          <div className="flex flex-col md:flex-row md:items-center md:justify-between gap-3">
            <div className="flex flex-wrap items-center gap-1.5">
              <span className="text-xs text-slate-500 mr-1">Add preset:</span>
              {['node_modules/*', 'cache/*.tmp', 'vendor/*', '*.log', '*.bak'].map((preset) => (
                <button
                  key={preset}
                  type="button"
                  onClick={() => handleAddPresetPattern(preset)}
                  className="rounded-md border border-slate-300 bg-white px-2 py-1 font-mono text-xs text-slate-700 hover:bg-slate-50 transition-colors cursor-pointer whitespace-nowrap shrink-0"
                >
                  + {preset}
                </button>
              ))}
            </div>

            <div className="flex items-center gap-2 shrink-0">
              <button
                type="button"
                onClick={handleResetDefaultExclusions}
                disabled={exclusionsSaving || scanning}
                className="inline-flex items-center gap-1.5 rounded-lg border border-slate-300 bg-white px-3 py-2 text-xs font-semibold text-slate-700 hover:bg-slate-50 disabled:opacity-60 transition-colors cursor-pointer whitespace-nowrap shrink-0"
              >
                <RotateCcw className="w-3.5 h-3.5" aria-hidden="true" />
                <span>Reset Defaults</span>
              </button>
              <button
                type="submit"
                disabled={exclusionsSaving || scanning || Boolean(parsedExclusions.error)}
                className="rounded-lg border border-slate-900 bg-slate-900 px-3.5 py-2 text-xs font-semibold text-white hover:bg-slate-800 disabled:opacity-60 transition-colors cursor-pointer whitespace-nowrap shrink-0"
              >
                {exclusionsSaving ? 'Saving...' : 'Save Exclusions'}
              </button>
            </div>
          </div>

          {parsedExclusions.error && (
            <p className="text-xs text-red-700" role="alert">
              {parsedExclusions.error}
            </p>
          )}

          {!parsedExclusions.error && exclusionsFeedback && (
            <p
              className={`text-xs ${exclusionsFeedback.ok ? 'text-slate-600' : 'text-red-700'}`}
              role={exclusionsFeedback.ok ? 'status' : 'alert'}
            >
              {exclusionsFeedback.message}
            </p>
          )}
        </form>
      </section>
    </div>
  );
};
