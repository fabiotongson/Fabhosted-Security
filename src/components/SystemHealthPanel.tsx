import React from 'react';
import {
  AlertTriangle,
  CheckCircle2,
  Cpu,
  HardDrive,
  RefreshCw,
  Server,
  ShieldAlert,
} from 'lucide-react';
import { formatBytes } from '../scanner/systemHealthFormat';
import type { HealthStatus, SystemHealthReport } from '../scanner/types';

interface SystemHealthPanelProps {
  health: SystemHealthReport | null;
  refreshing: boolean;
  autoRefresh: boolean;
  onToggleAutoRefresh: (enabled: boolean) => void;
  onRefresh: () => void;
}

function getStatusMeta(status: HealthStatus): {
  label: string;
  textClass: string;
  barClass: string;
  icon: React.ReactNode;
} {
  if (status === 'critical') {
    return {
      label: 'Critical',
      textClass: 'text-red-700',
      barClass: 'bg-red-600',
      icon: <ShieldAlert className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />,
    };
  }
  if (status === 'warning') {
    return {
      label: 'Elevated',
      textClass: 'text-amber-700',
      barClass: 'bg-amber-500',
      icon: <AlertTriangle className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />,
    };
  }
  if (status === 'unavailable') {
    return {
      label: 'Unavailable',
      textClass: 'text-slate-500',
      barClass: 'bg-slate-400',
      icon: <AlertTriangle className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />,
    };
  }
  return {
    label: 'Healthy',
    textClass: 'text-emerald-700',
    barClass: 'bg-slate-900',
    icon: <CheckCircle2 className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />,
  };
}

export const SystemHealthPanel: React.FC<SystemHealthPanelProps> = ({
  health,
  refreshing,
  autoRefresh,
  onToggleAutoRefresh,
  onRefresh,
}) => {
  const diskStatus = getStatusMeta(health?.disk.status ?? 'unavailable');
  const memStatus = getStatusMeta(health?.memory.status ?? 'unavailable');

  const diskPct = health?.disk.used_percent ?? 0;
  const memUsedPct = health?.memory.used_percent ?? 0;

  const extensionList = health
    ? [
        { name: 'pdo_sqlite', enabled: health.php.extensions.pdo_sqlite },
        { name: 'openssl', enabled: health.php.extensions.openssl },
        { name: 'mbstring', enabled: health.php.extensions.mbstring },
        { name: 'curl', enabled: health.php.extensions.curl },
        { name: 'posix', enabled: health.php.extensions.posix },
        { name: 'opcache', enabled: health.php.extensions.opcache },
      ]
    : [];

  return (
    <section
      aria-labelledby="system-health-heading"
      className="bg-white border border-slate-200 rounded-xl p-6"
    >
      <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-4 pb-5 border-b border-slate-200">
        <div>
          <h2 id="system-health-heading" className="text-lg font-display font-bold text-slate-900">
            System Health
          </h2>
          <p className="mt-1 text-xs text-slate-500">
            Live server disk usage, RAM availability, and PHP runtime telemetry
            {health?.collected_at
              ? ` · Checked ${new Date(health.collected_at).toLocaleTimeString([], {
                  hour: '2-digit',
                  minute: '2-digit',
                  second: '2-digit',
                })}`
              : ''}
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-3 self-start sm:self-auto">
          <div className="flex items-center gap-2">
            <button
              id="health-auto-refresh-toggle"
              type="button"
              role="switch"
              aria-checked={autoRefresh}
              aria-label="Auto-refresh"
              onClick={() => onToggleAutoRefresh(!autoRefresh)}
              className={`relative inline-flex h-5 w-9 shrink-0 items-center rounded-full border transition-colors cursor-pointer focus-visible:outline focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900 ${
                autoRefresh
                  ? 'border-slate-900 bg-slate-900'
                  : 'border-slate-300 bg-slate-200'
              }`}
            >
              <span
                aria-hidden="true"
                className={`inline-block h-3.5 w-3.5 rounded-full bg-white shadow-sm transition-transform ${
                  autoRefresh ? 'translate-x-4' : 'translate-x-0.5'
                }`}
              />
            </button>
            <label
              htmlFor="health-auto-refresh-toggle"
              className="text-xs font-medium text-slate-700 cursor-pointer select-none whitespace-nowrap"
            >
              Auto-refresh{' '}
              <span className="font-mono tabular-nums text-slate-500">
                ({autoRefresh ? '30s' : 'Off'})
              </span>
            </label>
          </div>

          <button
            type="button"
            onClick={onRefresh}
            disabled={refreshing}
            className="inline-flex items-center gap-2 rounded-lg border border-slate-300 bg-white px-3.5 py-2 text-xs font-semibold text-slate-800 hover:bg-slate-50 disabled:opacity-60 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
          >
            <RefreshCw
              className={`w-3.5 h-3.5 ${refreshing ? 'animate-spin' : ''}`}
              aria-hidden="true"
            />
            <span>{refreshing ? 'Refreshing...' : 'Refresh Metrics'}</span>
          </button>
        </div>
      </div>

      {!health ? (
        <div className="py-8 text-sm text-slate-500">
          Collecting server disk, memory, and PHP telemetry...
        </div>
      ) : (
        <div className="grid grid-cols-1 md:grid-cols-3 gap-6 pt-5 md:divide-x md:divide-slate-200">
          {/* Disk Usage */}
          <div className="space-y-3">
            <div className="flex items-center justify-between gap-2">
              <span className="inline-flex items-center gap-1.5 text-xs font-medium text-slate-500">
                <HardDrive className="w-3.5 h-3.5 text-slate-500" aria-hidden="true" />
                <span>Disk Usage</span>
              </span>
              <span
                className={`inline-flex items-center gap-1 text-xs font-semibold ${diskStatus.textClass}`}
              >
                {diskStatus.icon}
                <span>{diskStatus.label}</span>
              </span>
            </div>

            <div>
              <div className="font-mono tabular-nums text-lg font-bold text-slate-900">
                {health.disk.used_bytes !== null && health.disk.total_bytes !== null
                  ? `${formatBytes(health.disk.used_bytes)} / ${formatBytes(health.disk.total_bytes)}`
                  : 'Disk metrics unavailable'}
              </div>
              <div className="mt-1 flex items-center justify-between text-xs text-slate-500 font-mono tabular-nums">
                <span>Free: {formatBytes(health.disk.free_bytes)}</span>
                <span>
                  {health.disk.used_percent !== null ? `${health.disk.used_percent}% used` : '—'}
                </span>
              </div>
            </div>

            <div className="w-full h-2 bg-slate-100 rounded-full overflow-hidden">
              <div
                className={`h-full transition-all duration-200 ${diskStatus.barClass}`}
                style={{ width: `${Math.min(100, Math.max(0, diskPct))}%` }}
              />
            </div>

            <div className="text-xs text-slate-500 truncate" title={health.disk.mount_path}>
              Path: <span className="font-mono text-slate-700">{health.disk.mount_path}</span>
            </div>
          </div>

          {/* RAM Availability */}
          <div className="space-y-3 md:pl-6">
            <div className="flex items-center justify-between gap-2">
              <span className="inline-flex items-center gap-1.5 text-xs font-medium text-slate-500">
                <Cpu className="w-3.5 h-3.5 text-slate-500" aria-hidden="true" />
                <span>RAM Availability</span>
              </span>
              <span
                className={`inline-flex items-center gap-1 text-xs font-semibold ${memStatus.textClass}`}
              >
                {memStatus.icon}
                <span>{memStatus.label}</span>
              </span>
            </div>

            <div>
              <div className="font-mono tabular-nums text-lg font-bold text-slate-900">
                {formatBytes(health.memory.available_bytes)}{' '}
                <span className="text-sm font-medium text-slate-500">
                  free / {formatBytes(health.memory.total_bytes)}
                </span>
              </div>
              <div className="mt-1 flex items-center justify-between text-xs text-slate-500 font-mono tabular-nums">
                <span>Used: {formatBytes(health.memory.used_bytes)}</span>
                <span>{health.memory.available_percent}% available</span>
              </div>
            </div>

            <div className="w-full h-2 bg-slate-100 rounded-full overflow-hidden">
              <div
                className={`h-full transition-all duration-200 ${memStatus.barClass}`}
                style={{ width: `${Math.min(100, Math.max(0, memUsedPct))}%` }}
              />
            </div>

            <div className="text-xs text-slate-500 font-mono tabular-nums">
              PHP limit: <span className="text-slate-700">{health.memory.php_memory_limit}</span> ·
              RSS: <span className="text-slate-700">{formatBytes(health.memory.process_rss_bytes)}</span>
            </div>
          </div>

          {/* PHP Version Details */}
          <div className="space-y-3 md:pl-6">
            <div className="flex items-center justify-between gap-2">
              <span className="inline-flex items-center gap-1.5 text-xs font-medium text-slate-500">
                <Server className="w-3.5 h-3.5 text-slate-500" aria-hidden="true" />
                <span>PHP Version Details</span>
              </span>
              <span className="text-xs font-mono text-slate-600">{health.php.sapi}</span>
            </div>

            <div>
              <div className="font-mono tabular-nums text-lg font-bold text-slate-900 truncate" title={health.php.version}>
                PHP {health.php.version}
              </div>
              <div className="mt-1 text-xs text-slate-500 font-mono tabular-nums">
                max_exec: {health.php.max_execution_time}s · upload_max:{' '}
                {health.php.upload_max_filesize}
              </div>
            </div>

            <dl className="grid grid-cols-2 gap-x-4 gap-y-1 text-xs pt-1">
              {extensionList.map((ext) => (
                <div key={ext.name} className="flex items-center justify-between font-mono">
                  <dt className="text-slate-500">{ext.name}</dt>
                  <dd className={ext.enabled ? 'text-emerald-700 font-semibold' : 'text-slate-400'}>
                    {ext.enabled ? 'on' : 'off'}
                  </dd>
                </div>
              ))}
            </dl>
          </div>
        </div>
      )}
    </section>
  );
};
