import React, { useMemo, useState } from 'react';
import {
  CartesianGrid,
  Legend,
  Line,
  LineChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import {
  Minus,
  Play,
  RefreshCw,
  ShieldAlert,
  TrendingDown,
  TrendingUp,
} from 'lucide-react';
import { computeThreatTrendSummary } from '../scanner/analytics';
import type { ScanAnalyticsPoint } from '../scanner/types';

interface ScanAnalyticsViewProps {
  points: ScanAnalyticsPoint[];
  loading: boolean;
  scanning: boolean;
  onRefresh: () => void;
  onStartScan: () => void;
}

type ChartViewMode = 'overview' | 'severity';

function formatTimestamp(iso: string): string {
  const ts = Date.parse(iso);
  if (!Number.isFinite(ts)) return iso;
  return new Date(ts).toLocaleString(undefined, {
    month: 'short',
    day: 'numeric',
    hour: '2-digit',
    minute: '2-digit',
  });
}

interface CustomTooltipProps {
  active?: boolean;
  payload?: Array<{
    name?: string;
    value?: number;
    color?: string;
    payload?: ScanAnalyticsPoint;
  }>;
}

const AnalyticsChartTooltip: React.FC<CustomTooltipProps> = ({ active, payload }) => {
  if (!active || !payload || payload.length === 0) return null;
  const point = payload[0]?.payload;
  if (!point) return null;

  return (
    <div className="bg-white border border-slate-200 rounded-lg px-3.5 py-2.5 shadow-sm text-xs text-slate-700 space-y-1.5">
      <div className="font-mono font-semibold text-slate-900">{point.scan_id}</div>
      <div className="text-slate-500">
        {formatTimestamp(point.started_at)} · {point.processed_files}/{point.total_files} files
      </div>
      <div className="pt-1 border-t border-slate-100 space-y-1">
        {payload.map((entry) => (
          <div key={entry.name} className="flex items-center justify-between gap-4">
            <span className="flex items-center gap-1.5 text-slate-700">
              <span
                className="inline-block w-2.5 h-2.5 rounded-xs shrink-0"
                style={{ backgroundColor: entry.color || '#0f172a' }}
                aria-hidden="true"
              />
              <span>{entry.name}</span>
            </span>
            <span className="font-mono tabular-nums font-semibold text-slate-900">
              {entry.value ?? 0}
            </span>
          </div>
        ))}
      </div>
    </div>
  );
};

export const ScanAnalyticsView: React.FC<ScanAnalyticsViewProps> = ({
  points,
  loading,
  scanning,
  onRefresh,
  onStartScan,
}) => {
  const [chartMode, setChartMode] = useState<ChartViewMode>('overview');

  const summary = useMemo(() => computeThreatTrendSummary(points), [points]);
  const tableRows = useMemo(() => [...points].reverse(), [points]);

  const trendText = useMemo(() => {
    if (summary.direction === 'insufficient') {
      return 'Run a second scan to compute delta';
    }
    if (summary.direction === 'up') {
      return `+${summary.delta_threats} vs previous scan`;
    }
    if (summary.direction === 'down') {
      return `${summary.delta_threats} vs previous scan`;
    }
    return 'No change vs previous scan';
  }, [summary]);

  return (
    <div className="space-y-6">
      <section className="bg-white border border-slate-200 rounded-xl p-6">
        <div className="flex flex-col md:flex-row md:items-center md:justify-between gap-4 pb-5 border-b border-slate-200">
          <div>
            <h1 className="text-xl font-display font-bold text-slate-900">
              Scan Analytics
            </h1>
            <p className="mt-1 text-sm text-slate-600">
              Threat counts across the last {points.length} of up to 10 recorded scan jobs (oldest to newest).
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-2.5">
            <div
              className="flex items-center gap-1 p-1 bg-slate-100 rounded-lg"
              role="group"
              aria-label="Chart series display mode"
            >
              <button
                type="button"
                onClick={() => setChartMode('overview')}
                className={`px-3 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                  chartMode === 'overview'
                    ? 'bg-white text-slate-900 shadow-sm'
                    : 'text-slate-600 hover:text-slate-900'
                }`}
              >
                Total &amp; Critical
              </button>
              <button
                type="button"
                onClick={() => setChartMode('severity')}
                className={`px-3 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                  chartMode === 'severity'
                    ? 'bg-white text-slate-900 shadow-sm'
                    : 'text-slate-600 hover:text-slate-900'
                }`}
              >
                Severity Breakdown
              </button>
            </div>

            <button
              type="button"
              onClick={onRefresh}
              disabled={loading}
              className="inline-flex items-center gap-2 rounded-lg border border-slate-300 bg-white px-3.5 py-2 text-xs font-semibold text-slate-800 hover:bg-slate-50 disabled:opacity-50 whitespace-nowrap shrink-0 cursor-pointer"
            >
              <RefreshCw
                className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`}
                aria-hidden="true"
              />
              <span>{loading ? 'Refreshing...' : 'Refresh'}</span>
            </button>
          </div>
        </div>

        {/* 4-Column KPI Summary Row */}
        <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-6 py-5 border-b border-slate-200">
          <div>
            <div className="text-xs font-medium text-slate-500">Latest Threat Count</div>
            <div className="mt-1.5 flex items-center gap-2 text-2xl font-mono tabular-nums font-bold text-slate-900">
              <span>{summary.latest_threats}</span>
              {summary.direction === 'up' && (
                <TrendingUp className="w-4 h-4 text-red-600 shrink-0" aria-hidden="true" />
              )}
              {summary.direction === 'down' && (
                <TrendingDown className="w-4 h-4 text-emerald-600 shrink-0" aria-hidden="true" />
              )}
              {(summary.direction === 'flat' || summary.direction === 'insufficient') && (
                <Minus className="w-4 h-4 text-slate-400 shrink-0" aria-hidden="true" />
              )}
            </div>
            <div
              className={`mt-1 text-xs ${
                summary.direction === 'up'
                  ? 'text-red-700'
                  : summary.direction === 'down'
                    ? 'text-emerald-700'
                    : 'text-slate-500'
              }`}
            >
              {trendText}
            </div>
          </div>

          <div>
            <div className="text-xs font-medium text-slate-500">Latest Critical Alerts</div>
            <div className="mt-1.5 flex items-center gap-2 text-2xl font-mono tabular-nums font-bold text-red-700">
              <ShieldAlert className="w-5 h-5 shrink-0" aria-hidden="true" />
              <span>{summary.latest_critical}</span>
            </div>
            <div className="mt-1 text-xs text-slate-500">
              Triggers mailer when enabled
            </div>
          </div>

          <div>
            <div className="text-xs font-medium text-slate-500">Average Threats Per Scan</div>
            <div className="mt-1.5 text-2xl font-mono tabular-nums font-bold text-slate-900">
              {summary.average_threats}
            </div>
            <div className="mt-1 text-xs text-slate-500">
              Across {summary.total_scans} scan job(s)
            </div>
          </div>

          <div>
            <div className="text-xs font-medium text-slate-500">Peak Threat Count</div>
            <div className="mt-1.5 text-2xl font-mono tabular-nums font-bold text-slate-900">
              {summary.peak_threats}
            </div>
            <div className="mt-1 text-xs font-mono text-slate-500 truncate">
              {summary.peak_scan_id ?? 'No scans recorded'}
            </div>
          </div>
        </div>

        {/* Chart Area */}
        <div className="pt-6">
          {loading && points.length === 0 ? (
            <div className="h-80 w-full flex flex-col justify-center gap-3 px-4" aria-busy="true">
              <div className="h-4 w-48 bg-slate-100 rounded animate-pulse" />
              <div className="h-60 w-full bg-slate-50 border border-slate-200 rounded-lg animate-pulse" />
            </div>
          ) : points.length === 0 ? (
            <div className="py-14 text-center">
              <p className="text-sm text-slate-600 mb-4 max-w-md mx-auto">
                No scan jobs have been recorded yet. Run a chunked scan to start plotting threat trends across your last 10 scans.
              </p>
              <button
                type="button"
                onClick={onStartScan}
                disabled={scanning}
                className="inline-flex items-center gap-2 rounded-lg bg-slate-900 px-4 py-2 text-sm font-semibold text-white hover:bg-slate-800 disabled:opacity-60 cursor-pointer whitespace-nowrap shrink-0"
              >
                <Play className="w-4 h-4" aria-hidden="true" />
                <span>{scanning ? 'Scanning...' : 'Start Chunked Scan'}</span>
              </button>
            </div>
          ) : (
            <div
              className="h-80 w-full"
              data-testid="scan-analytics-chart"
              aria-label="Line chart of threat counts over the last 10 scan jobs"
            >
              <ResponsiveContainer width="100%" height="100%">
                <LineChart
                  data={points}
                  margin={{ top: 12, right: 20, left: 0, bottom: 8 }}
                >
                  <CartesianGrid strokeDasharray="3 3" stroke="#e2e8f0" vertical={false} />
                  <XAxis
                    dataKey="short_label"
                    tick={{ fill: '#475569', fontSize: 12 }}
                    axisLine={{ stroke: '#cbd5e1' }}
                    tickLine={false}
                    dy={6}
                  />
                  <YAxis
                    allowDecimals={false}
                    tick={{ fill: '#475569', fontSize: 12 }}
                    axisLine={false}
                    tickLine={false}
                    width={36}
                  />
                  <Tooltip content={<AnalyticsChartTooltip />} />
                  <Legend wrapperStyle={{ fontSize: '12px', paddingTop: '12px' }} />

                  {chartMode === 'overview' ? (
                    <>
                      <Line
                        type="monotone"
                        dataKey="total_threats"
                        name="Total Threats"
                        stroke="#0f172a"
                        strokeWidth={2.5}
                        dot={{ r: 4, fill: '#0f172a', strokeWidth: 0 }}
                        activeDot={{ r: 6 }}
                        isAnimationActive={false}
                      />
                      <Line
                        type="monotone"
                        dataKey="critical_count"
                        name="Critical Severity"
                        stroke="#dc2626"
                        strokeWidth={2}
                        dot={{ r: 3.5, fill: '#dc2626', strokeWidth: 0 }}
                        activeDot={{ r: 5.5 }}
                        isAnimationActive={false}
                      />
                    </>
                  ) : (
                    <>
                      <Line
                        type="monotone"
                        dataKey="critical_count"
                        name="Critical"
                        stroke="#dc2626"
                        strokeWidth={2.25}
                        dot={{ r: 3.5, fill: '#dc2626', strokeWidth: 0 }}
                        activeDot={{ r: 5.5 }}
                        isAnimationActive={false}
                      />
                      <Line
                        type="monotone"
                        dataKey="high_count"
                        name="High"
                        stroke="#ea580c"
                        strokeWidth={2}
                        dot={{ r: 3.5, fill: '#ea580c', strokeWidth: 0 }}
                        activeDot={{ r: 5.5 }}
                        isAnimationActive={false}
                      />
                      <Line
                        type="monotone"
                        dataKey="medium_count"
                        name="Medium"
                        stroke="#d97706"
                        strokeWidth={1.75}
                        dot={{ r: 3, fill: '#d97706', strokeWidth: 0 }}
                        activeDot={{ r: 5 }}
                        isAnimationActive={false}
                      />
                      <Line
                        type="monotone"
                        dataKey="info_count"
                        name="Info"
                        stroke="#0284c7"
                        strokeWidth={1.5}
                        dot={{ r: 3, fill: '#0284c7', strokeWidth: 0 }}
                        activeDot={{ r: 5 }}
                        isAnimationActive={false}
                      />
                    </>
                  )}
                </LineChart>
              </ResponsiveContainer>
            </div>
          )}
        </div>
      </section>

      {/* Recent Scan Jobs History Table */}
      {points.length > 0 && (
        <section className="bg-white border border-slate-200 rounded-xl p-6">
          <div className="pb-4 border-b border-slate-200 flex flex-wrap items-center justify-between gap-2">
            <div>
              <h2 className="text-base font-display font-bold text-slate-900">
                Recent Scan History (Last {tableRows.length})
              </h2>
              <p className="text-xs text-slate-500 mt-0.5">
                Newest scan job listed first for quick regression comparison.
              </p>
            </div>
          </div>

          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="border-b border-slate-200 bg-slate-50 text-xs font-semibold text-slate-600">
                  <th className="py-2.5 px-3">Scan ID</th>
                  <th className="py-2.5 px-3">Started</th>
                  <th className="py-2.5 px-3">Status</th>
                  <th className="py-2.5 px-3 text-right">Files</th>
                  <th className="py-2.5 px-3 text-right">Total Threats</th>
                  <th className="py-2.5 px-3 text-right">Critical</th>
                  <th className="py-2.5 px-3 text-right">High</th>
                  <th className="py-2.5 px-3 text-right">Medium</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200 text-xs">
                {tableRows.map((row) => (
                  <tr key={row.scan_id} className="hover:bg-slate-50/70 transition-colors">
                    <td className="py-2.5 px-3 font-mono text-slate-900 whitespace-nowrap">
                      {row.scan_id}
                    </td>
                    <td className="py-2.5 px-3 font-mono tabular-nums text-slate-600 whitespace-nowrap">
                      {formatTimestamp(row.started_at)}
                    </td>
                    <td className="py-2.5 px-3 capitalize text-slate-700 whitespace-nowrap">
                      {row.status}
                    </td>
                    <td className="py-2.5 px-3 font-mono tabular-nums text-right text-slate-700">
                      {row.processed_files}
                    </td>
                    <td className="py-2.5 px-3 font-mono tabular-nums text-right font-semibold text-slate-900">
                      {row.total_threats}
                    </td>
                    <td className="py-2.5 px-3 font-mono tabular-nums text-right font-semibold text-red-700">
                      {row.critical_count}
                    </td>
                    <td className="py-2.5 px-3 font-mono tabular-nums text-right text-orange-700">
                      {row.high_count}
                    </td>
                    <td className="py-2.5 px-3 font-mono tabular-nums text-right text-amber-700">
                      {row.medium_count}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>
      )}
    </div>
  );
};
