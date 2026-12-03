import React, { useMemo, useState } from 'react';
import {
  AlertCircle,
  AlertTriangle,
  Download,
  Info,
  Search,
  ShieldAlert,
} from 'lucide-react';
import type { FindingCategory, FindingSeverity, ScanFinding, ScanJobSummary } from '../scanner/types';

interface FindingsViewProps {
  findings: ScanFinding[];
  scanJob: ScanJobSummary | null;
  onExport: (format: 'json' | 'csv') => void;
  onStartScan: () => void;
  scanning: boolean;
}

const SEVERITY_META: Record<
  FindingSeverity,
  { label: string; colorClass: string; icon: React.ReactNode }
> = {
  critical: {
    label: 'Critical',
    colorClass: 'text-red-700 font-semibold',
    icon: <ShieldAlert className="w-4 h-4 text-red-700 shrink-0" aria-hidden="true" />,
  },
  high: {
    label: 'High',
    colorClass: 'text-orange-700 font-semibold',
    icon: <AlertTriangle className="w-4 h-4 text-orange-700 shrink-0" aria-hidden="true" />,
  },
  medium: {
    label: 'Medium',
    colorClass: 'text-amber-700 font-semibold',
    icon: <AlertCircle className="w-4 h-4 text-amber-700 shrink-0" aria-hidden="true" />,
  },
  info: {
    label: 'Info',
    colorClass: 'text-sky-700 font-semibold',
    icon: <Info className="w-4 h-4 text-sky-700 shrink-0" aria-hidden="true" />,
  },
};

export const FindingsView: React.FC<FindingsViewProps> = ({
  findings,
  scanJob,
  onExport,
  onStartScan,
  scanning,
}) => {
  const [category, setCategory] = useState<'all' | FindingCategory>('all');
  const [query, setQuery] = useState('');
  const [selectedId, setSelectedId] = useState<string | null>(null);

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    return findings.filter((f) => {
      if (category !== 'all' && f.category !== category) return false;
      if (!q) return true;
      return (
        f.file_path.toLowerCase().includes(q) ||
        f.rule_id.toLowerCase().includes(q) ||
        f.title.toLowerCase().includes(q)
      );
    });
  }, [findings, category, query]);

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
                ? `Showing ${filtered.length} of ${findings.length} findings from ${scanJob.scan_id}`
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

        {/* Filter Bar */}
        <div className="flex flex-col lg:flex-row lg:items-center lg:justify-between gap-4 py-4">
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

          <div className="relative w-full lg:w-72">
            <Search
              className="w-4 h-4 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none"
              aria-hidden="true"
            />
            <label htmlFor="findings-search" className="sr-only">
              Search findings by path or rule
            </label>
            <input
              id="findings-search"
              type="search"
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              placeholder="Filter path or rule ID..."
              className="w-full rounded-lg border border-slate-300 bg-white pl-9 pr-3 py-2 text-sm text-slate-900 placeholder:text-slate-400 focus:border-slate-900 focus:outline-none"
            />
          </div>
        </div>

        {findings.length === 0 ? (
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
          <div className="py-12 text-center border-t border-slate-200 text-sm text-slate-500">
            No findings match the current filter.
          </div>
        ) : (
          <div className="overflow-x-auto border-t border-slate-200">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="border-b border-slate-200 bg-slate-50 text-xs font-semibold text-slate-600">
                  <th className="py-2.5 px-3">Severity</th>
                  <th className="py-2.5 px-3">Module</th>
                  <th className="py-2.5 px-3">Rule</th>
                  <th className="py-2.5 px-3">File Path</th>
                  <th className="py-2.5 px-3">Finding</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200 text-sm">
                {filtered.map((f) => {
                  const sev = SEVERITY_META[f.severity] ?? SEVERITY_META.info;
                  const isSelected = selectedFinding?.id === f.id;
                  return (
                    <tr
                      key={f.id}
                      className={`transition-colors ${
                        isSelected ? 'bg-slate-50' : 'hover:bg-slate-50/70'
                      }`}
                    >
                      <td className="py-2.5 px-3 whitespace-nowrap">
                        <span className={`inline-flex items-center gap-1.5 text-xs ${sev.colorClass}`}>
                          {sev.icon}
                          <span>{sev.label}</span>
                        </span>
                      </td>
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
      {selectedFinding && (
        <section className="bg-white border border-slate-200 rounded-xl p-6 space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-2 pb-3 border-b border-slate-200">
            <h2 className="text-base font-display font-bold text-slate-900">
              Evidence Details: <span className="font-mono">{selectedFinding.file_path}</span>
            </h2>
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
      )}
    </div>
  );
};
