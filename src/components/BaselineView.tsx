import React, { useState } from 'react';
import { Fingerprint, RefreshCw, Wrench } from 'lucide-react';
import type { BaselineMeta } from '../scanner/types';

interface BaselineFileItem {
  file_path: string;
  sha256: string;
}

interface BaselineViewProps {
  meta: BaselineMeta | null;
  files: BaselineFileItem[];
  onCreateBaseline: () => Promise<void>;
  onSimulateTamper: () => Promise<string | null>;
}

export const BaselineView: React.FC<BaselineViewProps> = ({
  meta,
  files,
  onCreateBaseline,
  onSimulateTamper,
}) => {
  const [busy, setBusy] = useState(false);
  const [notice, setNotice] = useState<string | null>(null);

  const handleCreate = async () => {
    setBusy(true);
    setNotice(null);
    try {
      await onCreateBaseline();
      setNotice('SHA-256 baseline snapshot saved cleanly.');
    } finally {
      setBusy(false);
    }
  };

  const handleTamper = async () => {
    setBusy(true);
    setNotice(null);
    try {
      const msg = await onSimulateTamper();
      if (msg) setNotice(msg);
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="space-y-6">
      <section className="bg-white border border-slate-200 rounded-xl p-6">
        <div className="flex flex-col md:flex-row md:items-center md:justify-between gap-4 pb-5 border-b border-slate-200">
          <div>
            <h1 className="text-xl font-display font-bold text-slate-900">
              SHA-256 File Integrity Baseline
            </h1>
            <p className="mt-1 text-sm text-slate-600">
              {meta
                ? `${meta.file_count} files hashed · Snapshot created ${new Date(meta.created_at).toLocaleString()}`
                : 'No baseline snapshot recorded yet. Create one to track file modifications, additions, and deletions.'}
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-2.5">
            <button
              type="button"
              onClick={handleTamper}
              disabled={busy || !meta}
              className="inline-flex items-center gap-2 rounded-lg border border-slate-300 bg-white px-3.5 py-2 text-xs font-semibold text-slate-800 hover:bg-slate-50 disabled:opacity-50 whitespace-nowrap shrink-0 cursor-pointer"
            >
              <Wrench className="w-3.5 h-3.5" aria-hidden="true" />
              <span>Simulate File Modification</span>
            </button>

            <button
              type="button"
              onClick={handleCreate}
              disabled={busy}
              className="inline-flex items-center gap-2 rounded-lg bg-slate-900 px-4 py-2 text-sm font-semibold text-white hover:bg-slate-800 disabled:opacity-60 whitespace-nowrap shrink-0 cursor-pointer"
            >
              <RefreshCw className="w-3.5 h-3.5" aria-hidden="true" />
              <span>{meta ? 'Refresh Baseline Snapshot' : 'Create Baseline Snapshot'}</span>
            </button>
          </div>
        </div>

        {notice && (
          <div className="mt-4 rounded-lg border border-slate-200 bg-slate-50 px-4 py-2.5 text-sm text-slate-800">
            {notice}
          </div>
        )}

        {files.length === 0 ? (
          <div className="py-14 text-center">
            <Fingerprint className="w-8 h-8 text-slate-400 mx-auto mb-3" aria-hidden="true" />
            <p className="text-sm text-slate-600">
              Use &ldquo;Create Baseline Snapshot&rdquo; above to hash all files and enable SHA-256 File Integrity Monitoring.
            </p>
          </div>
        ) : (
          <div className="overflow-x-auto mt-4">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="border-b border-slate-200 bg-slate-50 text-xs font-semibold text-slate-600">
                  <th className="py-2.5 px-3">Relative Path</th>
                  <th className="py-2.5 px-3">SHA-256 Digest</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200 text-xs">
                {files.map((item) => (
                  <tr key={item.file_path} className="hover:bg-slate-50/70">
                    <td className="py-2.5 px-3 font-mono text-slate-900">
                      {item.file_path}
                    </td>
                    <td className="py-2.5 px-3 font-mono tabular-nums text-slate-600 break-all">
                      {item.sha256}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>
    </div>
  );
};
