import React, { useMemo, useState } from 'react';
import { Check, Copy, Download, FileCode2 } from 'lucide-react';
import type { PhpSourceFile } from '../scanner/types';

interface PhpSourceViewProps {
  files: PhpSourceFile[];
  onDownloadBundle: () => void;
}

export const PhpSourceView: React.FC<PhpSourceViewProps> = ({
  files,
  onDownloadBundle,
}) => {
  const [selectedPath, setSelectedPath] = useState<string>('php-scanner/index.php');
  const [copied, setCopied] = useState(false);

  const activeFile = useMemo(
    () => files.find((f) => f.path === selectedPath) ?? files[0] ?? null,
    [files, selectedPath],
  );

  const handleCopy = async () => {
    if (!activeFile) return;
    try {
      await navigator.clipboard.writeText(activeFile.content);
      setCopied(true);
      setTimeout(() => setCopied(false), 1800);
    } catch {
      // ignore clipboard errors
    }
  };

  return (
    <div className="space-y-6">
      <section className="bg-white border border-slate-200 rounded-xl p-6">
        <div className="flex flex-col md:flex-row md:items-center md:justify-between gap-4 pb-5 border-b border-slate-200">
          <div>
            <h1 className="text-xl font-display font-bold text-slate-900">
              Self-Hosted PHP 8.2+ Codebase &amp; Folder Structure
            </h1>
            <p className="mt-1 text-sm text-slate-600">
              {files.length} production files · SQLite with automatic JSON fallback · Apache, LiteSpeed &amp; Nginx ready
            </p>
          </div>

          <button
            type="button"
            onClick={onDownloadBundle}
            className="inline-flex items-center gap-2 rounded-lg bg-slate-900 px-4 py-2 text-sm font-semibold text-white hover:bg-slate-800 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
          >
            <Download className="w-4 h-4" aria-hidden="true" />
            <span>Download PHP Bundle (.tar.gz)</span>
          </button>
        </div>

        <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 pt-5">
          {/* File Explorer Tree */}
          <div className="lg:col-span-4 border border-slate-200 rounded-lg bg-slate-50 p-3 max-h-[600px] overflow-y-auto">
            <div className="text-xs font-semibold text-slate-500 px-2 pb-2">
              Project Tree ({files.length} files)
            </div>
            <div className="space-y-0.5">
              {files.map((file) => {
                const active = activeFile?.path === file.path;
                return (
                  <button
                    key={file.path}
                    type="button"
                    onClick={() => setSelectedPath(file.path)}
                    className={`w-full flex items-center justify-between gap-2 px-2.5 py-1.5 rounded-md text-left font-mono text-xs transition-colors cursor-pointer ${
                      active
                        ? 'bg-slate-900 text-white'
                        : 'text-slate-700 hover:bg-slate-200/70'
                    }`}
                  >
                    <span className="flex items-center gap-2 truncate">
                      <FileCode2 className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
                      <span className="truncate">{file.path}</span>
                    </span>
                    <span
                      className={`tabular-nums shrink-0 ${
                        active ? 'text-slate-300' : 'text-slate-400'
                      }`}
                    >
                      {file.size}B
                    </span>
                  </button>
                );
              })}
            </div>
          </div>

          {/* Code Viewer */}
          <div className="lg:col-span-8 border border-slate-200 rounded-lg overflow-hidden flex flex-col">
            <div className="bg-slate-100 border-b border-slate-200 px-4 py-2.5 flex items-center justify-between gap-4">
              <span className="font-mono text-xs font-semibold text-slate-800 truncate">
                {activeFile?.path ?? 'Select a file'}
              </span>
              <button
                type="button"
                onClick={handleCopy}
                disabled={!activeFile}
                className="inline-flex items-center gap-1.5 rounded-md border border-slate-300 bg-white px-2.5 py-1 text-xs font-medium text-slate-700 hover:bg-slate-50 whitespace-nowrap shrink-0 cursor-pointer"
              >
                {copied ? (
                  <>
                    <Check className="w-3.5 h-3.5 text-emerald-600" aria-hidden="true" />
                    <span>Copied</span>
                  </>
                ) : (
                  <>
                    <Copy className="w-3.5 h-3.5" aria-hidden="true" />
                    <span>Copy File</span>
                  </>
                )}
              </button>
            </div>
            <pre className="p-4 bg-slate-950 text-slate-100 font-mono text-xs leading-relaxed overflow-auto max-h-[552px] flex-1">
              {activeFile?.content ?? ''}
            </pre>
          </div>
        </div>
      </section>
    </div>
  );
};
