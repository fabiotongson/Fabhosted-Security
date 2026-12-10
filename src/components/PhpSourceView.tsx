import React, { useMemo, useState } from 'react';
import { Check, Copy, Download, FileCode2, Package } from 'lucide-react';
import type { PhpSourceFile } from '../scanner/types';

interface PhpSourceViewProps {
  files: PhpSourceFile[];
  wpPluginFiles?: PhpSourceFile[];
  onDownloadBundle: () => void;
  onDownloadWpPlugin?: () => void;
}

type BundleTarget = 'php-scanner' | 'wp-plugin';

export const PhpSourceView: React.FC<PhpSourceViewProps> = ({
  files,
  wpPluginFiles = [],
  onDownloadBundle,
  onDownloadWpPlugin,
}) => {
  const [target, setTarget] = useState<BundleTarget>('php-scanner');
  const [selectedPath, setSelectedPath] = useState<string>('php-scanner/index.php');
  const [copied, setCopied] = useState(false);

  const currentFiles = target === 'wp-plugin' ? wpPluginFiles : files;

  const activeFile = useMemo(
    () => currentFiles.find((f) => f.path === selectedPath) ?? currentFiles[0] ?? null,
    [currentFiles, selectedPath],
  );

  const handleSelectTarget = (nextTarget: BundleTarget) => {
    setTarget(nextTarget);
    setCopied(false);
    if (nextTarget === 'wp-plugin') {
      const mainPlugin = wpPluginFiles.find((f) => f.path === 'fabhosted-security/fabhosted-security.php');
      setSelectedPath(mainPlugin?.path ?? wpPluginFiles[0]?.path ?? '');
    } else {
      const mainStandalone = files.find((f) => f.path === 'php-scanner/index.php');
      setSelectedPath(mainStandalone?.path ?? files[0]?.path ?? '');
    }
  };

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
        <div className="flex flex-col xl:flex-row xl:items-center xl:justify-between gap-4 pb-5 border-b border-slate-200">
          <div>
            <h1 className="text-xl font-display font-bold text-slate-900">
              {target === 'wp-plugin'
                ? 'Installable WordPress Plugin Sample'
                : 'Self-Hosted PHP 8.2+ Codebase & Folder Structure'}
            </h1>
            <p className="mt-1 text-sm text-slate-600">
              {target === 'wp-plugin'
                ? `${wpPluginFiles.length} plugin files in sample-site/wp-content/plugins/fabhosted-security · Upload ZIP via WordPress Plugins → Add New`
                : `${files.length} production files · SQLite with automatic JSON fallback · Apache, LiteSpeed & Nginx ready`}
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-2.5">
            <div
              className="inline-flex rounded-lg border border-slate-200 bg-slate-100 p-0.5"
              role="tablist"
              aria-label="Deployment package source"
            >
              <button
                type="button"
                role="tab"
                aria-selected={target === 'php-scanner'}
                onClick={() => handleSelectTarget('php-scanner')}
                className={`px-3 py-1.5 rounded-md text-xs font-semibold transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                  target === 'php-scanner'
                    ? 'bg-white text-slate-900 shadow-xs'
                    : 'text-slate-600 hover:text-slate-900'
                }`}
              >
                Standalone PHP ({files.length})
              </button>
              <button
                type="button"
                role="tab"
                aria-selected={target === 'wp-plugin'}
                onClick={() => handleSelectTarget('wp-plugin')}
                className={`px-3 py-1.5 rounded-md text-xs font-semibold transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                  target === 'wp-plugin'
                    ? 'bg-white text-slate-900 shadow-xs'
                    : 'text-slate-600 hover:text-slate-900'
                }`}
              >
                WordPress Plugin ({wpPluginFiles.length})
              </button>
            </div>

            {onDownloadWpPlugin && (
              <button
                type="button"
                onClick={onDownloadWpPlugin}
                className="inline-flex items-center gap-2 rounded-lg border border-slate-300 bg-white px-3.5 py-2 text-sm font-semibold text-slate-800 hover:bg-slate-50 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
              >
                <Package className="w-4 h-4 text-slate-700" aria-hidden="true" />
                <span>Download WordPress Plugin (.zip)</span>
              </button>
            )}

            <button
              type="button"
              onClick={onDownloadBundle}
              className="inline-flex items-center gap-2 rounded-lg bg-slate-900 px-3.5 py-2 text-sm font-semibold text-white hover:bg-slate-800 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
            >
              <Download className="w-4 h-4" aria-hidden="true" />
              <span>Download PHP Bundle (.tar.gz)</span>
            </button>
          </div>
        </div>

        <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 pt-5">
          {/* File Explorer Tree */}
          <div className="lg:col-span-4 border border-slate-200 rounded-lg bg-slate-50 p-3 max-h-[600px] overflow-y-auto">
            <div className="text-xs font-semibold text-slate-500 px-2 pb-2">
              {target === 'wp-plugin' ? 'WordPress Plugin Tree' : 'Project Tree'} ({currentFiles.length} files)
            </div>
            <div className="space-y-0.5">
              {currentFiles.map((file) => {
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
