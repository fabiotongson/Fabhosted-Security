import React, { useMemo, useState } from 'react';
import { CalendarClock, Check, Copy } from 'lucide-react';
import {
  buildCronCommands,
  CRON_PRESETS,
  type CronPreset,
} from '../scanner/cron';
import type { HostCapabilities } from '../scanner/types';

interface CronScheduleViewProps {
  capabilities: HostCapabilities | null;
  defaultBatchSize: number;
  excludedSelfDir: string;
}

type CopyTarget = 'crontab' | 'cli' | 'oneliner' | null;

export const CronScheduleView: React.FC<CronScheduleViewProps> = ({
  capabilities,
  defaultBatchSize,
  excludedSelfDir,
}) => {
  const [preset, setPreset] = useState<CronPreset>('daily');
  const [customExpression, setCustomExpression] = useState<string>('0 2 * * *');
  const [phpBinary, setPhpBinary] = useState<string>('/usr/bin/php');
  const [scannerDir, setScannerDir] = useState<string>('/var/www/html/fabhosted-security');
  const [batchSize, setBatchSize] = useState<number>(defaultBatchSize || 150);
  const [useClamAv, setUseClamAv] = useState<boolean>(
    Boolean(capabilities?.clamav_hook_ready),
  );
  const [quiet, setQuiet] = useState<boolean>(false);
  const [logOutput, setLogOutput] = useState<boolean>(true);
  const [logFilePath, setLogFilePath] = useState<string>('/var/log/fabhosted-scan.log');
  const [copiedTarget, setCopiedTarget] = useState<CopyTarget>(null);

  const generated = useMemo(
    () =>
      buildCronCommands({
        preset,
        customExpression,
        phpBinary,
        scannerDir,
        batchSize,
        useClamAv,
        quiet,
        logOutput,
        logFilePath,
      }),
    [
      preset,
      customExpression,
      phpBinary,
      scannerDir,
      batchSize,
      useClamAv,
      quiet,
      logOutput,
      logFilePath,
    ],
  );

  const handleCopy = async (text: string, target: Exclude<CopyTarget, null>) => {
    if (!text) return;
    try {
      await navigator.clipboard.writeText(text);
      setCopiedTarget(target);
      setTimeout(() => setCopiedTarget(null), 1800);
    } catch {
      // ignore clipboard restrictions
    }
  };

  return (
    <div className="space-y-6">
      <section className="bg-white border border-slate-200 rounded-xl p-6">
        <div className="flex flex-col md:flex-row md:items-center md:justify-between gap-4 pb-5 border-b border-slate-200">
          <div>
            <h1 className="text-xl font-display font-bold text-slate-900">
              Cron Schedule Generator
            </h1>
            <p className="mt-1 text-sm text-slate-600">
              Configure recurring automated scans for Linux VPS crontab using{' '}
              <span className="font-mono text-slate-800">php scanner.php --cron</span>.
            </p>
          </div>
          <div className="text-xs text-slate-500 flex items-center gap-2">
            <CalendarClock className="w-4 h-4 text-slate-600 shrink-0" aria-hidden="true" />
            <span>
              Mode: {capabilities?.active_mode ?? 'VPS/Elevated Mode'} · Exit code 2 on Critical alerts
            </span>
          </div>
        </div>

        <div className="space-y-6 pt-5">
          {/* Schedule Frequency */}
          <div>
            <span className="block text-sm font-medium text-slate-700 mb-2">
              Scan Frequency
            </span>
            <div
              className="flex flex-wrap items-center gap-1 p-1 bg-slate-100 rounded-lg max-w-full"
              role="group"
              aria-label="Cron frequency preset"
            >
              {(
                [
                  { id: 'hourly', label: 'Hourly' },
                  { id: 'every_6h', label: 'Every 6 Hours' },
                  { id: 'daily', label: 'Daily (02:00 AM)' },
                  { id: 'weekly', label: 'Weekly (Sunday)' },
                  { id: 'custom', label: 'Custom' },
                ] as const
              ).map((item) => (
                <button
                  key={item.id}
                  type="button"
                  onClick={() => {
                    setPreset(item.id);
                    if (item.id !== 'custom') {
                      setCustomExpression(CRON_PRESETS[item.id].expression);
                    }
                  }}
                  className={`px-3 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                    preset === item.id
                      ? 'bg-white text-slate-900 shadow-sm'
                      : 'text-slate-600 hover:text-slate-900'
                  }`}
                >
                  {item.label}
                </button>
              ))}
            </div>

            <div className="mt-3 grid grid-cols-1 sm:grid-cols-12 gap-4 items-center">
              <div className="sm:col-span-5">
                <label
                  htmlFor="cron-expression-input"
                  className="block text-xs font-medium text-slate-700 mb-1"
                >
                  Cron Expression (minute · hour · day · month · weekday)
                </label>
                <input
                  id="cron-expression-input"
                  type="text"
                  value={preset === 'custom' ? customExpression : CRON_PRESETS[preset].expression}
                  onChange={(e) => {
                    setPreset('custom');
                    setCustomExpression(e.target.value);
                  }}
                  placeholder="0 2 * * *"
                  className="w-full rounded-lg border border-slate-300 bg-white px-3 py-2 font-mono tabular-nums text-sm text-slate-900 focus:border-slate-900 focus:outline-none"
                />
              </div>
              <div className="sm:col-span-7 text-xs text-slate-600 sm:pt-5">
                {generated.valid ? generated.scheduleDescription : ''}
              </div>
            </div>
          </div>

          {/* Paths & Options */}
          <div className="grid grid-cols-1 md:grid-cols-2 gap-5 pt-4 border-t border-slate-200">
            <div>
              <label
                htmlFor="cron-php-bin"
                className="block text-xs font-medium text-slate-700 mb-1"
              >
                PHP CLI Binary Path
              </label>
              <input
                id="cron-php-bin"
                type="text"
                value={phpBinary}
                onChange={(e) => setPhpBinary(e.target.value)}
                className="w-full rounded-lg border border-slate-300 bg-white px-3 py-2 font-mono text-sm text-slate-900 focus:border-slate-900 focus:outline-none"
              />
              <div className="mt-2 flex flex-wrap gap-1.5">
                {['/usr/bin/php', '/usr/local/bin/php', '/usr/bin/php8.2', '/usr/bin/php8.3'].map(
                  (bin) => (
                    <button
                      key={bin}
                      type="button"
                      onClick={() => setPhpBinary(bin)}
                      className="px-2 py-1 rounded border border-slate-200 bg-slate-50 font-mono text-xs text-slate-700 hover:bg-slate-100 cursor-pointer"
                    >
                      {bin}
                    </button>
                  ),
                )}
              </div>
            </div>

            <div>
              <label
                htmlFor="cron-scanner-dir"
                className="block text-xs font-medium text-slate-700 mb-1"
              >
                Scanner Directory Path on Server
              </label>
              <input
                id="cron-scanner-dir"
                type="text"
                value={scannerDir}
                onChange={(e) => setScannerDir(e.target.value)}
                className="w-full rounded-lg border border-slate-300 bg-white px-3 py-2 font-mono text-sm text-slate-900 focus:border-slate-900 focus:outline-none"
              />
              <div className="mt-2 flex flex-wrap gap-1.5">
                <button
                  type="button"
                  onClick={() => setScannerDir('/var/www/html/fabhosted-security')}
                  className="px-2 py-1 rounded border border-slate-200 bg-slate-50 font-mono text-xs text-slate-700 hover:bg-slate-100 cursor-pointer"
                >
                  /var/www/html/fabhosted-security
                </button>
                <button
                  type="button"
                  onClick={() => setScannerDir(excludedSelfDir)}
                  className="px-2 py-1 rounded border border-slate-200 bg-slate-50 font-mono text-xs text-slate-700 hover:bg-slate-100 cursor-pointer"
                >
                  Use Local Path
                </button>
              </div>
            </div>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-3 gap-5 pt-4 border-t border-slate-200 items-start">
            <div>
              <label
                htmlFor="cron-batch-size"
                className="block text-xs font-medium text-slate-700 mb-1"
              >
                Batch Size (--batch-size)
              </label>
              <input
                id="cron-batch-size"
                type="number"
                min={10}
                max={1000}
                value={batchSize}
                onChange={(e) => setBatchSize(Number(e.target.value) || 150)}
                className="w-32 rounded-lg border border-slate-300 bg-white px-3 py-2 font-mono tabular-nums text-sm text-slate-900 focus:border-slate-900 focus:outline-none"
              />
            </div>

            <div className="space-y-2.5">
              <label className="flex items-center gap-2.5 text-sm text-slate-800 cursor-pointer">
                <input
                  type="checkbox"
                  checked={useClamAv}
                  onChange={(e) => setUseClamAv(e.target.checked)}
                  className="h-4 w-4 rounded border-slate-300 text-slate-900 focus:ring-slate-900"
                />
                <span>Include ClamAV sweep (--clamav)</span>
              </label>
              <label className="flex items-center gap-2.5 text-sm text-slate-800 cursor-pointer">
                <input
                  type="checkbox"
                  checked={quiet}
                  onChange={(e) => setQuiet(e.target.checked)}
                  className="h-4 w-4 rounded border-slate-300 text-slate-900 focus:ring-slate-900"
                />
                <span>Suppress standard output (--quiet)</span>
              </label>
            </div>

            <div>
              <label className="flex items-center gap-2.5 text-sm text-slate-800 cursor-pointer mb-2">
                <input
                  type="checkbox"
                  checked={logOutput}
                  onChange={(e) => setLogOutput(e.target.checked)}
                  className="h-4 w-4 rounded border-slate-300 text-slate-900 focus:ring-slate-900"
                />
                <span>Append output to log file</span>
              </label>
              {logOutput && (
                <div>
                  <label htmlFor="cron-log-path" className="sr-only">
                    Log file path
                  </label>
                  <input
                    id="cron-log-path"
                    type="text"
                    value={logFilePath}
                    onChange={(e) => setLogFilePath(e.target.value)}
                    className="w-full rounded-lg border border-slate-300 bg-white px-3 py-2 font-mono text-xs text-slate-900 focus:border-slate-900 focus:outline-none"
                  />
                </div>
              )}
            </div>
          </div>
        </div>
      </section>

      {/* Generated Output Commands */}
      <section className="bg-white border border-slate-200 rounded-xl p-6 space-y-5">
        <div className="pb-4 border-b border-slate-200">
          <h2 className="text-lg font-display font-bold text-slate-900">
            Generated Commands
          </h2>
          <p className="mt-1 text-xs text-slate-500">
            Email alerts configured in config.php automatically trigger when a cron scan detects Critical severity findings.
          </p>
        </div>

        {!generated.valid ? (
          <div
            role="alert"
            className="rounded-lg border border-red-200 bg-red-50 px-4 py-3 text-sm text-red-700"
          >
            {generated.error}
          </div>
        ) : (
          <div className="space-y-5">
            {/* Crontab Entry */}
            <div>
              <div className="flex items-center justify-between gap-4 mb-1.5">
                <span className="text-xs font-semibold text-slate-700">
                  1. Crontab Entry (paste into crontab -e)
                </span>
                <button
                  type="button"
                  onClick={() => handleCopy(generated.crontabLine, 'crontab')}
                  className="inline-flex items-center gap-1.5 rounded-md border border-slate-300 bg-white px-2.5 py-1 text-xs font-medium text-slate-700 hover:bg-slate-50 cursor-pointer whitespace-nowrap"
                >
                  {copiedTarget === 'crontab' ? (
                    <>
                      <Check className="w-3.5 h-3.5 text-emerald-600" aria-hidden="true" />
                      <span>Copied</span>
                    </>
                  ) : (
                    <>
                      <Copy className="w-3.5 h-3.5" aria-hidden="true" />
                      <span>Copy Crontab Line</span>
                    </>
                  )}
                </button>
              </div>
              <pre
                data-testid="generated-crontab-line"
                className="rounded-lg bg-slate-950 text-slate-100 p-3.5 font-mono text-xs overflow-x-auto"
              >
                {generated.crontabLine}
              </pre>
            </div>

            {/* Direct CLI Command */}
            <div>
              <div className="flex items-center justify-between gap-4 mb-1.5">
                <span className="text-xs font-semibold text-slate-700">
                  2. Direct Manual Test Command
                </span>
                <button
                  type="button"
                  onClick={() => handleCopy(generated.cliCommand, 'cli')}
                  className="inline-flex items-center gap-1.5 rounded-md border border-slate-300 bg-white px-2.5 py-1 text-xs font-medium text-slate-700 hover:bg-slate-50 cursor-pointer whitespace-nowrap"
                >
                  {copiedTarget === 'cli' ? (
                    <>
                      <Check className="w-3.5 h-3.5 text-emerald-600" aria-hidden="true" />
                      <span>Copied</span>
                    </>
                  ) : (
                    <>
                      <Copy className="w-3.5 h-3.5" aria-hidden="true" />
                      <span>Copy Command</span>
                    </>
                  )}
                </button>
              </div>
              <pre
                data-testid="generated-cli-command"
                className="rounded-lg bg-slate-900 text-slate-100 p-3.5 font-mono text-xs overflow-x-auto"
              >
                {generated.cliCommand}
              </pre>
            </div>

            {/* One-Line Installer */}
            <div>
              <div className="flex items-center justify-between gap-4 mb-1.5">
                <span className="text-xs font-semibold text-slate-700">
                  3. One-Step VPS Crontab Append Command
                </span>
                <button
                  type="button"
                  onClick={() => handleCopy(generated.installOneLiner, 'oneliner')}
                  className="inline-flex items-center gap-1.5 rounded-md border border-slate-300 bg-white px-2.5 py-1 text-xs font-medium text-slate-700 hover:bg-slate-50 cursor-pointer whitespace-nowrap"
                >
                  {copiedTarget === 'oneliner' ? (
                    <>
                      <Check className="w-3.5 h-3.5 text-emerald-600" aria-hidden="true" />
                      <span>Copied</span>
                    </>
                  ) : (
                    <>
                      <Copy className="w-3.5 h-3.5" aria-hidden="true" />
                      <span>Copy One-Liner</span>
                    </>
                  )}
                </button>
              </div>
              <pre className="rounded-lg bg-slate-900 text-slate-100 p-3.5 font-mono text-xs overflow-x-auto">
                {generated.installOneLiner}
              </pre>
            </div>
          </div>
        )}

        <div className="pt-4 border-t border-slate-200 text-xs text-slate-600 space-y-1">
          <div className="font-semibold text-slate-900">Quick VPS Setup Steps</div>
          <div>1. Connect to your VPS via SSH and test the direct command once to confirm permissions.</div>
          <div>2. Run <span className="font-mono text-slate-800">crontab -e</span> and paste the crontab line above (or run the one-step append command).</div>
          <div>3. Verify the active schedule with <span className="font-mono text-slate-800">crontab -l</span>.</div>
        </div>
      </section>
    </div>
  );
};
