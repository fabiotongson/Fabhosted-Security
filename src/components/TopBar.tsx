import React from 'react';
import { LogOut, Play } from 'lucide-react';
import type { NavSection } from './Sidebar';

interface TopBarProps {
  activeSection: NavSection;
  scanning: boolean;
  onStartScan: () => void;
  onLogout: () => void;
}

const SECTION_LABELS: Record<NavSection, string> = {
  overview: 'Scanner & Environment',
  findings: 'Findings & Reports',
  baseline: 'SHA-256 Integrity',
  analytics: 'Scan Analytics',
  cron: 'Cron Schedule',
  'php-source': 'PHP 8.2+ Source & Deploy',
};

export const TopBar: React.FC<TopBarProps> = ({
  activeSection,
  scanning,
  onStartScan,
  onLogout,
}) => {
  return (
    <header className="h-16 bg-white border-b border-slate-200 px-4 sm:px-6 lg:px-8 flex items-center justify-between gap-3 sm:gap-8 shrink-0">
      <div className="flex items-center gap-2 text-sm text-slate-500 min-w-0">
        <span className="hidden sm:inline whitespace-nowrap shrink-0">Security Console</span>
        <span className="hidden sm:inline" aria-hidden="true">/</span>
        <span className="font-medium text-slate-900 truncate">
          {SECTION_LABELS[activeSection]}
        </span>
      </div>

      <div className="flex items-center gap-2 sm:gap-3 shrink-0">
        <button
          type="button"
          onClick={onLogout}
          aria-label="Sign Out"
          className="lg:hidden inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg border border-slate-300 text-xs font-medium text-slate-700 hover:bg-slate-50 whitespace-nowrap shrink-0 cursor-pointer"
        >
          <LogOut className="w-3.5 h-3.5" aria-hidden="true" />
          <span className="sr-only sm:not-sr-only">Sign Out</span>
        </button>

        <button
          type="button"
          onClick={onStartScan}
          disabled={scanning}
          className="inline-flex items-center gap-2 rounded-lg bg-slate-900 px-3 sm:px-4 py-2 text-xs sm:text-sm font-semibold text-white hover:bg-slate-800 disabled:opacity-60 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
        >
          <Play className="w-3.5 h-3.5" aria-hidden="true" />
          <span>{scanning ? 'Scanning...' : 'Start Chunked Scan'}</span>
        </button>
      </div>
    </header>
  );
};
