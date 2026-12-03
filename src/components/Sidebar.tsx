import React from 'react';
import {
  Activity,
  CalendarClock,
  FileCode2,
  FileWarning,
  Fingerprint,
  LogOut,
  ShieldCheck,
  TrendingUp,
} from 'lucide-react';
import type { HostCapabilities } from '../scanner/types';

export type NavSection = 'overview' | 'findings' | 'baseline' | 'analytics' | 'cron' | 'php-source';

interface SidebarProps {
  activeSection: NavSection;
  onSelectSection: (section: NavSection) => void;
  capabilities: HostCapabilities | null;
  findingsCount: number;
  analyticsCount: number;
  onLogout: () => void;
}

export const Sidebar: React.FC<SidebarProps> = ({
  activeSection,
  onSelectSection,
  capabilities,
  findingsCount,
  analyticsCount,
  onLogout,
}) => {
  const navItems: Array<{
    id: NavSection;
    label: string;
    icon: React.ReactNode;
    meta?: string;
  }> = [
    {
      id: 'overview',
      label: 'Scanner & Environment',
      icon: <Activity className="w-4 h-4 shrink-0" aria-hidden="true" />,
    },
    {
      id: 'findings',
      label: 'Findings & Reports',
      icon: <FileWarning className="w-4 h-4 shrink-0" aria-hidden="true" />,
      meta: findingsCount > 0 ? String(findingsCount) : undefined,
    },
    {
      id: 'baseline',
      label: 'SHA-256 Integrity',
      icon: <Fingerprint className="w-4 h-4 shrink-0" aria-hidden="true" />,
    },
    {
      id: 'analytics',
      label: 'Scan Analytics',
      icon: <TrendingUp className="w-4 h-4 shrink-0" aria-hidden="true" />,
      meta: analyticsCount > 0 ? String(analyticsCount) : undefined,
    },
    {
      id: 'cron',
      label: 'Cron Schedule',
      icon: <CalendarClock className="w-4 h-4 shrink-0" aria-hidden="true" />,
    },
    {
      id: 'php-source',
      label: 'PHP 8.2+ Source & Deploy',
      icon: <FileCode2 className="w-4 h-4 shrink-0" aria-hidden="true" />,
    },
  ];

  return (
    <aside className="w-full lg:w-64 shrink-0 bg-white border-b lg:border-b-0 lg:border-r border-slate-200 flex flex-col justify-between">
      <div>
        <div className="h-16 px-6 flex items-center gap-2.5 border-b border-slate-200">
          <ShieldCheck className="w-5 h-5 text-slate-900 shrink-0" aria-hidden="true" />
          <span className="font-display font-bold text-base tracking-tight text-slate-900 whitespace-nowrap">
            Fabhosted Security
          </span>
        </div>

        <nav className="p-3 flex lg:flex-col gap-1 overflow-x-auto" aria-label="Scanner navigation">
          {navItems.map((item) => {
            const active = activeSection === item.id;
            return (
              <button
                key={item.id}
                type="button"
                onClick={() => onSelectSection(item.id)}
                className={`flex items-center justify-between gap-3 px-3 py-2.5 rounded-lg text-sm font-medium transition-colors whitespace-nowrap shrink-0 cursor-pointer text-left ${
                  active
                    ? 'bg-slate-900 text-white'
                    : 'text-slate-600 hover:bg-slate-100 hover:text-slate-900'
                }`}
              >
                <span className="flex items-center gap-2.5">
                  {item.icon}
                  <span>{item.label}</span>
                </span>
                {item.meta && (
                  <span
                    className={`font-mono tabular-nums text-xs ${
                      active ? 'text-slate-300' : 'text-slate-500'
                    }`}
                  >
                    {item.meta}
                  </span>
                )}
              </button>
            );
          })}
        </nav>
      </div>

      <div className="hidden lg:block p-4 border-t border-slate-200 space-y-3">
        {capabilities && (
          <div className="space-y-1.5 text-xs text-slate-600">
            <div className="font-medium text-slate-900">{capabilities.active_mode}</div>
            <div className="text-slate-500">
              {capabilities.storage_driver} · UID {capabilities.privileges.uid ?? 'n/a'}
            </div>
          </div>
        )}
        <button
          type="button"
          onClick={onLogout}
          className="w-full flex items-center gap-2 px-3 py-2 rounded-lg text-sm font-medium text-slate-600 hover:bg-slate-100 hover:text-slate-900 transition-colors cursor-pointer whitespace-nowrap"
        >
          <LogOut className="w-4 h-4 shrink-0" aria-hidden="true" />
          <span>Sign Out</span>
        </button>
      </div>
    </aside>
  );
};
