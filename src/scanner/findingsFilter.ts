import type {
  FindingCategory,
  FindingDiffStatus,
  FindingSeverity,
  ScanFinding,
} from './types';

export interface FindingsFilterOptions {
  category: 'all' | FindingCategory;
  severity: 'all' | FindingSeverity;
  query: string;
  diffStatus?: 'all' | FindingDiffStatus;
}

export function filterFindings<T extends ScanFinding>(
  findings: T[],
  options: FindingsFilterOptions,
): T[] {
  const normalizedQuery = options.query.trim().toLowerCase();
  const diffFilter = options.diffStatus ?? 'all';

  return findings.filter((f) => {
    if (options.category !== 'all' && f.category !== options.category) {
      return false;
    }
    if (options.severity !== 'all' && f.severity !== options.severity) {
      return false;
    }
    if (diffFilter !== 'all') {
      const candidateStatus = (f as ScanFinding & { diff_status?: FindingDiffStatus }).diff_status;
      if (candidateStatus !== diffFilter) {
        return false;
      }
    }
    if (!normalizedQuery) {
      return true;
    }

    const haystack = [
      f.file_path,
      f.rule_id,
      f.title,
      f.detail,
      f.snippet ?? '',
      f.category,
      f.severity,
      f.file_perms ?? '',
    ]
      .join('\n')
      .toLowerCase();

    return haystack.includes(normalizedQuery);
  });
}

export function countFindingsBySeverity(
  findings: ScanFinding[],
  category: 'all' | FindingCategory = 'all',
): Record<'all' | FindingSeverity, number> {
  const counts: Record<'all' | FindingSeverity, number> = {
    all: 0,
    critical: 0,
    high: 0,
    medium: 0,
    info: 0,
  };

  for (const finding of findings) {
    if (category !== 'all' && finding.category !== category) {
      continue;
    }
    counts.all += 1;
    if (finding.severity === 'critical') counts.critical += 1;
    else if (finding.severity === 'high') counts.high += 1;
    else if (finding.severity === 'medium') counts.medium += 1;
    else counts.info += 1;
  }

  return counts;
}

export interface SeverityVisualConfig {
  severity: FindingSeverity;
  label: string;
  badgeClass: string;
  iconClass: string;
  rowHighlightClass: string;
}

const SEVERITY_VISUAL_CONFIG: Record<FindingSeverity, SeverityVisualConfig> = {
  critical: {
    severity: 'critical',
    label: 'Critical',
    badgeClass: 'bg-red-50 text-red-800 border border-red-200',
    iconClass: 'text-red-700',
    rowHighlightClass: 'bg-red-50/35 hover:bg-red-50/70',
  },
  high: {
    severity: 'high',
    label: 'High',
    badgeClass: 'bg-orange-50 text-orange-800 border border-orange-200',
    iconClass: 'text-orange-700',
    rowHighlightClass: 'hover:bg-orange-50/35',
  },
  medium: {
    severity: 'medium',
    label: 'Medium',
    badgeClass: 'bg-amber-50 text-amber-800 border border-amber-200',
    iconClass: 'text-amber-700',
    rowHighlightClass: 'hover:bg-amber-50/35',
  },
  info: {
    severity: 'info',
    label: 'Info',
    badgeClass: 'bg-sky-50 text-sky-800 border border-sky-200',
    iconClass: 'text-sky-700',
    rowHighlightClass: 'hover:bg-slate-50/70',
  },
};

export function getSeverityVisualConfig(
  severity: FindingSeverity | string,
): SeverityVisualConfig {
  if (
    severity === 'critical' ||
    severity === 'high' ||
    severity === 'medium' ||
    severity === 'info'
  ) {
    return SEVERITY_VISUAL_CONFIG[severity];
  }
  return SEVERITY_VISUAL_CONFIG.info;
}

