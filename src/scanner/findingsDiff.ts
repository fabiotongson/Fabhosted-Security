import type {
  AnnotatedFinding,
  FindingDiffStatus,
  FindingsComparisonResult,
  ScanFinding,
} from './types';

export function buildFindingBaseKey(finding: ScanFinding): string {
  const normalizedPath = finding.file_path.replace(/\\/g, '/');
  return [
    finding.category,
    finding.rule_id,
    normalizedPath,
    finding.line_number !== null && finding.line_number !== undefined
      ? String(finding.line_number)
      : '',
  ].join('|');
}

function indexFindings(findings: ScanFinding[]): Array<{ key: string; finding: ScanFinding }> {
  const seenCounts = new Map<string, number>();
  return findings.map((finding) => {
    const baseKey = buildFindingBaseKey(finding);
    const occurrence = seenCounts.get(baseKey) ?? 0;
    seenCounts.set(baseKey, occurrence + 1);
    return {
      key: `${baseKey}#${occurrence}`,
      finding,
    };
  });
}

export function compareScanFindings(
  currentFindings: ScanFinding[],
  baselineFindings: ScanFinding[],
  options: {
    currentScanId?: string | null;
    baselineScanId: string;
  },
): FindingsComparisonResult {
  const indexedCurrent = indexFindings(currentFindings);
  const indexedBaseline = indexFindings(baselineFindings);

  const baselineKeys = new Set(indexedBaseline.map((entry) => entry.key));
  const currentKeys = new Set(indexedCurrent.map((entry) => entry.key));

  const newEntries: AnnotatedFinding[] = [];
  const unchangedEntries: AnnotatedFinding[] = [];
  const resolvedEntries: AnnotatedFinding[] = [];

  for (const { key, finding } of indexedCurrent) {
    if (baselineKeys.has(key)) {
      unchangedEntries.push({ ...finding, diff_status: 'unchanged' });
    } else {
      newEntries.push({ ...finding, diff_status: 'new' });
    }
  }

  for (const { key, finding } of indexedBaseline) {
    if (!currentKeys.has(key)) {
      resolvedEntries.push({ ...finding, diff_status: 'resolved' });
    }
  }

  return {
    current_scan_id: options.currentScanId ?? null,
    baseline_scan_id: options.baselineScanId,
    new_count: newEntries.length,
    resolved_count: resolvedEntries.length,
    unchanged_count: unchangedEntries.length,
    entries: [...newEntries, ...unchangedEntries, ...resolvedEntries],
  };
}

export interface DiffStatusVisualConfig {
  status: FindingDiffStatus;
  label: string;
  badgeClass: string;
  rowTintClass: string;
}

const DIFF_VISUAL_CONFIG: Record<FindingDiffStatus, DiffStatusVisualConfig> = {
  new: {
    status: 'new',
    label: 'New',
    badgeClass: 'bg-rose-50 text-rose-800 border border-rose-200',
    rowTintClass: 'bg-rose-50/25',
  },
  resolved: {
    status: 'resolved',
    label: 'Resolved',
    badgeClass: 'bg-emerald-50 text-emerald-800 border border-emerald-200',
    rowTintClass: 'bg-emerald-50/30 text-slate-500',
  },
  unchanged: {
    status: 'unchanged',
    label: 'Unchanged',
    badgeClass: 'bg-slate-100 text-slate-700 border border-slate-200',
    rowTintClass: '',
  },
};

export function getDiffStatusVisualConfig(status: FindingDiffStatus): DiffStatusVisualConfig {
  return DIFF_VISUAL_CONFIG[status] ?? DIFF_VISUAL_CONFIG.unchanged;
}
