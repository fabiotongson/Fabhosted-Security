import type {
  ScanAnalyticsPoint,
  ScanFinding,
  ScanJobSummary,
  ThreatTrendSummary,
} from './types';

export interface ScanRecordInput {
  job: ScanJobSummary;
  findings: ScanFinding[];
}

export function formatShortScanLabel(scanId: string, indexZeroBased: number): string {
  const num = indexZeroBased + 1;
  const suffixMatch = /_([a-f0-9]{4,8})$/i.exec(scanId);
  return suffixMatch ? `#${num} (${suffixMatch[1]})` : `#${num}`;
}

export function summarizeScanRecord(
  record: ScanRecordInput,
  indexZeroBased = 0,
): ScanAnalyticsPoint {
  let criticalCount = 0;
  let highCount = 0;
  let mediumCount = 0;
  let infoCount = 0;

  let malwareCount = 0;
  let integrityCount = 0;
  let permissionsCount = 0;
  let exposedCount = 0;
  let clamavCount = 0;

  for (const finding of record.findings) {
    if (finding.severity === 'critical') criticalCount += 1;
    else if (finding.severity === 'high') highCount += 1;
    else if (finding.severity === 'medium') mediumCount += 1;
    else infoCount += 1;

    if (finding.category === 'malware') malwareCount += 1;
    else if (finding.category === 'integrity') integrityCount += 1;
    else if (finding.category === 'permissions') permissionsCount += 1;
    else if (finding.category === 'exposed') exposedCount += 1;
    else if (finding.category === 'clamav') clamavCount += 1;
  }

  return {
    scan_id: record.job.scan_id,
    short_label: formatShortScanLabel(record.job.scan_id, indexZeroBased),
    started_at: record.job.started_at,
    finished_at: record.job.finished_at,
    status: record.job.status,
    processed_files: record.job.processed_files,
    total_files: record.job.total_files,
    total_threats: record.findings.length,
    critical_count: criticalCount,
    high_count: highCount,
    medium_count: mediumCount,
    info_count: infoCount,
    malware_count: malwareCount,
    integrity_count: integrityCount,
    permissions_count: permissionsCount,
    exposed_count: exposedCount,
    clamav_count: clamavCount,
  };
}

/**
 * Selects up to the most recent `limit` scan jobs (default 10) and orders them
 * chronologically (oldest -> newest) for left-to-right trend charting.
 */
export function buildScanAnalyticsSeries(
  records: ScanRecordInput[],
  limit = 10,
): ScanAnalyticsPoint[] {
  const safeLimit = Math.max(1, Math.min(50, Math.floor(limit) || 10));
  const sortedNewestFirst = [...records].sort((a, b) => {
    const tA = Date.parse(a.job.started_at) || 0;
    const tB = Date.parse(b.job.started_at) || 0;
    if (tB !== tA) return tB - tA;
    return b.job.scan_id.localeCompare(a.job.scan_id);
  });

  const chronological = sortedNewestFirst.slice(0, safeLimit).reverse();
  return chronological.map((rec, idx) => summarizeScanRecord(rec, idx));
}

export function computeThreatTrendSummary(
  points: ScanAnalyticsPoint[],
): ThreatTrendSummary {
  if (points.length === 0) {
    return {
      total_scans: 0,
      latest_threats: 0,
      previous_threats: null,
      delta_threats: 0,
      average_threats: 0,
      peak_threats: 0,
      peak_scan_id: null,
      latest_critical: 0,
      direction: 'insufficient',
    };
  }

  const latest = points[points.length - 1];
  const previous = points.length >= 2 ? points[points.length - 2] : null;
  const delta = previous ? latest.total_threats - previous.total_threats : 0;

  let sum = 0;
  let peak = points[0];
  for (const pt of points) {
    sum += pt.total_threats;
    if (pt.total_threats >= peak.total_threats) {
      peak = pt;
    }
  }

  const direction: ThreatTrendSummary['direction'] =
    previous === null
      ? 'insufficient'
      : delta > 0
        ? 'up'
        : delta < 0
          ? 'down'
          : 'flat';

  return {
    total_scans: points.length,
    latest_threats: latest.total_threats,
    previous_threats: previous ? previous.total_threats : null,
    delta_threats: delta,
    average_threats: Math.round((sum / points.length) * 10) / 10,
    peak_threats: peak.total_threats,
    peak_scan_id: peak.scan_id,
    latest_critical: latest.critical_count,
    direction,
  };
}
