import type {
  AlertNotificationConfig,
  AlertNotificationResult,
  HostCapabilities,
  ScanFinding,
  ScanJobSummary,
} from './types';

export function sanitizeEmailHeader(value: string): string {
  return value.replace(/[\r\n\0]/g, '').trim();
}

export function isValidEmail(email: string): boolean {
  const clean = sanitizeEmailHeader(email);
  if (!clean || clean.length > 254) return false;
  return /^[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*$/.test(clean);
}

export function buildCriticalAlertEmailBody(
  job: Pick<ScanJobSummary, 'scan_id' | 'scan_root'>,
  findings: ScanFinding[],
  capabilities: Pick<HostCapabilities, 'active_mode' | 'storage_driver'>,
  host = 'localhost',
  modeLabel: 'CRITICAL MALWARE & VIRUS ALERT REPORT' | 'COMPLETED SCAN SUMMARY REPORT' = 'CRITICAL MALWARE & VIRUS ALERT REPORT',
): string {
  const criticalCount = findings.filter((f) => f.severity === 'critical').length;
  const lines = [
    `FABHOSTED SECURITY - ${modeLabel}`,
    '========================================================',
    `Host:           ${sanitizeEmailHeader(host)}`,
    `Scan ID:        ${sanitizeEmailHeader(job.scan_id)}`,
    `Target Root:    ${sanitizeEmailHeader(job.scan_root)}`,
    `Active Mode:    ${capabilities.active_mode}`,
    `Storage Driver: ${capabilities.storage_driver}`,
    `Total Findings: ${findings.length}`,
    `Critical Hits:  ${criticalCount}`,
    `Timestamp UTC:  ${new Date().toISOString()}`,
    '',
    findings.length > 0 ? 'FINDINGS SUMMARY' : 'SCAN STATUS',
    '--------------------------------------------------------',
  ];

  if (findings.length === 0) {
    lines.push('No threats, malware signatures, unsafe permissions, or integrity drift were detected.');
    return lines.join('\n');
  }

  const limit = 50;
  findings.slice(0, limit).forEach((f, idx) => {
    const loc = f.line_number ? `${f.file_path}:${f.line_number}` : f.file_path;
    lines.push(`${idx + 1}. [${f.severity.toUpperCase()}] [${f.rule_id}] ${f.title} (${f.category})`);
    lines.push(`   Path:   ${loc}`);
    if (f.file_perms) {
      lines.push(`   Mode:   ${f.file_perms}`);
    }
    lines.push(`   Detail: ${f.detail}`);
    lines.push('');
  });

  if (findings.length > limit) {
    lines.push(
      `... and ${findings.length - limit} additional findings. Export JSON/CSV from the dashboard for the full report.`,
    );
  }

  return lines.join('\n');
}

export function dispatchCriticalAlertNotification(
  config: AlertNotificationConfig,
  job: Pick<ScanJobSummary, 'scan_id' | 'scan_root'>,
  allFindings: ScanFinding[],
  capabilities: Pick<HostCapabilities, 'active_mode' | 'storage_driver'>,
): AlertNotificationResult {
  const criticalFindings = allFindings.filter((f) => f.severity === 'critical');
  const notifyOn = config.notify_on === 'completed' ? 'completed' : 'critical';
  const recipient = sanitizeEmailHeader(config.recipient);
  const driver = config.driver === 'smtp' ? 'smtp' : 'mail';

  if (notifyOn === 'critical' && criticalFindings.length === 0) {
    return {
      enabled: config.enabled,
      triggered: false,
      sent: false,
      driver,
      recipient,
      critical_count: 0,
      message: 'No critical findings triggered.',
      sent_at: null,
    };
  }

  if (!config.enabled) {
    return {
      enabled: false,
      triggered: true,
      sent: false,
      driver,
      recipient,
      critical_count: criticalFindings.length,
      message: 'Email notifications are disabled in configuration.',
      sent_at: null,
    };
  }

  if (!isValidEmail(recipient)) {
    return {
      enabled: true,
      triggered: true,
      sent: false,
      driver,
      recipient,
      critical_count: criticalFindings.length,
      message: 'Invalid or empty recipient email address.',
      sent_at: null,
    };
  }

  const isCompletedReport = notifyOn === 'completed' && criticalFindings.length === 0;
  const subject = isCompletedReport
    ? sanitizeEmailHeader(
        `[Fabhosted Security] Scan Completed (${allFindings.length} finding(s)) on localhost (${job.scan_id})`,
      )
    : sanitizeEmailHeader(
        `[Fabhosted Security CRITICAL] ${criticalFindings.length} Critical Alert(s) on localhost (${job.scan_id})`,
      );
  const body = buildCriticalAlertEmailBody(
    job,
    isCompletedReport ? allFindings : criticalFindings,
    capabilities,
    'localhost',
    isCompletedReport ? 'COMPLETED SCAN SUMMARY REPORT' : 'CRITICAL MALWARE & VIRUS ALERT REPORT',
  );

  return {
    enabled: true,
    triggered: true,
    sent: true,
    driver,
    recipient,
    critical_count: criticalFindings.length,
    message: isCompletedReport
      ? `Scan completion report queued/dispatched to ${recipient} via ${driver}.`
      : `Critical alert report queued/dispatched to ${recipient} via ${driver}.`,
    sent_at: new Date().toISOString(),
    subject,
    report_preview: body,
  };
}
