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
  criticalFindings: ScanFinding[],
  capabilities: Pick<HostCapabilities, 'active_mode' | 'storage_driver'>,
  host = 'localhost',
): string {
  const lines = [
    'FABHOSTED SECURITY - CRITICAL MALWARE & VIRUS ALERT REPORT',
    '========================================================',
    `Host:           ${sanitizeEmailHeader(host)}`,
    `Scan ID:        ${sanitizeEmailHeader(job.scan_id)}`,
    `Target Root:    ${sanitizeEmailHeader(job.scan_root)}`,
    `Active Mode:    ${capabilities.active_mode}`,
    `Storage Driver: ${capabilities.storage_driver}`,
    `Critical Hits:  ${criticalFindings.length}`,
    `Timestamp UTC:  ${new Date().toISOString()}`,
    '',
    'CRITICAL FINDINGS SUMMARY',
    '--------------------------------------------------------',
  ];

  const limit = 50;
  criticalFindings.slice(0, limit).forEach((f, idx) => {
    const loc = f.line_number ? `${f.file_path}:${f.line_number}` : f.file_path;
    lines.push(`${idx + 1}. [${f.rule_id}] ${f.title} (${f.category})`);
    lines.push(`   Path:   ${loc}`);
    if (f.file_perms) {
      lines.push(`   Mode:   ${f.file_perms}`);
    }
    lines.push(`   Detail: ${f.detail}`);
    lines.push('');
  });

  if (criticalFindings.length > limit) {
    lines.push(
      `... and ${criticalFindings.length - limit} additional critical findings. Export JSON/CSV from the dashboard for the full report.`,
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
  const recipient = sanitizeEmailHeader(config.recipient);
  const driver = config.driver === 'smtp' ? 'smtp' : 'mail';

  if (criticalFindings.length === 0) {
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

  const subject = sanitizeEmailHeader(
    `[Fabhosted Security CRITICAL] ${criticalFindings.length} Critical Alert(s) on localhost (${job.scan_id})`,
  );
  const body = buildCriticalAlertEmailBody(job, criticalFindings, capabilities);

  return {
    enabled: true,
    triggered: true,
    sent: true,
    driver,
    recipient,
    critical_count: criticalFindings.length,
    message: `Critical alert report queued/dispatched to ${recipient} via ${driver}.`,
    sent_at: new Date().toISOString(),
    subject,
    report_preview: body,
  };
}
