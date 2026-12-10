import test from 'node:test';
import assert from 'node:assert/strict';
import {
  computeSha256,
  exportFindingsCsv,
  findDeletedBaselineFiles,
  inspectExposedFile,
  inspectIntegrityHash,
  inspectMalwareContent,
  inspectPermissionsMode,
  isPathExcluded,
  sanitizeCsvCell,
} from './detectors';
import {
  dispatchCriticalAlertNotification,
  isValidEmail,
  sanitizeEmailHeader,
} from './mailer';
import {
  buildCronCommands,
  isValidCronExpression,
  sanitizePosixPath,
} from './cron';
import { detectCapabilities } from './capability';
import {
  DEFAULT_EXCLUSION_PATTERNS,
  matchesGlobPattern,
  parseExclusionPatterns,
  validateGlobPattern,
} from './glob';
import { ScannerStorage } from './storage';
import { ScannerEngine } from './engine';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {
  buildScanAnalyticsSeries,
  computeThreatTrendSummary,
  summarizeScanRecord,
} from './analytics';
import {
  countFindingsBySeverity,
  filterFindings,
  getSeverityVisualConfig,
} from './findingsFilter';
import {
  compareScanFindings,
  getDiffStatusVisualConfig,
} from './findingsDiff';
import {
  classifyHealthStatus,
  collectSystemHealth,
  formatBytes,
  parseProcMemInfo,
} from './systemHealth';
import {
  createHealthPoller,
  HEALTH_AUTO_REFRESH_INTERVAL_MS,
  shouldPollHealthStatus,
} from './healthPolling';
import { buildPluginZipBundle, computeCrc32 } from './zipBundle';
import zlib from 'node:zlib';
import type { ScanFinding } from './types';

test('malware signature detector flags eval(base64_decode), hex payloads, and JS packer', () => {
  const phpSample = `<?php\n$a = "\\x65\\x76\\x61\\x6c\\x28\\x24\\x78\\x29\\x3b";\neval(base64_decode("ZXZhbCgkX1BPU1RbJ3gnXSk7"));\n`;
  const findings = inspectMalwareContent('scan_1', 'wp-content/uploads/shell.php', phpSample);
  assert.equal(findings.some((f) => f.rule_id === 'MAL-EVAL-DECODE'), true);
  assert.equal(findings.some((f) => f.rule_id === 'MAL-HEX-PAYLOAD'), true);

  const jsSample = `eval(function(p,a,c,k,e,d){return p}('0',1,1,'a'.split('|'),0,{}))`;
  const jsFindings = inspectMalwareContent('scan_1', 'assets/analytics.js', jsSample);
  assert.equal(jsFindings.some((f) => f.rule_id === 'MAL-JS-PACKER'), true);
});

test('malware detector ignores non-executable extensions like .png or .md', () => {
  const findings = inspectMalwareContent('scan_1', 'readme.md', 'eval(base64_decode("abc"))');
  assert.equal(findings.length, 0);
});

test('exposed file detector catches .env, .git/config, and wp-config.php.bak', () => {
  assert.equal(inspectExposedFile('s1', '.env')[0]?.rule_id, 'EXP-ENV');
  assert.equal(inspectExposedFile('s1', '.git/config')[0]?.rule_id, 'EXP-GIT-CONFIG');
  assert.equal(inspectExposedFile('s1', 'wp-config.php.bak')[0]?.rule_id, 'EXP-WP-BACKUP');
  assert.equal(inspectExposedFile('s1', 'index.php').length, 0);
});

test('permission detector catches 0777 and world-writable modes but ignores 0644/0755', () => {
  const f777 = inspectPermissionsMode('s1', 'uploads/bad.php', 0o100777);
  assert.equal(f777.length, 1);
  assert.equal(f777[0].rule_id, 'PERM-0777');
  assert.equal(f777[0].severity, 'critical');

  const f644 = inspectPermissionsMode('s1', 'index.php', 0o100644);
  assert.equal(f644.length, 0);
});

test('SHA-256 integrity detector catches modified, added, and deleted files', () => {
  const hashA = computeSha256('original content');
  const hashB = computeSha256('tampered content');
  const baseline = {
    'index.php': hashA,
    'removed.php': hashA,
  };

  assert.equal(inspectIntegrityHash('s1', 'index.php', hashA, baseline).length, 0);

  const modified = inspectIntegrityHash('s1', 'index.php', hashB, baseline);
  assert.equal(modified[0]?.rule_id, 'FIM-MODIFIED');

  const added = inspectIntegrityHash('s1', 'backdoor.php', hashB, baseline);
  assert.equal(added[0]?.rule_id, 'FIM-ADDED');

  const deleted = findDeletedBaselineFiles('s1', baseline, new Set(['index.php']));
  assert.equal(deleted[0]?.rule_id, 'FIM-DELETED');
  assert.equal(deleted[0]?.file_path, 'removed.php');
});

test('scanner self-directory exclusion works across nested paths', () => {
  assert.equal(
    isPathExcluded('/var/www/html/fabhosted-security/config.php', '/var/www/html/fabhosted-security', '/var/www/html', []),
    true,
  );
  assert.equal(
    isPathExcluded('/var/www/html/index.php', '/var/www/html/fabhosted-security', '/var/www/html', []),
    false,
  );
});

test('CSV export neutralizes formula injection prefixes', () => {
  assert.equal(sanitizeCsvCell('=CMD("calc")'), `"'=CMD(""calc"")"`);
  const csv = exportFindingsCsv([
    {
      id: '1',
      scan_id: 's1',
      category: 'malware',
      severity: 'critical',
      file_path: '+evil.php',
      rule_id: 'MAL-EVAL-DECODE',
      title: 'Test',
      detail: 'Detail',
      line_number: 1,
      snippet: null,
      file_perms: null,
      sha256: null,
      detected_at: '2026-01-01T00:00:00Z',
    },
  ]);
  assert.equal(csv.includes("'+evil.php"), true);
});

test('mailer sanitizes CRLF headers and validates emails', () => {
  assert.equal(sanitizeEmailHeader("sec@example.com\r\nBcc: evil@attacker.tld"), 'sec@example.comBcc: evil@attacker.tld');
  assert.equal(isValidEmail('sec@example.com'), true);
  assert.equal(isValidEmail('not-an-email'), false);
});

test('mailer dispatches critical alert only when enabled and critical findings exist', () => {
  const job = { scan_id: 'scan_test', scan_root: '/var/www/html' };
  const caps = { active_mode: 'Shared/Safe Mode' as const, storage_driver: 'SQLite (PDO)' as const };
  const criticalFinding = {
    id: '1',
    scan_id: 'scan_test',
    category: 'malware' as const,
    severity: 'critical' as const,
    file_path: 'shell.php',
    rule_id: 'MAL-EVAL-DECODE',
    title: 'Obfuscated eval + decoder chain',
    detail: 'Detected eval(base64_decode)',
    line_number: 4,
    snippet: null,
    file_perms: null,
    sha256: null,
    detected_at: '2026-01-01T00:00:00Z',
  };

  const disabledRes = dispatchCriticalAlertNotification(
    { enabled: false, recipient: 'sec@example.com', from: 'security@localhost', driver: 'mail' },
    job,
    [criticalFinding],
    caps,
  );
  assert.equal(disabledRes.triggered, true);
  assert.equal(disabledRes.sent, false);

  const enabledRes = dispatchCriticalAlertNotification(
    { enabled: true, recipient: 'sec@example.com', from: 'security@localhost', driver: 'smtp' },
    job,
    [criticalFinding],
    caps,
  );
  assert.equal(enabledRes.triggered, true);
  assert.equal(enabledRes.sent, true);
  assert.equal(enabledRes.critical_count, 1);
  assert.equal(enabledRes.report_preview?.includes('MAL-EVAL-DECODE'), true);

  const noCritRes = dispatchCriticalAlertNotification(
    { enabled: true, recipient: 'sec@example.com', from: 'security@localhost', driver: 'mail' },
    job,
    [{ ...criticalFinding, severity: 'medium' }],
    caps,
  );
  assert.equal(noCritRes.triggered, false);
  assert.equal(noCritRes.sent, false);
});

test('cron builder generates safe crontab line and rejects shell injection paths', () => {
  assert.equal(isValidCronExpression('0 2 * * *'), true);
  assert.equal(isValidCronExpression('0 2 * *'), false);
  assert.equal(sanitizePosixPath('/var/www/html/fabhosted-security;rm -rf /').ok, false);
  assert.equal(sanitizePosixPath('/var/www/html/../etc').ok, false);

  const valid = buildCronCommands({
    preset: 'daily',
    customExpression: '',
    phpBinary: '/usr/bin/php',
    scannerDir: '/var/www/html/fabhosted-security',
    batchSize: 150,
    useClamAv: true,
    quiet: false,
    logOutput: true,
    logFilePath: '/var/log/fabhosted-scan.log',
  });
  assert.equal(valid.valid, true);
  assert.equal(
    valid.cliCommand,
    '/usr/bin/php /var/www/html/fabhosted-security/scanner.php --cron --batch-size=150 --clamav',
  );
  assert.equal(
    valid.crontabLine,
    '0 2 * * * /usr/bin/php /var/www/html/fabhosted-security/scanner.php --cron --batch-size=150 --clamav >> /var/log/fabhosted-scan.log 2>&1',
  );

  const invalid = buildCronCommands({
    preset: 'custom',
    customExpression: 'bad cron',
    phpBinary: '/usr/bin/php',
    scannerDir: '/var/www/html/fabhosted-security',
    batchSize: 150,
    useClamAv: false,
    quiet: false,
    logOutput: false,
    logFilePath: '',
  });
  assert.equal(invalid.valid, false);
});

test('system health helpers format bytes, classify thresholds, and parse /proc/meminfo', () => {
  assert.equal(formatBytes(null), 'Unavailable');
  assert.equal(formatBytes(512), '512 B');
  assert.equal(formatBytes(1024 * 1024 * 2.5), '2.50 MB');
  assert.equal(formatBytes(1024 * 1024 * 1024 * 120), '120 GB');

  assert.equal(classifyHealthStatus(null), 'unavailable');
  assert.equal(classifyHealthStatus(45), 'healthy');
  assert.equal(classifyHealthStatus(85), 'warning');
  assert.equal(classifyHealthStatus(95), 'critical');

  const parsed = parseProcMemInfo(
    'MemTotal:       16384000 kB\nMemFree:         2000000 kB\nMemAvailable:    8192000 kB\n',
  );
  assert.deepEqual(parsed, {
    totalBytes: 16384000 * 1024,
    availableBytes: 8192000 * 1024,
  });

  const vpsCaps = detectCapabilities('vps_sim', 'SQLite (PDO)');
  const vpsHealth = collectSystemHealth('vps_sim', '/var/www/html', vpsCaps);
  assert.equal(vpsHealth.php.version, '8.3.12');
  assert.equal(vpsHealth.php.extensions.pdo_sqlite, true);
  assert.equal(vpsHealth.disk.status, 'healthy');
  assert.equal(vpsHealth.memory.available_percent, 67.5);
});

test('glob exclusion patterns match directories, extensions, and reject traversal', () => {
  assert.equal(matchesGlobPattern('node_modules', 'node_modules/*', true), true);
  assert.equal(matchesGlobPattern('node_modules/lodash/index.js', 'node_modules/*'), true);
  assert.equal(matchesGlobPattern('themes/node_modules/a.js', 'node_modules/*'), true);
  assert.equal(matchesGlobPattern('cache/session_123.tmp', 'cache/*.tmp'), true);
  assert.equal(matchesGlobPattern('cache/keep.php', 'cache/*.tmp'), false);
  assert.equal(matchesGlobPattern('wp-content/uploads/cache_loader.php', 'cache/*.tmp'), false);
  assert.equal(matchesGlobPattern('wp-content/debug.log', '*.log'), true);
  assert.equal(matchesGlobPattern('.git/objects/ab/1234', '.git/objects/*'), true);
  assert.equal(matchesGlobPattern('.git/config', '.git/objects/*'), false);

  assert.equal(validateGlobPattern('../etc/*').ok, false);
  const parsed = parseExclusionPatterns('node_modules/*, cache/*.tmp\n# comment\n*.log\nnode_modules/*');
  assert.deepEqual(parsed.patterns, ['node_modules/*', 'cache/*.tmp', '*.log']);
  assert.equal(parsed.error, undefined);

  const invalidParsed = parseExclusionPatterns('../secret/*');
  assert.equal(Boolean(invalidParsed.error), true);
});

test('ScannerEngine respects persisted custom glob exclusion patterns during scan enumeration', async () => {
  const tempRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'fhsec-glob-test-'));
  const dataDir = path.join(tempRoot, '.data');
  const siteDir = path.join(tempRoot, 'site');
  const selfDir = path.join(siteDir, 'fabhosted-security');

  try {
    fs.mkdirSync(path.join(siteDir, 'node_modules', 'pkg'), { recursive: true });
    fs.mkdirSync(path.join(siteDir, 'cache'), { recursive: true });
    fs.mkdirSync(path.join(siteDir, 'logs'), { recursive: true });
    fs.mkdirSync(selfDir, { recursive: true });

    fs.writeFileSync(path.join(siteDir, 'index.php'), '<?php echo "ok";');
    fs.writeFileSync(path.join(siteDir, 'node_modules', 'pkg', 'evil.js'), 'eval(function(p,a,c,k,e,d){return p}());');
    fs.writeFileSync(path.join(siteDir, 'cache', 'temp.tmp'), 'tmp');
    fs.writeFileSync(path.join(siteDir, 'cache', 'active.php'), '<?php eval(base64_decode("YWJj"));');
    fs.writeFileSync(path.join(siteDir, 'logs', 'app.log'), 'log line');
    fs.writeFileSync(path.join(selfDir, 'scanner.php'), '<?php echo "self";');

    const storage = await ScannerStorage.create(dataDir);
    assert.deepEqual(storage.getExclusionPatterns(), DEFAULT_EXCLUSION_PATTERNS);
    storage.saveExclusionPatterns(['node_modules/*', 'cache/*.tmp', '*.log']);

    const engine = new ScannerEngine(selfDir, siteDir, storage);
    const files = engine.enumerateFiles(siteDir);
    assert.deepEqual(files, ['cache/active.php', 'index.php']);

    const job = engine.startScan({ batchSize: 50, profile: 'shared_sim' });
    assert.deepEqual(job.excluded_patterns, ['node_modules/*', 'cache/*.tmp', '*.log']);
    assert.equal(job.total_files, 2);
  } finally {
    fs.rmSync(tempRoot, { recursive: true, force: true });
  }
});

test('scan analytics aggregates threat counts over at most the last 10 scan jobs chronologically', () => {
  const mkRecord = (idx: number, severities: Array<'critical' | 'high' | 'medium' | 'info'>) => {
    const scanId = `scan_20261202_0000${String(idx).padStart(2, '0')}_aa${String(idx).padStart(2, '0')}`;
    const startedAt = new Date(Date.UTC(2026, 11, 1, idx, 0, 0)).toISOString();
    return {
      job: {
        scan_id: scanId,
        status: 'completed' as const,
        scan_root: '/var/www/html',
        excluded_self_dir: '/var/www/html/fabhosted-security',
        batch_size: 150,
        cursor_offset: 10,
        processed_files: 10,
        total_files: 10,
        progress_percent: 100,
        batch_number: 1,
        use_clamav: false,
        last_batch_findings: severities.length,
        clamav_summary: null,
        alert_notification: null,
        started_at: startedAt,
        finished_at: startedAt,
      },
      findings: severities.map((severity, fIdx) => ({
        id: `${idx}-${fIdx}`,
        scan_id: scanId,
        category: 'malware' as const,
        severity,
        file_path: `file_${fIdx}.php`,
        rule_id: 'MAL-TEST',
        title: 'Test finding',
        detail: 'Detail',
        line_number: 1,
        snippet: null,
        file_perms: null,
        sha256: null,
        detected_at: startedAt,
      })),
    };
  };

  // Create 12 records out of order; series should pick latest 10 (indices 3..12) oldest->newest
  const records = [
    mkRecord(12, ['critical']),
    mkRecord(1, ['high', 'high', 'high', 'high', 'high']),
    mkRecord(11, ['critical', 'high', 'medium']),
    mkRecord(2, ['medium']),
    mkRecord(3, ['critical', 'high']),
    mkRecord(4, ['high']),
    mkRecord(5, ['medium', 'info']),
    mkRecord(6, []),
    mkRecord(7, ['critical', 'critical', 'high']),
    mkRecord(8, ['high', 'medium']),
    mkRecord(9, ['critical']),
    mkRecord(10, ['high', 'high']),
  ];

  const single = summarizeScanRecord(mkRecord(11, ['critical', 'high', 'medium']), 0);
  assert.equal(single.total_threats, 3);
  assert.equal(single.critical_count, 1);
  assert.equal(single.high_count, 1);
  assert.equal(single.medium_count, 1);

  const series = buildScanAnalyticsSeries(records, 10);
  assert.equal(series.length, 10);
  assert.equal(series[0].scan_id.endsWith('_aa03'), true);
  assert.equal(series[9].scan_id.endsWith('_aa12'), true);
  assert.equal(series[4].scan_id.endsWith('_aa07'), true);
  assert.equal(series[4].total_threats, 3);
  assert.equal(series[4].critical_count, 2);

  const trend = computeThreatTrendSummary(series);
  assert.equal(trend.total_scans, 10);
  assert.equal(trend.latest_threats, 1);
  assert.equal(trend.previous_threats, 3);
  assert.equal(trend.delta_threats, -2);
  assert.equal(trend.direction, 'down');
  assert.equal(trend.peak_threats, 3);
  assert.equal(trend.latest_critical, 1);

  const emptyTrend = computeThreatTrendSummary([]);
  assert.equal(emptyTrend.total_scans, 0);
  assert.equal(emptyTrend.direction, 'insufficient');
});

test('findingsFilter supports severity filtering, category composition, and deep search', () => {
  const sampleFindings = [
    {
      id: '1',
      scan_id: 's1',
      category: 'malware' as const,
      severity: 'critical' as const,
      file_path: 'wp-content/uploads/shell.php',
      rule_id: 'MAL-EVAL-DECODE',
      title: 'Obfuscated eval + decoder chain',
      detail: 'Webshell loader detected',
      line_number: 12,
      snippet: 'eval(base64_decode("abc"))',
      file_perms: null,
      sha256: null,
      detected_at: '2026-12-02T00:00:00Z',
    },
    {
      id: '2',
      scan_id: 's1',
      category: 'exposed' as const,
      severity: 'critical' as const,
      file_path: '.env',
      rule_id: 'EXP-ENV',
      title: 'Exposed environment secret file (.env)',
      detail: 'Contains database credentials',
      line_number: null,
      snippet: null,
      file_perms: null,
      sha256: null,
      detected_at: '2026-12-02T00:00:00Z',
    },
    {
      id: '3',
      scan_id: 's1',
      category: 'permissions' as const,
      severity: 'high' as const,
      file_path: 'uploads/cache.php',
      rule_id: 'PERM-WORLD-WRITABLE',
      title: 'World-writable file mode (0766)',
      detail: 'Octal mode allows modification',
      line_number: null,
      snippet: null,
      file_perms: '0766',
      sha256: null,
      detected_at: '2026-12-02T00:00:00Z',
    },
    {
      id: '4',
      scan_id: 's1',
      category: 'integrity' as const,
      severity: 'medium' as const,
      file_path: 'wp-includes/version.php',
      rule_id: 'FIM-ADDED',
      title: 'New unbaselined file detected',
      detail: 'Created after baseline snapshot',
      line_number: null,
      snippet: null,
      file_perms: null,
      sha256: 'deadbeef',
      detected_at: '2026-12-02T00:00:00Z',
    },
  ];

  const allCounts = countFindingsBySeverity(sampleFindings, 'all');
  assert.deepEqual(allCounts, { all: 4, critical: 2, high: 1, medium: 1, info: 0 });

  const malwareCounts = countFindingsBySeverity(sampleFindings, 'malware');
  assert.deepEqual(malwareCounts, { all: 1, critical: 1, high: 0, medium: 0, info: 0 });

  const onlyCritical = filterFindings(sampleFindings, {
    category: 'all',
    severity: 'critical',
    query: '',
  });
  assert.deepEqual(onlyCritical.map((f) => f.id), ['1', '2']);

  const searchDetail = filterFindings(sampleFindings, {
    category: 'all',
    severity: 'all',
    query: 'database credentials',
  });
  assert.deepEqual(searchDetail.map((f) => f.id), ['2']);

  const searchSnippetAndSeverity = filterFindings(sampleFindings, {
    category: 'malware',
    severity: 'critical',
    query: 'base64_decode',
  });
  assert.deepEqual(searchSnippetAndSeverity.map((f) => f.id), ['1']);
});

test('mailer notify_on=completed dispatches scan completion summary for clean and non-critical scans', () => {
  const job = { scan_id: 'scan_completed_1', scan_root: '/var/www/html' };
  const caps = { active_mode: 'Shared/Safe Mode' as const, storage_driver: 'SQLite (PDO)' as const };

  const cleanRes = dispatchCriticalAlertNotification(
    {
      enabled: true,
      recipient: 'ops@example.com',
      from: 'fabhosted-security@localhost',
      driver: 'mail',
      notify_on: 'completed',
    },
    job,
    [],
    caps,
  );
  assert.equal(cleanRes.triggered, true);
  assert.equal(cleanRes.sent, true);
  assert.equal(cleanRes.critical_count, 0);
  assert.equal(cleanRes.subject?.includes('Scan Completed (0 finding(s))'), true);
  assert.equal(cleanRes.report_preview?.includes('COMPLETED SCAN SUMMARY REPORT'), true);
  assert.equal(cleanRes.report_preview?.includes('No threats'), true);

  const disabledCompleted = dispatchCriticalAlertNotification(
    {
      enabled: false,
      recipient: 'ops@example.com',
      from: 'fabhosted-security@localhost',
      driver: 'mail',
      notify_on: 'completed',
    },
    job,
    [],
    caps,
  );
  assert.equal(disabledCompleted.triggered, true);
  assert.equal(disabledCompleted.sent, false);

  const invalidRecipient = dispatchCriticalAlertNotification(
    {
      enabled: true,
      recipient: 'bad-email',
      from: 'fabhosted-security@localhost',
      driver: 'smtp',
      notify_on: 'completed',
    },
    job,
    [],
    caps,
  );
  assert.equal(invalidRecipient.triggered, true);
  assert.equal(invalidRecipient.sent, false);
});

test('ScannerEngine executes full multi-chunk scan, baseline tamper detection, and completed email alert dispatch', async () => {
  const tempRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'fhsec-scan-e2e-'));
  const dataDir = path.join(tempRoot, '.data');
  const siteDir = path.join(tempRoot, 'site');
  const selfDir = path.join(siteDir, 'php-scanner');

  try {
    fs.mkdirSync(path.join(siteDir, '.git'), { recursive: true });
    fs.mkdirSync(path.join(siteDir, 'wp-content', 'uploads'), { recursive: true });
    fs.mkdirSync(path.join(siteDir, 'wp-includes'), { recursive: true });
    fs.mkdirSync(selfDir, { recursive: true });

    fs.writeFileSync(path.join(siteDir, 'index.php'), '<?php echo "hello";\n');
    fs.writeFileSync(path.join(siteDir, '.env'), 'DB_PASSWORD=secret\n');
    fs.writeFileSync(path.join(siteDir, '.git', 'config'), '[core]\n');
    fs.writeFileSync(path.join(siteDir, 'wp-config.php.bak'), '<?php define("DB_NAME", "test");\n');
    fs.writeFileSync(path.join(siteDir, 'wp-includes', 'version.php'), '<?php $wp_version = "6.7";\n');
    fs.writeFileSync(
      path.join(siteDir, 'wp-content', 'uploads', 'shell.php'),
      '<?php eval(base64_decode("ZXZhbCgkX1BPU1RbJ3gnXSk7"));\n',
    );
    const writablePath = path.join(siteDir, 'wp-content', 'uploads', 'writable.php');
    fs.writeFileSync(writablePath, '<?php echo 1;\n');
    try {
      fs.chmodSync(writablePath, 0o777);
    } catch {
      // ignore if platform restricts chmod
    }
    fs.writeFileSync(path.join(selfDir, 'scanner.php'), '<?php eval(base64_decode("self"));\n');

    const storage = await ScannerStorage.create(dataDir);
    assert.equal(storage.getRecentScanRecords(10).length, 0);
    assert.equal(storage.getNotificationConfig().notify_on, 'completed');

    storage.saveNotificationConfig({
      enabled: true,
      recipient: 'alerts@fabhosted.test',
      from: 'fabhosted-security@localhost',
      driver: 'smtp',
      notify_on: 'completed',
    });

    const engine = new ScannerEngine(selfDir, siteDir, storage);
    const baseline = engine.buildBaseline();
    assert.equal(baseline.file_count, 7);

    // Simulate tampering and file deletion after baseline
    fs.writeFileSync(path.join(siteDir, 'wp-includes', 'version.php'), '<?php $wp_version = "tampered";\n');
    fs.unlinkSync(path.join(siteDir, 'wp-config.php.bak'));

    let job = engine.startScan({ batchSize: 5, profile: 'vps_sim', useClamAv: true });
    assert.equal(job.status, 'running');
    assert.equal(job.total_files, 6);

    let lastFindings: ScanFinding[] = [];
    while (job.status === 'running') {
      const record = engine.processNextChunk(job.scan_id, 'vps_sim');
      job = record.job;
      lastFindings = record.findings;
    }

    assert.equal(job.status, 'completed');
    assert.equal(job.progress_percent, 100);
    assert.equal(job.processed_files, 6);
    assert.equal(job.batch_number, 2);
    assert.equal(lastFindings.some((f) => f.rule_id === 'EXP-ENV'), true);
    assert.equal(lastFindings.some((f) => f.rule_id === 'EXP-GIT-CONFIG'), true);
    assert.equal(lastFindings.some((f) => f.rule_id === 'MAL-EVAL-DECODE'), true);
    assert.equal(lastFindings.some((f) => f.rule_id === 'FIM-MODIFIED'), true);
    assert.equal(lastFindings.some((f) => f.rule_id === 'FIM-DELETED'), true);
    assert.equal(lastFindings.some((f) => f.rule_id === 'CLAMAV-FOUND'), true);
    assert.equal(lastFindings.some((f) => f.file_path.includes('php-scanner')), false);

    assert.equal(job.alert_notification?.triggered, true);
    assert.equal(job.alert_notification?.sent, true);
    assert.equal(job.alert_notification?.recipient, 'alerts@fabhosted.test');
    assert.equal(storage.getRecentScanRecords(10).length, 1);

    // Empty / all-excluded scan finalizes cleanly and detects deleted baseline files
    const emptyJob = engine.startScan({
      batchSize: 150,
      profile: 'live',
      exclusionPatterns: ['*'],
    });
    assert.equal(emptyJob.status, 'completed');
    assert.equal(emptyJob.progress_percent, 100);
    assert.equal(emptyJob.total_files, 0);
    assert.equal(emptyJob.alert_notification?.triggered, true);
    assert.equal(emptyJob.alert_notification?.sent, true);
    const emptyRecord = storage.getScanRecord(emptyJob.scan_id);
    assert.equal(emptyRecord?.findings.some((f) => f.rule_id === 'FIM-DELETED'), true);
  } finally {
    fs.rmSync(tempRoot, { recursive: true, force: true });
  }
});

test('getSeverityVisualConfig returns distinct colored badge tokens and critical emphasis', () => {
  const crit = getSeverityVisualConfig('critical');
  assert.equal(crit.label, 'Critical');
  assert.equal(crit.badgeClass.includes('bg-red-50'), true);
  assert.equal(crit.badgeClass.includes('text-red-800'), true);
  assert.equal(crit.rowHighlightClass.includes('bg-red-50'), true);

  const high = getSeverityVisualConfig('high');
  assert.equal(high.label, 'High');
  assert.equal(high.badgeClass.includes('bg-orange-50'), true);

  const med = getSeverityVisualConfig('medium');
  assert.equal(med.label, 'Medium');
  assert.equal(med.badgeClass.includes('bg-amber-50'), true);

  const info = getSeverityVisualConfig('info');
  assert.equal(info.label, 'Info');
  assert.equal(info.badgeClass.includes('bg-sky-50'), true);

  const fallback = getSeverityVisualConfig('unknown');
  assert.equal(fallback.severity, 'info');
});

test('compareScanFindings highlights new, resolved, and unchanged findings across scan_ids and integrates with engine remediation', async () => {
  const mkFinding = (
    id: string,
    scanId: string,
    ruleId: string,
    filePath: string,
    severity: 'critical' | 'high' | 'medium' | 'info' = 'critical',
    category: 'malware' | 'exposed' | 'permissions' | 'integrity' = 'malware',
    lineNumber: number | null = 1,
  ): ScanFinding => ({
    id,
    scan_id: scanId,
    category,
    severity,
    file_path: filePath,
    rule_id: ruleId,
    title: ruleId,
    detail: `Detail for ${ruleId}`,
    line_number: lineNumber,
    snippet: null,
    file_perms: null,
    sha256: null,
    detected_at: '2026-12-03T00:00:00Z',
  });

  const baselineScan = [
    mkFinding('b1', 'scan_prev', 'EXP-ENV', '.env', 'critical', 'exposed', null),
    mkFinding('b2', 'scan_prev', 'MAL-EVAL-DECODE', 'uploads/shell.php', 'critical', 'malware', 4),
  ];

  const currentScan = [
    mkFinding('c1', 'scan_curr', 'MAL-EVAL-DECODE', 'uploads/shell.php', 'critical', 'malware', 4),
    mkFinding('c2', 'scan_curr', 'MAL-HEX-PAYLOAD', 'assets/skimmer.js', 'high', 'malware', 12),
  ];

  const diff = compareScanFindings(currentScan, baselineScan, {
    currentScanId: 'scan_curr',
    baselineScanId: 'scan_prev',
  });

  assert.equal(diff.baseline_scan_id, 'scan_prev');
  assert.equal(diff.current_scan_id, 'scan_curr');
  assert.equal(diff.new_count, 1);
  assert.equal(diff.unchanged_count, 1);
  assert.equal(diff.resolved_count, 1);
  assert.deepEqual(
    diff.entries.map((e) => `${e.diff_status}:${e.rule_id}`),
    ['new:MAL-HEX-PAYLOAD', 'unchanged:MAL-EVAL-DECODE', 'resolved:EXP-ENV'],
  );

  const onlyResolved = filterFindings(diff.entries, {
    category: 'all',
    severity: 'all',
    query: '',
    diffStatus: 'resolved',
  });
  assert.deepEqual(onlyResolved.map((e) => e.rule_id), ['EXP-ENV']);

  const allFixedDiff = compareScanFindings([], baselineScan, {
    currentScanId: 'scan_clean',
    baselineScanId: 'scan_prev',
  });
  assert.equal(allFixedDiff.new_count, 0);
  assert.equal(allFixedDiff.unchanged_count, 0);
  assert.equal(allFixedDiff.resolved_count, 2);

  assert.equal(getDiffStatusVisualConfig('new').label, 'New');
  assert.equal(getDiffStatusVisualConfig('resolved').badgeClass.includes('bg-emerald-50'), true);
  assert.equal(getDiffStatusVisualConfig('unchanged').label, 'Unchanged');

  // Integration check with ScannerEngine across two scans in a temp workspace
  const tempRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'fhsec-diff-e2e-'));
  const dataDir = path.join(tempRoot, '.data');
  const siteDir = path.join(tempRoot, 'site');
  const selfDir = path.join(siteDir, 'php-scanner');

  try {
    fs.mkdirSync(siteDir, { recursive: true });
    fs.mkdirSync(selfDir, { recursive: true });
    fs.writeFileSync(path.join(siteDir, 'index.php'), '<?php echo "ok";\n');
    fs.writeFileSync(path.join(siteDir, '.env'), 'DB_PASSWORD=leaked\n');
    fs.writeFileSync(
      path.join(siteDir, 'shell.php'),
      '<?php eval(base64_decode("YWJj"));\n',
    );

    const storage = await ScannerStorage.create(dataDir);
    const engine = new ScannerEngine(selfDir, siteDir, storage);

    const job1 = engine.startScan({ batchSize: 50, profile: 'live' });
    const rec1 = engine.processNextChunk(job1.scan_id, 'live');
    assert.equal(rec1.findings.some((f) => f.rule_id === 'EXP-ENV'), true);

    // Remediate .env, leave shell.php, add a new obfuscated file
    fs.unlinkSync(path.join(siteDir, '.env'));
    fs.writeFileSync(
      path.join(siteDir, 'injected.js'),
      'eval(function(p,a,c,k,e,d){return p}());\n',
    );

    const job2 = engine.startScan({ batchSize: 50, profile: 'live' });
    const rec2 = engine.processNextChunk(job2.scan_id, 'live');

    const storedPrev = storage.getScanRecord(job1.scan_id);
    assert.ok(storedPrev);
    const remediationDiff = compareScanFindings(rec2.findings, storedPrev.findings, {
      currentScanId: job2.scan_id,
      baselineScanId: job1.scan_id,
    });
    assert.equal(
      remediationDiff.entries.some((e) => e.diff_status === 'resolved' && e.rule_id === 'EXP-ENV'),
      true,
    );
    assert.equal(
      remediationDiff.entries.some((e) => e.diff_status === 'new' && e.rule_id === 'MAL-JS-PACKER'),
      true,
    );
    assert.equal(
      remediationDiff.entries.some((e) => e.diff_status === 'unchanged' && e.rule_id === 'MAL-EVAL-DECODE'),
      true,
    );
  } finally {
    fs.rmSync(tempRoot, { recursive: true, force: true });
  }
});

test('healthPolling enforces 30s interval and pauses when overview or tab becomes inactive', () => {
  assert.equal(HEALTH_AUTO_REFRESH_INTERVAL_MS, 30_000);
  assert.equal(
    shouldPollHealthStatus({
      autoRefreshEnabled: true,
      isOverviewActive: true,
      visibilityState: 'visible',
    }),
    true,
  );
  assert.equal(
    shouldPollHealthStatus({
      autoRefreshEnabled: false,
      isOverviewActive: true,
      visibilityState: 'visible',
    }),
    false,
  );
  assert.equal(
    shouldPollHealthStatus({
      autoRefreshEnabled: true,
      isOverviewActive: false,
      visibilityState: 'visible',
    }),
    false,
  );
  assert.equal(
    shouldPollHealthStatus({
      autoRefreshEnabled: true,
      isOverviewActive: true,
      visibilityState: 'hidden',
    }),
    false,
  );

  let active = true;
  let scheduledMs: number | null = null;
  const scheduledCallbacks: Array<() => void> = [];
  let clearedCount = 0;
  let pollCalls = 0;

  const poller = createHealthPoller({
    onPoll: () => {
      pollCalls += 1;
    },
    isActive: () => active,
    setIntervalFn: (fn, ms) => {
      scheduledCallbacks.push(fn);
      scheduledMs = ms;
      return 101;
    },
    clearIntervalFn: () => {
      clearedCount += 1;
    },
  });

  poller.start();
  assert.equal(poller.isRunning(), true);
  assert.equal(scheduledMs, 30_000);
  assert.equal(scheduledCallbacks.length, 1);

  scheduledCallbacks[0]();
  assert.equal(pollCalls, 1);

  active = false;
  poller.tick();
  assert.equal(pollCalls, 1);

  poller.stop();
  assert.equal(poller.isRunning(), false);
  assert.equal(clearedCount, 1);
});

test('buildPluginZipBundle packages installable WordPress plugin ZIP with valid headers and deflated entries', () => {
  const pluginDir = path.resolve(process.cwd(), 'sample-site', 'wp-content', 'plugins', 'fabhosted-security');
  assert.equal(fs.existsSync(pluginDir), true);

  const zipBuf = buildPluginZipBundle(pluginDir, 'fabhosted-security');
  assert.equal(zipBuf.readUInt32LE(0), 0x04034b50);

  // Locate EOCD record at tail
  const eocdOffset = zipBuf.lastIndexOf(Buffer.from([0x50, 0x4b, 0x05, 0x06]));
  assert.ok(eocdOffset > 0);
  const totalEntries = zipBuf.readUInt16LE(eocdOffset + 10);
  const centralOffset = zipBuf.readUInt32LE(eocdOffset + 16);

  const parsedPaths: string[] = [];
  const extractedText = new Map<string, string>();
  let cursor = centralOffset;

  for (let i = 0; i < totalEntries; i++) {
    assert.equal(zipBuf.readUInt32LE(cursor), 0x02014b50);
    const method = zipBuf.readUInt16LE(cursor + 10);
    const crc = zipBuf.readUInt32LE(cursor + 16);
    const compressedSize = zipBuf.readUInt32LE(cursor + 20);
    const uncompressedSize = zipBuf.readUInt32LE(cursor + 24);
    const nameLen = zipBuf.readUInt16LE(cursor + 28);
    const extraLen = zipBuf.readUInt16LE(cursor + 30);
    const commentLen = zipBuf.readUInt16LE(cursor + 32);
    const localOffset = zipBuf.readUInt32LE(cursor + 42);

    const entryName = zipBuf.subarray(cursor + 46, cursor + 46 + nameLen).toString('utf8');
    parsedPaths.push(entryName);

    // Verify corresponding local header and decompress payload
    assert.equal(zipBuf.readUInt32LE(localOffset), 0x04034b50);
    const localNameLen = zipBuf.readUInt16LE(localOffset + 26);
    const localExtraLen = zipBuf.readUInt16LE(localOffset + 28);
    const dataStart = localOffset + 30 + localNameLen + localExtraLen;
    const rawCompressed = zipBuf.subarray(dataStart, dataStart + compressedSize);
    const data = method === 8 ? zlib.inflateRawSync(rawCompressed) : rawCompressed;
    assert.equal(data.length, uncompressedSize);
    if (!entryName.endsWith('/')) {
      assert.equal(computeCrc32(data), crc);
      extractedText.set(entryName, data.toString('utf8'));
    }

    cursor += 46 + nameLen + extraLen + commentLen;
  }

  assert.equal(parsedPaths.includes('fabhosted-security/'), true);
  assert.equal(parsedPaths.includes('fabhosted-security/includes/'), true);
  assert.equal(parsedPaths.includes('fabhosted-security/assets/'), true);
  assert.equal(parsedPaths.includes('fabhosted-security/fabhosted-security.php'), true);
  assert.equal(parsedPaths.includes('fabhosted-security/includes/class-capability-detector.php'), true);
  assert.equal(parsedPaths.includes('fabhosted-security/includes/class-detectors.php'), true);
  assert.equal(parsedPaths.includes('fabhosted-security/includes/class-scanner-engine.php'), true);
  assert.equal(parsedPaths.includes('fabhosted-security/includes/class-admin-page.php'), true);
  assert.equal(parsedPaths.includes('fabhosted-security/assets/admin.css'), true);
  assert.equal(parsedPaths.includes('fabhosted-security/assets/admin.js'), true);
  assert.equal(parsedPaths.includes('fabhosted-security/readme.txt'), true);
  assert.equal(parsedPaths.includes('fabhosted-security/uninstall.php'), true);

  const bootstrap = extractedText.get('fabhosted-security/fabhosted-security.php') || '';
  assert.match(bootstrap, /Plugin Name:\s+Fabhosted Security - Malware and Virus Scanner/);
  assert.match(bootstrap, /Plugin URI:\s+https:\/\/fabhosted\.com\/security/);
  assert.match(bootstrap, /Requires PHP:\s+8\.2/);
});

test('WordPress plugin sample files produce zero false-positive findings when scanned', async () => {
  const sampleRoot = path.resolve(process.cwd(), 'sample-site');
  const pluginDir = path.join(sampleRoot, 'wp-content', 'plugins', 'fabhosted-security');
  const collectedFiles: string[] = [];

  const walk = (dir: string) => {
    for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
      const abs = path.join(dir, entry.name);
      if (entry.isDirectory()) {
        walk(abs);
      } else if (entry.isFile()) {
        collectedFiles.push(abs);
      }
    }
  };
  walk(pluginDir);
  assert.equal(collectedFiles.length, 9);

  for (const absFile of collectedFiles) {
    const rel = path.relative(sampleRoot, absFile).replace(/\\/g, '/');
    const content = fs.readFileSync(absFile, 'utf8');
    const stat = fs.statSync(absFile);
    assert.deepEqual(inspectMalwareContent('s_wp', rel, content), [], `Unexpected malware match in ${rel}`);
    assert.deepEqual(inspectExposedFile('s_wp', rel), [], `Unexpected exposed file match in ${rel}`);
    assert.deepEqual(inspectPermissionsMode('s_wp', rel, stat.mode), [], `Unexpected permission match in ${rel}`);
  }

  // Run full ScannerEngine against a temporary copy of sample-site
  const tempRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'fhsec-wp-sample-'));
  const dataDir = path.join(tempRoot, '.data');
  const siteCopy = path.join(tempRoot, 'sample-site');
  const selfDir = path.resolve(process.cwd(), 'php-scanner');

  try {
    fs.cpSync(sampleRoot, siteCopy, { recursive: true });
    const storage = await ScannerStorage.create(dataDir);
    const engine = new ScannerEngine(selfDir, siteCopy, storage);

    let job = engine.startScan({ batchSize: 150, profile: 'live' });
    let lastFindings: ScanFinding[] = [];
    while (job.status === 'running') {
      const record = engine.processNextChunk(job.scan_id, 'live');
      job = record.job;
      lastFindings = record.findings;
    }

    assert.equal(job.status, 'completed');
    assert.equal(lastFindings.some((f) => f.rule_id === 'MAL-EVAL-DECODE'), true);
    assert.equal(lastFindings.some((f) => f.rule_id === 'EXP-WP-BACKUP'), true);
    assert.equal(
      lastFindings.some((f) => f.file_path.includes('wp-content/plugins/fabhosted-security')),
      false,
    );
  } finally {
    fs.rmSync(tempRoot, { recursive: true, force: true });
  }
});





