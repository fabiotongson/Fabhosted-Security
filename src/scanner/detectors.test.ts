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
  classifyHealthStatus,
  collectSystemHealth,
  formatBytes,
  parseProcMemInfo,
} from './systemHealth';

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
