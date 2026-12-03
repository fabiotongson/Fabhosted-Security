import crypto from 'node:crypto';
import path from 'node:path';
import type { HostCapabilities, ScanFinding, ScanJobSummary } from './types';

const TARGET_EXTENSIONS = new Set([
  'php', 'phtml', 'php5', 'php7', 'php8', 'phar', 'inc',
  'js', 'mjs', 'cjs', 'htm', 'html', 'htaccess',
]);

interface MalwareSignature {
  id: string;
  severity: 'critical' | 'high' | 'medium';
  title: string;
  pattern: RegExp;
  detail: string;
}

const MALWARE_SIGNATURES: MalwareSignature[] = [
  {
    id: 'MAL-EVAL-DECODE',
    severity: 'critical',
    title: 'Obfuscated eval + decoder chain',
    pattern: /\b(eval|assert)\s*\(\s*(?:@?\s*)?(?:base64_decode|gzinflate|gzuncompress|str_rot13|convert_uudecode)\s*\(/i,
    detail: 'Dynamic code execution wrapping an encoding/compression decoder (classic PHP webshell loader).',
  },
  {
    id: 'MAL-BASE64-EXEC',
    severity: 'high',
    title: 'Suspicious base64_decode / gzinflate payload',
    pattern: /\b(base64_decode|gzinflate|str_rot13)\s*\(\s*['"][A-Za-z0-9+/=]{60,}['"]\s*\)/i,
    detail: 'Large encoded string passed directly to a decoder function.',
  },
  {
    id: 'MAL-HEX-PAYLOAD',
    severity: 'high',
    title: 'Hex-escaped string obfuscation',
    pattern: /(?:\\x[0-9a-fA-F]{2}){8,}/,
    detail: 'Long sequence of hex-escaped bytes commonly used to hide function names or URLs.',
  },
  {
    id: 'MAL-PREG-EVAL',
    severity: 'critical',
    title: 'Deprecated preg_replace /e modifier execution',
    pattern: /\bpreg_replace\s*\(\s*['"][^'"]*\/[a-zA-Z]*e[a-zA-Z]*['"]/,
    detail: 'Regex /e modifier evaluates replacement strings as PHP code.',
  },
  {
    id: 'MAL-SHELL-INPUT',
    severity: 'critical',
    title: 'Direct request superglobal passed to execution sink',
    pattern: /\b(eval|system|shell_exec|passthru|exec|proc_open)\s*\(\s*\$_(?:GET|POST|REQUEST|COOKIE|SERVER)\b/i,
    detail: 'Unsanitized HTTP input routed directly into code or OS command execution.',
  },
  {
    id: 'MAL-JS-PACKER',
    severity: 'high',
    title: 'Packed/obfuscated JavaScript eval loader',
    pattern: /eval\s*\(\s*function\s*\(\s*p\s*,\s*a\s*,\s*c\s*,\s*k\s*,\s*e\s*,/i,
    detail: 'Dean Edwards style JS packer often used by injected skimmer or redirect scripts.',
  },
  {
    id: 'MAL-JS-CHARCODE',
    severity: 'medium',
    title: 'Heavy String.fromCharCode obfuscation',
    pattern: /String\.fromCharCode\s*\(\s*(?:\d{2,3}\s*,\s*){10,}/i,
    detail: 'Long character code array used to construct hidden DOM or script payloads.',
  },
];

interface ExposedPattern {
  regex: RegExp;
  severity: 'critical' | 'high';
  rule_id: string;
  title: string;
  detail: string;
}

const EXPOSED_PATTERNS: ExposedPattern[] = [
  {
    regex: /^\.env(?:\..+)?$/i,
    severity: 'critical',
    rule_id: 'EXP-ENV',
    title: 'Exposed environment secret file (.env)',
    detail: 'Environment files often contain database passwords, API keys, and app secrets if reachable over HTTP.',
  },
  {
    regex: /^\.git\/config$/i,
    severity: 'critical',
    rule_id: 'EXP-GIT-CONFIG',
    title: 'Exposed Git configuration (.git/config)',
    detail: 'Public .git directories can expose repository history, remote URLs, and embedded tokens.',
  },
  {
    regex: /^wp-config\.php\.(?:bak|old|orig|save|swp|txt|zip)$/i,
    severity: 'critical',
    rule_id: 'EXP-WP-BACKUP',
    title: 'Exposed WordPress config backup',
    detail: 'Backup copies of wp-config.php are served as plain text by web servers, leaking DB credentials.',
  },
  {
    regex: /\.(?:sql|sql\.gz|tar\.gz|zip|bak|old)$/i,
    severity: 'high',
    rule_id: 'EXP-ARCHIVE-DUMP',
    title: 'Potential database dump or backup archive in web root',
    detail: 'Backup archives or SQL dumps inside public directories may expose sensitive site data.',
  },
  {
    regex: /^(?:\.htpasswd|phpinfo\.php|info\.php)$/i,
    severity: 'high',
    rule_id: 'EXP-DIAGNOSTIC',
    title: 'Exposed credential or diagnostic file',
    detail: 'Credential files or phpinfo diagnostics expose server internals to unauthenticated visitors.',
  },
];

export function computeSha256(content: string | Buffer): string {
  return crypto.createHash('sha256').update(content).digest('hex');
}

export function inspectMalwareContent(
  scanId: string,
  relativePath: string,
  content: string,
): ScanFinding[] {
  const normalized = relativePath.replace(/\\/g, '/');
  const ext = path.posix.extname(normalized).replace(/^\./, '').toLowerCase();
  const base = path.posix.basename(normalized).toLowerCase();

  if (!TARGET_EXTENSIONS.has(ext) && base !== '.htaccess') {
    return [];
  }
  if (!content) {
    return [];
  }

  const sha256 = computeSha256(content);
  const findings: ScanFinding[] = [];
  const now = new Date().toISOString();

  for (const sig of MALWARE_SIGNATURES) {
    const match = sig.pattern.exec(content);
    if (match) {
      const offset = match.index;
      const lineNumber = content.slice(0, offset).split('\n').length;
      const snippet = match[0].slice(0, 140).trim();
      findings.push({
        id: crypto.randomUUID(),
        scan_id: scanId,
        category: 'malware',
        severity: sig.severity,
        file_path: normalized,
        rule_id: sig.id,
        title: sig.title,
        detail: sig.detail,
        line_number: lineNumber,
        snippet,
        file_perms: null,
        sha256,
        detected_at: now,
      });
    }
  }

  return findings;
}

export function inspectExposedFile(scanId: string, relativePath: string): ScanFinding[] {
  const normalized = relativePath.replace(/\\/g, '/').replace(/^\/+/, '');
  const base = path.posix.basename(normalized);
  const now = new Date().toISOString();

  for (const pattern of EXPOSED_PATTERNS) {
    if (pattern.regex.test(normalized) || pattern.regex.test(base)) {
      return [{
        id: crypto.randomUUID(),
        scan_id: scanId,
        category: 'exposed',
        severity: pattern.severity,
        file_path: normalized,
        rule_id: pattern.rule_id,
        title: pattern.title,
        detail: pattern.detail,
        line_number: null,
        snippet: null,
        file_perms: null,
        sha256: null,
        detected_at: now,
      }];
    }
  }

  return [];
}

export function inspectPermissionsMode(
  scanId: string,
  relativePath: string,
  stMode: number,
): ScanFinding[] {
  const mode = stMode & 0o777;
  const octal = mode.toString(8).padStart(4, '0');

  if ((mode & 0o002) !== 0) {
    const is0777 = mode === 0o777;
    return [{
      id: crypto.randomUUID(),
      scan_id: scanId,
      category: 'permissions',
      severity: is0777 ? 'critical' : 'high',
      file_path: relativePath.replace(/\\/g, '/'),
      rule_id: is0777 ? 'PERM-0777' : 'PERM-WORLD-WRITABLE',
      title: is0777 ? 'Unsafe 0777 world-writable permissions' : `World-writable file mode (${octal})`,
      detail: `Path has octal mode ${octal} allowing any local user to modify contents. Recommended: 0644 for files, 0755 for directories.`,
      line_number: null,
      snippet: null,
      file_perms: octal,
      sha256: null,
      detected_at: new Date().toISOString(),
    }];
  }

  return [];
}

export function inspectIntegrityHash(
  scanId: string,
  relativePath: string,
  currentHash: string,
  baseline: Record<string, string>,
): ScanFinding[] {
  const keys = Object.keys(baseline);
  if (keys.length === 0) {
    return [];
  }
  const normalized = relativePath.replace(/\\/g, '/');
  const now = new Date().toISOString();

  if (!Object.prototype.hasOwnProperty.call(baseline, normalized)) {
    return [{
      id: crypto.randomUUID(),
      scan_id: scanId,
      category: 'integrity',
      severity: 'medium',
      file_path: normalized,
      rule_id: 'FIM-ADDED',
      title: 'New unbaselined file detected',
      detail: 'File was created after the SHA-256 baseline snapshot.',
      line_number: null,
      snippet: null,
      file_perms: null,
      sha256: currentHash,
      detected_at: now,
    }];
  }

  const expected = baseline[normalized];
  if (expected !== currentHash) {
    return [{
      id: crypto.randomUUID(),
      scan_id: scanId,
      category: 'integrity',
      severity: 'high',
      file_path: normalized,
      rule_id: 'FIM-MODIFIED',
      title: 'SHA-256 baseline mismatch',
      detail: `File hash changed from ${expected.slice(0, 12)}... to ${currentHash.slice(0, 12)}...`,
      line_number: null,
      snippet: null,
      file_perms: null,
      sha256: currentHash,
      detected_at: now,
    }];
  }

  return [];
}

export function findDeletedBaselineFiles(
  scanId: string,
  baseline: Record<string, string>,
  seenPaths: Set<string>,
): ScanFinding[] {
  const findings: ScanFinding[] = [];
  const now = new Date().toISOString();

  for (const [relPath, expectedHash] of Object.entries(baseline)) {
    if (!seenPaths.has(relPath)) {
      findings.push({
        id: crypto.randomUUID(),
        scan_id: scanId,
        category: 'integrity',
        severity: 'medium',
        file_path: relPath,
        rule_id: 'FIM-DELETED',
        title: 'Baselined file removed',
        detail: 'File existed in SHA-256 baseline snapshot but is missing from disk.',
        line_number: null,
        snippet: null,
        file_perms: null,
        sha256: expectedHash,
        detected_at: now,
      });
    }
  }
  return findings;
}

export function isPathExcluded(
  candidateAbsPath: string,
  scannerSelfAbsPath: string,
  scanRootAbsPath: string,
  excludedDirs: string[],
): boolean {
  const cand = path.resolve(candidateAbsPath);
  const selfDir = path.resolve(scannerSelfAbsPath);
  const rootDir = path.resolve(scanRootAbsPath);

  if (cand === selfDir || cand.startsWith(selfDir + path.sep)) {
    return true;
  }

  const rel = path.relative(rootDir, cand).replace(/\\/g, '/');
  const base = path.basename(cand);

  for (const ex of excludedDirs) {
    const clean = ex.replace(/\\/g, '/').replace(/^\/+|\/+$/g, '');
    if (!clean) continue;
    if (rel === clean || base === clean || rel.startsWith(clean + '/')) {
      return true;
    }
  }
  return false;
}

export function sanitizeCsvCell(value: string | number | null | undefined): string {
  const str = String(value ?? '');
  const safe = str !== '' && ['=', '+', '-', '@', '\t', '\r'].includes(str[0]) ? `'${str}` : str;
  if (/[",\n\r]/.test(safe)) {
    return `"${safe.replace(/"/g, '""')}"`;
  }
  return safe;
}

export function exportFindingsCsv(findings: ScanFinding[]): string {
  const header = [
    'Severity',
    'Category',
    'Rule ID',
    'File Path',
    'Line Number',
    'Permissions',
    'Title',
    'Detail',
    'SHA-256',
    'Detected At',
  ].join(',');

  const rows = findings.map((f) =>
    [
      sanitizeCsvCell(f.severity),
      sanitizeCsvCell(f.category),
      sanitizeCsvCell(f.rule_id),
      sanitizeCsvCell(f.file_path),
      sanitizeCsvCell(f.line_number),
      sanitizeCsvCell(f.file_perms),
      sanitizeCsvCell(f.title),
      sanitizeCsvCell(f.detail),
      sanitizeCsvCell(f.sha256),
      sanitizeCsvCell(f.detected_at),
    ].join(',')
  );

  return [header, ...rows].join('\n');
}

export function exportFindingsJson(
  job: ScanJobSummary,
  findings: ScanFinding[],
  capabilities: HostCapabilities,
): string {
  return JSON.stringify(
    {
      report_generated_at: new Date().toISOString(),
      scanner: 'Fabhosted Security - Malware and Virus Scanner (PHP 8.2+)',
      environment: {
        active_mode: capabilities.active_mode,
        storage_driver: capabilities.storage_driver,
        php_version: capabilities.php_version,
      },
      scan: {
        scan_id: job.scan_id,
        scan_root: job.scan_root,
        status: job.status,
        processed_files: job.processed_files,
        total_files: job.total_files,
        started_at: job.started_at,
        finished_at: job.finished_at,
      },
      findings_count: findings.length,
      findings,
    },
    null,
    2,
  );
}
