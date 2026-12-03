export const DEFAULT_EXCLUSION_PATTERNS: string[] = [
  'node_modules/*',
  '.git/objects/*',
  'vendor/bin/*',
  'cache/*.tmp',
];

export function normalizePosixRelPath(relPath: string): string {
  return relPath
    .replace(/\\/g, '/')
    .replace(/^(?:\.\/)+/, '')
    .replace(/^\/+|\/+$/g, '');
}

export function validateGlobPattern(rawPattern: string): {
  ok: boolean;
  pattern: string;
  error?: string;
} {
  const cleaned = rawPattern
    .trim()
    .replace(/\\/g, '/')
    .replace(/^(?:\.\/)+/, '')
    .replace(/^\/+/, '');

  if (!cleaned || cleaned.startsWith('#')) {
    return { ok: false, pattern: '' };
  }
  if (cleaned.includes('\0') || cleaned.length > 200) {
    return { ok: false, pattern: '', error: 'Exclusion pattern is invalid or too long.' };
  }
  if (cleaned.split('/').some((seg) => seg === '..')) {
    return { ok: false, pattern: '', error: 'Parent directory traversal ("..") is not allowed in glob patterns.' };
  }

  return { ok: true, pattern: cleaned };
}

export function parseExclusionPatterns(input: string | string[]): {
  patterns: string[];
  error?: string;
} {
  const rawItems = Array.isArray(input)
    ? input
    : input.split(/[\r\n,]+/);

  const seen = new Set<string>();
  const patterns: string[] = [];

  for (const item of rawItems) {
    const trimmed = String(item ?? '').trim();
    if (!trimmed || trimmed.startsWith('#')) continue;
    const res = validateGlobPattern(trimmed);
    if (!res.ok) {
      return { patterns: [], error: res.error || `Invalid glob pattern: ${trimmed}` };
    }
    if (!seen.has(res.pattern)) {
      seen.add(res.pattern);
      patterns.push(res.pattern);
    }
    if (patterns.length >= 100) break;
  }

  return { patterns };
}

function globToRegex(pattern: string): RegExp {
  let regexStr = '^';
  let i = 0;
  while (i < pattern.length) {
    const ch = pattern[i];
    if (ch === '*') {
      if (pattern[i + 1] === '*') {
        if (pattern[i + 2] === '/') {
          regexStr += '(?:.*/)?';
          i += 3;
          continue;
        }
        regexStr += '.*';
        i += 2;
        continue;
      }
      regexStr += '[^/]*';
      i += 1;
      continue;
    }
    if (ch === '?') {
      regexStr += '[^/]';
      i += 1;
      continue;
    }
    regexStr += ch.replace(/[.+^${}()|[\]\\]/g, '\\$&');
    i += 1;
  }
  regexStr += '$';
  return new RegExp(regexStr);
}

/**
 * Matches a workspace-relative POSIX path against a user-defined glob pattern.
 * Supports:
 * - Directory wildcard exclusions like `node_modules/*`, `vendor/**`, `cache/`
 * - File/extension globs like `*.tmp`, `cache/*.tmp`, `wp-content/uploads/*.log`
 * - Exact directory/file names like `node_modules`
 */
export function matchesGlobPattern(
  relativePosixPath: string,
  rawPattern: string,
  isDirectory = false,
): boolean {
  const rel = normalizePosixRelPath(relativePosixPath);
  const validated = validateGlobPattern(rawPattern);
  if (!rel || !validated.ok) return false;

  const pat = validated.pattern;
  const base = rel.includes('/') ? rel.slice(rel.lastIndexOf('/') + 1) : rel;

  // Subtree patterns ending in `/`, `/*`, or `/**` (e.g., `node_modules/*` or `cache/`)
  if (pat.endsWith('/') || pat.endsWith('/*') || pat.endsWith('/**')) {
    const dirPrefix = pat.replace(/(?:\/\*\*|\/\*|\/)+$/, '');
    if (dirPrefix) {
      const dirRegex = globToRegex(dirPrefix);
      if (isDirectory && dirRegex.test(rel)) {
        return true;
      }
      // Check if any ancestor directory prefix matches (covers nested paths under `node_modules/*`)
      const parts = rel.split('/');
      for (let idx = 1; idx < parts.length; idx++) {
        const ancestor = parts.slice(0, idx).join('/');
        if (dirRegex.test(ancestor)) {
          return true;
        }
      }
      // Also match basename for single-segment directory patterns like `node_modules/*`
      if (!dirPrefix.includes('/') && parts.some((seg, idx) => (isDirectory || idx < parts.length - 1) && dirRegex.test(seg))) {
        return true;
      }
    }
  }

  // Exact single-segment pattern (no slashes, e.g. `*.tmp` or `node_modules`)
  if (!pat.includes('/')) {
    const re = globToRegex(pat);
    if (re.test(rel) || re.test(base)) {
      return true;
    }
    // If any parent directory segment matches an un-slashed name like `node_modules`
    if (!pat.includes('*') && !pat.includes('?')) {
      return rel.split('/').includes(pat);
    }
    return false;
  }

  // Multi-segment pattern (e.g. `cache/*.tmp`, `wp-content/uploads/*.log`, `**/*.bak`)
  const fullRegex = globToRegex(pat);
  if (fullRegex.test(rel)) {
    return true;
  }

  // Exact directory prefix without trailing slash (e.g. `.git/objects`)
  if (!pat.includes('*') && !pat.includes('?') && rel.startsWith(pat + '/')) {
    return true;
  }

  return false;
}
