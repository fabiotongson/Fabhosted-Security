import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import express, { type NextFunction, type Request, type Response } from 'express';
import dotenv from 'dotenv';
import { detectCapabilities } from './src/scanner/capability';
import { buildScanAnalyticsSeries } from './src/scanner/analytics';
import { exportFindingsCsv, exportFindingsJson } from './src/scanner/detectors';
import { ScannerEngine } from './src/scanner/engine';
import { DEFAULT_EXCLUSION_PATTERNS, parseExclusionPatterns } from './src/scanner/glob';
import { isValidEmail, sanitizeEmailHeader } from './src/scanner/mailer';
import { ScannerStorage } from './src/scanner/storage';
import { collectSystemHealth } from './src/scanner/systemHealth';
import { buildPhpTarGzBundle } from './src/scanner/tarBundle';
import { buildPluginZipBundle } from './src/scanner/zipBundle';
import type { EnvironmentProfile, PhpSourceFile, ScanHistoryItem } from './src/scanner/types';

dotenv.config();

const PORT = 3000;
const WORKSPACE_ROOT = path.resolve(process.cwd());
const PHP_SCANNER_DIR = path.join(WORKSPACE_ROOT, 'php-scanner');
const SOURCE_SAMPLE_SITE_DIR = path.join(WORKSPACE_ROOT, 'sample-site');
const WP_PLUGIN_SAMPLE_DIR = path.join(SOURCE_SAMPLE_SITE_DIR, 'wp-content', 'plugins', 'fabhosted-security');
const SAMPLE_SITE_DIR = path.join(os.tmpdir(), 'fabhosted-security-sample-site');
const DATA_DIR = path.join(WORKSPACE_ROOT, '.scanner-data');

function prepareRuntimeSampleSite(): void {
  try {
    if (fs.existsSync(SOURCE_SAMPLE_SITE_DIR)) {
      fs.cpSync(SOURCE_SAMPLE_SITE_DIR, SAMPLE_SITE_DIR, { recursive: true, force: true });
    } else {
      fs.mkdirSync(SAMPLE_SITE_DIR, { recursive: true });
    }

    // Materialize runtime-only exposed file & permission fixtures outside the Git workspace
    // so the repository never contains nested .git/ directories, .env secrets, or 0777 files.
    const envFixture = path.join(SAMPLE_SITE_DIR, '.env');
    if (!fs.existsSync(envFixture)) {
      fs.writeFileSync(
        envFixture,
        [
          '# Sample exposed .env fixture for scanner detection',
          'APP_ENV=production',
          'DB_HOST=127.0.0.1',
          'DB_DATABASE=portal_prod',
          'DB_USERNAME=sample_user',
          'DB_PASSWORD=sample_redacted_fixture',
          '',
        ].join('\n'),
        'utf8',
      );
    }

    const gitDir = path.join(SAMPLE_SITE_DIR, '.git');
    const gitConfigFixture = path.join(gitDir, 'config');
    fs.mkdirSync(gitDir, { recursive: true });
    if (!fs.existsSync(gitConfigFixture)) {
      fs.writeFileSync(
        gitConfigFixture,
        [
          '[core]',
          '\trepositoryformatversion = 0',
          '\tfilemode = true',
          '[remote "origin"]',
          '\turl = https://git.example.internal/company/portal.git',
          '',
        ].join('\n'),
        'utf8',
      );
    }

    const writableFixture = path.join(SAMPLE_SITE_DIR, 'wp-content', 'uploads', 'temp_writable.php');
    if (fs.existsSync(writableFixture)) {
      fs.chmodSync(writableFixture, 0o777);
    }
  } catch {
    // Ignore if filesystem restricts runtime fixture creation
  }
}

prepareRuntimeSampleSite();

function hashPassword(password: string): string {
  const salt = crypto.randomBytes(16).toString('hex');
  const derived = crypto.scryptSync(password, salt, 64).toString('hex');
  return `${salt}:${derived}`;
}

function verifyScryptHash(password: string, stored: string): boolean {
  const parts = stored.split(':');
  if (parts.length !== 2) return false;
  const [salt, expectedHex] = parts;
  if (!salt || !expectedHex) return false;
  const derived = crypto.scryptSync(password, salt, 64);
  const expected = Buffer.from(expectedHex, 'hex');
  if (derived.length !== expected.length) return false;
  return crypto.timingSafeEqual(derived, expected);
}

function verifyEnvPasscode(password: string, envPasscode: string): boolean {
  const a = Buffer.from(password, 'utf8');
  const b = Buffer.from(envPasscode, 'utf8');
  if (a.length !== b.length) return false;
  return crypto.timingSafeEqual(a, b);
}

function readPhpSourceTree(rootDir: string, prefix = 'php-scanner'): PhpSourceFile[] {
  const files: PhpSourceFile[] = [];
  const walk = (dir: string) => {
    const entries = fs.readdirSync(dir, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name));
    for (const entry of entries) {
      const abs = path.join(dir, entry.name);
      if (entry.isDirectory()) {
        walk(abs);
      } else if (entry.isFile()) {
        const rel = `${prefix}/${path.relative(rootDir, abs).replace(/\\/g, '/')}`;
        const content = fs.readFileSync(abs, 'utf8');
        files.push({
          path: rel,
          name: entry.name,
          size: Buffer.byteLength(content, 'utf8'),
          content,
        });
      }
    }
  };
  if (fs.existsSync(rootDir)) {
    walk(rootDir);
  }
  return files;
}

async function main() {
  const storage = await ScannerStorage.create(DATA_DIR);
  const engine = new ScannerEngine(PHP_SCANNER_DIR, SAMPLE_SITE_DIR, storage);

  const sessions = new Map<string, { expiresAt: number }>();
  const loginAttempts = new Map<string, { count: number; resetAt: number }>();

  const app = express();
  app.use(express.json({ limit: '1mb' }));

  const getConfiguredEnvPasscode = () => {
    const raw = (process.env.SCANNER_ADMIN_PASSCODE || '').trim();
    if (!raw || /^MY_/i.test(raw)) return '';
    return raw;
  };

  const isAuthRequiredSetup = () => {
    if (getConfiguredEnvPasscode() !== '') return false;
    return !storage.getAdminHash();
  };

  const requireAuth = (req: Request, res: Response, next: NextFunction) => {
    const header = req.headers.authorization || '';
    const token = header.startsWith('Bearer ') ? header.slice(7).trim() : '';
    if (!token) {
      res.status(401).json({ error: 'Authentication required.' });
      return;
    }
    const session = sessions.get(token);
    if (!session || session.expiresAt < Date.now()) {
      sessions.delete(token);
      res.status(401).json({ error: 'Session expired or invalid.' });
      return;
    }
    session.expiresAt = Date.now() + 8 * 3600 * 1000;
    next();
  };

  app.get('/api/auth/status', (_req, res) => {
    res.json({
      needsSetup: isAuthRequiredSetup(),
      envConfigured: getConfiguredEnvPasscode() !== '',
      storageDriver: storage.getDriverName(),
    });
  });

  app.post('/api/auth/setup', (req, res) => {
    if (!isAuthRequiredSetup()) {
      res.status(403).json({ error: 'Administrator password is already configured.' });
      return;
    }
    const password = typeof req.body?.password === 'string' ? req.body.password : '';
    const confirm = typeof req.body?.confirmPassword === 'string' ? req.body.confirmPassword : '';
    if (password.length < 8) {
      res.status(400).json({ error: 'Password must be at least 8 characters long.' });
      return;
    }
    if (password !== confirm) {
      res.status(400).json({ error: 'Passwords do not match.' });
      return;
    }
    storage.saveAdminHash(hashPassword(password));
    const token = crypto.randomBytes(32).toString('hex');
    sessions.set(token, { expiresAt: Date.now() + 8 * 3600 * 1000 });
    res.json({ token });
  });

  app.post('/api/auth/login', (req, res) => {
    if (isAuthRequiredSetup()) {
      res.status(400).json({ error: 'Initial administrator setup is required first.' });
      return;
    }

    const clientIp = req.ip || 'local';
    const now = Date.now();
    const record = loginAttempts.get(clientIp);
    if (record && record.resetAt > now && record.count >= 15) {
      res.status(429).json({ error: 'Too many login attempts. Please wait a minute.' });
      return;
    }

    const password = typeof req.body?.password === 'string' ? req.body.password : '';
    const envPass = getConfiguredEnvPasscode();
    const storedHash = storage.getAdminHash();

    let ok = false;
    if (envPass !== '') {
      ok = verifyEnvPasscode(password, envPass);
    } else if (storedHash) {
      ok = verifyScryptHash(password, storedHash);
    }

    if (!ok) {
      const nextCount = record && record.resetAt > now ? record.count + 1 : 1;
      loginAttempts.set(clientIp, { count: nextCount, resetAt: now + 60_000 });
      res.status(401).json({ error: 'Invalid administrator password.' });
      return;
    }

    loginAttempts.delete(clientIp);
    const token = crypto.randomBytes(32).toString('hex');
    sessions.set(token, { expiresAt: now + 8 * 3600 * 1000 });
    res.json({ token });
  });

  app.post('/api/auth/logout', requireAuth, (req, res) => {
    const token = (req.headers.authorization || '').slice(7).trim();
    sessions.delete(token);
    res.json({ ok: true });
  });

  app.get('/api/capabilities', requireAuth, (req, res) => {
    const rawProfile = String(req.query.profile || 'live');
    const profile: EnvironmentProfile =
      rawProfile === 'shared_sim' || rawProfile === 'vps_sim' ? rawProfile : 'live';
    const capabilities = detectCapabilities(profile, storage.getDriverName());
    const systemHealth = collectSystemHealth(profile, SAMPLE_SITE_DIR, capabilities);
    const latest = storage.getLatestScanRecord();
    const toHistoryItem = (rec: ReturnType<typeof storage.getRecentScanRecords>[number]): ScanHistoryItem => ({
      scan_id: rec.job.scan_id,
      status: rec.job.status,
      started_at: rec.job.started_at,
      finished_at: rec.job.finished_at,
      processed_files: rec.job.processed_files,
      total_files: rec.job.total_files,
      total_threats: rec.findings.length,
      critical_count: rec.findings.filter((f) => f.severity === 'critical').length,
    });

    res.json({
      capabilities,
      system_health: systemHealth,
      baseline: storage.getBaseline().meta,
      latest_scan: latest ? latest.job : null,
      latest_findings: latest ? latest.findings : [],
      recent_scans: storage.getRecentScanRecords(25).map(toHistoryItem),
      scan_analytics: buildScanAnalyticsSeries(storage.getRecentScanRecords(10), 10),
      notification_config: storage.getNotificationConfig(),
      exclusion_patterns: storage.getExclusionPatterns(),
      excluded_self_dir: PHP_SCANNER_DIR,
      default_scan_root: SAMPLE_SITE_DIR,
    });
  });

  app.get('/api/scans', requireAuth, (req, res) => {
    const requestedLimit = Number(req.query.limit || 25);
    const limit = Number.isFinite(requestedLimit)
      ? Math.max(1, Math.min(50, Math.floor(requestedLimit)))
      : 25;
    const scans: ScanHistoryItem[] = storage.getRecentScanRecords(limit).map((rec) => ({
      scan_id: rec.job.scan_id,
      status: rec.job.status,
      started_at: rec.job.started_at,
      finished_at: rec.job.finished_at,
      processed_files: rec.job.processed_files,
      total_files: rec.job.total_files,
      total_threats: rec.findings.length,
      critical_count: rec.findings.filter((f) => f.severity === 'critical').length,
    }));
    res.json({ scans });
  });

  app.get('/api/scan/findings', requireAuth, (req, res) => {
    const requestedScanId = typeof req.query.scan_id === 'string' ? req.query.scan_id.trim() : '';
    const record = requestedScanId
      ? storage.getScanRecord(requestedScanId)
      : storage.getLatestScanRecord();
    if (!record) {
      res.status(404).json({ error: 'Scan job not found.' });
      return;
    }
    res.json({
      job: record.job,
      findings: record.findings,
    });
  });

  app.get('/api/analytics', requireAuth, (req, res) => {
    const requestedLimit = Number(req.query.limit || 10);
    const limit = Number.isFinite(requestedLimit)
      ? Math.max(1, Math.min(50, Math.floor(requestedLimit)))
      : 10;
    const series = buildScanAnalyticsSeries(storage.getRecentScanRecords(limit), limit);
    res.json({ series });
  });

  app.get('/api/system-health', requireAuth, (req, res) => {
    const rawProfile = String(req.query.profile || 'live');
    const profile: EnvironmentProfile =
      rawProfile === 'shared_sim' || rawProfile === 'vps_sim' ? rawProfile : 'live';
    const capabilities = detectCapabilities(profile, storage.getDriverName());
    const systemHealth = collectSystemHealth(profile, SAMPLE_SITE_DIR, capabilities);
    res.json({ system_health: systemHealth });
  });

  app.get('/api/settings/notifications', requireAuth, (_req, res) => {
    res.json({ config: storage.getNotificationConfig() });
  });

  app.post('/api/settings/notifications', requireAuth, (req, res) => {
    const enabled = Boolean(req.body?.enabled);
    const recipient = sanitizeEmailHeader(String(req.body?.recipient ?? ''));
    const from = sanitizeEmailHeader(String(req.body?.from ?? 'fabhosted-security@localhost'));
    const driver = req.body?.driver === 'smtp' ? 'smtp' : 'mail';
    const notifyOn = req.body?.notify_on === 'critical' ? 'critical' : 'completed';

    if (enabled && !isValidEmail(recipient)) {
      res.status(400).json({ error: 'Please enter a valid recipient email address.' });
      return;
    }

    const saved = storage.saveNotificationConfig({
      enabled,
      recipient: recipient || 'security@example.com',
      from: isValidEmail(from) ? from : 'fabhosted-security@localhost',
      driver,
      notify_on: notifyOn,
    });
    res.json({ config: saved });
  });

  app.get('/api/settings/exclusions', requireAuth, (_req, res) => {
    res.json({
      patterns: storage.getExclusionPatterns(),
      defaults: DEFAULT_EXCLUSION_PATTERNS,
    });
  });

  app.post('/api/settings/exclusions', requireAuth, (req, res) => {
    const raw = req.body?.patterns;
    if (typeof raw !== 'string' && !Array.isArray(raw)) {
      res.status(400).json({ error: 'Exclusion patterns must be a list or newline-delimited string.' });
      return;
    }
    const parsed = parseExclusionPatterns(raw);
    if (parsed.error) {
      res.status(400).json({ error: parsed.error });
      return;
    }
    const saved = storage.saveExclusionPatterns(parsed.patterns);
    res.json({ patterns: saved });
  });

  app.post('/api/scan/start', requireAuth, (req, res) => {
    if (!fs.existsSync(SAMPLE_SITE_DIR)) {
      prepareRuntimeSampleSite();
    }
    const batchSize = typeof req.body?.batch_size === 'number' ? req.body.batch_size : 150;
    const useClamAv = Boolean(req.body?.use_clamav);
    const rawProfile = String(req.body?.profile || 'live');
    const profile: EnvironmentProfile =
      rawProfile === 'shared_sim' || rawProfile === 'vps_sim' ? rawProfile : 'live';
    const customRoot = typeof req.body?.scan_root === 'string' ? req.body.scan_root : undefined;

    let exclusionPatterns: string[] | undefined;
    if (req.body?.exclusion_patterns !== undefined) {
      const rawExclusions = req.body.exclusion_patterns;
      if (typeof rawExclusions !== 'string' && !Array.isArray(rawExclusions)) {
        res.status(400).json({ error: 'Invalid exclusion_patterns format.' });
        return;
      }
      const parsed = parseExclusionPatterns(rawExclusions);
      if (parsed.error) {
        res.status(400).json({ error: parsed.error });
        return;
      }
      exclusionPatterns = parsed.patterns;
    }

    const job = engine.startScan({
      batchSize,
      useClamAv,
      profile,
      customRoot,
      exclusionPatterns,
    });
    const record = storage.getScanRecord(job.scan_id);
    res.json({
      job,
      findings: record?.findings ?? [],
    });
  });

  app.post('/api/scan/chunk', requireAuth, (req, res) => {
    const scanId = typeof req.body?.scan_id === 'string' ? req.body.scan_id : '';
    if (!scanId) {
      res.status(400).json({ error: 'Missing scan_id.' });
      return;
    }
    const rawProfile = String(req.body?.profile || 'live');
    const profile: EnvironmentProfile =
      rawProfile === 'shared_sim' || rawProfile === 'vps_sim' ? rawProfile : 'live';

    try {
      const record = engine.processNextChunk(scanId, profile);
      res.json({
        job: record.job,
        findings: record.findings,
      });
    } catch (err: any) {
      res.status(404).json({ error: err?.message || 'Scan job error.' });
    }
  });

  app.get('/api/baseline', requireAuth, (_req, res) => {
    const baseline = storage.getBaseline();
    res.json({
      meta: baseline.meta,
      files: Object.entries(baseline.files).map(([filePath, sha256]) => ({
        file_path: filePath,
        sha256,
      })),
    });
  });

  app.post('/api/baseline/create', requireAuth, (_req, res) => {
    if (!fs.existsSync(SAMPLE_SITE_DIR)) {
      prepareRuntimeSampleSite();
    }
    const meta = engine.buildBaseline();
    const baseline = storage.getBaseline();
    res.json({
      meta,
      files: Object.entries(baseline.files).map(([filePath, sha256]) => ({
        file_path: filePath,
        sha256,
      })),
    });
  });

  app.post('/api/baseline/simulate-tamper', requireAuth, (_req, res) => {
    const targetFile = path.join(SAMPLE_SITE_DIR, 'wp-includes', 'version.php');
    const resolved = path.resolve(targetFile);
    if (!resolved.startsWith(SAMPLE_SITE_DIR + path.sep)) {
      res.status(400).json({ error: 'Invalid target path.' });
      return;
    }
    const current = fs.readFileSync(resolved, 'utf8');
    const marker = '// integrity-test-timestamp:';
    const next = current.includes(marker)
      ? current.replace(/\/\/ integrity-test-timestamp:.*$/m, `${marker} ${new Date().toISOString()}`)
      : `${current.trimEnd()}\n${marker} ${new Date().toISOString()}\n`;
    fs.writeFileSync(resolved, next, 'utf8');
    res.json({
      ok: true,
      modified_file: 'wp-includes/version.php',
      message: 'Modified wp-includes/version.php in sample target directory. Run a scan to verify SHA-256 detection.',
    });
  });

  app.get('/api/export', requireAuth, (req, res) => {
    const format = String(req.query.format || 'json').toLowerCase();
    const scanId = typeof req.query.scan_id === 'string' ? req.query.scan_id : '';
    const rawProfile = String(req.query.profile || 'live');
    const profile: EnvironmentProfile =
      rawProfile === 'shared_sim' || rawProfile === 'vps_sim' ? rawProfile : 'live';

    const record = scanId ? storage.getScanRecord(scanId) : storage.getLatestScanRecord();
    if (!record) {
      res.status(404).json({ error: 'No scan report found. Run a scan first.' });
      return;
    }

    const safeId = record.job.scan_id.replace(/[^a-zA-Z0-9_-]/g, '');
    if (format === 'csv') {
      res.setHeader('Content-Type', 'text/csv; charset=utf-8');
      res.setHeader('Content-Disposition', `attachment; filename="fabhosted-security-report-${safeId}.csv"`);
      res.send(exportFindingsCsv(record.findings));
      return;
    }

    const caps = detectCapabilities(profile, storage.getDriverName());
    res.setHeader('Content-Type', 'application/json; charset=utf-8');
    res.setHeader('Content-Disposition', `attachment; filename="fabhosted-security-report-${safeId}.json"`);
    res.send(exportFindingsJson(record.job, record.findings, caps));
  });

  app.get('/api/php-source', requireAuth, (_req, res) => {
    const files = readPhpSourceTree(PHP_SCANNER_DIR, 'php-scanner');
    const wp_plugin_files = readPhpSourceTree(WP_PLUGIN_SAMPLE_DIR, 'fabhosted-security');
    res.json({ files, wp_plugin_files });
  });

  app.get('/api/php-bundle/download', requireAuth, (_req, res) => {
    const tarGz = buildPhpTarGzBundle(PHP_SCANNER_DIR);
    res.setHeader('Content-Type', 'application/gzip');
    res.setHeader('Content-Disposition', 'attachment; filename="fabhosted-security-php.tar.gz"');
    res.send(tarGz);
  });

  app.get('/api/wp-plugin/download', requireAuth, (_req, res) => {
    const zipBuf = buildPluginZipBundle(WP_PLUGIN_SAMPLE_DIR, 'fabhosted-security');
    res.setHeader('Content-Type', 'application/zip');
    res.setHeader('Content-Disposition', 'attachment; filename="fabhosted-security-wp-plugin.zip"');
    res.send(zipBuf);
  });

  if (process.env.NODE_ENV === 'production') {
    const distDir = path.join(WORKSPACE_ROOT, 'dist');
    app.use(express.static(distDir));
    app.get('/{*splat}', (_req, res) => {
      res.sendFile(path.join(distDir, 'index.html'));
    });
  } else {
    const { createServer: createViteServer } = await import('vite');
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  }

  app.listen(PORT, '0.0.0.0', () => {
    console.log(`Fabhosted Security server listening on http://localhost:${PORT}`);
  });
}

main().catch((err) => {
  console.error('Fatal server startup error:', err);
  process.exit(1);
});
