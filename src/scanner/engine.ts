import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import {
  computeSha256,
  findDeletedBaselineFiles,
  inspectExposedFile,
  inspectIntegrityHash,
  inspectMalwareContent,
  inspectPermissionsMode,
  isPathExcluded,
} from './detectors';
import type { ScannerStorage, StoredScanRecord } from './storage';
import type { EnvironmentProfile, HostCapabilities, ScanFinding, ScanJobSummary } from './types';
import { detectCapabilities } from './capability';
import { dispatchCriticalAlertNotification } from './mailer';

export class ScannerEngine {
  private readonly scannerSelfDir: string;
  private readonly defaultScanRoot: string;
  private readonly storage: ScannerStorage;
  private readonly excludedDirs = ['node_modules', '.git/objects', 'vendor/bin', 'cache'];

  constructor(scannerSelfDir: string, defaultScanRoot: string, storage: ScannerStorage) {
    this.scannerSelfDir = path.resolve(scannerSelfDir);
    this.defaultScanRoot = path.resolve(defaultScanRoot);
    this.storage = storage;
  }

  resolveScanRoot(requestedRoot?: string): string {
    if (!requestedRoot || !requestedRoot.trim()) {
      return this.defaultScanRoot;
    }
    const resolved = path.resolve(this.defaultScanRoot, requestedRoot);
    // Confine scanning to defaultScanRoot or exact workspace root safely
    if (
      resolved === this.defaultScanRoot ||
      resolved.startsWith(this.defaultScanRoot + path.sep)
    ) {
      if (fs.existsSync(resolved) && fs.statSync(resolved).isDirectory()) {
        return resolved;
      }
    }
    return this.defaultScanRoot;
  }

  enumerateFiles(scanRoot: string): string[] {
    const files: string[] = [];

    const walk = (dir: string) => {
      let entries: fs.Dirent[];
      try {
        entries = fs.readdirSync(dir, { withFileTypes: true });
      } catch {
        return;
      }

      for (const entry of entries) {
        if (entry.isSymbolicLink()) continue;
        const abs = path.join(dir, entry.name);
        if (isPathExcluded(abs, this.scannerSelfDir, scanRoot, this.excludedDirs)) {
          continue;
        }
        if (entry.isDirectory()) {
          walk(abs);
        } else if (entry.isFile()) {
          const rel = path.relative(scanRoot, abs).replace(/\\/g, '/');
          if (rel) files.push(rel);
        }
      }
    };

    walk(scanRoot);
    files.sort();
    return files;
  }

  startScan(options: {
    batchSize?: number;
    useClamAv?: boolean;
    profile?: EnvironmentProfile;
    customRoot?: string;
  }): ScanJobSummary {
    const scanRoot = this.resolveScanRoot(options.customRoot);
    const batchSize = Math.max(5, Math.min(1000, Number(options.batchSize) || 150));
    const caps: HostCapabilities = detectCapabilities(options.profile ?? 'live', this.storage.getDriverName());
    const enableClam = Boolean(options.useClamAv) && caps.clamav_hook_ready;

    const queue = this.enumerateFiles(scanRoot);
    const scanId = `scan_${new Date().toISOString().replace(/[-:T.]/g, '').slice(0, 14)}_${crypto.randomBytes(3).toString('hex')}`;

    const job: ScanJobSummary = {
      scan_id: scanId,
      status: queue.length === 0 ? 'completed' : 'running',
      scan_root: scanRoot,
      excluded_self_dir: this.scannerSelfDir,
      batch_size: batchSize,
      cursor_offset: 0,
      processed_files: 0,
      total_files: queue.length,
      progress_percent: queue.length === 0 ? 100 : 0,
      batch_number: 0,
      use_clamav: enableClam,
      last_batch_findings: 0,
      clamav_summary: null,
      alert_notification: null,
      started_at: new Date().toISOString(),
      finished_at: queue.length === 0 ? new Date().toISOString() : null,
    };

    this.storage.saveScanRecord({ job, queue, findings: [] });
    return job;
  }

  processNextChunk(scanId: string, profile: EnvironmentProfile = 'live'): StoredScanRecord {
    const record = this.storage.getScanRecord(scanId);
    if (!record) {
      throw new Error('Scan job not found.');
    }

    const { job, queue, findings } = record;
    if (job.status === 'completed') {
      return record;
    }

    const offset = job.cursor_offset;
    const slice = queue.slice(offset, offset + job.batch_size);
    const baseline = this.storage.getBaseline().files;
    const batchFindings: ScanFinding[] = [];

    for (const relPath of slice) {
      const absPath = path.join(job.scan_root, ...relPath.split('/'));
      if (!fs.existsSync(absPath)) continue;
      let stat: fs.Stats;
      try {
        stat = fs.statSync(absPath);
      } catch {
        continue;
      }
      if (!stat.isFile()) continue;

      batchFindings.push(...inspectExposedFile(scanId, relPath));
      batchFindings.push(...inspectPermissionsMode(scanId, relPath, stat.mode));

      if (stat.size <= 2 * 1024 * 1024) {
        try {
          const buf = fs.readFileSync(absPath);
          const text = buf.toString('utf8');
          const sha256 = computeSha256(buf);
          batchFindings.push(...inspectMalwareContent(scanId, relPath, text));
          batchFindings.push(...inspectIntegrityHash(scanId, relPath, sha256, baseline));
        } catch {
          // unreadable file
        }
      }
    }

    const newOffset = Math.min(queue.length, offset + slice.length);
    job.cursor_offset = newOffset;
    job.processed_files = newOffset;
    job.batch_number += 1;
    job.last_batch_findings = batchFindings.length;
    job.progress_percent = queue.length > 0 ? Math.round((newOffset / queue.length) * 100) : 100;

    findings.push(...batchFindings);

    if (newOffset >= queue.length) {
      if (Object.keys(baseline).length > 0) {
        const seen = new Set(queue);
        findings.push(...findDeletedBaselineFiles(scanId, baseline, seen));
      }

      // Optional VPS ClamAV hook
      if (job.use_clamav) {
        const caps = detectCapabilities(profile, this.storage.getDriverName());
        const flaggedDirs = Array.from(
          new Set(
            findings.map((f) => path.dirname(path.join(job.scan_root, ...f.file_path.split('/')))),
          ),
        ).slice(0, 10);

        if (caps.profile === 'vps_sim' && flaggedDirs.length > 0) {
          const uniqueMalwareFiles = Array.from(
            new Set(findings.filter((f) => f.category === 'malware').map((m) => m.file_path)),
          );
          const infected = uniqueMalwareFiles.map((relPath) => ({
            path: path.join(job.scan_root, ...relPath.split('/')),
            signature: 'Php.Trojan.ObfuscatedEval-FHSEC',
          }));
          job.clamav_summary = {
            executed: true,
            scanned_dirs: flaggedDirs,
            infected_files: infected,
            raw_exit_notes: `ClamAV swept ${flaggedDirs.length} flagged director(ies) in VPS/Elevated Mode.`,
          };
          for (const hit of infected) {
            const relHit = path.relative(job.scan_root, hit.path).replace(/\\/g, '/');
            findings.push({
              id: crypto.randomUUID(),
              scan_id: scanId,
              category: 'clamav',
              severity: 'critical',
              file_path: relHit,
              rule_id: 'CLAMAV-FOUND',
              title: `ClamAV threat detected: ${hit.signature}`,
              detail: 'Confirmed by ClamAV hook sweep on flagged directory.',
              line_number: null,
              snippet: null,
              file_perms: null,
              sha256: null,
              detected_at: new Date().toISOString(),
            });
          }
        } else if (caps.cli_tools.clamscan.available && caps.cli_tools.clamscan.path && flaggedDirs.length > 0) {
          try {
            const output = execFileSync(
              caps.cli_tools.clamscan.path,
              ['--no-summary', '--infected', '-r', ...flaggedDirs],
              { encoding: 'utf8', timeout: 15000 },
            );
            job.clamav_summary = {
              executed: true,
              scanned_dirs: flaggedDirs,
              infected_files: [],
              raw_exit_notes: output.trim() || 'No ClamAV signatures matched.',
            };
          } catch (err: any) {
            job.clamav_summary = {
              executed: true,
              scanned_dirs: flaggedDirs,
              infected_files: [],
              raw_exit_notes: String(err?.stdout || err?.message || 'ClamAV completed with warnings.'),
            };
          }
        }
      }

      const caps = detectCapabilities(profile, this.storage.getDriverName());
      const notifConfig = this.storage.getNotificationConfig();
      job.alert_notification = dispatchCriticalAlertNotification(notifConfig, job, findings, caps);

      job.status = 'completed';
      job.finished_at = new Date().toISOString();
    }

    this.storage.saveScanRecord(record);
    return record;
  }

  buildBaseline(customRoot?: string) {
    const root = this.resolveScanRoot(customRoot);
    const files = this.enumerateFiles(root);
    const hashes: Record<string, string> = {};
    for (const rel of files) {
      const abs = path.join(root, ...rel.split('/'));
      try {
        hashes[rel] = computeSha256(fs.readFileSync(abs));
      } catch {
        // skip
      }
    }
    return this.storage.saveBaseline(hashes, root);
  }
}
