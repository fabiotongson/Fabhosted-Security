import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { DEFAULT_EXCLUSION_PATTERNS } from './glob';
import type {
  AlertNotificationConfig,
  BaselineMeta,
  ScanFinding,
  ScanJobSummary,
} from './types';

export interface StoredScanRecord {
  job: ScanJobSummary;
  queue: string[];
  findings: ScanFinding[];
}

interface JsonStoreShape {
  adminHash: string | null;
  notificationConfig?: AlertNotificationConfig;
  exclusionPatterns?: string[];
  baseline: {
    meta: BaselineMeta | null;
    files: Record<string, string>;
  };
  scans: Record<string, StoredScanRecord>;
  latestScanId: string | null;
}

export class ScannerStorage {
  private readonly storageDir: string;
  private readonly jsonPath: string;
  private readonly driverName: 'SQLite (PDO)' | 'JSON File Fallback';
  private sqliteDb: any = null;
  private state: JsonStoreShape = {
    adminHash: null,
    baseline: { meta: null, files: {} },
    scans: {},
    latestScanId: null,
  };

  private constructor(
    storageDir: string,
    driverName: 'SQLite (PDO)' | 'JSON File Fallback',
    sqliteDb: any = null,
  ) {
    this.storageDir = storageDir;
    this.jsonPath = path.join(storageDir, 'scanner-state.json');
    this.driverName = driverName;
    this.sqliteDb = sqliteDb;
    this.loadInitialState();
  }

  static async create(storageDir: string): Promise<ScannerStorage> {
    fs.mkdirSync(storageDir, { recursive: true });
    try {
      const sqliteMod: any = await import('node:sqlite');
      if (sqliteMod?.DatabaseSync) {
        const dbPath = path.join(storageDir, 'fabhosted_security_preview.sqlite');
        const db = new sqliteMod.DatabaseSync(dbPath);
        db.exec(`
          CREATE TABLE IF NOT EXISTS kv_store (
            key TEXT PRIMARY KEY,
            value TEXT NOT NULL
          );
        `);
        return new ScannerStorage(storageDir, 'SQLite (PDO)', db);
      }
    } catch {
      // Automatic fallback to JSON storage
    }
    return new ScannerStorage(storageDir, 'JSON File Fallback', null);
  }

  getDriverName(): 'SQLite (PDO)' | 'JSON File Fallback' {
    return this.driverName;
  }

  private loadInitialState(): void {
    if (this.sqliteDb) {
      const row = this.sqliteDb.prepare('SELECT value FROM kv_store WHERE key = ?').get('state');
      if (row?.value) {
        try {
          this.state = JSON.parse(String(row.value));
          return;
        } catch {
          // ignore corrupt state
        }
      }
    }
    if (fs.existsSync(this.jsonPath)) {
      try {
        this.state = JSON.parse(fs.readFileSync(this.jsonPath, 'utf8'));
      } catch {
        // ignore
      }
    }
  }

  private persist(): void {
    const serialized = JSON.stringify(this.state, null, 2);
    if (this.sqliteDb) {
      this.sqliteDb
        .prepare('INSERT INTO kv_store (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value')
        .run('state', serialized);
      return;
    }
    const tmp = `${this.jsonPath}.tmp.${crypto.randomBytes(4).toString('hex')}`;
    fs.writeFileSync(tmp, serialized, 'utf8');
    fs.renameSync(tmp, this.jsonPath);
  }

  getAdminHash(): string | null {
    return this.state.adminHash;
  }

  saveAdminHash(hash: string): void {
    this.state.adminHash = hash;
    this.persist();
  }

  saveScanRecord(record: StoredScanRecord): void {
    this.state.scans[record.job.scan_id] = record;
    this.state.latestScanId = record.job.scan_id;
    this.persist();
  }

  getScanRecord(scanId: string): StoredScanRecord | null {
    return this.state.scans[scanId] ?? null;
  }

  getLatestScanRecord(): StoredScanRecord | null {
    if (!this.state.latestScanId) return null;
    return this.state.scans[this.state.latestScanId] ?? null;
  }

  getRecentScanRecords(limit = 10): StoredScanRecord[] {
    const safeLimit = Math.max(1, Math.min(50, Math.floor(limit) || 10));
    return Object.values(this.state.scans)
      .sort((a, b) => {
        const tA = Date.parse(a.job.started_at) || 0;
        const tB = Date.parse(b.job.started_at) || 0;
        if (tB !== tA) return tB - tA;
        return b.job.scan_id.localeCompare(a.job.scan_id);
      })
      .slice(0, safeLimit);
  }

  getBaseline(): { meta: BaselineMeta | null; files: Record<string, string> } {
    return this.state.baseline;
  }

  saveBaseline(files: Record<string, string>, scanRoot: string): BaselineMeta {
    const meta: BaselineMeta = {
      scan_root: scanRoot,
      file_count: Object.keys(files).length,
      created_at: new Date().toISOString(),
    };
    this.state.baseline = { meta, files };
    this.persist();
    return meta;
  }

  getNotificationConfig(): AlertNotificationConfig {
    return {
      enabled: false,
      recipient: 'security@example.com',
      from: 'fabhosted-security@localhost',
      driver: 'mail',
      notify_on: 'completed',
      ...(this.state.notificationConfig ?? {}),
    };
  }

  saveNotificationConfig(config: AlertNotificationConfig): AlertNotificationConfig {
    this.state.notificationConfig = config;
    this.persist();
    return config;
  }

  getExclusionPatterns(): string[] {
    if (Array.isArray(this.state.exclusionPatterns)) {
      return [...this.state.exclusionPatterns];
    }
    return [...DEFAULT_EXCLUSION_PATTERNS];
  }

  saveExclusionPatterns(patterns: string[]): string[] {
    this.state.exclusionPatterns = [...patterns];
    this.persist();
    return [...patterns];
  }
}
