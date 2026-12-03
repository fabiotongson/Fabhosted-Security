<?php
declare(strict_types=1);

namespace FabhostedSecurity;

use PDO;

if (!defined('FABHOSTED_SCANNER_ENTRY')) {
    http_response_code(403);
    exit('Direct access forbidden.');
}

final class SqliteStorage implements StorageInterface
{
    private PDO $pdo;

    public function __construct(string $storageDir)
    {
        if (!is_dir($storageDir)) {
            mkdir($storageDir, 0750, true);
        }

        $dbPath = rtrim($storageDir, '/\\') . DIRECTORY_SEPARATOR . 'fabhosted_security.sqlite';
        $this->pdo = new PDO('sqlite:' . $dbPath, null, null, [
            PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION,
            PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
        ]);
        $this->pdo->exec('PRAGMA journal_mode = WAL;');
        $this->migrate();
    }

    public function getDriverName(): string
    {
        return 'SQLite (PDO)';
    }

    private function migrate(): void
    {
        $this->pdo->exec(
            'CREATE TABLE IF NOT EXISTS settings (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL,
                updated_at TEXT NOT NULL
            )'
        );

        $this->pdo->exec(
            'CREATE TABLE IF NOT EXISTS scan_jobs (
                scan_id TEXT PRIMARY KEY,
                status TEXT NOT NULL,
                scan_root TEXT NOT NULL,
                batch_size INTEGER NOT NULL,
                cursor_offset INTEGER NOT NULL,
                total_files INTEGER NOT NULL,
                processed_files INTEGER NOT NULL,
                use_clamav INTEGER NOT NULL DEFAULT 0,
                queue_json TEXT NOT NULL,
                clamav_summary_json TEXT,
                alert_notification_json TEXT,
                started_at TEXT NOT NULL,
                finished_at TEXT
            )'
        );

        // Safe column upgrade for existing SQLite databases
        $cols = $this->pdo->query('PRAGMA table_info(scan_jobs)')->fetchAll();
        $hasAlertCol = false;
        foreach ($cols as $col) {
            if (($col['name'] ?? '') === 'alert_notification_json') {
                $hasAlertCol = true;
                break;
            }
        }
        if (!$hasAlertCol) {
            $this->pdo->exec('ALTER TABLE scan_jobs ADD COLUMN alert_notification_json TEXT');
        }

        $this->pdo->exec(
            'CREATE TABLE IF NOT EXISTS findings (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                scan_id TEXT NOT NULL,
                category TEXT NOT NULL,
                severity TEXT NOT NULL,
                file_path TEXT NOT NULL,
                rule_id TEXT NOT NULL,
                title TEXT NOT NULL,
                detail TEXT NOT NULL,
                line_number INTEGER,
                snippet TEXT,
                file_perms TEXT,
                sha256 TEXT,
                detected_at TEXT NOT NULL
            )'
        );

        $this->pdo->exec(
            'CREATE INDEX IF NOT EXISTS idx_findings_scan_id ON findings(scan_id)'
        );

        $this->pdo->exec(
            'CREATE TABLE IF NOT EXISTS baseline_files (
                relative_path TEXT PRIMARY KEY,
                sha256 TEXT NOT NULL,
                updated_at TEXT NOT NULL
            )'
        );
    }

    public function getAdminHash(): ?string
    {
        $stmt = $this->pdo->prepare('SELECT value FROM settings WHERE key = :key');
        $stmt->execute([':key' => 'admin_password_hash']);
        $row = $stmt->fetch();
        return is_array($row) && isset($row['value']) && $row['value'] !== ''
            ? (string) $row['value']
            : null;
    }

    public function saveAdminHash(string $hash): void
    {
        $stmt = $this->pdo->prepare(
            'INSERT INTO settings (key, value, updated_at) VALUES (:key, :val, :ts)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at'
        );
        $stmt->execute([
            ':key' => 'admin_password_hash',
            ':val' => $hash,
            ':ts' => gmdate('c'),
        ]);
    }

    public function saveScanJob(array $job): void
    {
        $stmt = $this->pdo->prepare(
            'INSERT INTO scan_jobs (
                scan_id, status, scan_root, batch_size, cursor_offset, total_files,
                processed_files, use_clamav, queue_json, clamav_summary_json, alert_notification_json, started_at, finished_at
            ) VALUES (
                :scan_id, :status, :scan_root, :batch_size, :cursor_offset, :total_files,
                :processed_files, :use_clamav, :queue_json, :clamav_summary_json, :alert_notification_json, :started_at, :finished_at
            )
            ON CONFLICT(scan_id) DO UPDATE SET
                status = excluded.status,
                cursor_offset = excluded.cursor_offset,
                total_files = excluded.total_files,
                processed_files = excluded.processed_files,
                clamav_summary_json = excluded.clamav_summary_json,
                alert_notification_json = excluded.alert_notification_json,
                finished_at = excluded.finished_at'
        );
        $stmt->execute([
            ':scan_id' => $job['scan_id'],
            ':status' => $job['status'],
            ':scan_root' => $job['scan_root'],
            ':batch_size' => (int) $job['batch_size'],
            ':cursor_offset' => (int) $job['cursor_offset'],
            ':total_files' => (int) $job['total_files'],
            ':processed_files' => (int) $job['processed_files'],
            ':use_clamav' => !empty($job['use_clamav']) ? 1 : 0,
            ':queue_json' => json_encode($job['queue'] ?? [], JSON_THROW_ON_ERROR),
            ':clamav_summary_json' => isset($job['clamav_summary'])
                ? json_encode($job['clamav_summary'], JSON_THROW_ON_ERROR)
                : null,
            ':alert_notification_json' => isset($job['alert_notification'])
                ? json_encode($job['alert_notification'], JSON_THROW_ON_ERROR)
                : null,
            ':started_at' => $job['started_at'],
            ':finished_at' => $job['finished_at'] ?? null,
        ]);
    }

    public function getScanJob(string $scanId): ?array
    {
        $stmt = $this->pdo->prepare('SELECT * FROM scan_jobs WHERE scan_id = :scan_id');
        $stmt->execute([':scan_id' => $scanId]);
        $row = $stmt->fetch();
        return is_array($row) ? $this->hydrateJob($row) : null;
    }

    public function getLatestScanJob(): ?array
    {
        $stmt = $this->pdo->query('SELECT * FROM scan_jobs ORDER BY started_at DESC LIMIT 1');
        $row = $stmt !== false ? $stmt->fetch() : false;
        return is_array($row) ? $this->hydrateJob($row) : null;
    }

    public function getRecentScanJobs(int $limit = 10): array
    {
        $safeLimit = max(1, min(50, $limit));
        $stmt = $this->pdo->prepare('SELECT * FROM scan_jobs ORDER BY started_at DESC LIMIT :limit');
        $stmt->bindValue(':limit', $safeLimit, PDO::PARAM_INT);
        $stmt->execute();
        $rows = $stmt->fetchAll();
        if (!is_array($rows)) {
            return [];
        }
        $jobs = [];
        foreach ($rows as $row) {
            if (is_array($row)) {
                $jobs[] = $this->hydrateJob($row);
            }
        }
        return $jobs;
    }

    /**
     * @param array<string, mixed> $row
     * @return array<string, mixed>
     */
    private function hydrateJob(array $row): array
    {
        return [
            'scan_id' => (string) $row['scan_id'],
            'status' => (string) $row['status'],
            'scan_root' => (string) $row['scan_root'],
            'batch_size' => (int) $row['batch_size'],
            'cursor_offset' => (int) $row['cursor_offset'],
            'total_files' => (int) $row['total_files'],
            'processed_files' => (int) $row['processed_files'],
            'use_clamav' => ((int) $row['use_clamav']) === 1,
            'queue' => json_decode((string) $row['queue_json'], true, 512, JSON_THROW_ON_ERROR),
            'clamav_summary' => $row['clamav_summary_json']
                ? json_decode((string) $row['clamav_summary_json'], true, 512, JSON_THROW_ON_ERROR)
                : null,
            'alert_notification' => !empty($row['alert_notification_json'])
                ? json_decode((string) $row['alert_notification_json'], true, 512, JSON_THROW_ON_ERROR)
                : null,
            'started_at' => (string) $row['started_at'],
            'finished_at' => $row['finished_at'] !== null ? (string) $row['finished_at'] : null,
        ];
    }

    public function appendFindings(string $scanId, array $findings): void
    {
        if ($findings === []) {
            return;
        }

        $this->pdo->beginTransaction();
        try {
            $stmt = $this->pdo->prepare(
                'INSERT INTO findings (
                    scan_id, category, severity, file_path, rule_id, title,
                    detail, line_number, snippet, file_perms, sha256, detected_at
                ) VALUES (
                    :scan_id, :category, :severity, :file_path, :rule_id, :title,
                    :detail, :line_number, :snippet, :file_perms, :sha256, :detected_at
                )'
            );

            foreach ($findings as $item) {
                $stmt->execute([
                    ':scan_id' => $scanId,
                    ':category' => $item['category'],
                    ':severity' => $item['severity'],
                    ':file_path' => $item['file_path'],
                    ':rule_id' => $item['rule_id'],
                    ':title' => $item['title'],
                    ':detail' => $item['detail'],
                    ':line_number' => $item['line_number'] ?? null,
                    ':snippet' => $item['snippet'] ?? null,
                    ':file_perms' => $item['file_perms'] ?? null,
                    ':sha256' => $item['sha256'] ?? null,
                    ':detected_at' => $item['detected_at'] ?? gmdate('c'),
                ]);
            }
            $this->pdo->commit();
        } catch (\Throwable $e) {
            $this->pdo->rollBack();
            throw $e;
        }
    }

    public function getFindings(string $scanId): array
    {
        $stmt = $this->pdo->prepare('SELECT * FROM findings WHERE scan_id = :scan_id ORDER BY id ASC');
        $stmt->execute([':scan_id' => $scanId]);
        $rows = $stmt->fetchAll();
        return is_array($rows) ? $rows : [];
    }

    public function getBaseline(): array
    {
        $stmt = $this->pdo->query('SELECT relative_path, sha256 FROM baseline_files');
        if ($stmt === false) {
            return [];
        }
        $map = [];
        foreach ($stmt->fetchAll() as $row) {
            $map[(string) $row['relative_path']] = (string) $row['sha256'];
        }
        return $map;
    }

    public function getBaselineMeta(): ?array
    {
        $stmt = $this->pdo->prepare('SELECT value FROM settings WHERE key = :key');
        $stmt->execute([':key' => 'baseline_meta']);
        $row = $stmt->fetch();
        if (!is_array($row) || empty($row['value'])) {
            return null;
        }
        return json_decode((string) $row['value'], true, 512, JSON_THROW_ON_ERROR);
    }

    public function saveBaseline(array $hashes, string $scanRoot): void
    {
        $now = gmdate('c');
        $this->pdo->beginTransaction();
        try {
            $this->pdo->exec('DELETE FROM baseline_files');
            $stmt = $this->pdo->prepare(
                'INSERT INTO baseline_files (relative_path, sha256, updated_at) VALUES (:p, :h, :ts)'
            );
            foreach ($hashes as $path => $hash) {
                $stmt->execute([
                    ':p' => $path,
                    ':h' => $hash,
                    ':ts' => $now,
                ]);
            }

            $meta = json_encode([
                'scan_root' => $scanRoot,
                'file_count' => count($hashes),
                'created_at' => $now,
            ], JSON_THROW_ON_ERROR);

            $metaStmt = $this->pdo->prepare(
                'INSERT INTO settings (key, value, updated_at) VALUES (:key, :val, :ts)
                 ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at'
            );
            $metaStmt->execute([
                ':key' => 'baseline_meta',
                ':val' => $meta,
                ':ts' => $now,
            ]);
            $this->pdo->commit();
        } catch (\Throwable $e) {
            $this->pdo->rollBack();
            throw $e;
        }
    }
}
