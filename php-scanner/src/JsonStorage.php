<?php
declare(strict_types=1);

namespace FabhostedSecurity;

if (!defined('FABHOSTED_SCANNER_ENTRY')) {
    http_response_code(403);
    exit('Direct access forbidden.');
}

final class JsonStorage implements StorageInterface
{
    private string $storageDir;

    public function __construct(string $storageDir)
    {
        $this->storageDir = rtrim($storageDir, '/\\');
        if (!is_dir($this->storageDir)) {
            mkdir($this->storageDir, 0750, true);
        }
    }

    public function getDriverName(): string
    {
        return 'JSON File Fallback';
    }

    public function getAdminHash(): ?string
    {
        $data = $this->readJson('auth.json');
        $hash = $data['admin_password_hash'] ?? '';
        return is_string($hash) && $hash !== '' ? $hash : null;
    }

    public function saveAdminHash(string $hash): void
    {
        $this->writeJson('auth.json', [
            'admin_password_hash' => $hash,
            'updated_at' => gmdate('c'),
        ]);
    }

    public function saveScanJob(array $job): void
    {
        $jobs = $this->readJson('scan_jobs.json');
        $jobs[$job['scan_id']] = $job;
        $this->writeJson('scan_jobs.json', $jobs);
    }

    public function getScanJob(string $scanId): ?array
    {
        $jobs = $this->readJson('scan_jobs.json');
        return isset($jobs[$scanId]) && is_array($jobs[$scanId]) ? $jobs[$scanId] : null;
    }

    public function getLatestScanJob(): ?array
    {
        $recent = $this->getRecentScanJobs(1);
        return $recent[0] ?? null;
    }

    public function getRecentScanJobs(int $limit = 10): array
    {
        $jobs = $this->readJson('scan_jobs.json');
        if ($jobs === []) {
            return [];
        }
        $safeLimit = max(1, min(50, $limit));
        $list = array_values(array_filter($jobs, static fn($item): bool => is_array($item)));
        usort($list, static fn(array $a, array $b): int => strcmp((string) ($b['started_at'] ?? ''), (string) ($a['started_at'] ?? '')));
        return array_slice($list, 0, $safeLimit);
    }

    public function appendFindings(string $scanId, array $findings): void
    {
        if ($findings === []) {
            return;
        }
        $safeId = preg_replace('/[^a-zA-Z0-9_-]/', '', $scanId);
        $file = 'findings_' . $safeId . '.json';
        $existing = $this->readJson($file);
        $merged = array_merge($existing, array_values($findings));
        $this->writeJson($file, $merged);
    }

    public function getFindings(string $scanId): array
    {
        $safeId = preg_replace('/[^a-zA-Z0-9_-]/', '', $scanId);
        return $this->readJson('findings_' . $safeId . '.json');
    }

    public function getBaseline(): array
    {
        $data = $this->readJson('baseline.json');
        return isset($data['files']) && is_array($data['files']) ? $data['files'] : [];
    }

    public function getBaselineMeta(): ?array
    {
        $data = $this->readJson('baseline.json');
        return isset($data['meta']) && is_array($data['meta']) ? $data['meta'] : null;
    }

    public function saveBaseline(array $hashes, string $scanRoot): void
    {
        $this->writeJson('baseline.json', [
            'meta' => [
                'scan_root' => $scanRoot,
                'file_count' => count($hashes),
                'created_at' => gmdate('c'),
            ],
            'files' => $hashes,
        ]);
    }

    /**
     * @return array<mixed>
     */
    private function readJson(string $filename): array
    {
        $path = $this->storageDir . DIRECTORY_SEPARATOR . $filename;
        if (!is_file($path)) {
            return [];
        }
        $raw = file_get_contents($path);
        if (!is_string($raw) || $raw === '') {
            return [];
        }
        $decoded = json_decode($raw, true);
        return is_array($decoded) ? $decoded : [];
    }

    /**
     * @param array<mixed> $payload
     */
    private function writeJson(string $filename, array $payload): void
    {
        $path = $this->storageDir . DIRECTORY_SEPARATOR . $filename;
        $tmpPath = $path . '.tmp.' . bin2hex(random_bytes(4));
        $encoded = json_encode($payload, JSON_PRETTY_PRINT | JSON_THROW_ON_ERROR);
        file_put_contents($tmpPath, $encoded, LOCK_EX);
        rename($tmpPath, $path);
    }
}
