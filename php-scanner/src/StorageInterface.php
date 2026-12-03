<?php
declare(strict_types=1);

namespace FabhostedSecurity;

if (!defined('FABHOSTED_SCANNER_ENTRY')) {
    http_response_code(403);
    exit('Direct access forbidden.');
}

interface StorageInterface
{
    public function getDriverName(): string;

    public function getAdminHash(): ?string;

    public function saveAdminHash(string $hash): void;

    /**
     * @param array<string, mixed> $job
     */
    public function saveScanJob(array $job): void;

    /**
     * @return array<string, mixed>|null
     */
    public function getScanJob(string $scanId): ?array;

    /**
     * @return array<string, mixed>|null
     */
    public function getLatestScanJob(): ?array;

    /**
     * @return array<int, array<string, mixed>>
     */
    public function getRecentScanJobs(int $limit = 10): array;

    /**
     * @param array<int, array<string, mixed>> $findings
     */
    public function appendFindings(string $scanId, array $findings): void;

    /**
     * @return array<int, array<string, mixed>>
     */
    public function getFindings(string $scanId): array;

    /**
     * @return array<string, string> Map of relative_path => sha256
     */
    public function getBaseline(): array;

    /**
     * @return array<string, mixed>|null
     */
    public function getBaselineMeta(): ?array;

    /**
     * @param array<string, string> $hashes Map of relative_path => sha256
     */
    public function saveBaseline(array $hashes, string $scanRoot): void;
}
