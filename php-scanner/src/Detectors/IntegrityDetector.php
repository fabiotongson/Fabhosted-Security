<?php
declare(strict_types=1);

namespace FabhostedSecurity\Detectors;

if (!defined('FABHOSTED_SCANNER_ENTRY')) {
    http_response_code(403);
    exit('Direct access forbidden.');
}

final class IntegrityDetector
{
    /**
     * Computes SHA-256 of a file and compares against baseline snapshot.
     *
     * @param array<string, string> $baseline
     * @return array<int, array<string, mixed>>
     */
    public function inspectFile(string $absolutePath, string $relativePath, array $baseline): array
    {
        if (!is_readable($absolutePath)) {
            return [];
        }

        $currentHash = hash_file('sha256', $absolutePath);
        if ($currentHash === false) {
            return [];
        }

        if ($baseline === []) {
            return [];
        }

        if (!array_key_exists($relativePath, $baseline)) {
            return [[
                'category' => 'integrity',
                'severity' => 'medium',
                'file_path' => $relativePath,
                'rule_id' => 'FIM-ADDED',
                'title' => 'New unbaselined file detected',
                'detail' => 'File was created after the SHA-256 baseline snapshot.',
                'line_number' => null,
                'snippet' => null,
                'file_perms' => null,
                'sha256' => $currentHash,
                'detected_at' => gmdate('c'),
            ]];
        }

        if (!hash_equals($baseline[$relativePath], $currentHash)) {
            return [[
                'category' => 'integrity',
                'severity' => 'high',
                'file_path' => $relativePath,
                'rule_id' => 'FIM-MODIFIED',
                'title' => 'SHA-256 baseline mismatch',
                'detail' => sprintf(
                    'File hash changed from %s... to %s...',
                    substr($baseline[$relativePath], 0, 12),
                    substr($currentHash, 0, 12)
                ),
                'line_number' => null,
                'snippet' => null,
                'file_perms' => null,
                'sha256' => $currentHash,
                'detected_at' => gmdate('c'),
            ]];
        }

        return [];
    }

    /**
     * Detects files present in the baseline that are missing on disk.
     *
     * @param array<string, string> $baseline
     * @param array<string, bool> $seenRelativePaths
     * @return array<int, array<string, mixed>>
     */
    public function findDeleted(array $baseline, array $seenRelativePaths): array
    {
        $findings = [];
        foreach ($baseline as $relPath => $expectedHash) {
            if (!isset($seenRelativePaths[$relPath])) {
                $findings[] = [
                    'category' => 'integrity',
                    'severity' => 'medium',
                    'file_path' => $relPath,
                    'rule_id' => 'FIM-DELETED',
                    'title' => 'Baselined file removed',
                    'detail' => 'File existed in SHA-256 baseline snapshot but is missing from disk.',
                    'line_number' => null,
                    'snippet' => null,
                    'file_perms' => null,
                    'sha256' => $expectedHash,
                    'detected_at' => gmdate('c'),
                ];
            }
        }
        return $findings;
    }
}
