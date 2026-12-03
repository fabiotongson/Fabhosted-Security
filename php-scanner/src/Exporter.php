<?php
declare(strict_types=1);

namespace FabhostedSecurity;

if (!defined('FABHOSTED_SCANNER_ENTRY')) {
    http_response_code(403);
    exit('Direct access forbidden.');
}

final class Exporter
{
    /**
     * @param array<string, mixed> $job
     * @param array<int, array<string, mixed>> $findings
     * @param array<string, mixed> $capabilities
     */
    public function toJson(array $job, array $findings, array $capabilities): string
    {
        return json_encode([
            'report_generated_at' => gmdate('c'),
            'scanner' => 'Fabhosted Security - Malware and Virus Scanner (PHP 8.2+)',
            'environment' => [
                'active_mode' => $capabilities['active_mode'] ?? 'unknown',
                'storage_driver' => $capabilities['storage_driver'] ?? 'unknown',
                'php_version' => $capabilities['php_version'] ?? PHP_VERSION,
            ],
            'scan' => [
                'scan_id' => $job['scan_id'] ?? '',
                'scan_root' => $job['scan_root'] ?? '',
                'status' => $job['status'] ?? '',
                'processed_files' => $job['processed_files'] ?? 0,
                'total_files' => $job['total_files'] ?? 0,
                'started_at' => $job['started_at'] ?? '',
                'finished_at' => $job['finished_at'] ?? null,
            ],
            'findings_count' => count($findings),
            'findings' => $findings,
        ], JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR);
    }

    /**
     * @param array<int, array<string, mixed>> $findings
     */
    public function toCsv(array $findings): string
    {
        $fp = fopen('php://temp', 'r+');
        if ($fp === false) {
            return '';
        }

        fputcsv($fp, [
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
        ]);

        foreach ($findings as $f) {
            fputcsv($fp, [
                $this->sanitizeCsvCell((string) ($f['severity'] ?? '')),
                $this->sanitizeCsvCell((string) ($f['category'] ?? '')),
                $this->sanitizeCsvCell((string) ($f['rule_id'] ?? '')),
                $this->sanitizeCsvCell((string) ($f['file_path'] ?? '')),
                $this->sanitizeCsvCell((string) ($f['line_number'] ?? '')),
                $this->sanitizeCsvCell((string) ($f['file_perms'] ?? '')),
                $this->sanitizeCsvCell((string) ($f['title'] ?? '')),
                $this->sanitizeCsvCell((string) ($f['detail'] ?? '')),
                $this->sanitizeCsvCell((string) ($f['sha256'] ?? '')),
                $this->sanitizeCsvCell((string) ($f['detected_at'] ?? '')),
            ]);
        }

        rewind($fp);
        $csv = stream_get_contents($fp);
        fclose($fp);
        return is_string($csv) ? $csv : '';
    }

    /**
     * Prevents CSV formula injection when opened in Excel/LibreOffice.
     */
    private function sanitizeCsvCell(string $value): string
    {
        if ($value !== '' && in_array($value[0], ['=', '+', '-', '@', "\t", "\r"], true)) {
            return "'" . $value;
        }
        return $value;
    }
}
