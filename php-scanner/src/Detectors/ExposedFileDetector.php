<?php
declare(strict_types=1);

namespace FabhostedSecurity\Detectors;

if (!defined('FABHOSTED_SCANNER_ENTRY')) {
    http_response_code(403);
    exit('Direct access forbidden.');
}

final class ExposedFileDetector
{
    /**
     * @return array<string, array{severity: string, rule_id: string, title: string, detail: string}>
     */
    private function getSensitivePatterns(): array
    {
        return [
            '/^\.env(?:\..+)?$/i' => [
                'severity' => 'critical',
                'rule_id' => 'EXP-ENV',
                'title' => 'Exposed environment secret file (.env)',
                'detail' => 'Environment files often contain database passwords, API keys, and app secrets if reachable over HTTP.',
            ],
            '/^\.git\/config$/i' => [
                'severity' => 'critical',
                'rule_id' => 'EXP-GIT-CONFIG',
                'title' => 'Exposed Git configuration (.git/config)',
                'detail' => 'Public .git directories can expose repository history, remote URLs, and embedded tokens.',
            ],
            '/^wp-config\.php\.(?:bak|old|orig|save|swp|txt|zip)$/i' => [
                'severity' => 'critical',
                'rule_id' => 'EXP-WP-BACKUP',
                'title' => 'Exposed WordPress config backup',
                'detail' => 'Backup copies of wp-config.php are served as plain text by web servers, leaking DB credentials.',
            ],
            '/\.(?:sql|sql\.gz|tar\.gz|zip|bak|old)$/i' => [
                'severity' => 'high',
                'rule_id' => 'EXP-ARCHIVE-DUMP',
                'title' => 'Potential database dump or backup archive in web root',
                'detail' => 'Backup archives or SQL dumps inside public directories may expose sensitive site data.',
            ],
            '/^(?:\.htpasswd|phpinfo\.php|info\.php)$/i' => [
                'severity' => 'high',
                'rule_id' => 'EXP-DIAGNOSTIC',
                'title' => 'Exposed credential or diagnostic file',
                'detail' => 'Credential files or phpinfo diagnostics expose server internals to unauthenticated visitors.',
            ],
        ];
    }

    /**
     * @return array<int, array<string, mixed>>
     */
    public function inspectPath(string $relativePath): array
    {
        $normalized = str_replace('\\', '/', ltrim($relativePath, '/\\'));
        $basename = basename($normalized);

        foreach ($this->getSensitivePatterns() as $regex => $meta) {
            if (preg_match($regex, $normalized) === 1 || preg_match($regex, $basename) === 1) {
                return [[
                    'category' => 'exposed',
                    'severity' => $meta['severity'],
                    'file_path' => $normalized,
                    'rule_id' => $meta['rule_id'],
                    'title' => $meta['title'],
                    'detail' => $meta['detail'],
                    'line_number' => null,
                    'snippet' => null,
                    'file_perms' => null,
                    'sha256' => null,
                    'detected_at' => gmdate('c'),
                ]];
            }
        }

        return [];
    }
}
