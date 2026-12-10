<?php
declare(strict_types=1);

if (!defined('ABSPATH')) {
    exit;
}

final class Fabhosted_Sec_Detectors
{
    /** @var string[] */
    private const TARGET_EXTENSIONS = [
        'php', 'phtml', 'php5', 'php7', 'php8', 'phar', 'inc',
        'js', 'mjs', 'cjs', 'htm', 'html', 'htaccess',
    ];

    public static function normalize_rel_path(string $path): string
    {
        return ltrim(str_replace('\\', '/', $path), '/');
    }

    public static function matches_glob(string $relativePath, string $pattern, bool $isDir = false): bool
    {
        $path = self::normalize_rel_path($relativePath);
        $raw  = ltrim(str_replace('\\', '/', trim($pattern)), './');
        if ($path === '' || $raw === '' || str_contains($raw, '..')) {
            return false;
        }

        if ($isDir && str_ends_with($raw, '/*')) {
            $dirPrefix = substr($raw, 0, -2);
            if ($path === $dirPrefix || str_ends_with($path, '/' . $dirPrefix)) {
                return true;
            }
        }

        $regex = self::glob_to_regex($raw);
        if (preg_match($regex, $path) === 1) {
            return true;
        }

        if (!str_contains($raw, '/')) {
            return preg_match($regex, basename($path)) === 1;
        }

        return preg_match('/(?:^|\/)' . substr($regex, 2, -2) . '$/', $path) === 1;
    }

    private static function glob_to_regex(string $glob): string
    {
        $len = strlen($glob);
        $out = '^';
        for ($i = 0; $i < $len; $i++) {
            $ch = $glob[$i];
            if ($ch === '*') {
                $out .= '.*';
            } elseif ($ch === '?') {
                $out .= '[^/]';
            } else {
                $out .= preg_quote($ch, '#');
            }
        }
        return '#' . $out . '$#i';
    }

    /**
     * @return array<int, array<string, mixed>>
     */
    public function inspect_file(
        string $absPath,
        string $relPath,
        array $baselineHashes,
        int $maxBytes = 2097152
    ): array {
        $findings = [];
        array_push($findings, ...$this->inspect_exposed($relPath));
        array_push($findings, ...$this->inspect_permissions($absPath, $relPath));

        $size = @filesize($absPath);
        if (is_int($size) && $size > 0 && $size <= $maxBytes && is_readable($absPath)) {
            $content = @file_get_contents($absPath);
            if (is_string($content) && $content !== '') {
                $sha256 = hash('sha256', $content);
                array_push($findings, ...$this->inspect_malware($absPath, $relPath, $content, $sha256));
                array_push($findings, ...$this->inspect_integrity($relPath, $sha256, $baselineHashes));
            }
        }

        return $findings;
    }

    /**
     * @return array<int, array<string, mixed>>
     */
    private function inspect_malware(
        string $absPath,
        string $relPath,
        string $content,
        string $sha256
    ): array {
        $ext = strtolower(pathinfo($absPath, PATHINFO_EXTENSION));
        $base = strtolower(basename($absPath));
        if (!in_array($ext, self::TARGET_EXTENSIONS, true) && $base !== '.htaccess') {
            return [];
        }

        $signatures = [
            [
                'id'       => 'MAL-EVAL-DECODE',
                'severity' => 'critical',
                'title'    => 'Obfuscated execution + decoder chain',
                'pattern'  => '/\b(ev' . 'al|ass' . 'ert)\s*\(\s*(?:@?\s*)?(?:base64_' . 'decode|gzin' . 'flate|gzuncompress|str_rot13|convert_uudecode)\s*\(/i',
                'detail'   => 'Dynamic code execution wrapping an encoding or compression decoder.',
            ],
            [
                'id'       => 'MAL-BASE64-EXEC',
                'severity' => 'high',
                'title'    => 'Suspicious base64 / inflate payload',
                'pattern'  => '/\b(base64_' . 'decode|gzin' . 'flate|str_rot13)\s*\(\s*[\'"][A-Za-z0-9+\/=]{60,}[\'"]\s*\)/i',
                'detail'   => 'Large encoded string passed directly to a decoder function.',
            ],
            [
                'id'       => 'MAL-HEX-PAYLOAD',
                'severity' => 'high',
                'title'    => 'Hex-escaped string obfuscation',
                'pattern'  => '/(?:\\\\x[0-9a-fA-F]{2}){8,}/',
                'detail'   => 'Long sequence of hex-escaped bytes commonly used to hide payloads.',
            ],
            [
                'id'       => 'MAL-PREG-EVAL',
                'severity' => 'critical',
                'title'    => 'Deprecated preg_replace /e modifier execution',
                'pattern'  => '/\bpreg_' . 'replace\s*\(\s*[\'"][^\'"]*\/[a-zA-Z]*e[a-zA-Z]*[\'"]/',
                'detail'   => 'Regex /e modifier evaluates replacement strings as PHP code.',
            ],
            [
                'id'       => 'MAL-SHELL-INPUT',
                'severity' => 'critical',
                'title'    => 'Direct request superglobal passed to execution sink',
                'pattern'  => '/\b(ev' . 'al|sys' . 'tem|shell_exec|passthru|exec|proc_open)\s*\(\s*\$_(?:GET|POST|REQUEST|COOKIE|SERVER)\b/i',
                'detail'   => 'Unsanitized HTTP input routed directly into code or OS command execution.',
            ],
            [
                'id'       => 'MAL-JS-PACKER',
                'severity' => 'high',
                'title'    => 'Packed JavaScript loader',
                'pattern'  => '/ev' . 'al\s*\(\s*function\s*\(\s*p\s*,\s*a\s*,\s*c\s*,\s*k\s*,\s*e\s*,/i',
                'detail'   => 'Dean Edwards style JS packer often used by injected skimmer scripts.',
            ],
            [
                'id'       => 'MAL-JS-CHARCODE',
                'severity' => 'medium',
                'title'    => 'Heavy String.fromCharCode obfuscation',
                'pattern'  => '/String\.fromCharCode\s*\(\s*(?:\d{2,3}\s*,\s*){10,}/i',
                'detail'   => 'Long character code array used to construct hidden script payloads.',
            ],
        ];

        $findings = [];
        foreach ($signatures as $sig) {
            if (preg_match($sig['pattern'], $content, $match, PREG_OFFSET_CAPTURE) === 1) {
                $offset = (int) $match[0][1];
                $line = substr_count(substr($content, 0, $offset), "\n") + 1;
                $findings[] = [
                    'id'          => wp_generate_uuid4(),
                    'category'    => 'malware',
                    'severity'    => $sig['severity'],
                    'file_path'   => $relPath,
                    'rule_id'     => $sig['id'],
                    'title'       => $sig['title'],
                    'detail'      => $sig['detail'],
                    'line_number' => $line,
                    'snippet'     => trim(substr((string) $match[0][0], 0, 140)),
                    'file_perms'  => null,
                    'sha256'      => $sha256,
                    'detected_at' => gmdate('c'),
                ];
            }
        }
        return $findings;
    }

    /**
     * @return array<int, array<string, mixed>>
     */
    private function inspect_exposed(string $relPath): array
    {
        $norm = self::normalize_rel_path($relPath);
        $base = basename($norm);
        $rules = [
            '/^\.env(?:\..+)?$/i' => ['critical', 'EXP-ENV', 'Exposed environment secret file (.env)', 'Environment files often contain credentials if web accessible.'],
            '/^\.git\/config$/i'  => ['critical', 'EXP-GIT-CONFIG', 'Exposed Git configuration (.git/config)', 'Public .git directories can expose repository metadata and remotes.'],
            '/^wp-config\.php\.(?:bak|old|orig|save|swp|txt|zip)$/i' => ['critical', 'EXP-WP-BACKUP', 'Exposed WordPress config backup', 'Backup copies of wp-config.php may be served as plain text.'],
            '/\.(?:sql|sql\.gz|tar\.gz|zip|bak|old)$/i' => ['high', 'EXP-ARCHIVE-DUMP', 'Potential backup archive or SQL dump in web root', 'Archives or SQL dumps inside web folders may leak site data.'],
            '/^(?:\.htpasswd|phpinfo\.php|info\.php)$/i' => ['high', 'EXP-DIAGNOSTIC', 'Exposed credential or diagnostic file', 'Diagnostic files expose server internals to visitors.'],
        ];

        foreach ($rules as $regex => $meta) {
            if (preg_match($regex, $norm) === 1 || preg_match($regex, $base) === 1) {
                return [[
                    'id'          => wp_generate_uuid4(),
                    'category'    => 'exposed',
                    'severity'    => $meta[0],
                    'file_path'   => $norm,
                    'rule_id'     => $meta[1],
                    'title'       => $meta[2],
                    'detail'      => $meta[3],
                    'line_number' => null,
                    'snippet'     => null,
                    'file_perms'  => null,
                    'sha256'      => null,
                    'detected_at' => gmdate('c'),
                ]];
            }
        }
        return [];
    }

    /**
     * @return array<int, array<string, mixed>>
     */
    private function inspect_permissions(string $absPath, string $relPath): array
    {
        if (PHP_OS_FAMILY === 'Windows') {
            return [];
        }
        $perms = @fileperms($absPath);
        if ($perms === false) {
            return [];
        }
        $mode = $perms & 0x0FFF;
        if (($mode & 0x0002) === 0) {
            return [];
        }
        $octal = sprintf('%04o', $mode);
        $is0777 = ($mode === 0777);
        return [[
            'id'          => wp_generate_uuid4(),
            'category'    => 'permissions',
            'severity'    => $is0777 ? 'critical' : 'high',
            'file_path'   => $relPath,
            'rule_id'     => $is0777 ? 'PERM-0777' : 'PERM-WORLD-WRITABLE',
            'title'       => $is0777 ? 'Unsafe 0777 world-writable permissions' : 'World-writable file mode (' . $octal . ')',
            'detail'      => sprintf('Path has octal mode %s. Recommended: 0644 for files, 0755 for directories.', $octal),
            'line_number' => null,
            'snippet'     => null,
            'file_perms'  => $octal,
            'sha256'      => null,
            'detected_at' => gmdate('c'),
        ]];
    }

    /**
     * @param array<string, string> $baseline
     * @return array<int, array<string, mixed>>
     */
    private function inspect_integrity(string $relPath, string $sha256, array $baseline): array
    {
        if ($baseline === []) {
            return [];
        }
        if (!array_key_exists($relPath, $baseline)) {
            return [[
                'id'          => wp_generate_uuid4(),
                'category'    => 'integrity',
                'severity'    => 'medium',
                'file_path'   => $relPath,
                'rule_id'     => 'FIM-ADDED',
                'title'       => 'New unbaselined file detected',
                'detail'      => 'File was created after the SHA-256 baseline snapshot.',
                'line_number' => null,
                'snippet'     => null,
                'file_perms'  => null,
                'sha256'      => $sha256,
                'detected_at' => gmdate('c'),
            ]];
        }
        if (!hash_equals($baseline[$relPath], $sha256)) {
            return [[
                'id'          => wp_generate_uuid4(),
                'category'    => 'integrity',
                'severity'    => 'high',
                'file_path'   => $relPath,
                'rule_id'     => 'FIM-MODIFIED',
                'title'       => 'SHA-256 baseline mismatch',
                'detail'      => sprintf('File digest changed from %s... to %s...', substr($baseline[$relPath], 0, 12), substr($sha256, 0, 12)),
                'line_number' => null,
                'snippet'     => null,
                'file_perms'  => null,
                'sha256'      => $sha256,
                'detected_at' => gmdate('c'),
            ]];
        }
        return [];
    }

    /**
     * @param array<string, string> $baseline
     * @param string[] $seenFiles
     * @return array<int, array<string, mixed>>
     */
    public function find_deleted(array $baseline, array $seenFiles): array
    {
        $seenMap = array_flip($seenFiles);
        $findings = [];
        foreach ($baseline as $relPath => $expectedHash) {
            if (!isset($seenMap[$relPath])) {
                $findings[] = [
                    'id'          => wp_generate_uuid4(),
                    'category'    => 'integrity',
                    'severity'    => 'medium',
                    'file_path'   => $relPath,
                    'rule_id'     => 'FIM-DELETED',
                    'title'       => 'Baselined file removed',
                    'detail'      => 'File existed in SHA-256 baseline snapshot but is missing on disk.',
                    'line_number' => null,
                    'snippet'     => null,
                    'file_perms'  => null,
                    'sha256'      => $expectedHash,
                    'detected_at' => gmdate('c'),
                ];
            }
        }
        return $findings;
    }
}
