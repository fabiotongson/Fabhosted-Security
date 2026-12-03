<?php
declare(strict_types=1);

namespace FabhostedSecurity;

if (!defined('FABHOSTED_SCANNER_ENTRY')) {
    http_response_code(403);
    exit('Direct access forbidden.');
}

final class CapabilityDetector
{
    /**
     * Inspects the runtime PHP environment, disabled functions, OS privileges,
     * resource limits, PDO SQLite availability, and optional CLI security tools.
     *
     * @return array<string, mixed>
     */
    public function detect(): array
    {
        $disabledRaw = (string) ini_get('disable_functions');
        $disabledList = array_values(array_filter(array_map(
            static fn(string $fn): string => strtolower(trim($fn)),
            explode(',', $disabledRaw)
        )));

        $canShellExec = $this->isFunctionUsable('shell_exec', $disabledList);
        $canProcOpen = $this->isFunctionUsable('proc_open', $disabledList);
        $canExec = $this->isFunctionUsable('exec', $disabledList);

        $osUser = $this->detectOsUser();
        $isRoot = ($osUser['uid'] === 0);
        $isElevated = $isRoot || ($canShellExec && $osUser['uid'] !== null && $osUser['uid'] < 1000);

        $clamscanPath = $canShellExec ? $this->probeBinary('clamscan') : null;
        $wpCliPath = $canShellExec ? $this->probeBinary('wp') : null;

        $pdoSqliteAvailable = extension_loaded('pdo_sqlite') && class_exists(\PDO::class);

        $mode = ($canShellExec && ($isElevated || $clamscanPath !== null))
            ? 'VPS/Elevated Mode'
            : 'Shared/Safe Mode';

        return [
            'php_version' => PHP_VERSION,
            'os' => PHP_OS_FAMILY . ' (' . php_uname('r') . ')',
            'sapi' => PHP_SAPI,
            'active_mode' => $mode,
            'storage_driver' => $pdoSqliteAvailable ? 'SQLite (PDO)' : 'JSON File Fallback',
            'pdo_sqlite' => $pdoSqliteAvailable,
            'disable_functions' => $disabledList,
            'functions' => [
                'shell_exec' => $canShellExec,
                'proc_open' => $canProcOpen,
                'exec' => $canExec,
            ],
            'privileges' => $osUser,
            'limits' => [
                'memory_limit' => (string) ini_get('memory_limit'),
                'max_execution_time' => (int) ini_get('max_execution_time'),
                'upload_max_filesize' => (string) ini_get('upload_max_filesize'),
            ],
            'cli_tools' => [
                'clamscan' => [
                    'available' => $clamscanPath !== null,
                    'path' => $clamscanPath,
                ],
                'wp' => [
                    'available' => $wpCliPath !== null,
                    'path' => $wpCliPath,
                ],
            ],
            'clamav_hook_ready' => ($canShellExec && $clamscanPath !== null),
            'system_health' => $this->collectSystemHealth(),
        ];
    }

    /**
     * @return array<string, mixed>
     */
    public function collectSystemHealth(?string $targetPath = null): array
    {
        $path = $targetPath ?: __DIR__;
        $diskTotal = @disk_total_space($path);
        $diskFree = @disk_free_space($path);
        $diskUsed = (is_float($diskTotal) && is_float($diskFree)) ? max(0.0, $diskTotal - $diskFree) : null;
        $diskPct = (is_float($diskTotal) && $diskTotal > 0 && $diskUsed !== null)
            ? round(($diskUsed / $diskTotal) * 100, 1)
            : null;

        $mem = $this->readLinuxMemInfo();

        return [
            'collected_at' => gmdate('c'),
            'disk' => [
                'mount_path' => $path,
                'total_bytes' => is_float($diskTotal) ? (int) $diskTotal : null,
                'free_bytes' => is_float($diskFree) ? (int) $diskFree : null,
                'used_bytes' => $diskUsed !== null ? (int) $diskUsed : null,
                'used_percent' => $diskPct,
            ],
            'memory' => [
                'total_bytes' => $mem['total_bytes'],
                'available_bytes' => $mem['available_bytes'],
                'used_bytes' => $mem['used_bytes'],
                'available_percent' => $mem['available_percent'],
                'php_memory_limit' => (string) ini_get('memory_limit'),
                'php_memory_usage_bytes' => memory_get_usage(true),
            ],
            'php' => [
                'version' => PHP_VERSION,
                'sapi' => PHP_SAPI,
                'zts' => defined('PHP_ZTS') ? (bool) PHP_ZTS : false,
                'max_execution_time' => (int) ini_get('max_execution_time'),
                'upload_max_filesize' => (string) ini_get('upload_max_filesize'),
                'extensions' => [
                    'pdo_sqlite' => extension_loaded('pdo_sqlite'),
                    'openssl' => extension_loaded('openssl'),
                    'mbstring' => extension_loaded('mbstring'),
                    'curl' => extension_loaded('curl'),
                    'posix' => extension_loaded('posix'),
                    'opcache' => function_exists('opcache_get_status') && extension_loaded('Zend OPcache'),
                ],
            ],
        ];
    }

    /**
     * @return array{total_bytes: int|null, available_bytes: int|null, used_bytes: int|null, available_percent: float|null}
     */
    private function readLinuxMemInfo(): array
    {
        if (@is_readable('/proc/meminfo')) {
            $raw = @file_get_contents('/proc/meminfo');
            if (is_string($raw) && preg_match('/^MemTotal:\s+(\d+)\s+kB/m', $raw, $tot)) {
                $totalKb = (int) $tot[1];
                $availKb = null;
                if (preg_match('/^MemAvailable:\s+(\d+)\s+kB/m', $raw, $av)) {
                    $availKb = (int) $av[1];
                } elseif (preg_match('/^MemFree:\s+(\d+)\s+kB/m', $raw, $fr)) {
                    $availKb = (int) $fr[1];
                }
                if ($totalKb > 0 && $availKb !== null) {
                    $totalBytes = $totalKb * 1024;
                    $availBytes = min($totalBytes, $availKb * 1024);
                    $usedBytes = max(0, $totalBytes - $availBytes);
                    $availPct = round(($availBytes / $totalBytes) * 100, 1);
                    return [
                        'total_bytes' => $totalBytes,
                        'available_bytes' => $availBytes,
                        'used_bytes' => $usedBytes,
                        'available_percent' => $availPct,
                    ];
                }
            }
        }

        return [
            'total_bytes' => null,
            'available_bytes' => null,
            'used_bytes' => null,
            'available_percent' => null,
        ];
    }

    /**
     * @param string[] $disabledList
     */
    private function isFunctionUsable(string $functionName, array $disabledList): bool
    {
        if (!function_exists($functionName)) {
            return false;
        }
        return !in_array(strtolower($functionName), $disabledList, true);
    }

    /**
     * @return array{user: string, uid: int|null, is_root: bool}
     */
    private function detectOsUser(): array
    {
        if (function_exists('posix_geteuid') && function_exists('posix_getpwuid')) {
            $uid = posix_geteuid();
            $info = posix_getpwuid($uid);
            $user = is_array($info) && isset($info['name']) ? (string) $info['name'] : (string) get_current_user();
            return [
                'user' => $user,
                'uid' => $uid,
                'is_root' => $uid === 0,
            ];
        }

        $user = get_current_user() ?: 'unknown';
        return [
            'user' => $user,
            'uid' => null,
            'is_root' => false,
        ];
    }

    private function probeBinary(string $binary): ?string
    {
        if (!preg_match('/^[a-zA-Z0-9_-]+$/', $binary)) {
            return null;
        }
        $output = @shell_exec('command -v ' . escapeshellarg($binary) . ' 2>/dev/null');
        if (!is_string($output)) {
            return null;
        }
        $trimmed = trim($output);
        return $trimmed !== '' ? $trimmed : null;
    }
}
