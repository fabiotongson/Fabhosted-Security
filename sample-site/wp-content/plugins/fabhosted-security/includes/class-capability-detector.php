<?php
declare(strict_types=1);

if (!defined('ABSPATH')) {
    exit;
}

final class Fabhosted_Sec_Capability_Detector
{
    /**
     * @return array<string, mixed>
     */
    public function detect(): array
    {
        $disabledRaw = (string) ini_get('disable_functions');
        $disabledList = array_values(array_filter(array_map(
            static fn(string $fn): string => strtolower(trim($fn)),
            explode(',', $disabledRaw)
        )));

        $canShellExec = $this->is_function_usable('shell_exec', $disabledList);
        $canProcOpen  = $this->is_function_usable('proc_open', $disabledList);
        $canExec      = $this->is_function_usable('exec', $disabledList);

        $osUser   = $this->detect_os_user();
        $isRoot   = ($osUser['uid'] === 0);
        $clamPath = $canShellExec ? $this->probe_binary('clamscan') : null;
        $wpPath   = $canShellExec ? $this->probe_binary('wp') : null;

        $isElevated = $isRoot || ($canShellExec && $osUser['uid'] !== null && $osUser['uid'] < 1000);
        $mode = ($canShellExec && ($isElevated || $clamPath !== null))
            ? 'VPS/Elevated Mode'
            : 'Shared/Safe Mode';

        return [
            'php_version'       => PHP_VERSION,
            'wp_version'        => (string) get_bloginfo('version'),
            'os'                => PHP_OS_FAMILY . ' (' . php_uname('r') . ')',
            'sapi'              => PHP_SAPI,
            'active_mode'       => $mode,
            'disable_functions' => $disabledList,
            'functions'         => [
                'shell_exec' => $canShellExec,
                'proc_open'  => $canProcOpen,
                'exec'       => $canExec,
            ],
            'privileges'        => $osUser,
            'limits'            => [
                'memory_limit'        => (string) ini_get('memory_limit'),
                'max_execution_time'  => (int) ini_get('max_execution_time'),
                'upload_max_filesize' => (string) ini_get('upload_max_filesize'),
            ],
            'cli_tools'         => [
                'clamscan' => ['available' => $clamPath !== null, 'path' => $clamPath],
                'wp'       => ['available' => $wpPath !== null, 'path' => $wpPath],
            ],
            'clamav_hook_ready' => ($canShellExec && $clamPath !== null),
            'system_health'     => $this->collect_system_health(),
        ];
    }

    /**
     * @return array<string, mixed>
     */
    public function collect_system_health(): array
    {
        $targetPath = defined('ABSPATH') ? ABSPATH : __DIR__;
        $diskTotal  = @disk_total_space($targetPath);
        $diskFree   = @disk_free_space($targetPath);
        $diskUsed   = (is_float($diskTotal) && is_float($diskFree)) ? max(0.0, $diskTotal - $diskFree) : null;
        $diskPct    = (is_float($diskTotal) && $diskTotal > 0 && $diskUsed !== null)
            ? round(($diskUsed / $diskTotal) * 100, 1)
            : null;

        $mem = $this->read_linux_meminfo();

        return [
            'collected_at' => gmdate('c'),
            'disk' => [
                'mount_path'   => $targetPath,
                'total_bytes'  => is_float($diskTotal) ? (int) $diskTotal : null,
                'free_bytes'   => is_float($diskFree) ? (int) $diskFree : null,
                'used_bytes'   => $diskUsed !== null ? (int) $diskUsed : null,
                'used_percent' => $diskPct,
            ],
            'memory' => [
                'total_bytes'       => $mem['total'],
                'available_bytes'   => $mem['available'],
                'available_percent' => $mem['available_pct'],
                'php_memory_limit'  => (string) ini_get('memory_limit'),
            ],
            'php' => [
                'version'            => PHP_VERSION,
                'sapi'               => PHP_SAPI,
                'max_execution_time' => (int) ini_get('max_execution_time'),
                'extensions'         => [
                    'pdo_sqlite' => extension_loaded('pdo_sqlite'),
                    'openssl'    => extension_loaded('openssl'),
                    'mbstring'   => extension_loaded('mbstring'),
                    'curl'       => extension_loaded('curl'),
                    'posix'      => extension_loaded('posix'),
                    'opcache'    => extension_loaded('opcache'),
                ],
            ],
        ];
    }

    /**
     * @param string[] $disabledList
     */
    private function is_function_usable(string $fn, array $disabledList): bool
    {
        return function_exists($fn) && !in_array(strtolower($fn), $disabledList, true);
    }

    /**
     * @return array{user: string, uid: int|null, is_root: bool}
     */
    private function detect_os_user(): array
    {
        $uid = function_exists('posix_geteuid') ? @posix_geteuid() : null;
        $user = '';
        if ($uid !== null && function_exists('posix_getpwuid')) {
            $pw = @posix_getpwuid($uid);
            if (is_array($pw) && isset($pw['name'])) {
                $user = (string) $pw['name'];
            }
        }
        if ($user === '') {
            $user = (string) (@get_current_user() ?: 'www-data');
        }
        return [
            'user'    => $user,
            'uid'     => is_int($uid) ? $uid : null,
            'is_root' => ($uid === 0),
        ];
    }

    private function probe_binary(string $name): ?string
    {
        if (!preg_match('/^[a-z0-9_-]+$/i', $name)) {
            return null;
        }
        $out = @shell_exec('command -v ' . escapeshellarg($name) . ' 2>/dev/null');
        if (!is_string($out)) {
            return null;
        }
        $path = trim($out);
        return $path !== '' ? $path : null;
    }

    /**
     * @return array{total: int|null, available: int|null, available_pct: float|null}
     */
    private function read_linux_meminfo(): array
    {
        if (!@is_readable('/proc/meminfo')) {
            return ['total' => null, 'available' => null, 'available_pct' => null];
        }
        $raw = @file_get_contents('/proc/meminfo');
        if (!is_string($raw) || $raw === '') {
            return ['total' => null, 'available' => null, 'available_pct' => null];
        }
        $total = null;
        $avail = null;
        if (preg_match('/^MemTotal:\s+(\d+)\s+kB/m', $raw, $m)) {
            $total = (int) $m[1] * 1024;
        }
        if (preg_match('/^MemAvailable:\s+(\d+)\s+kB/m', $raw, $m)) {
            $avail = (int) $m[1] * 1024;
        }
        $pct = ($total !== null && $total > 0 && $avail !== null)
            ? round(($avail / $total) * 100, 1)
            : null;
        return ['total' => $total, 'available' => $avail, 'available_pct' => $pct];
    }
}
