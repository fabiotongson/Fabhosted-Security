<?php
declare(strict_types=1);

namespace FabhostedSecurity\Detectors;

if (!defined('FABHOSTED_SCANNER_ENTRY')) {
    http_response_code(403);
    exit('Direct access forbidden.');
}

final class PermissionDetector
{
    /**
     * Checks file or directory permissions for world-writable modes (0777, 0666).
     *
     * @return array<int, array<string, mixed>>
     */
    public function inspectPath(string $absolutePath, string $relativePath): array
    {
        if (PHP_OS_FAMILY === 'Windows') {
            return [];
        }

        $perms = @fileperms($absolutePath);
        if ($perms === false) {
            return [];
        }

        $mode = $perms & 0x0FFF;
        $octal = sprintf('%04o', $mode);

        // World-writable (other write bit 0002)
        if (($mode & 0x0002) !== 0) {
            $is0777 = ($mode === 0777);
            return [[
                'category' => 'permissions',
                'severity' => $is0777 ? 'critical' : 'high',
                'file_path' => $relativePath,
                'rule_id' => $is0777 ? 'PERM-0777' : 'PERM-WORLD-WRITABLE',
                'title' => $is0777 ? 'Unsafe 0777 world-writable permissions' : 'World-writable file mode (' . $octal . ')',
                'detail' => sprintf(
                    'Path has octal mode %s allowing any local user to modify contents. Recommended: 0644 for files, 0755 for directories.',
                    $octal
                ),
                'line_number' => null,
                'snippet' => null,
                'file_perms' => $octal,
                'sha256' => null,
                'detected_at' => gmdate('c'),
            ]];
        }

        return [];
    }
}
