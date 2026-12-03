<?php
declare(strict_types=1);

namespace FabhostedSecurity\Hooks;

if (!defined('FABHOSTED_SCANNER_ENTRY')) {
    http_response_code(403);
    exit('Direct access forbidden.');
}

final class ClamAvHook
{
    /**
     * Executes clamscan safely on a list of flagged directories (confined within $scanRoot).
     * Only invoked when CapabilityDetector reports clamav_hook_ready === true and user enabled the toggle.
     *
     * @param string[] $directories
     * @return array{executed: bool, scanned_dirs: string[], infected_files: array<int, array<string, string>>, raw_exit_notes: string}
     */
    public function scanDirectories(string $scanRoot, array $directories, string $clamscanPath): array
    {
        $realRoot = realpath($scanRoot);
        if ($realRoot === false || $clamscanPath === '' || !function_exists('shell_exec')) {
            return [
                'executed' => false,
                'scanned_dirs' => [],
                'infected_files' => [],
                'raw_exit_notes' => 'ClamAV execution unavailable in current environment.',
            ];
        }

        $safeTargets = [];
        foreach (array_unique($directories) as $dir) {
            $realDir = realpath($dir);
            if ($realDir === false || !is_dir($realDir)) {
                continue;
            }
            // Confine target directory strictly inside scanRoot
            if ($realDir === $realRoot || str_starts_with($realDir, rtrim($realRoot, DIRECTORY_SEPARATOR) . DIRECTORY_SEPARATOR)) {
                $safeTargets[] = $realDir;
            }
        }

        if ($safeTargets === []) {
            return [
                'executed' => false,
                'scanned_dirs' => [],
                'infected_files' => [],
                'raw_exit_notes' => 'No flagged directories qualified for ClamAV sweep.',
            ];
        }

        // Cap directory arguments per sweep to prevent overly long command lines
        $safeTargets = array_slice($safeTargets, 0, 10);
        $escapedArgs = implode(' ', array_map('escapeshellarg', $safeTargets));
        $cmd = escapeshellcmd($clamscanPath) . ' --no-summary --infected -r ' . $escapedArgs . ' 2>&1';
        $output = @shell_exec($cmd);

        $infected = [];
        if (is_string($output) && $output !== '') {
            foreach (explode("\n", trim($output)) as $line) {
                if (preg_match('/^(.+?):\s+(.+?)\s+FOUND$/', trim($line), $m) === 1) {
                    $infected[] = [
                        'path' => $m[1],
                        'signature' => $m[2],
                    ];
                }
            }
        }

        return [
            'executed' => true,
            'scanned_dirs' => $safeTargets,
            'infected_files' => $infected,
            'raw_exit_notes' => is_string($output) ? trim($output) : '',
        ];
    }
}
