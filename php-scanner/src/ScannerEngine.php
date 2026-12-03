<?php
declare(strict_types=1);

namespace FabhostedSecurity;

use FabhostedSecurity\Detectors\ExposedFileDetector;
use FabhostedSecurity\Detectors\IntegrityDetector;
use FabhostedSecurity\Detectors\MalwareSignatureDetector;
use FabhostedSecurity\Detectors\PermissionDetector;
use FabhostedSecurity\Hooks\ClamAvHook;
use FilesystemIterator;
use RecursiveCallbackFilterIterator;
use RecursiveDirectoryIterator;
use RecursiveIteratorIterator;
use SplFileInfo;

if (!defined('FABHOSTED_SCANNER_ENTRY')) {
    http_response_code(403);
    exit('Direct access forbidden.');
}

final class ScannerEngine
{
    private string $scannerDir;

    /** @var array<string, mixed> */
    private array $config;

    private StorageInterface $storage;
    private CapabilityDetector $capabilityDetector;
    private IntegrityDetector $integrityDetector;
    private MalwareSignatureDetector $malwareDetector;
    private PermissionDetector $permissionDetector;
    private ExposedFileDetector $exposedDetector;
    private ClamAvHook $clamAvHook;
    private Mailer $mailer;

    /**
     * @param array<string, mixed> $config
     */
    public function __construct(
        string $scannerDir,
        array $config,
        StorageInterface $storage,
        CapabilityDetector $capabilityDetector
    ) {
        $this->scannerDir = realpath($scannerDir) ?: rtrim($scannerDir, '/\\');
        $this->config = $config;
        $this->storage = $storage;
        $this->capabilityDetector = $capabilityDetector;
        $this->integrityDetector = new IntegrityDetector();
        $this->malwareDetector = new MalwareSignatureDetector();
        $this->permissionDetector = new PermissionDetector();
        $this->exposedDetector = new ExposedFileDetector();
        $this->clamAvHook = new ClamAvHook();
        $this->mailer = new Mailer($config);
    }

    /**
     * Builds the recursive file queue (excluding the scanner's own directory) and initializes a chunked job.
     *
     * @return array<string, mixed>
     */
    public function startScan(?int $batchSize = null, bool $useClamAv = false, ?string $customRoot = null): array
    {
        $root = $this->resolveScanRoot($customRoot);
        $effectiveBatch = max(10, min(1000, $batchSize ?? (int) ($this->config['default_batch_size'] ?? 150)));
        $capabilities = $this->capabilityDetector->detect();
        $enableClam = $useClamAv && !empty($capabilities['clamav_hook_ready']);

        $queue = $this->enumerateFiles($root);
        $scanId = 'scan_' . gmdate('Ymd_His') . '_' . bin2hex(random_bytes(4));

        $job = [
            'scan_id' => $scanId,
            'status' => 'running',
            'scan_root' => $root,
            'batch_size' => $effectiveBatch,
            'cursor_offset' => 0,
            'total_files' => count($queue),
            'processed_files' => 0,
            'use_clamav' => $enableClam,
            'queue' => $queue,
            'clamav_summary' => null,
            'alert_notification' => null,
            'started_at' => gmdate('c'),
            'finished_at' => null,
        ];

        if (count($queue) === 0) {
            $baseline = $this->storage->getBaselineHashes();
            if ($baseline !== []) {
                $deletedFindings = $this->integrityDetector->detectDeletedFiles($baseline, []);
                if ($deletedFindings !== []) {
                    $this->storage->appendFindings($scanId, $deletedFindings);
                }
            }
            $allFindings = $this->storage->getFindings($scanId);
            $job['alert_notification'] = $this->mailer->sendCriticalAlert($job, $allFindings, $capabilities);
            $job['status'] = 'completed';
            $job['finished_at'] = gmdate('c');
        }

        $this->storage->saveScanJob($job);

        return $this->formatJobSummary($job);
    }

    /**
     * Processes the next chunk of files from the saved cursor offset and updates persisted state.
     *
     * @return array<string, mixed>
     */
    public function processNextChunk(string $scanId): array
    {
        $job = $this->storage->getScanJob($scanId);
        if ($job === null) {
            throw new \RuntimeException('Scan job not found.');
        }

        if ($job['status'] === 'completed') {
            return $this->formatJobSummary($job);
        }

        $root = (string) $job['scan_root'];
        $queue = is_array($job['queue']) ? $job['queue'] : [];
        $offset = (int) $job['cursor_offset'];
        $batchSize = (int) $job['batch_size'];
        $total = count($queue);
        $maxBytes = (int) ($this->config['max_scan_file_bytes'] ?? (2 * 1024 * 1024));
        $baseline = $this->storage->getBaseline();

        $slice = array_slice($queue, $offset, $batchSize);
        $batchFindings = [];

        foreach ($slice as $relativePath) {
            $relativeStr = (string) $relativePath;
            $absPath = $root . DIRECTORY_SEPARATOR . str_replace('/', DIRECTORY_SEPARATOR, $relativeStr);

            if (!is_file($absPath)) {
                continue;
            }

            array_push($batchFindings, ...$this->exposedDetector->inspectPath($relativeStr));
            array_push($batchFindings, ...$this->permissionDetector->inspectPath($absPath, $relativeStr));
            array_push($batchFindings, ...$this->malwareDetector->inspectFile($absPath, $relativeStr, $maxBytes));

            if ($baseline !== []) {
                array_push($batchFindings, ...$this->integrityDetector->inspectFile($absPath, $relativeStr, $baseline));
            }
        }

        $newOffset = min($total, $offset + count($slice));
        $job['cursor_offset'] = $newOffset;
        $job['processed_files'] = $newOffset;

        if ($newOffset >= $total) {
            if ($baseline !== []) {
                $seenMap = array_fill_keys(array_map('strval', $queue), true);
                array_push($batchFindings, ...$this->integrityDetector->findDeleted($baseline, $seenMap));
            }

            $this->storage->appendFindings($scanId, $batchFindings);

            // Optional VPS ClamAV sweep on flagged directories
            if (!empty($job['use_clamav'])) {
                $allFindings = $this->storage->getFindings($scanId);
                $flaggedDirs = [];
                foreach ($allFindings as $f) {
                    $rel = (string) ($f['file_path'] ?? '');
                    if ($rel !== '') {
                        $dir = dirname($root . DIRECTORY_SEPARATOR . str_replace('/', DIRECTORY_SEPARATOR, $rel));
                        $flaggedDirs[] = $dir;
                    }
                }
                $capabilities = $this->capabilityDetector->detect();
                $clamPath = (string) ($capabilities['cli_tools']['clamscan']['path'] ?? '');
                if ($clamPath !== '' && $flaggedDirs !== []) {
                    $clamResult = $this->clamAvHook->scanDirectories($root, $flaggedDirs, $clamPath);
                    $job['clamav_summary'] = $clamResult;
                    $clamFindings = [];
                    foreach ($clamResult['infected_files'] as $hit) {
                        $relHit = ltrim(str_replace($root, '', $hit['path']), '/\\');
                        $clamFindings[] = [
                            'category' => 'clamav',
                            'severity' => 'critical',
                            'file_path' => str_replace('\\', '/', $relHit),
                            'rule_id' => 'CLAMAV-FOUND',
                            'title' => 'ClamAV threat detected: ' . $hit['signature'],
                            'detail' => 'Confirmed by local ClamAV engine during VPS elevated sweep.',
                            'line_number' => null,
                            'snippet' => null,
                            'file_perms' => null,
                            'sha256' => is_file($hit['path']) ? hash_file('sha256', $hit['path']) : null,
                            'detected_at' => gmdate('c'),
                        ];
                    }
                    $this->storage->appendFindings($scanId, $clamFindings);
                }
            }

            $allFindings = $this->storage->getFindings($scanId);
            $capabilities = $capabilities ?? $this->capabilityDetector->detect();
            $job['alert_notification'] = $this->mailer->sendCriticalAlert($job, $allFindings, $capabilities);

            $job['status'] = 'completed';
            $job['finished_at'] = gmdate('c');
        } else {
            $this->storage->appendFindings($scanId, $batchFindings);
        }

        $this->storage->saveScanJob($job);

        return $this->formatJobSummary($job, count($batchFindings));
    }

    /**
     * Generates and persists a fresh SHA-256 baseline snapshot of all files under scan root.
     *
     * @return array<string, mixed>
     */
    public function buildBaseline(?string $customRoot = null): array
    {
        $root = $this->resolveScanRoot($customRoot);
        $files = $this->enumerateFiles($root);
        $hashes = [];

        foreach ($files as $relPath) {
            $abs = $root . DIRECTORY_SEPARATOR . str_replace('/', DIRECTORY_SEPARATOR, $relPath);
            if (is_file($abs) && is_readable($abs)) {
                $hash = hash_file('sha256', $abs);
                if ($hash !== false) {
                    $hashes[$relPath] = $hash;
                }
            }
        }

        $this->storage->saveBaseline($hashes, $root);
        return $this->storage->getBaselineMeta() ?? [
            'scan_root' => $root,
            'file_count' => count($hashes),
            'created_at' => gmdate('c'),
        ];
    }

    private function resolveScanRoot(?string $customRoot): string
    {
        $defaultRoot = realpath((string) ($this->config['scan_root'] ?? dirname($this->scannerDir)))
            ?: dirname($this->scannerDir);

        if ($customRoot === null || trim($customRoot) === '') {
            return $defaultRoot;
        }

        $resolved = realpath($customRoot);
        if ($resolved === false || !is_dir($resolved)) {
            return $defaultRoot;
        }

        return $resolved;
    }

    /**
     * @return string[] Relative paths using forward slashes
     */
    private function enumerateFiles(string $root): array
    {
        $rawPatterns = array_merge(
            (array) ($this->config['excluded_dirs'] ?? []),
            (array) ($this->config['excluded_globs'] ?? [])
        );
        $patterns = array_values(array_filter(array_map(
            static fn($p): string => ltrim(str_replace('\\', '/', trim((string) $p)), './'),
            $rawPatterns
        ), static fn(string $p): bool => $p !== '' && !str_contains($p, '..')));

        $scannerDirNorm = str_replace('\\', '/', rtrim($this->scannerDir, '/\\'));
        $rootNorm = str_replace('\\', '/', rtrim($root, '/\\'));

        $dirIterator = new RecursiveDirectoryIterator(
            $root,
            FilesystemIterator::SKIP_DOTS | FilesystemIterator::CURRENT_AS_FILEINFO
        );

        $self = $this;
        $filter = new RecursiveCallbackFilterIterator(
            $dirIterator,
            static function (SplFileInfo $current) use ($scannerDirNorm, $rootNorm, $patterns, $self): bool {
                if ($current->isLink()) {
                    return false;
                }
                $path = str_replace('\\', '/', $current->getPathname());
                // Always exclude the scanner's own directory
                if ($path === $scannerDirNorm || str_starts_with($path, $scannerDirNorm . '/')) {
                    return false;
                }

                $rel = ltrim(substr($path, strlen($rootNorm)), '/');
                if ($rel !== '') {
                    foreach ($patterns as $pat) {
                        if ($self->matchesGlobPattern($rel, $pat, $current->isDir())) {
                            return false;
                        }
                    }
                }
                return true;
            }
        );

        $iterator = new RecursiveIteratorIterator($filter, RecursiveIteratorIterator::LEAVES_ONLY);
        $files = [];
        foreach ($iterator as $fileInfo) {
            /** @var SplFileInfo $fileInfo */
            if (!$fileInfo->isFile()) {
                continue;
            }
            $full = str_replace('\\', '/', $fileInfo->getPathname());
            $rel = ltrim(substr($full, strlen($rootNorm)), '/');
            if ($rel !== '') {
                $files[] = $rel;
            }
        }

        sort($files, SORT_STRING);
        return $files;
    }

    private function matchesGlobPattern(string $relPosix, string $rawPattern, bool $isDirectory = false): bool
    {
        $rel = trim(str_replace('\\', '/', $relPosix), '/');
        $pat = ltrim(str_replace('\\', '/', trim($rawPattern)), './');
        if ($rel === '' || $pat === '' || str_contains($pat, '..')) {
            return false;
        }

        $base = str_contains($rel, '/') ? substr($rel, (int) strrpos($rel, '/') + 1) : $rel;

        if (str_ends_with($pat, '/') || str_ends_with($pat, '/*') || str_ends_with($pat, '/**')) {
            $dirPrefix = preg_replace('/(?:\/\*\*|\/\*|\/)+$/', '', $pat) ?: '';
            if ($dirPrefix !== '') {
                $dirRegex = $this->globToRegex($dirPrefix);
                if ($isDirectory && preg_match($dirRegex, $rel) === 1) {
                    return true;
                }
                $parts = explode('/', $rel);
                $count = count($parts);
                for ($idx = 1; $idx < $count; $idx++) {
                    $ancestor = implode('/', array_slice($parts, 0, $idx));
                    if (preg_match($dirRegex, $ancestor) === 1) {
                        return true;
                    }
                }
                if (!str_contains($dirPrefix, '/')) {
                    foreach ($parts as $idx => $seg) {
                        if (($isDirectory || $idx < $count - 1) && preg_match($dirRegex, $seg) === 1) {
                            return true;
                        }
                    }
                }
            }
        }

        if (!str_contains($pat, '/')) {
            $re = $this->globToRegex($pat);
            if (preg_match($re, $rel) === 1 || preg_match($re, $base) === 1) {
                return true;
            }
            if (!str_contains($pat, '*') && !str_contains($pat, '?')) {
                return in_array($pat, explode('/', $rel), true);
            }
            return false;
        }

        if (preg_match($this->globToRegex($pat), $rel) === 1) {
            return true;
        }

        if (!str_contains($pat, '*') && !str_contains($pat, '?') && str_starts_with($rel, $pat . '/')) {
            return true;
        }

        return false;
    }

    private function globToRegex(string $pattern): string
    {
        $len = strlen($pattern);
        $regex = '#^';
        $i = 0;
        while ($i < $len) {
            $ch = $pattern[$i];
            if ($ch === '*') {
                if (($pattern[$i + 1] ?? '') === '*') {
                    if (($pattern[$i + 2] ?? '') === '/') {
                        $regex .= '(?:.*/)?';
                        $i += 3;
                        continue;
                    }
                    $regex .= '.*';
                    $i += 2;
                    continue;
                }
                $regex .= '[^/]*';
                $i += 1;
                continue;
            }
            if ($ch === '?') {
                $regex .= '[^/]';
                $i += 1;
                continue;
            }
            $regex .= preg_quote($ch, '#');
            $i += 1;
        }
        return $regex . '$#';
    }

    /**
     * @param array<string, mixed> $job
     * @return array<string, mixed>
     */
    private function formatJobSummary(array $job, int $lastBatchFindings = 0): array
    {
        $total = (int) $job['total_files'];
        $processed = (int) $job['processed_files'];
        $percent = $total > 0 ? (int) round(($processed / $total) * 100) : 100;

        return [
            'scan_id' => $job['scan_id'],
            'status' => $job['status'],
            'scan_root' => $job['scan_root'],
            'excluded_self_dir' => $this->scannerDir,
            'batch_size' => (int) $job['batch_size'],
            'cursor_offset' => (int) $job['cursor_offset'],
            'processed_files' => $processed,
            'total_files' => $total,
            'progress_percent' => $percent,
            'use_clamav' => !empty($job['use_clamav']),
            'last_batch_findings' => $lastBatchFindings,
            'clamav_summary' => $job['clamav_summary'] ?? null,
            'alert_notification' => $job['alert_notification'] ?? null,
            'started_at' => $job['started_at'],
            'finished_at' => $job['finished_at'] ?? null,
        ];
    }
}
