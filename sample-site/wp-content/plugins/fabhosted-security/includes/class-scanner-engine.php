<?php
declare(strict_types=1);

if (!defined('ABSPATH')) {
    exit;
}

final class Fabhosted_Sec_Scanner_Engine
{
    private Fabhosted_Sec_Capability_Detector $capabilities;
    private Fabhosted_Sec_Detectors $detectors;

    public function __construct(Fabhosted_Sec_Capability_Detector $capabilities)
    {
        $this->capabilities = $capabilities;
        $this->detectors    = new Fabhosted_Sec_Detectors();
    }

    /**
     * @return array<string, mixed>
     */
    public function get_settings(): array
    {
        $saved = get_option(FABHOSTED_SEC_OPTION_SETTINGS, []);
        if (!is_array($saved)) {
            $saved = [];
        }
        return [
            'batch_size'         => max(5, min(1000, (int) ($saved['batch_size'] ?? 150))),
            'exclusion_patterns' => is_array($saved['exclusion_patterns'] ?? null)
                ? array_values($saved['exclusion_patterns'])
                : ['node_modules/*', '.git/objects/*', 'vendor/bin/*', 'cache/*.tmp'],
            'alerts_enabled'     => !empty($saved['alerts_enabled']),
            'alert_notify_on'    => ($saved['alert_notify_on'] ?? 'completed') === 'critical' ? 'critical' : 'completed',
            'alert_recipient'    => sanitize_email((string) ($saved['alert_recipient'] ?? get_option('admin_email', ''))),
        ];
    }

    /**
     * @param array<string, mixed> $input
     * @return array<string, mixed>
     */
    public function save_settings(array $input): array
    {
        $current = $this->get_settings();
        $next = [
            'batch_size'         => max(5, min(1000, (int) ($input['batch_size'] ?? $current['batch_size']))),
            'exclusion_patterns' => $this->sanitize_globs($input['exclusion_patterns'] ?? $current['exclusion_patterns']),
            'alerts_enabled'     => !empty($input['alerts_enabled']),
            'alert_notify_on'    => ($input['alert_notify_on'] ?? $current['alert_notify_on']) === 'critical' ? 'critical' : 'completed',
            'alert_recipient'    => sanitize_email((string) ($input['alert_recipient'] ?? $current['alert_recipient'])),
        ];
        update_option(FABHOSTED_SEC_OPTION_SETTINGS, $next, false);
        return $next;
    }

    /**
     * @param string[]|string $raw
     * @return string[]
     */
    public function sanitize_globs(array|string $raw): array
    {
        $lines = is_string($raw) ? preg_split('/[\r\n,]+/', $raw) : $raw;
        $clean = [];
        foreach ((array) $lines as $item) {
            $pat = ltrim(str_replace('\\', '/', trim((string) $item)), './');
            if ($pat === '' || str_starts_with($pat, '#') || str_contains($pat, '..')) {
                continue;
            }
            if (!in_array($pat, $clean, true)) {
                $clean[] = $pat;
            }
        }
        return array_slice($clean, 0, 100);
    }

    /**
     * @return string[]
     */
    public function enumerate_files(?string $root = null): array
    {
        $scanRoot = realpath($root ?: ABSPATH) ?: rtrim(ABSPATH, '/\\');
        $selfDir  = realpath(FABHOSTED_SEC_DIR) ?: rtrim(FABHOSTED_SEC_DIR, '/\\');
        $settings = $this->get_settings();
        $patterns = $settings['exclusion_patterns'];

        $rootNorm = str_replace('\\', '/', rtrim($scanRoot, '/\\'));
        $selfNorm = str_replace('\\', '/', rtrim($selfDir, '/\\'));

        $dirIter = new RecursiveDirectoryIterator(
            $scanRoot,
            FilesystemIterator::SKIP_DOTS | FilesystemIterator::CURRENT_AS_FILEINFO
        );

        $filter = new RecursiveCallbackFilterIterator(
            $dirIter,
            static function (SplFileInfo $current) use ($rootNorm, $selfNorm, $patterns): bool {
                if ($current->isLink()) {
                    return false;
                }
                $absNorm = str_replace('\\', '/', $current->getPathname());
                if ($absNorm === $selfNorm || str_starts_with($absNorm, $selfNorm . '/')) {
                    return false;
                }
                $rel = ltrim(substr($absNorm, strlen($rootNorm)), '/');
                if ($rel === '') {
                    return true;
                }
                foreach ($patterns as $pat) {
                    if (Fabhosted_Sec_Detectors::matches_glob($rel, (string) $pat, $current->isDir())) {
                        return false;
                    }
                }
                return true;
            }
        );

        $files = [];
        foreach (new RecursiveIteratorIterator($filter) as $fileInfo) {
            if ($fileInfo instanceof SplFileInfo && $fileInfo->isFile()) {
                $absNorm = str_replace('\\', '/', $fileInfo->getPathname());
                $rel = ltrim(substr($absNorm, strlen($rootNorm)), '/');
                if ($rel !== '') {
                    $files[] = $rel;
                }
            }
        }
        sort($files);
        return $files;
    }

    /**
     * @return array<string, mixed>
     */
    public function start_scan(int $batchSize = 150, bool $useClamAv = false): array
    {
        $scanRoot = realpath(ABSPATH) ?: rtrim(ABSPATH, '/\\');
        $caps     = $this->capabilities->detect();
        $queue    = $this->enumerate_files($scanRoot);
        $scanId   = 'wp_' . gmdate('Ymd_His') . '_' . bin2hex(random_bytes(3));

        $record = [
            'job' => [
                'scan_id'            => $scanId,
                'status'             => 'running',
                'scan_root'          => $scanRoot,
                'batch_size'         => max(5, min(1000, $batchSize)),
                'cursor_offset'      => 0,
                'processed_files'    => 0,
                'total_files'        => count($queue),
                'progress_percent'   => count($queue) === 0 ? 100 : 0,
                'batch_number'       => 0,
                'use_clamav'         => $useClamAv && !empty($caps['clamav_hook_ready']),
                'alert_notification' => null,
                'started_at'         => gmdate('c'),
                'finished_at'        => null,
            ],
            'queue'    => $queue,
            'findings' => [],
        ];

        if (count($queue) === 0) {
            $record = $this->finalize_scan($record, $caps);
        }

        $this->save_scan_record($record);
        return $record['job'];
    }

    /**
     * @return array{job: array<string, mixed>, findings: array<int, array<string, mixed>>}
     */
    public function process_next_chunk(string $scanId): array
    {
        $record = $this->get_scan_record($scanId);
        if ($record === null) {
            throw new \RuntimeException('Scan job not found.');
        }

        $job = $record['job'];
        if (($job['status'] ?? '') === 'completed') {
            return ['job' => $job, 'findings' => $record['findings']];
        }

        $queue    = $record['queue'];
        $offset   = (int) $job['cursor_offset'];
        $batch    = (int) $job['batch_size'];
        $slice    = array_slice($queue, $offset, $batch);
        $baseline = $this->get_baseline_hashes();

        foreach ($slice as $relPath) {
            $abs = rtrim((string) $job['scan_root'], '/\\') . DIRECTORY_SEPARATOR . str_replace('/', DIRECTORY_SEPARATOR, $relPath);
            if (!is_file($abs)) {
                continue;
            }
            array_push($record['findings'], ...$this->detectors->inspect_file($abs, $relPath, $baseline));
        }

        $newOffset = min(count($queue), $offset + count($slice));
        $job['cursor_offset']    = $newOffset;
        $job['processed_files']  = $newOffset;
        $job['batch_number']     = (int) $job['batch_number'] + 1;
        $job['progress_percent'] = count($queue) > 0 ? (int) round(($newOffset / count($queue)) * 100) : 100;
        $record['job']           = $job;

        if ($newOffset >= count($queue)) {
            $record = $this->finalize_scan($record, $this->capabilities->detect());
        }

        $this->save_scan_record($record);
        return ['job' => $record['job'], 'findings' => $record['findings']];
    }

    /**
     * @param array<string, mixed> $record
     * @param array<string, mixed> $caps
     * @return array<string, mixed>
     */
    private function finalize_scan(array $record, array $caps): array
    {
        $baseline = $this->get_baseline_hashes();
        if ($baseline !== []) {
            array_push(
                $record['findings'],
                ...$this->detectors->find_deleted($baseline, $record['queue'])
            );
        }

        $record['job']['alert_notification'] = $this->dispatch_alert_email(
            $record['job'],
            $record['findings'],
            $caps
        );
        $record['job']['status']      = 'completed';
        $record['job']['finished_at'] = gmdate('c');
        return $record;
    }

    /**
     * @param array<string, mixed> $job
     * @param array<int, array<string, mixed>> $findings
     * @param array<string, mixed> $caps
     * @return array<string, mixed>
     */
    private function dispatch_alert_email(array $job, array $findings, array $caps): array
    {
        $settings  = $this->get_settings();
        $enabled   = !empty($settings['alerts_enabled']);
        $notifyOn  = (string) ($settings['alert_notify_on'] ?? 'completed');
        $recipient = (string) ($settings['alert_recipient'] ?? '');
        $critical  = array_values(array_filter(
            $findings,
            static fn(array $f): bool => ($f['severity'] ?? '') === 'critical'
        ));

        if ($notifyOn === 'critical' && $critical === []) {
            return ['triggered' => false, 'sent' => false, 'message' => 'No critical findings triggered.'];
        }
        if (!$enabled || !is_email($recipient)) {
            return ['triggered' => true, 'sent' => false, 'message' => 'Email alerts disabled or invalid recipient.'];
        }

        $siteName = wp_specialchars_decode((string) get_bloginfo('name'), ENT_QUOTES);
        $subject = sprintf(
            '[%s] Fabhosted Security Scan %s (%d finding(s))',
            $siteName,
            (string) $job['scan_id'],
            count($findings)
        );
        $lines = [
            'Fabhosted Security WordPress Scan Report',
            'Scan ID: ' . (string) $job['scan_id'],
            'Mode: ' . (string) ($caps['active_mode'] ?? 'Shared/Safe Mode'),
            'Files Scanned: ' . (int) ($job['processed_files'] ?? 0),
            'Total Findings: ' . count($findings),
            'Critical Findings: ' . count($critical),
            '',
        ];
        foreach (array_slice($findings, 0, 40) as $idx => $f) {
            $lines[] = sprintf('%d. [%s] [%s] %s', $idx + 1, strtoupper((string) $f['severity']), (string) $f['rule_id'], (string) $f['file_path']);
        }
        $sent = wp_mail($recipient, $subject, implode("\n", $lines));
        return [
            'triggered' => true,
            'sent'      => (bool) $sent,
            'recipient' => $recipient,
            'message'   => $sent ? 'Alert dispatched via wp_mail().' : 'wp_mail() returned false.',
        ];
    }

    /**
     * @return array{scan_root: string, file_count: int, created_at: string}
     */
    public function build_baseline(): array
    {
        $root  = realpath(ABSPATH) ?: rtrim(ABSPATH, '/\\');
        $files = $this->enumerate_files($root);
        $hashes = [];
        foreach ($files as $rel) {
            $abs = $root . DIRECTORY_SEPARATOR . str_replace('/', DIRECTORY_SEPARATOR, $rel);
            if (is_file($abs) && is_readable($abs)) {
                $hash = @hash_file('sha256', $abs);
                if (is_string($hash)) {
                    $hashes[$rel] = $hash;
                }
            }
        }
        $meta = [
            'scan_root'  => $root,
            'file_count' => count($hashes),
            'created_at' => gmdate('c'),
        ];
        update_option(FABHOSTED_SEC_OPTION_BASELINE, ['meta' => $meta, 'files' => $hashes], false);
        return $meta;
    }

    /**
     * @return array<string, string>
     */
    public function get_baseline_hashes(): array
    {
        $stored = get_option(FABHOSTED_SEC_OPTION_BASELINE, null);
        return (is_array($stored) && is_array($stored['files'] ?? null)) ? $stored['files'] : [];
    }

    /**
     * @return array<string, mixed>|null
     */
    public function get_baseline_meta(): ?array
    {
        $stored = get_option(FABHOSTED_SEC_OPTION_BASELINE, null);
        return (is_array($stored) && is_array($stored['meta'] ?? null)) ? $stored['meta'] : null;
    }

    /**
     * @param array<string, mixed> $record
     */
    private function save_scan_record(array $record): void
    {
        $scanId = (string) $record['job']['scan_id'];
        update_option('fabhosted_sec_scan_' . $scanId, $record, false);

        $history = get_option(FABHOSTED_SEC_OPTION_SCAN_HISTORY, []);
        if (!is_array($history)) {
            $history = [];
        }
        $history = array_values(array_filter($history, static fn($id): bool => $id !== $scanId));
        array_unshift($history, $scanId);
        $stale = array_slice($history, 20);
        foreach ($stale as $oldId) {
            delete_option('fabhosted_sec_scan_' . (string) $oldId);
        }
        update_option(FABHOSTED_SEC_OPTION_SCAN_HISTORY, array_slice($history, 0, 20), false);
    }

    /**
     * @return array<string, mixed>|null
     */
    public function get_scan_record(string $scanId): ?array
    {
        $safeId = preg_replace('/[^a-zA-Z0-9_-]/', '', $scanId);
        if (!is_string($safeId) || $safeId === '') {
            return null;
        }
        $rec = get_option('fabhosted_sec_scan_' . $safeId, null);
        return is_array($rec) ? $rec : null;
    }

    /**
     * @return array<int, array<string, mixed>>
     */
    public function get_recent_scan_summaries(): array
    {
        $history = get_option(FABHOSTED_SEC_OPTION_SCAN_HISTORY, []);
        if (!is_array($history)) {
            return [];
        }
        $out = [];
        foreach ($history as $sid) {
            $rec = $this->get_scan_record((string) $sid);
            if ($rec === null || !is_array($rec['job'] ?? null)) {
                continue;
            }
            $findings = is_array($rec['findings'] ?? null) ? $rec['findings'] : [];
            $out[] = [
                'scan_id'         => (string) $rec['job']['scan_id'],
                'status'          => (string) $rec['job']['status'],
                'started_at'      => (string) $rec['job']['started_at'],
                'processed_files' => (int) $rec['job']['processed_files'],
                'total_threats'   => count($findings),
            ];
        }
        return $out;
    }
}
