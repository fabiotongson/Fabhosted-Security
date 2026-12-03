<?php
declare(strict_types=1);

if (PHP_SAPI !== 'cli') {
    http_response_code(403);
    exit('Forbidden: scanner.php may only be executed via CLI/cron.');
}

define('FABHOSTED_SCANNER_ENTRY', true);

$externalConfig = dirname(__DIR__) . '/fabhosted-config.php';
$configPath = is_file($externalConfig) ? $externalConfig : __DIR__ . '/config.php';
/** @var array<string, mixed> $config */
$config = require $configPath;

spl_autoload_register(static function (string $class): void {
    $prefix = 'FabhostedSecurity\\';
    if (!str_starts_with($class, $prefix)) {
        return;
    }
    $rel = substr($class, strlen($prefix));
    $file = __DIR__ . '/src/' . str_replace('\\', '/', $rel) . '.php';
    if (is_file($file)) {
        require_once $file;
    }
});

use FabhostedSecurity\CapabilityDetector;
use FabhostedSecurity\Exporter;
use FabhostedSecurity\JsonStorage;
use FabhostedSecurity\ScannerEngine;
use FabhostedSecurity\SqliteStorage;
use FabhostedSecurity\StorageInterface;

$options = getopt('', ['cron', 'batch-size:', 'clamav', 'quiet', 'export-json::']);
if ($options === false) {
    fwrite(STDERR, "Invalid CLI options.\n");
    exit(1);
}

$isCron = array_key_exists('cron', $options);
$quiet = array_key_exists('quiet', $options);
$useClamAv = array_key_exists('clamav', $options);
$batchSize = isset($options['batch-size']) ? max(10, min(1000, (int) $options['batch-size'])) : null;
$exportJsonPath = isset($options['export-json']) && is_string($options['export-json'])
    ? trim($options['export-json'])
    : null;

$storageDir = (string) ($config['storage_dir'] ?? (__DIR__ . '/storage'));
$capabilityDetector = new CapabilityDetector();
$capabilities = $capabilityDetector->detect();

$storage = initCliStorage($storageDir, !empty($capabilities['pdo_sqlite']));
$capabilities['storage_driver'] = $storage->getDriverName();

$engine = new ScannerEngine(__DIR__, $config, $storage, $capabilityDetector);
$exporter = new Exporter();

try {
    $job = $engine->startScan($batchSize, $useClamAv);
    $scanId = (string) $job['scan_id'];

    if (!$quiet) {
        fwrite(STDOUT, sprintf(
            "[%s] Starting %s scan (%s) | Mode: %s | Files: %d\n",
            gmdate('c'),
            $isCron ? 'cron' : 'CLI',
            $scanId,
            (string) $capabilities['active_mode'],
            (int) $job['total_files']
        ));
    }

    while ($job['status'] === 'running') {
        $job = $engine->processNextChunk($scanId);
    }

    $findings = $storage->getFindings($scanId);
    $criticalCount = 0;
    foreach ($findings as $finding) {
        if (strtolower((string) ($finding['severity'] ?? '')) === 'critical') {
            $criticalCount++;
        }
    }

    if ($exportJsonPath !== null && $exportJsonPath !== '') {
        $jsonPayload = $exporter->toJson($job, $findings, $capabilities);
        file_put_contents($exportJsonPath, $jsonPayload, LOCK_EX);
    }

    if (!$quiet) {
        fwrite(STDOUT, sprintf(
            "[%s] Scan %s completed | Processed: %d/%d | Findings: %d (Critical: %d)\n",
            gmdate('c'),
            $scanId,
            (int) $job['processed_files'],
            (int) $job['total_files'],
            count($findings),
            $criticalCount
        ));
        if (!empty($job['alert_notification']['triggered'])) {
            fwrite(STDOUT, sprintf(
                "[%s] Email Alert: %s\n",
                gmdate('c'),
                (string) ($job['alert_notification']['message'] ?? '')
            ));
        }
    }

    exit($criticalCount > 0 ? 2 : 0);
} catch (\Throwable $e) {
    fwrite(STDERR, sprintf("[%s] Error: %s\n", gmdate('c'), $e->getMessage()));
    exit(1);
}

function initCliStorage(string $storageDir, bool $trySqlite): StorageInterface
{
    if (!empty($trySqlite)) {
        try {
            return new SqliteStorage($storageDir);
        } catch (\Throwable) {
            // Fall through to JSON storage
        }
    }
    return new JsonStorage($storageDir);
}
