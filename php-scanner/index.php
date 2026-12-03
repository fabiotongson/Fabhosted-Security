<?php
declare(strict_types=1);

define('FABHOSTED_SCANNER_ENTRY', true);

// Optional external config path outside public_html (e.g. dirname(__DIR__) . '/fabhosted-config.php')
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

// Harden session cookies
$isHttps = (!empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off')
    || (($_SERVER['HTTP_X_FORWARDED_PROTO'] ?? '') === 'https');

session_name('FABHOSTED_SCAN_SID');
session_set_cookie_params([
    'lifetime' => (int) ($config['session_ttl'] ?? 28800),
    'path' => '/',
    'secure' => $isHttps,
    'httponly' => true,
    'samesite' => 'Strict',
]);
session_start();

header('X-Content-Type-Options: nosniff');
header('Referrer-Policy: same-origin');

$storageDir = (string) ($config['storage_dir'] ?? (__DIR__ . '/storage'));
$capabilityDetector = new CapabilityDetector();
$capabilities = $capabilityDetector->detect();

// Initialize SQLite with automatic JSON file fallback if pdo_sqlite is disabled or fails
$storage = initStorage($storageDir, !empty($capabilities['pdo_sqlite']));
$capabilities['storage_driver'] = $storage->getDriverName();

$engine = new ScannerEngine(__DIR__, $config, $storage, $capabilityDetector);
$exporter = new Exporter();

if (empty($_SESSION['csrf_token'])) {
    $_SESSION['csrf_token'] = bin2hex(random_bytes(32));
}
$csrfToken = (string) $_SESSION['csrf_token'];

$configuredHash = (string) ($config['admin_password_hash'] ?? '');
$storedHash = $storage->getAdminHash();
$activePasswordHash = $configuredHash !== '' ? $configuredHash : ($storedHash ?? '');
$needsInitialSetup = ($activePasswordHash === '');

$authError = null;

// Handle Login / First-Run Setup / Logout form POSTs
if ($_SERVER['REQUEST_METHOD'] === 'POST' && isset($_POST['auth_action'])) {
    $postedCsrf = (string) ($_POST['csrf_token'] ?? '');
    if (!hash_equals($csrfToken, $postedCsrf)) {
        $authError = 'Invalid security token. Please refresh and try again.';
    } else {
        $action = (string) $_POST['auth_action'];
        if ($action === 'logout') {
            $_SESSION = [];
            session_destroy();
            header('Location: ' . strtok((string) $_SERVER['REQUEST_URI'], '?'));
            exit;
        }

        if ($action === 'setup' && $needsInitialSetup) {
            $pw = (string) ($_POST['password'] ?? '');
            $confirm = (string) ($_POST['confirm_password'] ?? '');
            if (strlen($pw) < 8) {
                $authError = 'Password must be at least 8 characters long.';
            } elseif ($pw !== $confirm) {
                $authError = 'Passwords do not match.';
            } else {
                $hash = password_hash($pw, PASSWORD_DEFAULT);
                $storage->saveAdminHash($hash);
                session_regenerate_id(true);
                $_SESSION['fabhosted_authenticated'] = true;
                $_SESSION['csrf_token'] = bin2hex(random_bytes(32));
                header('Location: ' . strtok((string) $_SERVER['REQUEST_URI'], '?'));
                exit;
            }
        }

        if ($action === 'login' && !$needsInitialSetup) {
            $pw = (string) ($_POST['password'] ?? '');
            if ($pw !== '' && password_verify($pw, $activePasswordHash)) {
                session_regenerate_id(true);
                $_SESSION['fabhosted_authenticated'] = true;
                $_SESSION['csrf_token'] = bin2hex(random_bytes(32));
                header('Location: ' . strtok((string) $_SERVER['REQUEST_URI'], '?'));
                exit;
            }
            $authError = 'Invalid administrator password.';
        }
    }
}

$isAuthenticated = !empty($_SESSION['fabhosted_authenticated']) && !$needsInitialSetup;

// AJAX & Export Endpoint Router (authenticated only)
$action = isset($_GET['action']) ? (string) $_GET['action'] : '';
if ($action !== '') {
    if (!$isAuthenticated) {
        jsonResponse(['error' => 'Authentication required.'], 401);
    }

    if ($_SERVER['REQUEST_METHOD'] === 'POST') {
        $headerCsrf = (string) ($_SERVER['HTTP_X_CSRF_TOKEN'] ?? '');
        if (!hash_equals($csrfToken, $headerCsrf)) {
            jsonResponse(['error' => 'CSRF verification failed.'], 403);
        }
    }

    $body = [];
    if ($_SERVER['REQUEST_METHOD'] === 'POST') {
        $rawBody = file_get_contents('php://input');
        if (is_string($rawBody) && $rawBody !== '') {
            $decoded = json_decode($rawBody, true);
            if (is_array($decoded)) {
                $body = $decoded;
            }
        }
    }

    try {
        switch ($action) {
            case 'capabilities':
                jsonResponse([
                    'capabilities' => $capabilities,
                    'baseline' => $storage->getBaselineMeta(),
                    'latest_scan' => $storage->getLatestScanJob(),
                ]);

            case 'scan_start':
                if ($_SERVER['REQUEST_METHOD'] !== 'POST') {
                    jsonResponse(['error' => 'Method not allowed'], 405);
                }
                $batchSize = isset($body['batch_size']) ? (int) $body['batch_size'] : null;
                $useClamAv = !empty($body['use_clamav']);
                $job = $engine->startScan($batchSize, $useClamAv);
                jsonResponse(['job' => $job]);

            case 'scan_chunk':
                if ($_SERVER['REQUEST_METHOD'] !== 'POST') {
                    jsonResponse(['error' => 'Method not allowed'], 405);
                }
                $scanId = (string) ($body['scan_id'] ?? '');
                if ($scanId === '') {
                    jsonResponse(['error' => 'Missing scan_id'], 400);
                }
                $job = $engine->processNextChunk($scanId);
                $findings = $storage->getFindings($scanId);
                jsonResponse([
                    'job' => $job,
                    'findings' => $findings,
                ]);

            case 'scans':
                $limit = isset($_GET['limit']) ? max(1, min(50, (int) $_GET['limit'])) : 25;
                $jobs = $storage->getRecentScanJobs($limit);
                $items = [];
                foreach ($jobs as $jobRow) {
                    $sid = (string) ($jobRow['scan_id'] ?? '');
                    if ($sid === '') {
                        continue;
                    }
                    $jobFindings = $storage->getFindings($sid);
                    $criticalCount = 0;
                    foreach ($jobFindings as $fRow) {
                        if (strtolower((string) ($fRow['severity'] ?? '')) === 'critical') {
                            $criticalCount++;
                        }
                    }
                    $items[] = [
                        'scan_id' => $sid,
                        'status' => (string) ($jobRow['status'] ?? 'completed'),
                        'started_at' => (string) ($jobRow['started_at'] ?? ''),
                        'finished_at' => $jobRow['finished_at'] ?? null,
                        'processed_files' => (int) ($jobRow['processed_files'] ?? 0),
                        'total_files' => (int) ($jobRow['total_files'] ?? 0),
                        'total_threats' => count($jobFindings),
                        'critical_count' => $criticalCount,
                    ];
                }
                jsonResponse(['scans' => $items]);

            case 'findings':
                $scanId = (string) ($_GET['scan_id'] ?? '');
                $job = $scanId !== '' ? $storage->getScanJob($scanId) : $storage->getLatestScanJob();
                if ($scanId !== '' && $job === null) {
                    jsonResponse(['error' => 'Scan job not found.'], 404);
                }
                $resolvedId = $job !== null ? (string) ($job['scan_id'] ?? '') : '';
                $findings = $resolvedId !== '' ? $storage->getFindings($resolvedId) : [];
                jsonResponse([
                    'scan_id' => $resolvedId,
                    'job' => $job,
                    'findings' => $findings,
                ]);

            case 'analytics':
                $recentJobs = array_reverse($storage->getRecentScanJobs(10));
                $series = [];
                foreach ($recentJobs as $jobRow) {
                    $sid = (string) ($jobRow['scan_id'] ?? '');
                    if ($sid === '') {
                        continue;
                    }
                    $jobFindings = $storage->getFindings($sid);
                    $critical = 0;
                    $high = 0;
                    $medium = 0;
                    $info = 0;
                    foreach ($jobFindings as $fRow) {
                        $sev = strtolower((string) ($fRow['severity'] ?? 'info'));
                        if ($sev === 'critical') $critical++;
                        elseif ($sev === 'high') $high++;
                        elseif ($sev === 'medium') $medium++;
                        else $info++;
                    }
                    $series[] = [
                        'scan_id' => $sid,
                        'started_at' => (string) ($jobRow['started_at'] ?? ''),
                        'status' => (string) ($jobRow['status'] ?? 'completed'),
                        'total_threats' => count($jobFindings),
                        'critical_count' => $critical,
                        'high_count' => $high,
                        'medium_count' => $medium,
                        'info_count' => $info,
                    ];
                }
                jsonResponse(['series' => $series]);

            case 'baseline_create':
                if ($_SERVER['REQUEST_METHOD'] !== 'POST') {
                    jsonResponse(['error' => 'Method not allowed'], 405);
                }
                $meta = $engine->buildBaseline();
                jsonResponse(['baseline' => $meta]);

            case 'export_json':
                $scanId = (string) ($_GET['scan_id'] ?? '');
                $job = $scanId !== '' ? $storage->getScanJob($scanId) : $storage->getLatestScanJob();
                if ($job === null) {
                    jsonResponse(['error' => 'No scan report available.'], 404);
                }
                $findings = $storage->getFindings((string) $job['scan_id']);
                header('Content-Type: application/json; charset=utf-8');
                header('Content-Disposition: attachment; filename="fabhosted-security-report-' . preg_replace('/[^a-zA-Z0-9_-]/', '', (string) $job['scan_id']) . '.json"');
                echo $exporter->toJson($job, $findings, $capabilities);
                exit;

            case 'export_csv':
                $scanId = (string) ($_GET['scan_id'] ?? '');
                $job = $scanId !== '' ? $storage->getScanJob($scanId) : $storage->getLatestScanJob();
                if ($job === null) {
                    jsonResponse(['error' => 'No scan report available.'], 404);
                }
                $findings = $storage->getFindings((string) $job['scan_id']);
                header('Content-Type: text/csv; charset=utf-8');
                header('Content-Disposition: attachment; filename="fabhosted-security-report-' . preg_replace('/[^a-zA-Z0-9_-]/', '', (string) $job['scan_id']) . '.csv"');
                echo $exporter->toCsv($findings);
                exit;

            default:
                jsonResponse(['error' => 'Unknown action.'], 404);
        }
    } catch (\Throwable $e) {
        jsonResponse(['error' => $e->getMessage()], 500);
    }
}

function initStorage(string $storageDir, bool $trySqlite): StorageInterface
{
    if ($trySqlite) {
        try {
            return new SqliteStorage($storageDir);
        } catch (\Throwable) {
            // Fall through to JSON storage
        }
    }
    return new JsonStorage($storageDir);
}

/**
 * @param array<string, mixed> $payload
 */
function jsonResponse(array $payload, int $status = 200): never
{
    http_response_code($status);
    header('Content-Type: application/json; charset=utf-8');
    echo json_encode($payload, JSON_THROW_ON_ERROR);
    exit;
}

function h(string $value): string
{
    return htmlspecialchars($value, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
}

function formatBytes(?int $bytes): string
{
    if ($bytes === null || $bytes < 0) {
        return 'Unavailable';
    }
    if ($bytes < 1024) {
        return $bytes . ' B';
    }
    $units = ['KB', 'MB', 'GB', 'TB'];
    $value = $bytes / 1024;
    $idx = 0;
    while ($value >= 1024 && $idx < count($units) - 1) {
        $value /= 1024;
        $idx++;
    }
    return number_format($value, $value >= 10 ? 1 : 2) . ' ' . $units[$idx];
}
?>
<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>Fabhosted Security - Malware and Virus Scanner</title>
  <link rel="stylesheet" href="assets/styles.css">
</head>
<body>
<?php if (!$isAuthenticated): ?>
  <main class="auth-shell">
    <section class="auth-card">
      <div class="auth-brand">Fabhosted Security</div>
      <h1><?= $needsInitialSetup ? 'Initial Administrator Setup' : 'Administrator Sign In' ?></h1>
      <p class="auth-subtitle">
        <?= $needsInitialSetup
            ? 'Create a password to protect your internal security scanner dashboard.'
            : 'Authenticate to access environment diagnostics, integrity baselines, and scans.' ?>
      </p>

      <?php if ($authError !== null): ?>
        <div class="alert alert-error" role="alert"><?= h($authError) ?></div>
      <?php endif; ?>

      <form method="post" class="auth-form">
        <input type="hidden" name="csrf_token" value="<?= h($csrfToken) ?>">
        <input type="hidden" name="auth_action" value="<?= $needsInitialSetup ? 'setup' : 'login' ?>">

        <label for="password">Password</label>
        <input id="password" name="password" type="password" required autocomplete="<?= $needsInitialSetup ? 'new-password' : 'current-password' ?>" minlength="8">

        <?php if ($needsInitialSetup): ?>
          <label for="confirm_password">Confirm Password</label>
          <input id="confirm_password" name="confirm_password" type="password" required autocomplete="new-password" minlength="8">
        <?php endif; ?>

        <button type="submit" class="btn btn-primary">
          <?= $needsInitialSetup ? 'Set Password & Enter Dashboard' : 'Sign In' ?>
        </button>
      </form>
      <p class="auth-meta">
        Runtime: PHP <?= h((string) $capabilities['php_version']) ?> · Storage: <?= h((string) $capabilities['storage_driver']) ?>
      </p>
    </section>
  </main>
<?php else: ?>
  <div class="app-shell" data-csrf="<?= h($csrfToken) ?>">
    <header class="topbar">
      <div class="topbar-brand">Fabhosted Security</div>
      <nav class="topbar-nav" aria-label="Primary">
        <a href="#overview">Capabilities</a>
        <a href="#scanner">Chunked Scan</a>
        <a href="#findings">Findings</a>
      </nav>
      <form method="post" class="topbar-action">
        <input type="hidden" name="csrf_token" value="<?= h($csrfToken) ?>">
        <input type="hidden" name="auth_action" value="logout">
        <button type="submit" class="btn btn-secondary">Sign Out</button>
      </form>
    </header>

    <main class="container">
      <section id="overview" class="panel">
        <div class="panel-header">
          <div>
            <h2>Environment Capability Detector</h2>
            <p class="muted">Active Mode: <strong id="active-mode"><?= h((string) $capabilities['active_mode']) ?></strong> · Storage: <strong id="storage-driver"><?= h((string) $capabilities['storage_driver']) ?></strong></p>
          </div>
        </div>
        <div class="cap-grid">
          <div class="cap-cell">
            <span class="cap-label">OS User &amp; Privileges</span>
            <span class="cap-val mono"><?= h((string) $capabilities['privileges']['user']) ?> (UID <?= h((string) ($capabilities['privileges']['uid'] ?? 'n/a')) ?>)</span>
          </div>
          <div class="cap-cell">
            <span class="cap-label">Shell Execution</span>
            <span class="cap-val mono">shell_exec: <?= $capabilities['functions']['shell_exec'] ? 'enabled' : 'disabled' ?> · proc_open: <?= $capabilities['functions']['proc_open'] ? 'enabled' : 'disabled' ?></span>
          </div>
          <div class="cap-cell">
            <span class="cap-label">PHP Resource Limits</span>
            <span class="cap-val mono">memory: <?= h((string) $capabilities['limits']['memory_limit']) ?> · max_exec: <?= h((string) $capabilities['limits']['max_execution_time']) ?>s</span>
          </div>
          <div class="cap-cell">
            <span class="cap-label">CLI Tool Probes</span>
            <span class="cap-val mono">clamscan: <?= $capabilities['cli_tools']['clamscan']['available'] ? 'found' : 'absent' ?> · wp: <?= $capabilities['cli_tools']['wp']['available'] ? 'found' : 'absent' ?></span>
          </div>
        </div>
      </section>

      <?php
        $health = $capabilities['system_health'] ?? [];
        $diskHealth = $health['disk'] ?? [];
        $memHealth = $health['memory'] ?? [];
        $phpHealth = $health['php'] ?? [];
        $phpExts = $phpHealth['extensions'] ?? [];
      ?>
      <section id="system-health" class="panel">
        <div class="panel-header">
          <div>
            <h2>System Health</h2>
            <p class="muted">Server disk usage, RAM availability, and PHP runtime environment details.</p>
          </div>
        </div>
        <div class="cap-grid">
          <div class="cap-cell">
            <span class="cap-label">Disk Usage</span>
            <span class="cap-val mono">
              <?= h(formatBytes($diskHealth['used_bytes'] ?? null)) ?> / <?= h(formatBytes($diskHealth['total_bytes'] ?? null)) ?>
              <?= isset($diskHealth['used_percent']) ? ' (' . h((string) $diskHealth['used_percent']) . '%)' : '' ?>
            </span>
            <div class="muted small">Free: <?= h(formatBytes($diskHealth['free_bytes'] ?? null)) ?></div>
          </div>
          <div class="cap-cell">
            <span class="cap-label">RAM Availability</span>
            <span class="cap-val mono">
              <?= h(formatBytes($memHealth['available_bytes'] ?? null)) ?> free / <?= h(formatBytes($memHealth['total_bytes'] ?? null)) ?>
              <?= isset($memHealth['available_percent']) ? ' (' . h((string) $memHealth['available_percent']) . '%)' : '' ?>
            </span>
            <div class="muted small">PHP limit: <?= h((string) ($memHealth['php_memory_limit'] ?? 'n/a')) ?> · RSS: <?= h(formatBytes($memHealth['php_memory_usage_bytes'] ?? null)) ?></div>
          </div>
          <div class="cap-cell">
            <span class="cap-label">PHP Version Details</span>
            <span class="cap-val mono">PHP <?= h((string) ($phpHealth['version'] ?? PHP_VERSION)) ?> (<?= h((string) ($phpHealth['sapi'] ?? PHP_SAPI)) ?>)</span>
            <div class="muted small">
              pdo_sqlite: <?= !empty($phpExts['pdo_sqlite']) ? 'on' : 'off' ?> · openssl: <?= !empty($phpExts['openssl']) ? 'on' : 'off' ?> · mbstring: <?= !empty($phpExts['mbstring']) ? 'on' : 'off' ?>
            </div>
          </div>
        </div>
      </section>

      <section id="scanner" class="panel">
        <div class="panel-header">
          <div>
            <h2>Chunked AJAX Scanner Engine</h2>
            <p class="muted">Excluded self directory: <span class="mono"><?= h((string) __DIR__) ?></span></p>
            <?php $activeExclusions = array_values(array_unique(array_merge((array) ($config['excluded_globs'] ?? []), (array) ($config['excluded_dirs'] ?? [])))); ?>
            <p class="muted small">Exclusion patterns (config.php): <span class="mono"><?= h($activeExclusions !== [] ? implode(', ', $activeExclusions) : 'None') ?></span></p>
          </div>
          <div class="actions-row">
            <button id="btn-baseline" type="button" class="btn btn-secondary">Update SHA-256 Baseline</button>
            <button id="btn-start-scan" type="button" class="btn btn-primary">Start Chunked Scan</button>
          </div>
        </div>

        <div class="controls-grid">
          <div>
            <label for="batch-size">Files Per Request (Batch Size)</label>
            <input id="batch-size" type="number" min="10" max="1000" value="<?= (int) ($config['default_batch_size'] ?? 150) ?>">
          </div>
          <div class="toggle-wrap">
            <label class="checkbox-label">
              <input id="toggle-clamav" type="checkbox" <?= empty($capabilities['clamav_hook_ready']) ? 'disabled' : '' ?>>
              <span>Run ClamAV on flagged directories (VPS Hook)</span>
            </label>
            <span class="muted small">
              <?= !empty($capabilities['clamav_hook_ready'])
                  ? 'ClamAV binary detected and shell_exec permitted.'
                  : 'Disabled in Shared/Safe Mode (requires shell_exec + clamscan).' ?>
            </span>
          </div>
        </div>

        <div class="progress-wrap">
          <div class="progress-meta">
            <span id="scan-status-text">Ready to scan</span>
            <span id="scan-counter" class="mono">0 / 0 files (0%)</span>
          </div>
          <div class="progress-track">
            <div id="scan-progress-bar" class="progress-fill" style="width: 0%"></div>
          </div>
          <p id="mail-alert-status" class="muted small" style="margin-top: 10px;">
            Email Alerts: <?= !empty($config['email_notifications_enabled'])
                ? 'Enabled -> ' . h((string) ($config['alert_email_to'] ?? '')) . ' (' . h((string) ($config['mail_driver'] ?? 'mail')) . ')'
                : 'Disabled in config.php (set email_notifications_enabled => true to enable)' ?>
          </p>
        </div>
      </section>

      <section id="findings" class="panel">
        <div class="panel-header">
          <div>
            <h2>Security Findings</h2>
            <p id="findings-summary" class="muted">Run a scan to inspect integrity, malware heuristics, permissions, and exposed files.</p>
          </div>
          <div class="actions-row">
            <select id="filter-category" aria-label="Filter by category">
              <option value="all">All Modules</option>
              <option value="malware">Malware Signatures</option>
              <option value="integrity">SHA-256 Integrity</option>
              <option value="permissions">Unsafe Permissions</option>
              <option value="exposed">Exposed Sensitive Files</option>
              <option value="clamav">ClamAV Hook</option>
            </select>
            <a id="export-json" href="?action=export_json" class="btn btn-secondary">Export JSON</a>
            <a id="export-csv" href="?action=export_csv" class="btn btn-secondary">Export CSV</a>
          </div>
        </div>

        <div class="table-wrap">
          <table>
            <thead>
              <tr>
                <th>Severity</th>
                <th>Module</th>
                <th>Rule</th>
                <th>File Path</th>
                <th>Detail</th>
              </tr>
            </thead>
            <tbody id="findings-tbody">
              <tr><td colspan="5" class="empty-cell">No findings loaded yet.</td></tr>
            </tbody>
          </table>
        </div>
      </section>
    </main>
  </div>
  <script src="assets/app.js"></script>
<?php endif; ?>
</body>
</html>
