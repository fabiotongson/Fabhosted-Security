<?php
declare(strict_types=1);

if (!defined('FABHOSTED_SCANNER_ENTRY')) {
    http_response_code(403);
    exit('Direct access forbidden.');
}

/**
 * Fabhosted Security - Malware and Virus Scanner Configuration.
 *
 * Security recommendation: Move this file outside your web root (e.g. ../fabhosted-config.php)
 * or rely on .htaccess / Nginx deny rules alongside the FABHOSTED_SCANNER_ENTRY guard above.
 */
return [
    // Default password hash is null -> triggers first-run password setup screen on login.
    // Once set via the setup screen or CLI (`php -r "echo password_hash('...', PASSWORD_DEFAULT);"`),
    // paste the hash here or allow storage/auth.json to manage it when writable.
    'admin_password_hash' => '',

    // Directory to scan. Defaults to parent of the scanner directory (typically public_html).
    // The scanner's own directory is ALWAYS excluded automatically.
    'scan_root' => realpath(__DIR__ . '/..') ?: dirname(__DIR__),

    // Default files processed per AJAX chunk request to avoid max_execution_time timeouts.
    'default_batch_size' => 150,

    // Maximum file size (bytes) read into memory for heuristic malware scanning (default 2 MB).
    'max_scan_file_bytes' => 2 * 1024 * 1024,

    // Directories or glob patterns to skip during recursive traversal (e.g. 'node_modules/*', 'cache/*.tmp').
    'excluded_dirs' => [
        'node_modules',
        '.git/objects',
        'vendor/bin',
        'cache',
    ],
    'excluded_globs' => [
        'node_modules/*',
        '.git/objects/*',
        'vendor/bin/*',
        'cache/*.tmp',
    ],

    // Storage directory for SQLite database and JSON fallback state.
    'storage_dir' => __DIR__ . '/storage',

    // Session cookie lifetime in seconds.
    'session_ttl' => 3600 * 8,

    // Security Alert Email Notifications
    'email_notifications_enabled' => false,
    'email_notify_on' => 'completed', // 'completed' (every finished scan) or 'critical' (critical findings only)
    'alert_email_to' => 'security@example.com',
    'alert_email_from' => 'fabhosted-security@localhost',
    'mail_driver' => 'mail', // 'mail' (PHP mail()) or 'smtp'
    'smtp' => [
        'host' => '',
        'port' => 587,
        'encryption' => 'tls', // 'tls', 'ssl', or 'none'
        'username' => '',
        'password' => '',
    ],
];
