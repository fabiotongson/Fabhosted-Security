<?php
declare(strict_types=1);

if (!defined('WP_UNINSTALL_PLUGIN')) {
    exit;
}

$history = get_option('fabhosted_security_scan_history', []);
if (is_array($history)) {
    foreach ($history as $scanId) {
        delete_option('fabhosted_sec_scan_' . preg_replace('/[^a-zA-Z0-9_-]/', '', (string) $scanId));
    }
}

delete_option('fabhosted_security_settings');
delete_option('fabhosted_security_baseline');
delete_option('fabhosted_security_scan_history');
wp_clear_scheduled_hook('fabhosted_security_cron_scan');
