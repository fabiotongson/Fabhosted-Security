<?php
/**
 * Plugin Name:       Fabhosted Security - Malware and Virus Scanner
 * Plugin URI:        https://fabhosted.example/security
 * Description:       Self-hosted WordPress malware, backdoor, unsafe file permission, exposed secret, and SHA-256 integrity scanner with chunked AJAX batches, WP-Cron automation, and remediation diffing.
 * Version:           1.0.0
 * Requires at least: 6.0
 * Requires PHP:      8.2
 * Author:            Fabhosted Security
 * License:           GPL-2.0-or-later
 * License URI:       https://www.gnu.org/licenses/gpl-2.0.html
 * Text Domain:       fabhosted-security
 */

declare(strict_types=1);

if (!defined('ABSPATH')) {
    exit;
}

define('FABHOSTED_SEC_VERSION', '1.0.0');
define('FABHOSTED_SEC_FILE', __FILE__);
define('FABHOSTED_SEC_DIR', plugin_dir_path(__FILE__));
define('FABHOSTED_SEC_URL', plugin_dir_url(__FILE__));
define('FABHOSTED_SEC_OPTION_SETTINGS', 'fabhosted_security_settings');
define('FABHOSTED_SEC_OPTION_BASELINE', 'fabhosted_security_baseline');
define('FABHOSTED_SEC_OPTION_SCAN_HISTORY', 'fabhosted_security_scan_history');
define('FABHOSTED_SEC_CRON_HOOK', 'fabhosted_security_cron_scan');

require_once FABHOSTED_SEC_DIR . 'includes/class-capability-detector.php';
require_once FABHOSTED_SEC_DIR . 'includes/class-detectors.php';
require_once FABHOSTED_SEC_DIR . 'includes/class-scanner-engine.php';
require_once FABHOSTED_SEC_DIR . 'includes/class-admin-page.php';

final class Fabhosted_Security_Plugin
{
    private static ?self $instance = null;
    private Fabhosted_Sec_Capability_Detector $capabilities;
    private Fabhosted_Sec_Scanner_Engine $engine;
    private Fabhosted_Sec_Admin_Page $admin;

    public static function instance(): self
    {
        if (self::$instance === null) {
            self::$instance = new self();
        }
        return self::$instance;
    }

    private function __construct()
    {
        $this->capabilities = new Fabhosted_Sec_Capability_Detector();
        $this->engine       = new Fabhosted_Sec_Scanner_Engine($this->capabilities);
        $this->admin        = new Fabhosted_Sec_Admin_Page($this->capabilities, $this->engine);

        add_action('init', [$this, 'register_cli']);
        add_action(FABHOSTED_SEC_CRON_HOOK, [$this, 'run_cron_scan']);
        add_filter('cron_schedules', [$this, 'register_cron_schedules']);

        $this->admin->register_hooks();
    }

    public static function activate(): void
    {
        if (get_option(FABHOSTED_SEC_OPTION_SETTINGS, null) === null) {
            update_option(
                FABHOSTED_SEC_OPTION_SETTINGS,
                [
                    'batch_size'         => 150,
                    'exclusion_patterns' => [
                        'node_modules/*',
                        '.git/objects/*',
                        'vendor/bin/*',
                        'cache/*.tmp',
                    ],
                    'alerts_enabled'     => false,
                    'alert_notify_on'    => 'completed',
                    'alert_recipient'    => (string) get_option('admin_email', ''),
                ],
                false
            );
        }
    }

    public static function deactivate(): void
    {
        wp_clear_scheduled_hook(FABHOSTED_SEC_CRON_HOOK);
    }

    /**
     * @param array<string, array<string, mixed>> $schedules
     * @return array<string, array<string, mixed>>
     */
    public function register_cron_schedules(array $schedules): array
    {
        if (!isset($schedules['fabhosted_six_hours'])) {
            $schedules['fabhosted_six_hours'] = [
                'interval' => 6 * HOUR_IN_SECONDS,
                'display'  => __('Every 6 Hours (Fabhosted Security)', 'fabhosted-security'),
            ];
        }
        return $schedules;
    }

    public function run_cron_scan(): void
    {
        $settings = $this->engine->get_settings();
        $batchSize = max(10, min(1000, (int) ($settings['batch_size'] ?? 150)));
        $job = $this->engine->start_scan($batchSize, false);
        $scanId = (string) ($job['scan_id'] ?? '');
        if ($scanId === '') {
            return;
        }
        while (($job['status'] ?? '') === 'running') {
            $result = $this->engine->process_next_chunk($scanId);
            $job = $result['job'];
        }
    }

    public function register_cli(): void
    {
        if (!defined('WP_CLI') || !WP_CLI || !class_exists('WP_CLI')) {
            return;
        }
        \WP_CLI::add_command('fabhosted-security', function (array $args, array $assocArgs): void {
            $subcommand = $args[0] ?? 'scan';
            if ($subcommand === 'baseline') {
                $meta = $this->engine->build_baseline();
                \WP_CLI::success(sprintf('Baseline captured: %d files hashed.', (int) $meta['file_count']));
                return;
            }
            $batchSize = isset($assocArgs['batch-size']) ? (int) $assocArgs['batch-size'] : 150;
            $useClam = isset($assocArgs['clamav']);
            $job = $this->engine->start_scan($batchSize, $useClam);
            $scanId = (string) $job['scan_id'];
            while (($job['status'] ?? '') === 'running') {
                $res = $this->engine->process_next_chunk($scanId);
                $job = $res['job'];
            }
            $record = $this->engine->get_scan_record($scanId);
            $findings = is_array($record['findings'] ?? null) ? $record['findings'] : [];
            \WP_CLI::log(sprintf(
                'Scan %s completed: %d files scanned, %d findings detected.',
                $scanId,
                (int) ($job['processed_files'] ?? 0),
                count($findings)
            ));
        });
    }
}

register_activation_hook(__FILE__, ['Fabhosted_Security_Plugin', 'activate']);
register_deactivation_hook(__FILE__, ['Fabhosted_Security_Plugin', 'deactivate']);

add_action('plugins_loaded', static function (): void {
    Fabhosted_Security_Plugin::instance();
});
