<?php
declare(strict_types=1);

if (!defined('ABSPATH')) {
    exit;
}

final class Fabhosted_Sec_Admin_Page
{
    private Fabhosted_Sec_Capability_Detector $capabilities;
    private Fabhosted_Sec_Scanner_Engine $engine;

    public function __construct(
        Fabhosted_Sec_Capability_Detector $capabilities,
        Fabhosted_Sec_Scanner_Engine $engine
    ) {
        $this->capabilities = $capabilities;
        $this->engine       = $engine;
    }

    public function register_hooks(): void
    {
        add_action('admin_menu', [$this, 'add_menu_page']);
        add_action('admin_enqueue_scripts', [$this, 'enqueue_assets']);

        add_action('wp_ajax_fabhosted_sec_start_scan', [$this, 'ajax_start_scan']);
        add_action('wp_ajax_fabhosted_sec_process_chunk', [$this, 'ajax_process_chunk']);
        add_action('wp_ajax_fabhosted_sec_build_baseline', [$this, 'ajax_build_baseline']);
        add_action('wp_ajax_fabhosted_sec_save_settings', [$this, 'ajax_save_settings']);
        add_action('wp_ajax_fabhosted_sec_save_schedule', [$this, 'ajax_save_schedule']);
        add_action('wp_ajax_fabhosted_sec_get_scan', [$this, 'ajax_get_scan']);
        add_action('wp_ajax_fabhosted_sec_system_health', [$this, 'ajax_system_health']);
    }

    public function add_menu_page(): void
    {
        add_menu_page(
            __('Fabhosted Security', 'fabhosted-security'),
            __('Fabhosted Security', 'fabhosted-security'),
            'manage_options',
            'fabhosted-security',
            [$this, 'render_page'],
            'dashicons-shield',
            81
        );
    }

    public function enqueue_assets(string $hookSuffix): void
    {
        if ($hookSuffix !== 'toplevel_page_fabhosted-security') {
            return;
        }

        wp_enqueue_style(
            'fabhosted-security-admin',
            FABHOSTED_SEC_URL . 'assets/admin.css',
            [],
            FABHOSTED_SEC_VERSION
        );
        wp_enqueue_script(
            'fabhosted-security-admin',
            FABHOSTED_SEC_URL . 'assets/admin.js',
            [],
            FABHOSTED_SEC_VERSION,
            true
        );

        $recent = $this->engine->get_recent_scan_summaries();
        $latestRecord = $recent !== [] ? $this->engine->get_scan_record((string) $recent[0]['scan_id']) : null;

        wp_localize_script('fabhosted-security-admin', 'fabhostedSecConfig', [
            'ajaxUrl'      => admin_url('admin-ajax.php'),
            'nonce'        => wp_create_nonce('fabhosted_security_nonce'),
            'capabilities' => $this->capabilities->detect(),
            'settings'     => $this->engine->get_settings(),
            'baselineMeta' => $this->engine->get_baseline_meta(),
            'recentScans'  => $recent,
            'latestScan'   => $latestRecord ? $latestRecord['job'] : null,
            'latestFindings' => $latestRecord ? $latestRecord['findings'] : [],
            'cronSchedule' => wp_get_schedule(FABHOSTED_SEC_CRON_HOOK) ?: 'disabled',
        ]);
    }

    public function render_page(): void
    {
        if (!current_user_can('manage_options')) {
            wp_die(esc_html__('You do not have permission to access Fabhosted Security.', 'fabhosted-security'));
        }
        $caps = $this->capabilities->detect();
        $settings = $this->engine->get_settings();
        $schedule = wp_get_schedule(FABHOSTED_SEC_CRON_HOOK) ?: 'disabled';
        ?>
        <div class="wrap fhsec-wrap">
            <div class="fhsec-header">
                <div>
                    <h1><?php echo esc_html__('Fabhosted Security - Malware and Virus Scanner', 'fabhosted-security'); ?></h1>
                    <p class="description">
                        <?php
                        echo esc_html(sprintf(
                            '%s · PHP %s · WordPress %s · Scan Root: %s',
                            (string) $caps['active_mode'],
                            (string) $caps['php_version'],
                            (string) $caps['wp_version'],
                            ABSPATH
                        ));
                        ?>
                    </p>
                </div>
                <div class="fhsec-header-actions">
                    <button type="button" id="fhsec-start-scan" class="button button-primary">
                        <?php echo esc_html__('Start Chunked Scan', 'fabhosted-security'); ?>
                    </button>
                    <button type="button" id="fhsec-build-baseline" class="button">
                        <?php echo esc_html__('Update SHA-256 Baseline', 'fabhosted-security'); ?>
                    </button>
                </div>
            </div>

            <div class="fhsec-card">
                <div class="fhsec-card-header">
                    <h2><?php echo esc_html__('System Health & Chunked Scan Progress', 'fabhosted-security'); ?></h2>
                    <div class="fhsec-inline-controls">
                        <label>
                            <input type="checkbox" id="fhsec-auto-refresh" />
                            <?php echo esc_html__('Auto-refresh (30s)', 'fabhosted-security'); ?>
                        </label>
                        <button type="button" id="fhsec-refresh-health" class="button button-small">
                            <?php echo esc_html__('Refresh Health', 'fabhosted-security'); ?>
                        </button>
                    </div>
                </div>
                <div id="fhsec-health-summary" class="fhsec-metrics"></div>
                <div class="fhsec-progress-box">
                    <div class="fhsec-progress-meta">
                        <span id="fhsec-scan-status"><?php echo esc_html__('Ready to scan', 'fabhosted-security'); ?></span>
                        <span id="fhsec-scan-counts" class="fhsec-mono">0 / 0 files (0%)</span>
                    </div>
                    <div class="fhsec-progress-track">
                        <div id="fhsec-progress-bar" class="fhsec-progress-fill" style="width:0%"></div>
                    </div>
                </div>
            </div>

            <div class="fhsec-card">
                <div class="fhsec-card-header">
                    <h2><?php echo esc_html__('Findings & Remediation Comparison', 'fabhosted-security'); ?></h2>
                    <div class="fhsec-inline-controls">
                        <input type="search" id="fhsec-search" placeholder="<?php echo esc_attr__('Search path, rule ID...', 'fabhosted-security'); ?>" />
                        <select id="fhsec-severity-filter">
                            <option value="all"><?php echo esc_html__('All Severities', 'fabhosted-security'); ?></option>
                            <option value="critical"><?php echo esc_html__('Critical', 'fabhosted-security'); ?></option>
                            <option value="high"><?php echo esc_html__('High', 'fabhosted-security'); ?></option>
                            <option value="medium"><?php echo esc_html__('Medium', 'fabhosted-security'); ?></option>
                            <option value="info"><?php echo esc_html__('Info', 'fabhosted-security'); ?></option>
                        </select>
                        <select id="fhsec-compare-select">
                            <option value=""><?php echo esc_html__('Compare against previous scan...', 'fabhosted-security'); ?></option>
                        </select>
                        <button type="button" id="fhsec-export-json" class="button button-small"><?php echo esc_html__('Export JSON', 'fabhosted-security'); ?></button>
                    </div>
                </div>
                <div id="fhsec-diff-summary" class="fhsec-diff-summary" hidden></div>
                <table class="widefat striped fhsec-table">
                    <thead>
                        <tr>
                            <th><?php echo esc_html__('Severity', 'fabhosted-security'); ?></th>
                            <th id="fhsec-diff-col" hidden><?php echo esc_html__('Remediation', 'fabhosted-security'); ?></th>
                            <th><?php echo esc_html__('Module', 'fabhosted-security'); ?></th>
                            <th><?php echo esc_html__('Rule', 'fabhosted-security'); ?></th>
                            <th><?php echo esc_html__('File Path', 'fabhosted-security'); ?></th>
                            <th><?php echo esc_html__('Finding', 'fabhosted-security'); ?></th>
                        </tr>
                    </thead>
                    <tbody id="fhsec-findings-body">
                        <tr><td colspan="6"><?php echo esc_html__('No scan findings loaded yet.', 'fabhosted-security'); ?></td></tr>
                    </tbody>
                </table>
            </div>

            <div class="fhsec-card">
                <h2><?php echo esc_html__('Scanner Settings, Email Alerts & WP-Cron Schedule', 'fabhosted-security'); ?></h2>
                <form id="fhsec-settings-form" class="fhsec-form-grid">
                    <div>
                        <label for="fhsec-batch-size"><strong><?php echo esc_html__('Batch Size (Files per AJAX chunk)', 'fabhosted-security'); ?></strong></label><br />
                        <input type="number" id="fhsec-batch-size" min="5" max="1000" value="<?php echo esc_attr((string) $settings['batch_size']); ?>" />
                    </div>
                    <div>
                        <label>
                            <input type="checkbox" id="fhsec-alerts-enabled" <?php checked(!empty($settings['alerts_enabled'])); ?> />
                            <strong><?php echo esc_html__('Enable email notifications for completed scans', 'fabhosted-security'); ?></strong>
                        </label><br />
                        <input type="email" id="fhsec-alert-recipient" class="regular-text" value="<?php echo esc_attr((string) $settings['alert_recipient']); ?>" placeholder="security@example.com" />
                        <select id="fhsec-alert-scope">
                            <option value="completed" <?php selected($settings['alert_notify_on'], 'completed'); ?>><?php echo esc_html__('Every completed scan', 'fabhosted-security'); ?></option>
                            <option value="critical" <?php selected($settings['alert_notify_on'], 'critical'); ?>><?php echo esc_html__('Critical findings only', 'fabhosted-security'); ?></option>
                        </select>
                    </div>
                    <div class="fhsec-full-row">
                        <label for="fhsec-exclusions"><strong><?php echo esc_html__('Exclusion Glob Patterns (one per line)', 'fabhosted-security'); ?></strong></label><br />
                        <textarea id="fhsec-exclusions" rows="4" class="large-text code"><?php echo esc_textarea(implode("\n", $settings['exclusion_patterns'])); ?></textarea>
                    </div>
                    <div class="fhsec-full-row fhsec-inline-controls">
                        <button type="submit" class="button button-primary"><?php echo esc_html__('Save Scanner Settings', 'fabhosted-security'); ?></button>
                        <label for="fhsec-cron-recurrence"><strong><?php echo esc_html__('WP-Cron Schedule:', 'fabhosted-security'); ?></strong></label>
                        <select id="fhsec-cron-recurrence">
                            <option value="disabled" <?php selected($schedule, 'disabled'); ?>><?php echo esc_html__('Disabled', 'fabhosted-security'); ?></option>
                            <option value="hourly" <?php selected($schedule, 'hourly'); ?>><?php echo esc_html__('Hourly', 'fabhosted-security'); ?></option>
                            <option value="fabhosted_six_hours" <?php selected($schedule, 'fabhosted_six_hours'); ?>><?php echo esc_html__('Every 6 Hours', 'fabhosted-security'); ?></option>
                            <option value="daily" <?php selected($schedule, 'daily'); ?>><?php echo esc_html__('Daily', 'fabhosted-security'); ?></option>
                            <option value="weekly" <?php selected($schedule, 'weekly'); ?>><?php echo esc_html__('Weekly', 'fabhosted-security'); ?></option>
                        </select>
                        <button type="button" id="fhsec-save-schedule" class="button"><?php echo esc_html__('Update WP-Cron', 'fabhosted-security'); ?></button>
                        <span id="fhsec-settings-status" class="fhsec-status-msg"></span>
                    </div>
                </form>
            </div>
        </div>
        <?php
    }

    private function guard_ajax(): void
    {
        if (!current_user_can('manage_options')) {
            wp_send_json_error(['message' => 'Unauthorized'], 403);
        }
        check_ajax_referer('fabhosted_security_nonce', 'nonce');
    }

    public function ajax_start_scan(): void
    {
        $this->guard_ajax();
        $batchSize = isset($_POST['batch_size']) ? (int) $_POST['batch_size'] : 150;
        $useClam   = !empty($_POST['use_clamav']);
        $job       = $this->engine->start_scan($batchSize, $useClam);
        $record    = $this->engine->get_scan_record((string) $job['scan_id']);
        wp_send_json_success([
            'job'         => $job,
            'findings'    => $record ? $record['findings'] : [],
            'recentScans' => $this->engine->get_recent_scan_summaries(),
        ]);
    }

    public function ajax_process_chunk(): void
    {
        $this->guard_ajax();
        $scanId = isset($_POST['scan_id']) ? sanitize_text_field(wp_unslash((string) $_POST['scan_id'])) : '';
        if ($scanId === '') {
            wp_send_json_error(['message' => 'Missing scan_id'], 400);
        }
        try {
            $res = $this->engine->process_next_chunk($scanId);
            wp_send_json_success([
                'job'         => $res['job'],
                'findings'    => $res['findings'],
                'recentScans' => $this->engine->get_recent_scan_summaries(),
            ]);
        } catch (\Throwable $e) {
            wp_send_json_error(['message' => $e->getMessage()], 404);
        }
    }

    public function ajax_build_baseline(): void
    {
        $this->guard_ajax();
        $meta = $this->engine->build_baseline();
        wp_send_json_success(['meta' => $meta]);
    }

    public function ajax_save_settings(): void
    {
        $this->guard_ajax();
        $saved = $this->engine->save_settings([
            'batch_size'         => isset($_POST['batch_size']) ? (int) $_POST['batch_size'] : 150,
            'alerts_enabled'     => !empty($_POST['alerts_enabled']),
            'alert_notify_on'    => isset($_POST['alert_notify_on']) ? sanitize_text_field(wp_unslash((string) $_POST['alert_notify_on'])) : 'completed',
            'alert_recipient'    => isset($_POST['alert_recipient']) ? sanitize_email(wp_unslash((string) $_POST['alert_recipient'])) : '',
            'exclusion_patterns' => isset($_POST['exclusion_patterns']) ? sanitize_textarea_field(wp_unslash((string) $_POST['exclusion_patterns'])) : '',
        ]);
        wp_send_json_success(['settings' => $saved]);
    }

    public function ajax_save_schedule(): void
    {
        $this->guard_ajax();
        $recurrence = isset($_POST['recurrence']) ? sanitize_key(wp_unslash((string) $_POST['recurrence'])) : 'disabled';
        wp_clear_scheduled_hook(FABHOSTED_SEC_CRON_HOOK);
        $allowed = ['hourly', 'fabhosted_six_hours', 'daily', 'weekly'];
        if (in_array($recurrence, $allowed, true)) {
            wp_schedule_event(time() + 60, $recurrence, FABHOSTED_SEC_CRON_HOOK);
        } else {
            $recurrence = 'disabled';
        }
        wp_send_json_success(['recurrence' => $recurrence]);
    }

    public function ajax_get_scan(): void
    {
        $this->guard_ajax();
        $scanId = isset($_POST['scan_id']) ? sanitize_text_field(wp_unslash((string) $_POST['scan_id'])) : '';
        $record = $this->engine->get_scan_record($scanId);
        if ($record === null) {
            wp_send_json_error(['message' => 'Scan job not found'], 404);
        }
        wp_send_json_success([
            'job'      => $record['job'],
            'findings' => $record['findings'],
        ]);
    }

    public function ajax_system_health(): void
    {
        $this->guard_ajax();
        wp_send_json_success(['system_health' => $this->capabilities->collect_system_health()]);
    }
}
