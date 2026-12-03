export type EnvironmentMode = 'Shared/Safe Mode' | 'VPS/Elevated Mode';
export type EnvironmentProfile = 'live' | 'shared_sim' | 'vps_sim';
export type FindingCategory = 'malware' | 'integrity' | 'permissions' | 'exposed' | 'clamav';
export type FindingSeverity = 'critical' | 'high' | 'medium' | 'info';

export interface HostCapabilities {
  profile: EnvironmentProfile;
  php_version: string;
  os: string;
  sapi: string;
  active_mode: EnvironmentMode;
  storage_driver: 'SQLite (PDO)' | 'JSON File Fallback';
  pdo_sqlite: boolean;
  disable_functions: string[];
  functions: {
    shell_exec: boolean;
    proc_open: boolean;
    exec: boolean;
  };
  privileges: {
    user: string;
    uid: number | null;
    is_root: boolean;
  };
  limits: {
    memory_limit: string;
    max_execution_time: number;
    upload_max_filesize: string;
  };
  cli_tools: {
    clamscan: { available: boolean; path: string | null };
    wp: { available: boolean; path: string | null };
  };
  clamav_hook_ready: boolean;
}

export interface ScanFinding {
  id: string;
  scan_id: string;
  category: FindingCategory;
  severity: FindingSeverity;
  file_path: string;
  rule_id: string;
  title: string;
  detail: string;
  line_number: number | null;
  snippet: string | null;
  file_perms: string | null;
  sha256: string | null;
  detected_at: string;
}

export type AlertTriggerMode = 'completed' | 'critical';

export interface AlertNotificationConfig {
  enabled: boolean;
  recipient: string;
  from: string;
  driver: 'mail' | 'smtp';
  notify_on?: AlertTriggerMode;
}

export interface AlertNotificationResult {
  enabled: boolean;
  triggered: boolean;
  sent: boolean;
  driver: 'mail' | 'smtp';
  recipient: string;
  critical_count: number;
  message: string;
  sent_at: string | null;
  subject?: string;
  report_preview?: string;
}

export interface ScanJobSummary {
  scan_id: string;
  status: 'running' | 'completed';
  scan_root: string;
  excluded_self_dir: string;
  batch_size: number;
  cursor_offset: number;
  processed_files: number;
  total_files: number;
  progress_percent: number;
  batch_number: number;
  use_clamav: boolean;
  excluded_patterns?: string[];
  last_batch_findings: number;
  clamav_summary: {
    executed: boolean;
    scanned_dirs: string[];
    infected_files: Array<{ path: string; signature: string }>;
    raw_exit_notes: string;
  } | null;
  alert_notification: AlertNotificationResult | null;
  started_at: string;
  finished_at: string | null;
}

export interface BaselineMeta {
  scan_root: string;
  file_count: number;
  created_at: string;
}

export interface PhpSourceFile {
  path: string;
  name: string;
  size: number;
  content: string;
}

export type HealthStatus = 'healthy' | 'warning' | 'critical' | 'unavailable';

export interface SystemHealthReport {
  collected_at: string;
  profile: EnvironmentProfile;
  disk: {
    mount_path: string;
    total_bytes: number | null;
    free_bytes: number | null;
    used_bytes: number | null;
    used_percent: number | null;
    status: HealthStatus;
  };
  memory: {
    total_bytes: number;
    available_bytes: number;
    used_bytes: number;
    available_percent: number;
    used_percent: number;
    php_memory_limit: string;
    process_rss_bytes: number;
    status: HealthStatus;
  };
  php: {
    version: string;
    sapi: string;
    binary_available: boolean;
    binary_path: string | null;
    max_execution_time: number;
    upload_max_filesize: string;
    extensions: {
      pdo_sqlite: boolean;
      openssl: boolean;
      mbstring: boolean;
      curl: boolean;
      posix: boolean;
      opcache: boolean;
    };
  };
}

export interface ScanAnalyticsPoint {
  scan_id: string;
  short_label: string;
  started_at: string;
  finished_at: string | null;
  status: 'running' | 'completed';
  processed_files: number;
  total_files: number;
  total_threats: number;
  critical_count: number;
  high_count: number;
  medium_count: number;
  info_count: number;
  malware_count: number;
  integrity_count: number;
  permissions_count: number;
  exposed_count: number;
  clamav_count: number;
}

export interface ThreatTrendSummary {
  total_scans: number;
  latest_threats: number;
  previous_threats: number | null;
  delta_threats: number;
  average_threats: number;
  peak_threats: number;
  peak_scan_id: string | null;
  latest_critical: number;
  direction: 'up' | 'down' | 'flat' | 'insufficient';
}

export type FindingDiffStatus = 'new' | 'resolved' | 'unchanged';

export interface AnnotatedFinding extends ScanFinding {
  diff_status: FindingDiffStatus;
}

export interface FindingsComparisonResult {
  current_scan_id: string | null;
  baseline_scan_id: string;
  new_count: number;
  resolved_count: number;
  unchanged_count: number;
  entries: AnnotatedFinding[];
}

export interface ScanHistoryItem {
  scan_id: string;
  status: 'running' | 'completed';
  started_at: string;
  finished_at: string | null;
  processed_files: number;
  total_files: number;
  total_threats: number;
  critical_count: number;
}


