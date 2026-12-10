import { useCallback, useEffect, useRef, useState } from 'react';
import { LoginScreen } from './components/LoginScreen';
import { Sidebar, type NavSection } from './components/Sidebar';
import { TopBar } from './components/TopBar';
import { OverviewScanView } from './components/OverviewScanView';
import { FindingsView } from './components/FindingsView';
import { BaselineView } from './components/BaselineView';
import { ScanAnalyticsView } from './components/ScanAnalyticsView';
import { CronScheduleView } from './components/CronScheduleView';
import { PhpSourceView } from './components/PhpSourceView';
import { DEFAULT_EXCLUSION_PATTERNS } from './scanner/glob';
import type {
  AlertNotificationConfig,
  BaselineMeta,
  EnvironmentProfile,
  HostCapabilities,
  PhpSourceFile,
  ScanAnalyticsPoint,
  ScanFinding,
  ScanHistoryItem,
  ScanJobSummary,
  SystemHealthReport,
} from './scanner/types';

interface AuthStatus {
  loading: boolean;
  needsSetup: boolean;
  envConfigured: boolean;
  storageDriver: string;
}

export default function App() {
  const [authStatus, setAuthStatus] = useState<AuthStatus>({
    loading: true,
    needsSetup: false,
    envConfigured: false,
    storageDriver: 'Detecting...',
  });
  // Session bearer token kept strictly in React memory (never persisted to localStorage)
  const [token, setToken] = useState<string | null>(null);

  const [activeSection, setActiveSection] = useState<NavSection>('overview');
  const [profile, setProfile] = useState<EnvironmentProfile>('live');
  const [capabilities, setCapabilities] = useState<HostCapabilities | null>(null);
  const [systemHealth, setSystemHealth] = useState<SystemHealthReport | null>(null);
  const [refreshingHealth, setRefreshingHealth] = useState<boolean>(false);
  const refreshingHealthRef = useRef<boolean>(false);
  const [autoRefreshHealth, setAutoRefreshHealth] = useState<boolean>(false);
  const [batchSize, setBatchSize] = useState<number>(150);
  const [useClamAv, setUseClamAv] = useState<boolean>(false);

  const [scanJob, setScanJob] = useState<ScanJobSummary | null>(null);
  const [scanning, setScanning] = useState<boolean>(false);
  const [findings, setFindings] = useState<ScanFinding[]>([]);
  const [recentScans, setRecentScans] = useState<ScanHistoryItem[]>([]);
  const [compareBaseline, setCompareBaseline] = useState<{
    scanId: string;
    findings: ScanFinding[];
  } | null>(null);
  const [loadingCompare, setLoadingCompare] = useState<boolean>(false);
  const [compareError, setCompareError] = useState<string | null>(null);
  const [scanAnalytics, setScanAnalytics] = useState<ScanAnalyticsPoint[]>([]);
  const [loadingAnalytics, setLoadingAnalytics] = useState<boolean>(false);
  const [baselineMeta, setBaselineMeta] = useState<BaselineMeta | null>(null);
  const [baselineFiles, setBaselineFiles] = useState<Array<{ file_path: string; sha256: string }>>([]);
  const [excludedSelfDir, setExcludedSelfDir] = useState<string>('php-scanner');
  const [defaultScanRoot, setDefaultScanRoot] = useState<string>('sample-site');
  const [phpFiles, setPhpFiles] = useState<PhpSourceFile[]>([]);
  const [wpPluginFiles, setWpPluginFiles] = useState<PhpSourceFile[]>([]);
  const [notificationConfig, setNotificationConfig] = useState<AlertNotificationConfig>({
    enabled: false,
    recipient: 'security@example.com',
    from: 'fabhosted-security@localhost',
    driver: 'mail',
    notify_on: 'completed',
  });
  const [exclusionPatterns, setExclusionPatterns] = useState<string[]>(DEFAULT_EXCLUSION_PATTERNS);
  const [errorBanner, setErrorBanner] = useState<string | null>(null);

  const authFetch = useCallback(
    async (url: string, init: RequestInit = {}) => {
      if (!token) throw new Error('Not authenticated');
      const headers = new Headers(init.headers || {});
      headers.set('Authorization', `Bearer ${token}`);
      if (init.body && !headers.has('Content-Type')) {
        headers.set('Content-Type', 'application/json');
      }
      const res = await fetch(url, { ...init, headers });
      if (res.status === 401) {
        setToken(null);
        throw new Error('Session expired. Please sign in again.');
      }
      return res;
    },
    [token],
  );

  const loadAuthStatus = useCallback(async () => {
    try {
      const res = await fetch('/api/auth/status');
      const data = await res.json();
      setAuthStatus({
        loading: false,
        needsSetup: Boolean(data.needsSetup),
        envConfigured: Boolean(data.envConfigured),
        storageDriver: data.storageDriver || 'JSON File Fallback',
      });
    } catch {
      setAuthStatus((prev) => ({ ...prev, loading: false }));
    }
  }, []);

  useEffect(() => {
    loadAuthStatus();
  }, [loadAuthStatus]);

  const loadWorkspaceData = useCallback(
    async (selectedProfile: EnvironmentProfile) => {
      if (!token) return;
      try {
        setErrorBanner(null);
        const [capRes, baseRes, phpRes] = await Promise.all([
          authFetch(`/api/capabilities?profile=${encodeURIComponent(selectedProfile)}`),
          authFetch('/api/baseline'),
          authFetch('/api/php-source'),
        ]);

        const capData = await capRes.json();
        setCapabilities(capData.capabilities);
        setSystemHealth(capData.system_health || null);
        setExcludedSelfDir(capData.excluded_self_dir || 'php-scanner');
        setDefaultScanRoot(capData.default_scan_root || 'sample-site');
        if (capData.notification_config) setNotificationConfig(capData.notification_config);
        if (Array.isArray(capData.exclusion_patterns)) setExclusionPatterns(capData.exclusion_patterns);
        if (Array.isArray(capData.recent_scans)) setRecentScans(capData.recent_scans);
        if (Array.isArray(capData.scan_analytics)) setScanAnalytics(capData.scan_analytics);
        if (capData.latest_scan) setScanJob(capData.latest_scan);
        if (Array.isArray(capData.latest_findings)) setFindings(capData.latest_findings);

        const baseData = await baseRes.json();
        setBaselineMeta(baseData.meta || null);
        setBaselineFiles(Array.isArray(baseData.files) ? baseData.files : []);

        const phpData = await phpRes.json();
        setPhpFiles(Array.isArray(phpData.files) ? phpData.files : []);
        setWpPluginFiles(Array.isArray(phpData.wp_plugin_files) ? phpData.wp_plugin_files : []);
      } catch (err: any) {
        setErrorBanner(err?.message || 'Failed to load scanner workspace.');
      }
    },
    [token, authFetch],
  );

  useEffect(() => {
    if (token) {
      loadWorkspaceData(profile);
    }
  }, [token, profile, loadWorkspaceData]);

  const handleProfileChange = async (nextProfile: EnvironmentProfile) => {
    setProfile(nextProfile);
    if (!token) return;
    try {
      const res = await authFetch(`/api/capabilities?profile=${encodeURIComponent(nextProfile)}`);
      const data = await res.json();
      setCapabilities(data.capabilities);
      setSystemHealth(data.system_health || null);
      if (!data.capabilities?.clamav_hook_ready) {
        setUseClamAv(false);
      }
    } catch {
      // ignore
    }
  };

  const handleRefreshHealth = useCallback(async () => {
    if (!token || refreshingHealthRef.current) return;
    refreshingHealthRef.current = true;
    setRefreshingHealth(true);
    try {
      const res = await authFetch(`/api/system-health?profile=${encodeURIComponent(profile)}`);
      const data = await res.json();
      if (res.ok && data.system_health) {
        setSystemHealth(data.system_health);
      }
    } catch {
      // ignore transient errors
    } finally {
      refreshingHealthRef.current = false;
      setRefreshingHealth(false);
    }
  }, [token, profile, authFetch]);

  const handleRefreshAnalytics = useCallback(async () => {
    if (!token) return;
    setLoadingAnalytics(true);
    try {
      const [analyticsRes, scansRes] = await Promise.all([
        authFetch('/api/analytics?limit=10'),
        authFetch('/api/scans?limit=25'),
      ]);
      const analyticsData = await analyticsRes.json();
      if (analyticsRes.ok && Array.isArray(analyticsData.series)) {
        setScanAnalytics(analyticsData.series);
      }
      const scansData = await scansRes.json();
      if (scansRes.ok && Array.isArray(scansData.scans)) {
        setRecentScans(scansData.scans);
      }
    } catch {
      // ignore transient errors
    } finally {
      setLoadingAnalytics(false);
    }
  }, [token, authFetch]);

  const handleCompareScan = useCallback(
    async (baselineScanId: string | null) => {
      const trimmed = baselineScanId?.trim() || '';
      if (!trimmed) {
        setCompareBaseline(null);
        setCompareError(null);
        return;
      }
      if (!token) return;
      setLoadingCompare(true);
      setCompareError(null);
      try {
        const res = await authFetch(
          `/api/scan/findings?scan_id=${encodeURIComponent(trimmed)}`,
        );
        const data = await res.json();
        if (!res.ok) {
          setCompareBaseline(null);
          setCompareError(data.error || `Scan job "${trimmed}" was not found.`);
          return;
        }
        setCompareBaseline({
          scanId: data.job?.scan_id || trimmed,
          findings: Array.isArray(data.findings) ? data.findings : [],
        });
      } catch (err: any) {
        setCompareBaseline(null);
        setCompareError(err?.message || 'Unable to load comparison scan findings.');
      } finally {
        setLoadingCompare(false);
      }
    },
    [token, authFetch],
  );

  const handleStartScan = async () => {
    if (!token || scanning) return;
    setScanning(true);
    setErrorBanner(null);
    setFindings([]);

    try {
      const startRes = await authFetch('/api/scan/start', {
        method: 'POST',
        body: JSON.stringify({
          batch_size: batchSize,
          use_clamav: useClamAv && Boolean(capabilities?.clamav_hook_ready),
          profile,
        }),
      });
      const startData = await startRes.json();
      if (!startRes.ok) throw new Error(startData.error || 'Failed to start scan');

      let currentJob: ScanJobSummary = startData.job;
      setScanJob(currentJob);
      if (Array.isArray(startData.findings)) {
        setFindings(startData.findings);
      }

      while (currentJob.status === 'running') {
        const chunkRes = await authFetch('/api/scan/chunk', {
          method: 'POST',
          body: JSON.stringify({ scan_id: currentJob.scan_id, profile }),
        });
        const chunkData = await chunkRes.json();
        if (!chunkRes.ok) throw new Error(chunkData.error || 'Chunk processing error');
        currentJob = chunkData.job;
        setScanJob(currentJob);
        setFindings(Array.isArray(chunkData.findings) ? chunkData.findings : []);
      }

      await handleRefreshAnalytics();
    } catch (err: any) {
      setErrorBanner(err?.message || 'Scan interrupted.');
    } finally {
      setScanning(false);
    }
  };

  const handleCreateBaseline = async () => {
    const res = await authFetch('/api/baseline/create', { method: 'POST' });
    const data = await res.json();
    if (res.ok) {
      setBaselineMeta(data.meta || null);
      setBaselineFiles(Array.isArray(data.files) ? data.files : []);
    }
  };

  const handleSimulateTamper = async (): Promise<string | null> => {
    const res = await authFetch('/api/baseline/simulate-tamper', { method: 'POST' });
    const data = await res.json();
    return res.ok ? data.message || 'Sample file modified.' : null;
  };

  const handleExport = async (format: 'json' | 'csv') => {
    if (!scanJob) return;
    const res = await authFetch(
      `/api/export?format=${format}&scan_id=${encodeURIComponent(scanJob.scan_id)}&profile=${encodeURIComponent(profile)}`,
    );
    if (!res.ok) return;
    const blob = await res.blob();
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = `fabhosted-security-report-${scanJob.scan_id}.${format}`;
    document.body.appendChild(link);
    link.click();
    link.remove();
    URL.revokeObjectURL(url);
  };

  const handleDownloadBundle = async () => {
    const res = await authFetch('/api/php-bundle/download');
    if (!res.ok) return;
    const blob = await res.blob();
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = 'fabhosted-security-php.tar.gz';
    document.body.appendChild(link);
    link.click();
    link.remove();
    URL.revokeObjectURL(url);
  };

  const handleDownloadWpPlugin = async () => {
    const res = await authFetch('/api/wp-plugin/download');
    if (!res.ok) return;
    const blob = await res.blob();
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = 'fabhosted-security-wp-plugin.zip';
    document.body.appendChild(link);
    link.click();
    link.remove();
    URL.revokeObjectURL(url);
  };

  const handleSaveNotificationConfig = async (
    nextConfig: AlertNotificationConfig,
  ): Promise<{ ok: boolean; error?: string }> => {
    try {
      const res = await authFetch('/api/settings/notifications', {
        method: 'POST',
        body: JSON.stringify(nextConfig),
      });
      const data = await res.json();
      if (!res.ok) {
        return { ok: false, error: data.error || 'Unable to save settings.' };
      }
      if (data.config) setNotificationConfig(data.config);
      return { ok: true };
    } catch (err: any) {
      return { ok: false, error: err?.message || 'Request failed.' };
    }
  };

  const handleSaveExclusionPatterns = async (
    patternsInput: string | string[],
  ): Promise<{ ok: boolean; patterns?: string[]; error?: string }> => {
    try {
      const res = await authFetch('/api/settings/exclusions', {
        method: 'POST',
        body: JSON.stringify({ patterns: patternsInput }),
      });
      const data = await res.json();
      if (!res.ok) {
        return { ok: false, error: data.error || 'Unable to save exclusion patterns.' };
      }
      if (Array.isArray(data.patterns)) {
        setExclusionPatterns(data.patterns);
        return { ok: true, patterns: data.patterns };
      }
      return { ok: true };
    } catch (err: any) {
      return { ok: false, error: err?.message || 'Request failed.' };
    }
  };

  const handleLogout = async () => {
    try {
      if (token) {
        await authFetch('/api/auth/logout', { method: 'POST' });
      }
    } catch {
      // ignore
    }
    setToken(null);
    await loadAuthStatus();
  };

  if (authStatus.loading) {
    return (
      <div className="min-h-screen bg-slate-50 flex items-center justify-center text-sm text-slate-600">
        Initializing security console...
      </div>
    );
  }

  if (!token) {
    return (
      <LoginScreen
        needsSetup={authStatus.needsSetup}
        envConfigured={authStatus.envConfigured}
        storageDriver={authStatus.storageDriver}
        onAuthenticated={(newToken) => {
          setToken(newToken);
          setAuthStatus((prev) => ({ ...prev, needsSetup: false }));
        }}
      />
    );
  }

  return (
    <div className="min-h-screen bg-slate-50 flex flex-col lg:flex-row">
      <Sidebar
        activeSection={activeSection}
        onSelectSection={setActiveSection}
        capabilities={capabilities}
        findingsCount={findings.length}
        analyticsCount={scanAnalytics.length}
        onLogout={handleLogout}
      />

      <div className="flex-1 min-w-0 flex flex-col">
        <TopBar
          activeSection={activeSection}
          scanning={scanning}
          onStartScan={handleStartScan}
          onLogout={handleLogout}
        />

        <main className="flex-1 p-6 lg:p-8 max-w-6xl w-full mx-auto">
          {errorBanner && (
            <div
              role="alert"
              className="mb-6 rounded-lg border border-red-200 bg-red-50 px-4 py-3 text-sm text-red-700"
            >
              {errorBanner}
            </div>
          )}

          {activeSection === 'overview' && (
            <OverviewScanView
              capabilities={capabilities}
              systemHealth={systemHealth}
              refreshingHealth={refreshingHealth}
              autoRefreshHealth={autoRefreshHealth}
              onToggleAutoRefreshHealth={setAutoRefreshHealth}
              onRefreshHealth={handleRefreshHealth}
              profile={profile}
              onChangeProfile={handleProfileChange}
              batchSize={batchSize}
              onChangeBatchSize={setBatchSize}
              useClamAv={useClamAv}
              onToggleClamAv={setUseClamAv}
              notificationConfig={notificationConfig}
              onSaveNotificationConfig={handleSaveNotificationConfig}
              exclusionPatterns={exclusionPatterns}
              onSaveExclusionPatterns={handleSaveExclusionPatterns}
              scanJob={scanJob}
              scanning={scanning}
              findings={findings}
              baseline={baselineMeta}
              excludedSelfDir={excludedSelfDir}
              defaultScanRoot={defaultScanRoot}
              onNavigateFindings={() => setActiveSection('findings')}
            />
          )}

          {activeSection === 'findings' && (
            <FindingsView
              findings={findings}
              scanJob={scanJob}
              recentScans={recentScans}
              compareBaseline={compareBaseline}
              loadingCompare={loadingCompare}
              compareError={compareError}
              onCompareScan={handleCompareScan}
              onExport={handleExport}
              onStartScan={handleStartScan}
              scanning={scanning}
            />
          )}

          {activeSection === 'baseline' && (
            <BaselineView
              meta={baselineMeta}
              files={baselineFiles}
              onCreateBaseline={handleCreateBaseline}
              onSimulateTamper={handleSimulateTamper}
            />
          )}

          {activeSection === 'analytics' && (
            <ScanAnalyticsView
              points={scanAnalytics}
              loading={loadingAnalytics}
              scanning={scanning}
              onRefresh={handleRefreshAnalytics}
              onStartScan={handleStartScan}
            />
          )}

          {activeSection === 'cron' && (
            <CronScheduleView
              capabilities={capabilities}
              defaultBatchSize={batchSize}
              excludedSelfDir={excludedSelfDir}
            />
          )}

          {activeSection === 'php-source' && (
            <PhpSourceView
              files={phpFiles}
              wpPluginFiles={wpPluginFiles}
              onDownloadBundle={handleDownloadBundle}
              onDownloadWpPlugin={handleDownloadWpPlugin}
            />
          )}
        </main>
      </div>
    </div>
  );
}
