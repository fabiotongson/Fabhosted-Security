import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import { formatBytes } from './systemHealthFormat';
import type {
  EnvironmentProfile,
  HealthStatus,
  HostCapabilities,
  SystemHealthReport,
} from './types';

export { formatBytes };

export function classifyHealthStatus(
  usedPercent: number | null,
  warnThreshold = 80,
  critThreshold = 92,
): HealthStatus {
  if (usedPercent === null || !Number.isFinite(usedPercent)) {
    return 'unavailable';
  }
  if (usedPercent >= critThreshold) {
    return 'critical';
  }
  if (usedPercent >= warnThreshold) {
    return 'warning';
  }
  return 'healthy';
}

export function parseProcMemInfo(
  content: string,
): { totalBytes: number; availableBytes: number } | null {
  if (!content) return null;
  const totalMatch = content.match(/^MemTotal:\s+(\d+)\s+kB/m);
  if (!totalMatch) return null;

  const totalKb = Number(totalMatch[1]);
  if (!Number.isFinite(totalKb) || totalKb <= 0) return null;

  const availMatch = content.match(/^MemAvailable:\s+(\d+)\s+kB/m);
  if (availMatch) {
    const availKb = Number(availMatch[1]);
    if (Number.isFinite(availKb) && availKb >= 0) {
      return {
        totalBytes: totalKb * 1024,
        availableBytes: Math.min(totalKb, availKb) * 1024,
      };
    }
  }

  const freeMatch = content.match(/^MemFree:\s+(\d+)\s+kB/m);
  const buffersMatch = content.match(/^Buffers:\s+(\d+)\s+kB/m);
  const cachedMatch = content.match(/^Cached:\s+(\d+)\s+kB/m);
  if (freeMatch) {
    const freeKb =
      Number(freeMatch[1]) +
      (buffersMatch ? Number(buffersMatch[1]) : 0) +
      (cachedMatch ? Number(cachedMatch[1]) : 0);
    return {
      totalBytes: totalKb * 1024,
      availableBytes: Math.min(totalKb, freeKb) * 1024,
    };
  }

  return null;
}

function readLiveDiskStats(targetPath: string): {
  totalBytes: number | null;
  freeBytes: number | null;
  usedBytes: number | null;
  usedPercent: number | null;
} {
  try {
    const statFsFn = (fs as unknown as {
      statfsSync?: (p: string) => { bsize: number; blocks: number; bavail: number; bfree?: number };
    }).statfsSync;
    if (typeof statFsFn !== 'function') {
      return { totalBytes: null, freeBytes: null, usedBytes: null, usedPercent: null };
    }
    const stats = statFsFn(targetPath);
    const bsize = Number(stats.bsize || 0);
    const blocks = Number(stats.blocks || 0);
    const bavail = Number(stats.bavail ?? stats.bfree ?? 0);
    if (bsize <= 0 || blocks <= 0) {
      return { totalBytes: null, freeBytes: null, usedBytes: null, usedPercent: null };
    }
    const totalBytes = bsize * blocks;
    const freeBytes = Math.min(totalBytes, bsize * bavail);
    const usedBytes = Math.max(0, totalBytes - freeBytes);
    const usedPercent = totalBytes > 0 ? Math.round((usedBytes / totalBytes) * 1000) / 10 : 0;
    return { totalBytes, freeBytes, usedBytes, usedPercent };
  } catch {
    return { totalBytes: null, freeBytes: null, usedBytes: null, usedPercent: null };
  }
}

function readLiveMemoryStats(): { totalBytes: number; availableBytes: number } {
  try {
    if (process.platform === 'linux' && fs.existsSync('/proc/meminfo')) {
      const parsed = parseProcMemInfo(fs.readFileSync('/proc/meminfo', 'utf8'));
      if (parsed) return parsed;
    }
  } catch {
    // Fallback to os.totalmem / os.freemem
  }
  return {
    totalBytes: os.totalmem(),
    availableBytes: os.freemem(),
  };
}

function probeLivePhpVersion(): {
  available: boolean;
  path: string | null;
  version: string;
} {
  try {
    const phpPath = execFileSync('which', ['php'], { encoding: 'utf8', timeout: 1000 }).trim();
    if (!phpPath) {
      return {
        available: false,
        path: null,
        version: '8.2+ Target (PHP CLI not installed on preview container)',
      };
    }
    const ver = execFileSync(phpPath, ['-r', 'echo PHP_VERSION;'], {
      encoding: 'utf8',
      timeout: 1500,
    }).trim();
    return {
      available: true,
      path: phpPath,
      version: ver || '8.2+',
    };
  } catch {
    return {
      available: false,
      path: null,
      version: '8.2+ Target (PHP CLI not installed on preview container)',
    };
  }
}

export function collectSystemHealth(
  profile: EnvironmentProfile,
  scanRoot: string,
  capabilities: HostCapabilities,
): SystemHealthReport {
  const collectedAt = new Date().toISOString();
  const processRss = process.memoryUsage().rss;

  if (profile === 'shared_sim') {
    const diskTotal = 50 * 1024 * 1024 * 1024;
    const diskUsed = 31.5 * 1024 * 1024 * 1024;
    const diskFree = diskTotal - diskUsed;
    const diskPct = 63.0;

    const memTotal = 2 * 1024 * 1024 * 1024;
    const memAvail = 768 * 1024 * 1024;
    const memUsed = memTotal - memAvail;
    const memUsedPct = 62.5;

    return {
      collected_at: collectedAt,
      profile,
      disk: {
        mount_path: '/home/cpanel_user1042/public_html',
        total_bytes: diskTotal,
        free_bytes: diskFree,
        used_bytes: diskUsed,
        used_percent: diskPct,
        status: classifyHealthStatus(diskPct),
      },
      memory: {
        total_bytes: memTotal,
        available_bytes: memAvail,
        used_bytes: memUsed,
        available_percent: 37.5,
        used_percent: memUsedPct,
        php_memory_limit: capabilities.limits.memory_limit,
        process_rss_bytes: processRss,
        status: classifyHealthStatus(memUsedPct),
      },
      php: {
        version: '8.2.24',
        sapi: capabilities.sapi,
        binary_available: false,
        binary_path: null,
        max_execution_time: capabilities.limits.max_execution_time,
        upload_max_filesize: capabilities.limits.upload_max_filesize,
        extensions: {
          pdo_sqlite: false,
          openssl: true,
          mbstring: true,
          curl: true,
          posix: false,
          opcache: true,
        },
      },
    };
  }

  if (profile === 'vps_sim') {
    const diskTotal = 160 * 1024 * 1024 * 1024;
    const diskUsed = 48.2 * 1024 * 1024 * 1024;
    const diskFree = diskTotal - diskUsed;
    const diskPct = 30.1;

    const memTotal = 8 * 1024 * 1024 * 1024;
    const memAvail = 5.4 * 1024 * 1024 * 1024;
    const memUsed = memTotal - memAvail;
    const memUsedPct = 32.5;

    return {
      collected_at: collectedAt,
      profile,
      disk: {
        mount_path: '/var/www/html',
        total_bytes: diskTotal,
        free_bytes: diskFree,
        used_bytes: diskUsed,
        used_percent: diskPct,
        status: classifyHealthStatus(diskPct),
      },
      memory: {
        total_bytes: memTotal,
        available_bytes: memAvail,
        used_bytes: memUsed,
        available_percent: 67.5,
        used_percent: memUsedPct,
        php_memory_limit: capabilities.limits.memory_limit,
        process_rss_bytes: processRss,
        status: classifyHealthStatus(memUsedPct),
      },
      php: {
        version: '8.3.12',
        sapi: capabilities.sapi,
        binary_available: true,
        binary_path: '/usr/bin/php',
        max_execution_time: capabilities.limits.max_execution_time,
        upload_max_filesize: capabilities.limits.upload_max_filesize,
        extensions: {
          pdo_sqlite: true,
          openssl: true,
          mbstring: true,
          curl: true,
          posix: true,
          opcache: true,
        },
      },
    };
  }

  // Live server host telemetry
  const disk = readLiveDiskStats(scanRoot);
  const mem = readLiveMemoryStats();
  const memUsed = Math.max(0, mem.totalBytes - mem.availableBytes);
  const memUsedPct =
    mem.totalBytes > 0 ? Math.round((memUsed / mem.totalBytes) * 1000) / 10 : 0;
  const memAvailPct = Math.round((100 - memUsedPct) * 10) / 10;
  const phpProbe = probeLivePhpVersion();

  return {
    collected_at: collectedAt,
    profile: 'live',
    disk: {
      mount_path: scanRoot,
      total_bytes: disk.totalBytes,
      free_bytes: disk.freeBytes,
      used_bytes: disk.usedBytes,
      used_percent: disk.usedPercent,
      status: classifyHealthStatus(disk.usedPercent),
    },
    memory: {
      total_bytes: mem.totalBytes,
      available_bytes: mem.availableBytes,
      used_bytes: memUsed,
      available_percent: memAvailPct,
      used_percent: memUsedPct,
      php_memory_limit: capabilities.limits.memory_limit,
      process_rss_bytes: processRss,
      status: classifyHealthStatus(memUsedPct),
    },
    php: {
      version: phpProbe.version,
      sapi: capabilities.sapi,
      binary_available: phpProbe.available,
      binary_path: phpProbe.path,
      max_execution_time: capabilities.limits.max_execution_time,
      upload_max_filesize: capabilities.limits.upload_max_filesize,
      extensions: {
        pdo_sqlite: capabilities.pdo_sqlite,
        openssl: true,
        mbstring: true,
        curl: true,
        posix: capabilities.privileges.uid !== null,
        opcache: false,
      },
    },
  };
}
