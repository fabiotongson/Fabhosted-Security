import { execFileSync } from 'node:child_process';
import os from 'node:os';
import type { EnvironmentProfile, HostCapabilities } from './types';

function probeBinary(name: string): string | null {
  if (!/^[a-zA-Z0-9_-]+$/.test(name)) {
    return null;
  }
  try {
    const out = execFileSync('which', [name], { encoding: 'utf8', timeout: 1000 }).trim();
    return out || null;
  } catch {
    return null;
  }
}

export function detectCapabilities(
  profile: EnvironmentProfile = 'live',
  storageDriver: 'SQLite (PDO)' | 'JSON File Fallback' = 'SQLite (PDO)',
): HostCapabilities {
  if (profile === 'shared_sim') {
    return {
      profile: 'shared_sim',
      php_version: '8.2.24 (cPanel Shared Profile)',
      os: `Linux (${os.release()})`,
      sapi: 'litespeed',
      active_mode: 'Shared/Safe Mode',
      storage_driver: 'JSON File Fallback',
      pdo_sqlite: false,
      disable_functions: ['shell_exec', 'proc_open', 'exec', 'passthru', 'system'],
      functions: {
        shell_exec: false,
        proc_open: false,
        exec: false,
      },
      privileges: {
        user: 'cpanel_user1042',
        uid: 1042,
        is_root: false,
      },
      limits: {
        memory_limit: '128M',
        max_execution_time: 30,
        upload_max_filesize: '32M',
      },
      cli_tools: {
        clamscan: { available: false, path: null },
        wp: { available: false, path: null },
      },
      clamav_hook_ready: false,
    };
  }

  if (profile === 'vps_sim') {
    return {
      profile: 'vps_sim',
      php_version: '8.3.12 (Linux VPS Profile)',
      os: `Linux (${os.release()})`,
      sapi: 'fpm-fcgi',
      active_mode: 'VPS/Elevated Mode',
      storage_driver: 'SQLite (PDO)',
      pdo_sqlite: true,
      disable_functions: [],
      functions: {
        shell_exec: true,
        proc_open: true,
        exec: true,
      },
      privileges: {
        user: 'root',
        uid: 0,
        is_root: true,
      },
      limits: {
        memory_limit: '512M',
        max_execution_time: 120,
        upload_max_filesize: '128M',
      },
      cli_tools: {
        clamscan: { available: true, path: '/usr/bin/clamscan' },
        wp: { available: true, path: '/usr/local/bin/wp' },
      },
      clamav_hook_ready: true,
    };
  }

  // Live host detection
  const userInfo = os.userInfo();
  const uid = typeof userInfo.uid === 'number' ? userInfo.uid : null;
  const isRoot = uid === 0;
  const clamPath = probeBinary('clamscan');
  const wpPath = probeBinary('wp');
  const phpPath = probeBinary('php');
  const activeMode = isRoot || clamPath !== null ? 'VPS/Elevated Mode' : 'Shared/Safe Mode';

  return {
    profile: 'live',
    php_version: phpPath ? '8.2+ (Host PHP)' : '8.2+ (Node Mirror / Export Bundle)',
    os: `${os.type()} (${os.release()})`,
    sapi: 'express-node-mirror',
    active_mode: activeMode,
    storage_driver: storageDriver,
    pdo_sqlite: storageDriver === 'SQLite (PDO)',
    disable_functions: [],
    functions: {
      shell_exec: true,
      proc_open: true,
      exec: true,
    },
    privileges: {
      user: userInfo.username || 'app',
      uid,
      is_root: isRoot,
    },
    limits: {
      memory_limit: `${Math.round(os.totalmem() / (1024 * 1024))}M`,
      max_execution_time: 30,
      upload_max_filesize: '64M',
    },
    cli_tools: {
      clamscan: { available: clamPath !== null, path: clamPath },
      wp: { available: wpPath !== null, path: wpPath },
    },
    clamav_hook_ready: clamPath !== null,
  };
}
