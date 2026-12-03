export type CronPreset = 'hourly' | 'every_6h' | 'daily' | 'weekly' | 'custom';

export interface CronScheduleOptions {
  preset: CronPreset;
  customExpression: string;
  phpBinary: string;
  scannerDir: string;
  batchSize: number;
  useClamAv: boolean;
  quiet: boolean;
  logOutput: boolean;
  logFilePath: string;
}

export interface GeneratedCronCommand {
  valid: boolean;
  error?: string;
  cronExpression: string;
  scheduleDescription: string;
  cliCommand: string;
  crontabLine: string;
  installOneLiner: string;
}

export const CRON_PRESETS: Record<
  Exclude<CronPreset, 'custom'>,
  { expression: string; label: string; description: string }
> = {
  hourly: {
    expression: '0 * * * *',
    label: 'Hourly',
    description: 'Runs at minute 0 of every hour.',
  },
  every_6h: {
    expression: '0 */6 * * *',
    label: 'Every 6 Hours',
    description: 'Runs at 00:00, 06:00, 12:00, and 18:00 daily.',
  },
  daily: {
    expression: '0 2 * * *',
    label: 'Daily (02:00 AM)',
    description: 'Runs every day at 02:00 AM server time.',
  },
  weekly: {
    expression: '0 3 * * 0',
    label: 'Weekly (Sunday 03:00 AM)',
    description: 'Runs once a week on Sunday at 03:00 AM.',
  },
};

const CRON_FIELD_REGEX = /^[0-9*,/-]+$/;
const SAFE_POSIX_PATH_REGEX = /^[a-zA-Z0-9._/@+\- ]+$/;

export function isValidCronExpression(expr: string): boolean {
  const parts = expr.trim().split(/\s+/);
  if (parts.length !== 5) return false;
  return parts.every((part) => part.length > 0 && part.length <= 32 && CRON_FIELD_REGEX.test(part));
}

export function sanitizePosixPath(rawPath: string): { ok: true; value: string } | { ok: false; error: string } {
  const trimmed = rawPath.replace(/[\r\n\0]/g, '').trim();
  if (!trimmed) {
    return { ok: false, error: 'Path cannot be empty.' };
  }
  if (!SAFE_POSIX_PATH_REGEX.test(trimmed)) {
    return {
      ok: false,
      error: 'Path contains unsupported or unsafe shell characters.',
    };
  }
  if (trimmed.includes('..')) {
    return { ok: false, error: 'Parent directory traversal (..) is not allowed.' };
  }
  const normalized = trimmed.replace(/\/+$/, '') || '/';
  return { ok: true, value: normalized };
}

function formatShellArg(pathStr: string): string {
  return pathStr.includes(' ') ? `'${pathStr}'` : pathStr;
}

export function buildCronCommands(options: CronScheduleOptions): GeneratedCronCommand {
  const cronExpression =
    options.preset === 'custom'
      ? options.customExpression.trim().replace(/\s+/g, ' ')
      : CRON_PRESETS[options.preset].expression;

  if (!isValidCronExpression(cronExpression)) {
    return {
      valid: false,
      error: 'Invalid cron expression. Use 5 space-separated fields (minute hour day month weekday).',
      cronExpression,
      scheduleDescription: 'Invalid schedule',
      cliCommand: '',
      crontabLine: '',
      installOneLiner: '',
    };
  }

  const phpCheck = sanitizePosixPath(options.phpBinary);
  if (!phpCheck.ok) {
    return {
      valid: false,
      error: `PHP binary path: ${phpCheck.error}`,
      cronExpression,
      scheduleDescription: '',
      cliCommand: '',
      crontabLine: '',
      installOneLiner: '',
    };
  }

  const dirCheck = sanitizePosixPath(options.scannerDir);
  if (!dirCheck.ok) {
    return {
      valid: false,
      error: `Scanner directory: ${dirCheck.error}`,
      cronExpression,
      scheduleDescription: '',
      cliCommand: '',
      crontabLine: '',
      installOneLiner: '',
    };
  }

  let logRedirect = '';
  if (options.logOutput) {
    const logCheck = sanitizePosixPath(options.logFilePath);
    if (!logCheck.ok) {
      return {
        valid: false,
        error: `Log file path: ${logCheck.error}`,
        cronExpression,
        scheduleDescription: '',
        cliCommand: '',
        crontabLine: '',
        installOneLiner: '',
      };
    }
    logRedirect = ` >> ${formatShellArg(logCheck.value)} 2>&1`;
  }

  const safeBatch = Math.max(10, Math.min(1000, Math.round(Number(options.batchSize) || 150)));
  const scriptPath = `${dirCheck.value === '/' ? '' : dirCheck.value}/scanner.php`;

  const flags = ['--cron', `--batch-size=${safeBatch}`];
  if (options.useClamAv) flags.push('--clamav');
  if (options.quiet) flags.push('--quiet');

  const cliCommand = `${formatShellArg(phpCheck.value)} ${formatShellArg(scriptPath)} ${flags.join(' ')}`;
  const crontabLine = `${cronExpression} ${cliCommand}${logRedirect}`;
  const escapedForEcho = crontabLine.replace(/'/g, `'\\''`);
  const installOneLiner = `(crontab -l 2>/dev/null; echo '${escapedForEcho}') | crontab -`;

  const scheduleDescription =
    options.preset === 'custom'
      ? `Custom cron schedule (${cronExpression})`
      : CRON_PRESETS[options.preset].description;

  return {
    valid: true,
    cronExpression,
    scheduleDescription,
    cliCommand,
    crontabLine,
    installOneLiner,
  };
}
