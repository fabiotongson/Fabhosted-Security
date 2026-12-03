export const HEALTH_AUTO_REFRESH_INTERVAL_MS = 30_000;

export interface HealthPollEligibilityInput {
  autoRefreshEnabled: boolean;
  isOverviewActive: boolean;
  visibilityState: 'visible' | 'hidden' | 'prerender' | string;
}

export function shouldPollHealthStatus(input: HealthPollEligibilityInput): boolean {
  return (
    input.autoRefreshEnabled &&
    input.isOverviewActive &&
    input.visibilityState !== 'hidden'
  );
}

export interface HealthPollerOptions {
  intervalMs?: number;
  onPoll: () => void;
  isActive: () => boolean;
  setIntervalFn?: (fn: () => void, ms: number) => unknown;
  clearIntervalFn?: (id: unknown) => void;
}

export interface HealthPollerController {
  start: () => void;
  stop: () => void;
  tick: () => void;
  isRunning: () => boolean;
}

export function createHealthPoller(options: HealthPollerOptions): HealthPollerController {
  const intervalMs = options.intervalMs ?? HEALTH_AUTO_REFRESH_INTERVAL_MS;
  const setTimer =
    options.setIntervalFn ?? ((fn, ms) => globalThis.setInterval(fn, ms));
  const clearTimer =
    options.clearIntervalFn ?? ((id) => globalThis.clearInterval(id as ReturnType<typeof setInterval>));

  let timerId: unknown = null;

  const tick = () => {
    if (!options.isActive()) return;
    options.onPoll();
  };

  const stop = () => {
    if (timerId !== null) {
      clearTimer(timerId);
      timerId = null;
    }
  };

  const start = () => {
    stop();
    if (!options.isActive()) return;
    timerId = setTimer(tick, intervalMs);
  };

  return {
    start,
    stop,
    tick,
    isRunning: () => timerId !== null,
  };
}
