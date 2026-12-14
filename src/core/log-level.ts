/**
 * The minimum-log-level model (§10.8, Dec 14, 2026).
 *
 * Logging and debug capture are gated by a FLOOR: the minimum
 * level that is on. A gated call carries a level; it runs when
 * its level is at or above the effective floor and returns
 * immediately below it. The ladder is the standard one:
 *
 *   trace < debug < info < warn < error
 *
 * The floor is configuration (CM_LOG_LEVEL). The manual "debug
 * on" state of the old boolean model is simply a floor of
 * `debug`. Two things can RAISE capture temporarily — expressed
 * as lowering the effective floor to `debug`, never as a second
 * mechanism:
 *
 *   - the legacy per-surface switches (CM_DEBUG_SYNC_ERRORS /
 *     CM_DEBUG_CONNECT_ERRORS set to 1 read as a debug floor for
 *     that surface — the transition mapping, §10.8), and
 *   - the auto triggers (the failure-count threshold and the
 *     hard-class first failure, §10.7), whose window the
 *     coordinator's debug-auto record already tracks.
 *
 * The effective floor is the MORE VERBOSE of the configured
 * floor and any active raise: min() over the ladder order.
 */

/** One rung of the standard log-level ladder. */
export type LogLevel = 'trace' | 'debug' | 'info' | 'warn' | 'error';

/** Ladder order: a level's rank; higher is more severe. */
export const LOG_LEVEL_ORDER: Record<LogLevel, number> = {
  trace: 0,
  debug: 1,
  info: 2,
  warn: 3,
  error: 4,
};

export const LOG_LEVELS: readonly LogLevel[] = ['trace', 'debug', 'info', 'warn', 'error'];

/** The floor in effect when CM_LOG_LEVEL is unset or unrecognized. */
export const DEFAULT_LOG_LEVEL: LogLevel = 'info';

/** Parse a configured level; anything unrecognized falls back (never throws). */
export function parseLogLevel(raw: string | undefined, fallback: LogLevel = DEFAULT_LOG_LEVEL): LogLevel {
  if (raw === undefined) return fallback;
  const normalized = raw.trim().toLowerCase();
  return (LOG_LEVELS as readonly string[]).includes(normalized) ? (normalized as LogLevel) : fallback;
}

export function isLogLevel(value: unknown): value is LogLevel {
  return typeof value === 'string' && (LOG_LEVELS as readonly string[]).includes(value);
}

/** True when a call at `level` passes a floor of `floor`. */
export function levelEnabled(level: LogLevel, floor: LogLevel): boolean {
  return LOG_LEVEL_ORDER[level] >= LOG_LEVEL_ORDER[floor];
}

/** The more verbose of two floors (the lower rung): a raise can only widen capture. */
export function moreVerboseFloor(a: LogLevel, b: LogLevel): LogLevel {
  return LOG_LEVEL_ORDER[a] <= LOG_LEVEL_ORDER[b] ? a : b;
}

/**
 * The legacy boolean switches' transition mapping (§10.8): a
 * legacy var set to '1' reads as a debug floor for its surface;
 * unset or '0' contributes nothing (null — the configured floor
 * stands as-is).
 */
export function legacyDebugFloor(raw: string | undefined): LogLevel | null {
  return raw === '1' ? 'debug' : null;
}
