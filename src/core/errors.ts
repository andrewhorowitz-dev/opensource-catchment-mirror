/**
 * Read-contract error taxonomy (spec §11).
 *
 * A read has exactly three outcomes: an answer from the caller's own
 * data, a reasonable retry while a fill is in flight, or a timeout error
 * of one of two distinguishable kinds. The caller can always tell which
 * error it got, because the correct response differs: WORK_IN_PROGRESS
 * means lean in and retry soon; SOMETHING_WORSE means back off and retry
 * later. An empty or fabricated answer dressed as data is impossible by
 * contract — silence-as-data is the failure the freshness contract
 * exists to kill.
 */

export type ReadErrorCode = 'WORK_IN_PROGRESS' | 'SOMETHING_WORSE';

export class ReadContractError extends Error {
  readonly code: ReadErrorCode;

  constructor(code: ReadErrorCode, message: string) {
    super(message);
    this.name = 'ReadContractError';
    this.code = code;
  }
}

/** The fill is underway; worth a retry, soon. */
export function workInProgress(detail = 'a fill is in flight for this account'): ReadContractError {
  return new ReadContractError('WORK_IN_PROGRESS', detail);
}

/** A genuine system-health problem; retry later. */
export function somethingWorse(detail = 'the sync layer reports a system-health problem'): ReadContractError {
  return new ReadContractError('SOMETHING_WORSE', detail);
}

export function isReadContractError(err: unknown): err is ReadContractError {
  return err instanceof ReadContractError;
}

/** The non-error outcomes of a read. Errors are thrown, never returned. */
export type ReadOutcome<T> =
  | { kind: 'answer'; value: T }
  | { kind: 'retry'; retryAfterMs: number };
