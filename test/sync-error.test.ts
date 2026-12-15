import { describe, expect, it, vi } from 'vitest';
import {
  classifyFailureClass,
  classifySyncError,
  failureCode,
  logSyncFailure,
} from '../src/core/sync-error.js';
import { GmailApiError } from '../src/google/gmail-rest.js';
import { TokenDeadError } from '../src/auth/token-vault.js';

/**
 * The last-sync-error classifier (§10.6): a thrown value reduces
 * to a class marker — class name plus a machine code — and never
 * carries any part of the error's message.
 */

describe('classifySyncError', () => {
  it('classifies a Gmail API error by name and reason slug', () => {
    expect(classifySyncError(new GmailApiError('list', 403, 'rateLimitExceeded'))).toEqual({
      class: 'GmailApiError',
      code: 'rateLimitExceeded',
    });
  });

  it('falls back to the HTTP status when the error carries no reason', () => {
    expect(classifySyncError(new GmailApiError('getProfile', 404))).toEqual({
      class: 'GmailApiError',
      code: '404',
    });
  });

  it('classifies a bare named error with no code', () => {
    expect(classifySyncError(new TokenDeadError())).toEqual({ class: 'TokenDeadError' });
  });

  it('classifies a plain Error as Error with no code', () => {
    expect(classifySyncError(new Error('boom'))).toEqual({ class: 'Error' });
  });

  it('classifies a non-Error thrown value as Error', () => {
    expect(classifySyncError('a string failure')).toEqual({ class: 'Error' });
    expect(classifySyncError(null)).toEqual({ class: 'Error' });
    expect(classifySyncError(undefined)).toEqual({ class: 'Error' });
  });

  it('rejects an error name that is not a safe class identifier', () => {
    const weird = new Error('x');
    Object.defineProperty(weird, 'name', { value: 'not a class; DROP TABLE' });
    expect(classifySyncError(weird)).toEqual({ class: 'Error' });
  });

  it('rejects a reason that is not a slug-shaped code', () => {
    const err = new GmailApiError('list', 500, undefined);
    Object.assign(err, { reason: 'a long sentence, not a code' });
    expect(classifySyncError(err)).toEqual({ class: 'GmailApiError', code: '500' });
  });

  it('never carries any part of the error message into the record', () => {
    const secretish = 'refresh token ya29.SECRET-VALUE for account 123456789012345678901';
    const err = new Error(secretish);
    const result = classifySyncError(err);
    expect(JSON.stringify(result)).not.toContain('SECRET');
    expect(JSON.stringify(result)).not.toContain('ya29');
    expect(JSON.stringify(result)).not.toContain('123456789012345678901');
  });
});

describe('logSyncFailure (§10.9 error-level emission)', () => {
  it('emits the sanitized record at error level — class, code, and failure class only', () => {
    const spy = vi.spyOn(console, 'error').mockImplementation(() => {});
    try {
      logSyncFailure({
        class: 'GmailApiError',
        code: 'quotaExceeded',
        failureClass: 'quota',
        at: 123,
      });
      expect(spy).toHaveBeenCalledTimes(1);
      expect(spy).toHaveBeenCalledWith(
        'sync failure: class=GmailApiError code=quotaExceeded failureClass=quota',
      );
    } finally {
      spy.mockRestore();
    }
  });

  it('emits code=none and the transient default for a record without them', () => {
    const spy = vi.spyOn(console, 'error').mockImplementation(() => {});
    try {
      logSyncFailure({ class: 'Error', at: 123 });
      expect(spy).toHaveBeenCalledWith('sync failure: class=Error code=none failureClass=transient');
    } finally {
      spy.mockRestore();
    }
  });

  it('never emits any part of the underlying error message', () => {
    const secretish = 'refresh token ya29.SECRET-VALUE for account 123456789012345678901';
    const marker = classifySyncError(new Error(secretish));
    const spy = vi.spyOn(console, 'error').mockImplementation(() => {});
    try {
      logSyncFailure({
        class: marker.class,
        code: failureCode(marker),
        failureClass: classifyFailureClass(marker),
        at: 123,
      });
      const emitted = spy.mock.calls.map((c) => c.join(' ')).join('\n');
      expect(emitted).not.toContain('SECRET');
      expect(emitted).not.toContain('ya29');
      expect(emitted).not.toContain('123456789012345678901');
    } finally {
      spy.mockRestore();
    }
  });
});
