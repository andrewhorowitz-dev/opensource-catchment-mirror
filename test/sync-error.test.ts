import { describe, expect, it } from 'vitest';
import { classifySyncError } from '../src/core/sync-error.js';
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
