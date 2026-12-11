import { beforeEach, describe, expect, it } from 'vitest';
import { recordSpanSyncError, setSpanAttributes } from '../src/host/tracing.js';
import {
  resetStubTracing,
  setStubActiveSpan,
  stubActiveSpan,
} from './stubs/cloudflare-workers.js';

/**
 * The tracing helpers (§10.6) against the recording stub for
 * `cloudflare:workers`: attributes land on the active span, a
 * sync failure records class/code + a synthetic exception + an
 * error status, and every helper is silent when there is no span
 * or the span lacks the newer methods.
 */

beforeEach(() => {
  resetStubTracing();
});

describe('setSpanAttributes', () => {
  it('sets the given attributes on the active span', () => {
    setSpanAttributes({ 'tenant.id': 'tenant-1', 'account.id': 'sub-123', 'trigger.kind': 'alarm' });
    const span = stubActiveSpan();
    expect(span?.attributes.get('tenant.id')).toBe('tenant-1');
    expect(span?.attributes.get('account.id')).toBe('sub-123');
    expect(span?.attributes.get('trigger.kind')).toBe('alarm');
  });

  it('is a no-op when there is no active span', () => {
    setStubActiveSpan(undefined);
    expect(() => setSpanAttributes({ 'tenant.id': 'tenant-1' })).not.toThrow();
  });
});

describe('recordSpanSyncError', () => {
  it('records the error class and code as attributes', () => {
    recordSpanSyncError({ class: 'GmailApiError', code: 'rateLimitExceeded' });
    const span = stubActiveSpan();
    expect(span?.attributes.get('error.class')).toBe('GmailApiError');
    expect(span?.attributes.get('error.code')).toBe('rateLimitExceeded');
  });

  it('records a synthetic exception naming the class, never a raw error', () => {
    recordSpanSyncError({ class: 'GmailApiError', code: 'rateLimitExceeded' });
    const span = stubActiveSpan();
    expect(span?.exceptions).toEqual([
      { name: 'GmailApiError', message: 'GmailApiError: rateLimitExceeded' },
    ]);
  });

  it('sets an error status carrying the class', () => {
    recordSpanSyncError({ class: 'TokenDeadError' });
    const span = stubActiveSpan();
    expect(span?.statuses).toEqual([{ code: 'error', message: 'TokenDeadError' }]);
    expect(span?.attributes.has('error.code')).toBe(false);
  });

  it('is a no-op when there is no active span', () => {
    setStubActiveSpan(undefined);
    expect(() => recordSpanSyncError({ class: 'Error' })).not.toThrow();
  });
});
