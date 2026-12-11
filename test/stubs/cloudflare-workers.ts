/**
 * Test stub for the `cloudflare:workers` module (aliased in
 * vitest.config.ts). The Workers runtime provides the real module;
 * vitest runs in Node, where it does not exist. This stub provides
 * the one surface src/host/tracing.ts uses — `tracing.getActiveSpan()`
 * — backed by a recording span, so tests can assert exactly which
 * attributes and exceptions the instrumentation set.
 */

type AttributeValue = string | number | boolean;

export class StubSpan {
  readonly attributes = new Map<string, AttributeValue>();
  readonly exceptions: { name?: string; message?: string; code?: string }[] = [];
  readonly statuses: { code: string; message?: string }[] = [];

  setAttribute(key: string, value: AttributeValue): this {
    this.attributes.set(key, value);
    return this;
  }

  setAttributes(attributes: Record<string, AttributeValue>): this {
    for (const [key, value] of Object.entries(attributes)) {
      this.attributes.set(key, value);
    }
    return this;
  }

  recordException(exception: { name?: string; message?: string; code?: string }): void {
    this.exceptions.push(exception);
  }

  setStatus(status: { code: 'error' | 'ok' | 'unset'; message?: string }): void {
    this.statuses.push(status);
  }

  end(): void {}

  get isTraced(): boolean {
    return true;
  }
}

let currentSpan: StubSpan | undefined = new StubSpan();

/** The span the stub's getActiveSpan() currently returns. */
export function stubActiveSpan(): StubSpan | undefined {
  return currentSpan;
}

/** Replace the active span (pass undefined to simulate no span). */
export function setStubActiveSpan(span: StubSpan | undefined): void {
  currentSpan = span;
}

/** Reset to a fresh recording span — call between tests. */
export function resetStubTracing(): StubSpan {
  currentSpan = new StubSpan();
  return currentSpan;
}

export const tracing = {
  getActiveSpan(): StubSpan | undefined {
    return currentSpan;
  },
};
