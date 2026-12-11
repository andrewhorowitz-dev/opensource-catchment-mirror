import { fileURLToPath } from 'node:url';
import { defineConfig } from 'vitest/config';

/**
 * The Workers runtime provides the `cloudflare:workers` module;
 * Node does not. Alias it to the recording stub so the suite can
 * run the real instrumentation code (src/host/tracing.ts) and
 * assert what it set on the span.
 */
export default defineConfig({
  resolve: {
    alias: {
      'cloudflare:workers': fileURLToPath(
        new URL('./test/stubs/cloudflare-workers.ts', import.meta.url),
      ),
    },
  },
});
