import { describe, expect, it } from 'vitest';
import { MemoryAuditLog } from '../src/auth/audit.js';
import { GoogleOAuthClient, MemoryAccountRegistry } from '../src/auth/oauth.js';
import { MemoryTokenRecordStore, TokenVault } from '../src/auth/token-vault.js';
import { AccountCoordinator, MemoryStorage } from '../src/core/coordinator.js';
import { RetentionPolicyError } from '../src/core/retention.js';
import { buildAccountEngine } from '../src/host/engine.js';
import { configFromEnv } from '../src/host/config.js';
import { InMemoryTenantStore } from '../src/store/firestore.js';

const KEK = btoa(String.fromCharCode(...new Uint8Array(32).fill(7)));

function buildEngine(retentionPolicy: Parameters<typeof buildAccountEngine>[0]['retentionPolicy']) {
  const cfg = configFromEnv({
    CM_TENANT_ID: 'andrew',
    CM_PROJECT_ID: 'catchment-mirror-test',
    CM_OAUTH_CLIENT_ID: 'client-1',
    CM_HOSTNAME: 'collector.example.com',
  });
  const vault = new TokenVault({
    store: new MemoryTokenRecordStore(),
    kekBase64: KEK,
    exchanger: { async refresh() { return { accessToken: 'x', expiresAt: Date.now() + 3600_000 }; } },
  });
  const oauth = new GoogleOAuthClient({
    clientId: 'client-1',
    clientSecret: 's',
    redirectUri: 'https://collector.example.com/oauth/callback',
    http: {
      async tokenRequest() { return { access_token: 'a', expires_in: 3600 }; },
      async userinfo() { return { sub: 'sub-1', email: 'fourpshot@gmail.com', email_verified: true }; },
    },
  });
  return buildAccountEngine({
    cfg,
    tenantId: 'andrew',
    accountId: 'sub-1',
    coordinator: new AccountCoordinator('andrew', 'sub-1', new MemoryStorage()),
    stores: {
      tenantStore: new InMemoryTenantStore(),
      audit: new MemoryAuditLog(),
      registry: new MemoryAccountRegistry(),
    },
    vault,
    oauth,
    retentionPolicy,
  });
}

describe('buildAccountEngine retention wiring (§13.1, Compliance C-F3)', () => {
  it('constructs on the default policy (collector declared policy = effective defaults)', () => {
    expect(buildEngine({}).accountId).toBe('sub-1');
  });

  it('an over-ceiling host policy fails at construction, not at trim time', () => {
    expect(() => buildEngine({ tasks: 400 * 24 * 60 * 60 * 1000 })).toThrow(RetentionPolicyError);
  });
});
