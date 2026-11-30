import { describe, expect, it } from 'vitest';
import { runStep9Checks, type Step9Deps } from '../tools/step9-verify.js';

const PROJECT_ID = 'catchment-mirror-test';
const SA = (name: string) => `${name}@${PROJECT_ID}.iam.gserviceaccount.com`;

type Route = { status: number; body: unknown };
type Routes = (url: string, init?: RequestInit) => Route;

const DATASTORE_BINDINGS = [
  { role: 'roles/datastore.user', members: [`serviceAccount:${SA('cm-ingest-writer')}`] },
  { role: 'roles/datastore.viewer', members: [`serviceAccount:${SA('cm-reader')}`] },
];

function healthyRoutes(url: string): Route {
  if (url.includes('serviceusage.googleapis.com')) return { status: 200, body: { state: 'ENABLED' } };
  if (url.includes(':getIamPolicy') && url.includes('pubsub')) {
    return {
      status: 200,
      body: {
        bindings: [
          { role: 'roles/pubsub.publisher', members: ['serviceAccount:gmail-api-push@system.gserviceaccount.com'] },
        ],
      },
    };
  }
  if (url.includes('/topics/cm-gmail-events/subscriptions')) {
    return { status: 200, body: { subscriptions: [`projects/${PROJECT_ID}/subscriptions/cm-gmail-events-sub`] } };
  }
  if (url.includes('/topics/cm-gmail-events')) return { status: 200, body: {} };
  if (url.includes('firestore.googleapis.com') && url.includes(':getIamPolicy')) {
    return { status: 200, body: { bindings: [] } };
  }
  if (url.includes('firestore.googleapis.com')) {
    return { status: 200, body: { type: 'FIRESTORE_NATIVE', locationId: 'nam5' } };
  }
  if (url.includes('iam.googleapis.com')) return { status: 200, body: {} };
  if (url.includes('cloudresourcemanager.googleapis.com')) {
    return { status: 200, body: { bindings: DATASTORE_BINDINGS } };
  }
  if (url.includes('oauth.googleapis.com')) return { status: 404, body: {} };
  throw new Error(`unexpected URL ${url}`);
}

function depsWith(routes: Routes): Step9Deps {
  return {
    fetchFn: (async (url: string, init?: RequestInit) => {
      const { status, body } = routes(String(url), init);
      return new Response(JSON.stringify(body), { status });
    }) as typeof fetch,
    accessToken: 'test-token',
    projectId: PROJECT_ID,
    projectNumber: '433340300416',
    oauthClientId: '433340300416-ckeu43cpjeu7dan0tbuldqqpo0b79b8d.apps.googleusercontent.com',
  };
}

const byName = (checks: { name: string; status: string; detail: string }[], name: string) =>
  checks.find((c) => c.name === name);

describe('runStep9Checks', () => {
  it('healthy project: no failures; OAuth read-backs report not-verifiable, not fail', async () => {
    const { checks, ok } = await runStep9Checks(depsWith(healthyRoutes));
    expect(ok).toBe(true);
    const statuses = new Map(checks.map((c) => [c.name, c.status]));
    expect(statuses.get('pubsub:gmail-push-grant')).toBe('pass');
    expect(statuses.get('firestore:default-db')).toBe('pass');
    expect(statuses.get('iam:ingest-writer-role')).toBe('pass');
    expect(statuses.get('iam:reader-role')).toBe('pass');
    expect(statuses.get('iam:pubsub-push-no-roles')).toBe('pass');
    expect(statuses.get('oauth:client')).toBe('not-verifiable');
    expect(statuses.get('oauth:brand')).toBe('not-verifiable');
  });

  it('missing Gmail push grant fails the run', async () => {
    const routes: Routes = (url) => {
      if (url.includes(':getIamPolicy') && url.includes('pubsub')) return { status: 200, body: { bindings: [] } };
      return healthyRoutes(url);
    };
    const { checks, ok } = await runStep9Checks(depsWith(routes));
    expect(ok).toBe(false);
    expect(byName(checks, 'pubsub:gmail-push-grant')?.status).toBe('fail');
  });

  it('a push identity holding a project role fails the least-privilege check', async () => {
    const routes: Routes = (url) => {
      if (url.includes('cloudresourcemanager.googleapis.com')) {
        return {
          status: 200,
          body: {
            bindings: [
              ...DATASTORE_BINDINGS,
              { role: 'roles/viewer', members: [`serviceAccount:${SA('cm-pubsub-push')}`] },
            ],
          },
        };
      }
      return healthyRoutes(url);
    };
    const { checks, ok } = await runStep9Checks(depsWith(routes));
    expect(ok).toBe(false);
    expect(byName(checks, 'iam:pubsub-push-no-roles')?.status).toBe('fail');
  });

  it('wrong Firestore location fails', async () => {
    const routes: Routes = (url) => {
      if (url.includes('firestore.googleapis.com') && !url.includes(':getIamPolicy')) {
        return { status: 200, body: { type: 'FIRESTORE_NATIVE', locationId: 'eur3' } };
      }
      return healthyRoutes(url);
    };
    const { checks, ok } = await runStep9Checks(depsWith(routes));
    expect(ok).toBe(false);
    expect(byName(checks, 'firestore:default-db')?.status).toBe('fail');
  });

  it('project policy is read via POST with requestedPolicyVersion 3', async () => {
    const calls: { url: string; init?: RequestInit }[] = [];
    const routes: Routes = (url, init) => {
      calls.push({ url, init });
      return healthyRoutes(url);
    };
    const { ok } = await runStep9Checks(depsWith(routes));
    expect(ok).toBe(true);
    const crm = calls.find((c) => c.url.includes('cloudresourcemanager.googleapis.com'));
    expect(crm).toBeDefined();
    expect(crm?.init?.method).toBe('POST');
    expect(JSON.parse(String(crm?.init?.body))).toEqual({ options: { requestedPolicyVersion: 3 } });
    const dbPolicy = calls.find(
      (c) => c.url.includes('firestore.googleapis.com') && c.url.includes(':getIamPolicy'),
    );
    expect(dbPolicy).toBeDefined();
    expect(dbPolicy?.url).toContain('options.requestedPolicyVersion=3');
  });

  it('datastore roles found only on the database policy count as present', async () => {
    const routes: Routes = (url) => {
      if (url.includes('cloudresourcemanager.googleapis.com')) return { status: 200, body: { bindings: [] } };
      if (url.includes('firestore.googleapis.com') && url.includes(':getIamPolicy')) {
        return { status: 200, body: { bindings: DATASTORE_BINDINGS } };
      }
      return healthyRoutes(url);
    };
    const { checks, ok } = await runStep9Checks(depsWith(routes));
    expect(ok).toBe(true);
    expect(byName(checks, 'iam:ingest-writer-role')?.status).toBe('pass');
    expect(byName(checks, 'iam:reader-role')?.status).toBe('pass');
    expect(byName(checks, 'iam:ingest-writer-role')?.detail).toContain('database policy');
    expect(byName(checks, 'iam:pubsub-push-no-roles')?.status).toBe('pass');
  });

  it('a non-200 project policy read makes the role checks not-verifiable, never fail or pass', async () => {
    const routes: Routes = (url) => {
      if (url.includes('cloudresourcemanager.googleapis.com')) return { status: 404, body: {} };
      return healthyRoutes(url);
    };
    const { checks, ok } = await runStep9Checks(depsWith(routes));
    expect(ok).toBe(true);
    for (const name of ['iam:ingest-writer-role', 'iam:reader-role', 'iam:pubsub-push-no-roles']) {
      const check = byName(checks, name);
      expect(check?.status).toBe('not-verifiable');
      expect(check?.detail).toContain('HTTP 404');
    }
  });

  it('roles on the database policy still pass when the project policy read fails', async () => {
    const routes: Routes = (url) => {
      if (url.includes('cloudresourcemanager.googleapis.com')) return { status: 500, body: {} };
      if (url.includes('firestore.googleapis.com') && url.includes(':getIamPolicy')) {
        return { status: 200, body: { bindings: DATASTORE_BINDINGS } };
      }
      return healthyRoutes(url);
    };
    const { checks, ok } = await runStep9Checks(depsWith(routes));
    expect(ok).toBe(true);
    expect(byName(checks, 'iam:ingest-writer-role')?.status).toBe('pass');
    expect(byName(checks, 'iam:reader-role')?.status).toBe('pass');
    // The no-roles check may only pass on successfully read policies:
    // one surface is unreadable, so it stays not-verifiable.
    expect(byName(checks, 'iam:pubsub-push-no-roles')?.status).toBe('not-verifiable');
  });

  it('both policy reads failing leaves every role check not-verifiable', async () => {
    const routes: Routes = (url) => {
      if (url.includes('cloudresourcemanager.googleapis.com')) return { status: 404, body: {} };
      if (url.includes('firestore.googleapis.com') && url.includes(':getIamPolicy')) {
        return { status: 403, body: {} };
      }
      return healthyRoutes(url);
    };
    const { checks, ok } = await runStep9Checks(depsWith(routes));
    expect(ok).toBe(true);
    for (const name of ['iam:ingest-writer-role', 'iam:reader-role', 'iam:pubsub-push-no-roles']) {
      expect(byName(checks, name)?.status).toBe('not-verifiable');
    }
    expect(byName(checks, 'iam:ingest-writer-role')?.detail).toContain('HTTP 404');
    expect(byName(checks, 'iam:ingest-writer-role')?.detail).toContain('HTTP 403');
  });
});
