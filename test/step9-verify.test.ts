import { describe, expect, it } from 'vitest';
import { runStep9Checks, type Step9Deps } from '../tools/step9-verify.js';

const PROJECT_ID = 'catchment-mirror-test';
const SA = (name: string) => `${name}@${PROJECT_ID}.iam.gserviceaccount.com`;

function healthyRoutes(url: string): { status: number; body: unknown } {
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
  if (url.includes('firestore.googleapis.com')) {
    return { status: 200, body: { type: 'FIRESTORE_NATIVE', locationId: 'nam5' } };
  }
  if (url.includes('iam.googleapis.com')) return { status: 200, body: {} };
  if (url.includes('cloudresourcemanager.googleapis.com')) {
    return {
      status: 200,
      body: {
        bindings: [
          { role: 'roles/datastore.user', members: [`serviceAccount:${SA('cm-ingest-writer')}`] },
          { role: 'roles/datastore.viewer', members: [`serviceAccount:${SA('cm-reader')}`] },
        ],
      },
    };
  }
  if (url.includes('oauth.googleapis.com')) return { status: 404, body: {} };
  throw new Error(`unexpected URL ${url}`);
}

function depsWith(routes: typeof healthyRoutes): Step9Deps {
  return {
    fetchFn: (async (url: string) => {
      const { status, body } = routes(String(url));
      return new Response(JSON.stringify(body), { status });
    }) as typeof fetch,
    accessToken: 'test-token',
    projectId: PROJECT_ID,
    projectNumber: '433340300416',
    oauthClientId: '433340300416-ckeu43cpjeu7dan0tbuldqqpo0b79b8d.apps.googleusercontent.com',
  };
}

describe('runStep9Checks', () => {
  it('healthy project: no failures; OAuth read-backs report not-verifiable, not fail', async () => {
    const { checks, ok } = await runStep9Checks(depsWith(healthyRoutes));
    expect(ok).toBe(true);
    const byName = new Map(checks.map((c) => [c.name, c.status]));
    expect(byName.get('pubsub:gmail-push-grant')).toBe('pass');
    expect(byName.get('firestore:default-db')).toBe('pass');
    expect(byName.get('iam:pubsub-push-no-roles')).toBe('pass');
    expect(byName.get('oauth:client')).toBe('not-verifiable');
    expect(byName.get('oauth:brand')).toBe('not-verifiable');
  });

  it('missing Gmail push grant fails the run', async () => {
    const routes = (url: string) => {
      if (url.includes(':getIamPolicy') && url.includes('pubsub')) return { status: 200, body: { bindings: [] } };
      return healthyRoutes(url);
    };
    const { checks, ok } = await runStep9Checks(depsWith(routes));
    expect(ok).toBe(false);
    expect(checks.find((c) => c.name === 'pubsub:gmail-push-grant')?.status).toBe('fail');
  });

  it('a push identity holding a project role fails the least-privilege check', async () => {
    const routes = (url: string) => {
      if (url.includes('cloudresourcemanager.googleapis.com')) {
        return {
          status: 200,
          body: {
            bindings: [
              { role: 'roles/datastore.user', members: [`serviceAccount:${SA('cm-ingest-writer')}`] },
              { role: 'roles/datastore.viewer', members: [`serviceAccount:${SA('cm-reader')}`] },
              { role: 'roles/viewer', members: [`serviceAccount:${SA('cm-pubsub-push')}`] },
            ],
          },
        };
      }
      return healthyRoutes(url);
    };
    const { checks, ok } = await runStep9Checks(depsWith(routes));
    expect(ok).toBe(false);
    expect(checks.find((c) => c.name === 'iam:pubsub-push-no-roles')?.status).toBe('fail');
  });

  it('wrong Firestore location fails', async () => {
    const routes = (url: string) => {
      if (url.includes('firestore.googleapis.com')) {
        return { status: 200, body: { type: 'FIRESTORE_NATIVE', locationId: 'eur3' } };
      }
      return healthyRoutes(url);
    };
    const { checks, ok } = await runStep9Checks(depsWith(routes));
    expect(ok).toBe(false);
    expect(checks.find((c) => c.name === 'firestore:default-db')?.status).toBe('fail');
  });
});
