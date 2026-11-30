/**
 * Worksheet Step 9 verification harness.
 *
 * Scripts the read-backs that close out the Phase 1 credentials pass:
 * APIs enabled, Pub/Sub topic + Gmail push grant, Firestore database
 * shape, service accounts + role bindings, and (best-effort) the
 * OAuth client / consent brand. Built and unit-tested with fakes now;
 * run live once credentials exist:
 *
 *   CM_VERIFY_ACCESS_TOKEN=<operator access token> \
 *   CM_PROJECT_ID=<project id> CM_PROJECT_NUMBER=433340300416 \
 *   CM_OAUTH_CLIENT_ID=433340300416-....apps.googleusercontent.com \
 *     npx tsx tools/step9-verify.ts
 *
 * The access token is supplied by the operator at run time and is
 * never stored. Exit code 0 = no failing checks (not-verifiable
 * checks are reported, not fatal — Google does not expose every
 * console surface over REST).
 */

export type CheckStatus = 'pass' | 'fail' | 'not-verifiable';

export interface CheckResult {
  name: string;
  status: CheckStatus;
  detail: string;
}

export interface Step9Deps {
  fetchFn: typeof fetch;
  accessToken: string;
  projectId: string;
  projectNumber: string;
  oauthClientId: string;
  topicId?: string;
  firestoreLocation?: string;
}

interface Json {
  [key: string]: unknown;
}

async function getJson(
  deps: Step9Deps,
  url: string,
): Promise<{ status: number; body: Json | null }> {
  const res = await deps.fetchFn(url, {
    headers: { authorization: `Bearer ${deps.accessToken}` },
  });
  const body = (await res.json().catch(() => null)) as Json | null;
  return { status: res.status, body };
}

function saEmail(deps: Step9Deps, name: string): string {
  return `${name}@${deps.projectId}.iam.gserviceaccount.com`;
}

export async function runStep9Checks(deps: Step9Deps): Promise<{ checks: CheckResult[]; ok: boolean }> {
  const topicId = deps.topicId ?? 'cm-gmail-events';
  const location = deps.firestoreLocation ?? 'nam5';
  const project = `projects/${deps.projectId}`;
  const checks: CheckResult[] = [];
  const push = (name: string, status: CheckStatus, detail: string) => checks.push({ name, status, detail });

  // 1. APIs enabled.
  for (const api of ['gmail.googleapis.com', 'pubsub.googleapis.com', 'firestore.googleapis.com']) {
    const { status, body } = await getJson(
      deps,
      `https://serviceusage.googleapis.com/v1/${project}/services/${api}`,
    );
    const state = (body as { state?: string } | null)?.state;
    push(
      `api:${api}`,
      status === 200 && state === 'ENABLED' ? 'pass' : 'fail',
      status === 200 ? `state=${state ?? 'unknown'}` : `HTTP ${status}`,
    );
  }

  // 2. Pub/Sub topic exists.
  const topic = await getJson(deps, `https://pubsub.googleapis.com/v1/${project}/topics/${topicId}`);
  push('pubsub:topic', topic.status === 200 ? 'pass' : 'fail', `HTTP ${topic.status}`);

  // 3. Gmail push grant on the topic policy.
  const policy = await getJson(
    deps,
    `https://pubsub.googleapis.com/v1/${project}/topics/${topicId}:getIamPolicy`,
  );
  const bindings = (policy.body as { bindings?: { role: string; members: string[] }[] } | null)?.bindings ?? [];
  const publisher = bindings.find((b) => b.role === 'roles/pubsub.publisher');
  push(
    'pubsub:gmail-push-grant',
    publisher?.members.includes('serviceAccount:gmail-api-push@system.gserviceaccount.com')
      ? 'pass'
      : 'fail',
    publisher ? `publisher members: ${publisher.members.join(', ')}` : 'no publisher binding',
  );

  // 4. Subscriptions on the topic (placeholder pull sub is expected
  //    until the deploy runbook replaces it with the OIDC push sub).
  const subs = await getJson(deps, `https://pubsub.googleapis.com/v1/${project}/topics/${topicId}/subscriptions`);
  const subNames = ((subs.body as { subscriptions?: string[] } | null)?.subscriptions ?? []).map(
    (s) => s.split('/').pop(),
  );
  push(
    'pubsub:subscriptions',
    subs.status === 200 ? 'pass' : 'fail',
    subNames.length > 0 ? `present: ${subNames.join(', ')}` : 'none yet (push sub is created at deploy)',
  );

  // 5. Firestore (default) database shape.
  const db = await getJson(deps, `https://firestore.googleapis.com/v1/${project}/databases/(default)`);
  const dbBody = db.body as { type?: string; locationId?: string } | null;
  push(
    'firestore:default-db',
    db.status === 200 && dbBody?.type === 'FIRESTORE_NATIVE' && dbBody?.locationId === location
      ? 'pass'
      : 'fail',
    db.status === 200 ? `type=${dbBody?.type} location=${dbBody?.locationId}` : `HTTP ${db.status}`,
  );

  // 6. Service accounts exist.
  for (const name of ['cm-ingest-writer', 'cm-reader', 'cm-pubsub-push']) {
    const sa = await getJson(
      deps,
      `https://iam.googleapis.com/v1/${project}/serviceAccounts/${saEmail(deps, name)}`,
    );
    push(`iam:sa:${name}`, sa.status === 200 ? 'pass' : 'fail', `HTTP ${sa.status}`);
  }

  // 7. Project role bindings for the split service accounts.
  const projectPolicy = await getJson(deps, `https://cloudresourcemanager.googleapis.com/v1/${project}:getIamPolicy`);
  const projectBindings =
    (projectPolicy.body as { bindings?: { role: string; members: string[] }[] } | null)?.bindings ?? [];
  const hasRole = (email: string, role: string) =>
    projectBindings.some((b) => b.role === role && b.members.includes(`serviceAccount:${email}`));
  const anyRole = (email: string) =>
    projectBindings.some((b) => b.members.includes(`serviceAccount:${email}`));
  push(
    'iam:ingest-writer-role',
    hasRole(saEmail(deps, 'cm-ingest-writer'), 'roles/datastore.user') ? 'pass' : 'fail',
    'expects roles/datastore.user',
  );
  push(
    'iam:reader-role',
    hasRole(saEmail(deps, 'cm-reader'), 'roles/datastore.viewer') ? 'pass' : 'fail',
    'expects roles/datastore.viewer',
  );
  push(
    'iam:pubsub-push-no-roles',
    !anyRole(saEmail(deps, 'cm-pubsub-push')) ? 'pass' : 'fail',
    'push identity must hold no project roles (OIDC identity only)',
  );

  // 8. OAuth client read-back (best-effort — the clients API is not
  //    guaranteed readable for every project; report, don't fail).
  const clientSuffix = deps.oauthClientId.split('-')[0]
    ? deps.oauthClientId
    : deps.oauthClientId;
  const client = await getJson(
    deps,
    `https://oauth.googleapis.com/v1/projects/${deps.projectNumber}/oauthClients/${clientSuffix}`,
  );
  push(
    'oauth:client',
    client.status === 200 ? 'pass' : 'not-verifiable',
    client.status === 200 ? 'client readable' : `HTTP ${client.status} (verify in console)`,
  );

  // 9. Consent brand read-back (best-effort, same reasoning).
  const brand = await getJson(deps, `https://oauth.googleapis.com/v1/projects/${deps.projectNumber}/brand`);
  const brandBody = brand.body as { applicationTitle?: string } | null;
  push(
    'oauth:brand',
    brand.status === 200
      ? brandBody?.applicationTitle === 'Catchment Mirror'
        ? 'pass'
        : 'fail'
      : 'not-verifiable',
    brand.status === 200
      ? `applicationTitle=${brandBody?.applicationTitle ?? 'unknown'}`
      : `HTTP ${brand.status} (verify in console)`,
  );

  return { checks, ok: checks.every((c) => c.status !== 'fail') };
}

/* istanbul ignore next -- live entry point; logic is unit-tested via runStep9Checks */
async function main(): Promise<void> {
  const env = (globalThis as { process?: { env: Record<string, string | undefined>; argv: string[] } }).process?.env ?? {};
  const accessToken = env.CM_VERIFY_ACCESS_TOKEN;
  const projectId = env.CM_PROJECT_ID;
  const projectNumber = env.CM_PROJECT_NUMBER;
  const oauthClientId = env.CM_OAUTH_CLIENT_ID;
  if (!accessToken || !projectId || !projectNumber || !oauthClientId) {
    console.error('Missing CM_VERIFY_ACCESS_TOKEN / CM_PROJECT_ID / CM_PROJECT_NUMBER / CM_OAUTH_CLIENT_ID');
    (globalThis as { process?: { exitCode: number } }).process!.exitCode = 2;
    return;
  }
  const { checks, ok } = await runStep9Checks({
    fetchFn: fetch,
    accessToken,
    projectId,
    projectNumber,
    oauthClientId,
  });
  for (const check of checks) {
    console.log(`${check.status.padEnd(15)} ${check.name} — ${check.detail}`);
  }
  console.log(ok ? 'STEP9: OK (no failing checks)' : 'STEP9: FAILING CHECKS PRESENT');
  if (!ok) (globalThis as { process?: { exitCode: number } }).process!.exitCode = 1;
}

const argv = (globalThis as { process?: { argv: string[] } }).process?.argv ?? [];
if (argv[1]?.endsWith('step9-verify.ts')) {
  void main();
}
