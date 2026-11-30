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

async function postJson(
  deps: Step9Deps,
  url: string,
  payload: unknown,
): Promise<{ status: number; body: Json | null }> {
  const res = await deps.fetchFn(url, {
    method: 'POST',
    headers: { authorization: `Bearer ${deps.accessToken}`, 'content-type': 'application/json' },
    body: JSON.stringify(payload),
  });
  const body = (await res.json().catch(() => null)) as Json | null;
  return { status: res.status, body };
}

interface PolicyBinding {
  role: string;
  members: string[];
}

function policyBindings(body: Json | null): PolicyBinding[] {
  return (body as { bindings?: PolicyBinding[] } | null)?.bindings ?? [];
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

  // 7. Role bindings for the split service accounts, read from two
  //    IAM policy surfaces: the project policy and the Firestore
  //    (default) database policy. A datastore role on EITHER surface
  //    grants the access. Bindings inherited from a folder/org
  //    ancestor appear on NEITHER surface — a known blind spot,
  //    named in the check details.
  //
  //    The CRM v1 getIamPolicy method is POST-only, and the read
  //    must ask for policy version 3 or conditional bindings stay
  //    invisible. A surface that cannot be read (non-200) proves
  //    nothing either way, so a check that depends on it reports
  //    not-verifiable WITH the HTTP code — never fail, and never
  //    pass, on an empty default. (The previous GET read of the
  //    project policy silently failed exactly this way and reported
  //    healthy projects as FAIL.)
  const policyRequest = { options: { requestedPolicyVersion: 3 } };
  const projectPolicy = await postJson(
    deps,
    `https://cloudresourcemanager.googleapis.com/v1/${project}:getIamPolicy`,
    policyRequest,
  );
  const dbPolicy = await getJson(
    deps,
    `https://firestore.googleapis.com/v1/${project}/databases/(default):getIamPolicy?options.requestedPolicyVersion=3`,
  );
  const surfaces = [
    { label: 'project policy', status: projectPolicy.status, bindings: policyBindings(projectPolicy.body) },
    { label: '(default) database policy', status: dbPolicy.status, bindings: policyBindings(dbPolicy.body) },
  ];
  const readSurfaces = surfaces.filter((s) => s.status === 200);
  const unreadable = surfaces
    .filter((s) => s.status !== 200)
    .map((s) => `${s.label} HTTP ${s.status}`)
    .join(', ');
  const blindSpot = 'ancestor-inherited bindings are visible on neither surface';
  const roleCheck = (name: string, email: string, role: string) => {
    const foundOn = readSurfaces.filter((s) =>
      s.bindings.some((b) => b.role === role && b.members.includes(`serviceAccount:${email}`)),
    );
    if (foundOn.length > 0) {
      push(name, 'pass', `${role} present on ${foundOn.map((s) => s.label).join(' + ')}`);
    } else if (unreadable === '') {
      push(name, 'fail', `expects ${role}; absent from both read policies (${blindSpot})`);
    } else {
      push(name, 'not-verifiable', `expects ${role}; not found on the read surface(s); unreadable: ${unreadable}`);
    }
  };
  roleCheck('iam:ingest-writer-role', saEmail(deps, 'cm-ingest-writer'), 'roles/datastore.user');
  roleCheck('iam:reader-role', saEmail(deps, 'cm-reader'), 'roles/datastore.viewer');
  const pushMember = `serviceAccount:${saEmail(deps, 'cm-pubsub-push')}`;
  const pushFoundOn = readSurfaces.filter((s) => s.bindings.some((b) => b.members.includes(pushMember)));
  if (pushFoundOn.length > 0) {
    push(
      'iam:pubsub-push-no-roles',
      'fail',
      `push identity holds a role on ${pushFoundOn.map((s) => s.label).join(' + ')} (OIDC identity only)`,
    );
  } else if (unreadable === '') {
    push('iam:pubsub-push-no-roles', 'pass', 'push identity holds no roles on either read policy (OIDC identity only)');
  } else {
    push(
      'iam:pubsub-push-no-roles',
      'not-verifiable',
      `no roles found on the read surface(s), but unreadable: ${unreadable}`,
    );
  }

  // 8. OAuth client read-back (best-effort — the clients API is not
  //    guaranteed readable for every project; report, don't fail).
  // Note: this read-back URL uses the full client ID as the
  // resource name and has only ever returned 404 live; the public
  // docs do not pin down the resource-name form this API expects,
  // so the check stays best-effort (verify in console) rather than
  // guessing at a different shape.
  const client = await getJson(
    deps,
    `https://oauth.googleapis.com/v1/projects/${deps.projectNumber}/oauthClients/${deps.oauthClientId}`,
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
