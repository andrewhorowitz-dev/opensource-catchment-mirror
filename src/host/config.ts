/**
 * Collector configuration (Phase 1 wiring).
 *
 * Everything operator-specific is configuration, never a literal
 * scattered through code: the GCP project, the OAuth client, the
 * Pub/Sub topic, the service accounts, the Firestore location. The
 * defaults below are fail-loud placeholders, not any real
 * deployment's values; a deployment's real values are supplied by
 * Worker vars of the same CM_* name and are kept with the operator,
 * outside this repo. Secrets are NOT configuration —
 * they arrive only through the secret slots in CollectorSecrets and
 * are never defaulted, logged, or written anywhere.
 *
 * The Worker HOSTNAME is set as CM_HOSTNAME in the deployment's
 * Worker vars (see wrangler.toml). It is a single config value —
 * the OAuth redirect URI and the Pub/Sub push endpoint derive from
 * it — and the placeholder below is only the fail-loud fallback for
 * a deployment that leaves CM_HOSTNAME unset. Do not treat the
 * placeholder as a real address.
 */

import type { TenantId } from '../core/types.js';

/**
 * Fallback placeholder for the Worker hostname (the hostname itself
 * is configured via CM_HOSTNAME in the deployment's Worker vars). The `.invalid` TLD is reserved (RFC 2606) and can
 * never resolve, so a deployment that forgets to set CM_HOSTNAME
 * fails loudly instead of silently pointing OAuth or Pub/Sub at a
 * real-but-wrong host.
 */
export const HOSTNAME_PLACEHOLDER = 'collector.invalid';

export interface CollectorConfig {
  /** Tenant this deployment serves. */
  tenantId: TenantId;
  /** GCP project NUMBER of the dedicated collector project. */
  projectNumber: string;
  /**
   * GCP project ID (string form), supplied by CM_PROJECT_ID.
   * Placeholder until the deployment sets it.
   */
  projectId: string;
  /** OAuth client ID (Web application client). Not a secret. */
  oauthClientId: string;
  /** Pub/Sub topic ID (the resource name derives from projectId). */
  topicId: string;
  /** Firestore location of the (default) database. Permanent choice. */
  firestoreLocation: string;
  /** Worker hostname (configured via CM_HOSTNAME). */
  hostname: string;
  /** Service-account emails, split by function (spec §14.2). */
  serviceAccounts: {
    /** Ingestion writer: roles/datastore.user. */
    ingestWriter: string;
    /** Reader path: roles/datastore.viewer. */
    reader: string;
    /** Pub/Sub push OIDC identity: no project roles. */
    pubsubPush: string;
  };
  /**
   * Ingestion epoch switch (spec §13.4): when false, the cache marks
   * itself closed and readers refuse it rather than reading frozen
   * data as live. Decommission flips this off before teardown.
   */
  ingestionEnabled: boolean;
}

/** Secret slots (names only — values are deposited at deploy time). */
export interface CollectorSecrets {
  /** CM_OAUTH_CLIENT_SECRET — the Web client's secret. */
  oauthClientSecret?: string;
  /** CM_TOKEN_KEK — base64 key-encryption key for the token vault. */
  tokenKek?: string;
  /** CM_INGEST_SA_KEY — cm-ingest-writer service-account JSON. */
  ingestSaKeyJson?: string;
  /** CM_READER_SA_KEY — cm-reader service-account JSON. */
  readerSaKeyJson?: string;
  /**
   * CM_OPERATOR_KEY — the operator credential for destructive
   * endpoints (/revoke). Deliberately NOT a reader key: reader keys
   * are read-only and must never authorize destruction (Security S2).
   */
  operatorKey?: string;
}

/** The Worker env: bindings + vars + secret slots. */
export interface CollectorEnv extends Record<string, unknown> {
  ACCOUNT_SYNC?: DurableObjectNamespace;
  CM_QUEUE?: Queue;
  CM_TENANT_ID?: string;
  CM_PROJECT_NUMBER?: string;
  CM_PROJECT_ID?: string;
  CM_OAUTH_CLIENT_ID?: string;
  CM_TOPIC_ID?: string;
  CM_FIRESTORE_LOCATION?: string;
  CM_HOSTNAME?: string;
  /** Operator's own account emails for the §5.2 health monitor (comma-separated). */
  CM_KNOWN_EMAILS?: string;
  CM_INGEST_WRITER_SA?: string;
  CM_READER_SA?: string;
  CM_PUBSUB_PUSH_SA?: string;
  CM_INGESTION_ENABLED?: string;
  CM_OAUTH_CLIENT_SECRET?: string;
  CM_TOKEN_KEK?: string;
  CM_INGEST_SA_KEY?: string;
  CM_READER_SA_KEY?: string;
  /** Operator credential for destructive endpoints (Security S2). */
  CM_OPERATOR_KEY?: string;
  /**
   * TEMPORARY diagnostic gate (Nov 30, 2026): exactly "1" surfaces
   * sanitized sync errors on the DO /sync + /read path
   * (src/host/debug-error.ts). Removed with the diagnostic.
   */
  CM_DEBUG_SYNC_ERRORS?: string;
}

const DEFAULT_PROJECT_ID_PLACEHOLDER = 'PROJECT_ID_UNSET';

export function configFromEnv(env: CollectorEnv): CollectorConfig {
  const projectId = env.CM_PROJECT_ID ?? DEFAULT_PROJECT_ID_PLACEHOLDER;
  const sa = (local: string) =>
    projectId === DEFAULT_PROJECT_ID_PLACEHOLDER
      ? `${local}@${DEFAULT_PROJECT_ID_PLACEHOLDER}.iam.gserviceaccount.com`
      : `${local}@${projectId}.iam.gserviceaccount.com`;
  return {
    tenantId: (env.CM_TENANT_ID ?? 'default') as TenantId,
    projectNumber: env.CM_PROJECT_NUMBER ?? 'PROJECT_NUMBER_UNSET',
    projectId,
    oauthClientId: env.CM_OAUTH_CLIENT_ID ?? 'OAUTH_CLIENT_ID_UNSET',
    topicId: env.CM_TOPIC_ID ?? 'cm-gmail-events',
    firestoreLocation: env.CM_FIRESTORE_LOCATION ?? 'nam5',
    hostname: env.CM_HOSTNAME ?? HOSTNAME_PLACEHOLDER,
    serviceAccounts: {
      ingestWriter: env.CM_INGEST_WRITER_SA ?? sa('cm-ingest-writer'),
      reader: env.CM_READER_SA ?? sa('cm-reader'),
      pubsubPush: env.CM_PUBSUB_PUSH_SA ?? sa('cm-pubsub-push'),
    },
    ingestionEnabled: env.CM_INGESTION_ENABLED !== 'false',
  };
}

export function secretsFromEnv(env: CollectorEnv): CollectorSecrets {
  return {
    ...(env.CM_OAUTH_CLIENT_SECRET ? { oauthClientSecret: env.CM_OAUTH_CLIENT_SECRET } : {}),
    ...(env.CM_TOKEN_KEK ? { tokenKek: env.CM_TOKEN_KEK } : {}),
    ...(env.CM_INGEST_SA_KEY ? { ingestSaKeyJson: env.CM_INGEST_SA_KEY } : {}),
    ...(env.CM_READER_SA_KEY ? { readerSaKeyJson: env.CM_READER_SA_KEY } : {}),
    ...(env.CM_OPERATOR_KEY ? { operatorKey: env.CM_OPERATOR_KEY } : {}),
  };
}

/** Full Pub/Sub topic resource name the Gmail watch publishes to. */
export function topicName(cfg: CollectorConfig): string {
  return `projects/${cfg.projectId}/topics/${cfg.topicId}`;
}

/** OAuth redirect URI (derived from the configured hostname, never stored). */
export function redirectUri(cfg: CollectorConfig): string {
  return `https://${cfg.hostname}/oauth/callback`;
}

/** Pub/Sub push endpoint URL (derived from the configured hostname). */
export function pushEndpoint(cfg: CollectorConfig): string {
  return `https://${cfg.hostname}/pubsub/push`;
}

/** True while the hostname is still the fallback placeholder (CM_HOSTNAME unset). */
export function hostnameIsPlaceholder(cfg: CollectorConfig): boolean {
  return cfg.hostname === HOSTNAME_PLACEHOLDER;
}
