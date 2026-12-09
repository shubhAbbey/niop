/**
 * Product-agnostic integration adapter, secret-reference, connection-lifecycle,
 * and webhook-verification contracts.
 *
 * Plaintext secrets must never be stored in connection metadata, UI payloads, or logs.
 */

export type IntegrationMode = "live" | "mock" | "unconfigured";

export type IntegrationConnectionStatus =
  | "not_connected"
  | "pending_oauth"
  | "connected"
  | "degraded"
  | "revoked"
  | "error";

export type IntegrationAuthMode =
  | "none"
  | "oauth2"
  | "api_key_ref"
  | "webhook_hmac"
  | "service_principal";

export interface IntegrationContext {
  tenantId: string;
  credentialRef: string;
  correlationId: string;
}

export interface IntegrationCapability {
  id: string;
  description: string;
  requiredScopes: string[];
  supportsIdempotency: boolean;
}

export interface IntegrationRateLimitPolicy {
  readonly requestsPerMinute: number;
  readonly maxConcurrent: number;
}

export interface IntegrationRetryPolicy {
  readonly maxAttempts: number;
  readonly initialBackoffMs: number;
  readonly retryOnlyWhenIdempotent: boolean;
}

export interface IntegrationHealthStatus {
  readonly healthy: boolean;
  readonly mode?: IntegrationMode;
  readonly reason?: string;
  readonly checkedAt?: string;
}

export interface IntegrationExecutionEnvelope<TOutput = unknown> {
  readonly mode: "live" | "mock";
  readonly idempotencyKey: string;
  readonly output: TOutput;
}

export interface IntegrationAdapter {
  readonly providerId: string;
  readonly adapterVersion?: string;
  readonly mode?: IntegrationMode;
  readonly authMode?: IntegrationAuthMode;
  readonly capabilities: IntegrationCapability[];
  readonly rateLimitPolicy?: IntegrationRateLimitPolicy;
  readonly retryPolicy?: IntegrationRetryPolicy;
  health(context: IntegrationContext): Promise<IntegrationHealthStatus>;
  execute<TInput, TOutput>(
    capabilityId: string,
    input: TInput,
    context: IntegrationContext,
    idempotencyKey: string
  ): Promise<TOutput>;
}

export interface IntegrationConnection {
  readonly id: string;
  readonly tenantId: string;
  readonly provider: string;
  readonly displayName: string;
  readonly status: IntegrationConnectionStatus;
  readonly grantedScopes: readonly string[];
  readonly secretRef: string;
  readonly connectedBy: string;
  readonly lastHealthCheckAt?: string;
}

export interface IntegrationRegistryPort {
  registerAdapter(adapter: IntegrationAdapter): void;
  getAdapter(providerId: string): IntegrationAdapter | undefined;
  listAdapters(): readonly IntegrationAdapter[];
}

export interface SecretMetadata {
  readonly secretRef: string;
  readonly tenantId: string;
  readonly provider: string;
  readonly createdAt: string;
  readonly rotatedAt?: string;
  readonly revokedAt?: string;
}

export interface SecretProviderPort {
  describe(tenantId: string, secretRef: string): Promise<SecretMetadata | undefined>;
  resolveSecret(tenantId: string, secretRef: string): Promise<string | undefined>;
  revokeSecret(tenantId: string, secretRef: string, reason: string): Promise<void>;
}

export interface WebhookVerificationInput {
  readonly provider: string;
  readonly headers: Readonly<Record<string, string | undefined>>;
  readonly rawBody: string;
  readonly receivedAtMs: number;
}

export interface WebhookVerificationResult {
  readonly verified: boolean;
  readonly eventId?: string;
  readonly installationRef?: string;
  readonly reasonCode?: string;
}

export interface WebhookVerifierPort {
  readonly providerId: string;
  verify(input: WebhookVerificationInput): Promise<WebhookVerificationResult>;
}

const PLAINTEXT_SECRET_PATTERNS: readonly RegExp[] = [
  /^bearer\s+/i,
  /^basic\s+/i,
  /^sk-[a-z0-9_-]{8,}/i,
  /^xox[baprs]-[a-z0-9-]+/i,
  /^gh[pousr]_[a-z0-9_]+/i,
  /^akia[0-9a-z]{12,}/i,
  /password\s*[:=]/i,
  /secret\s*[:=]/i,
  /token\s*[:=]/i,
];

/**
 * Checks whether a string looks like an opaque secret reference rather than an inline credential.
 */
export function isOpaqueSecretRef(value: string): boolean {
  const trimmed = value.trim();
  if (!trimmed || /\s/.test(trimmed) || trimmed.startsWith("{")) {
    return false;
  }
  if (PLAINTEXT_SECRET_PATTERNS.some((pattern) => pattern.test(trimmed))) {
    return false;
  }
  return /^[a-zA-Z0-9][a-zA-Z0-9._:/-]{2,127}$/.test(trimmed);
}

export function assertOpaqueSecretRef(value: string): string {
  if (!isOpaqueSecretRef(value)) {
    throw new Error("invalid_secret_reference");
  }
  return value;
}

export interface RedactedIntegrationContext {
  readonly tenantId: string;
  readonly correlationId: string;
  readonly credentialRef: string;
}

/**
 * Produces a log-safe summary of IntegrationContext without exposing inline secret strings.
 */
export function redactIntegrationContext(context: IntegrationContext): RedactedIntegrationContext {
  return {
    tenantId: context.tenantId,
    correlationId: context.correlationId,
    credentialRef: isOpaqueSecretRef(context.credentialRef)
      ? context.credentialRef
      : "[REDACTED_SECRET]",
  };
}
