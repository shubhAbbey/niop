import crypto from "node:crypto";
import {
  assertOpaqueSecretRef,
  IntegrationConnectionError,
  type IntegrationAdapter,
  type IntegrationAuthMode,
  type IntegrationCapability,
  type IntegrationContext,
  type IntegrationHealthStatus,
  type IntegrationRateLimitPolicy,
  type IntegrationReconcileResult,
  type IntegrationRetryPolicy,
} from "@niop/integration-sdk";

function canonicalizePlainValue(value: unknown): string {
  if (Array.isArray(value)) {
    return `[${value.map((item) => canonicalizePlainValue(item)).join(",")}]`;
  }
  if (typeof value === "object" && value !== null) {
    const keys = Object.keys(value as Record<string, unknown>).sort();
    return `{${keys
      .map((k) => `${JSON.stringify(k)}:${canonicalizePlainValue((value as Record<string, unknown>)[k])}`)
      .join(",")}}`;
  }
  return JSON.stringify(value) ?? "null";
}

export function computeCanonicalInputDigest(input: unknown): string {
  return crypto.createHash("sha256").update(canonicalizePlainValue(input)).digest("hex");
}

interface StoredMockExecution<TOutput> {
  readonly inputDigest: string;
  readonly output: TOutput;
}

interface InFlightMockExecution {
  readonly inputDigest: string;
  readonly promise: Promise<unknown>;
}

/**
 * Fail-closed adapter for unconfigured vendor integrations (Teams, Graph/Outlook,
 * Slack, Google, Jira, ServiceNow, etc.) under D2 / OD-06 / INT-003.
 * Never fabricates live execution or external identifiers.
 */
export class UnconfiguredConnectorAdapter implements IntegrationAdapter {
  readonly providerId: string;
  readonly adapterVersion = "1.0.0";
  readonly mode = "unconfigured" as const;
  readonly authMode: IntegrationAuthMode;
  readonly capabilities: IntegrationCapability[];
  readonly rateLimitPolicy?: IntegrationRateLimitPolicy;
  readonly retryPolicy?: IntegrationRetryPolicy;

  constructor(options: {
    readonly providerId: string;
    readonly capabilities: readonly IntegrationCapability[];
    readonly authMode?: IntegrationAuthMode;
    readonly rateLimitPolicy?: IntegrationRateLimitPolicy;
    readonly retryPolicy?: IntegrationRetryPolicy;
  }) {
    if (!options.providerId || !options.providerId.trim()) {
      throw new IntegrationConnectionError("invalid_provider_id", "provider_id_required");
    }
    this.providerId = options.providerId.trim();
    this.authMode = options.authMode ?? "oauth2";
    this.capabilities = options.capabilities.map((c) => ({
      ...c,
      requiredScopes: [...c.requiredScopes],
    }));
    this.rateLimitPolicy = options.rateLimitPolicy;
    this.retryPolicy = options.retryPolicy;
  }

  async health(_context: IntegrationContext): Promise<IntegrationHealthStatus> {
    return {
      healthy: false,
      mode: "unconfigured",
      reason: `connector_unconfigured:${this.providerId}`,
      checkedAt: new Date().toISOString(),
    };
  }

  async execute<TInput, TOutput>(
    capabilityId: string,
    _input: TInput,
    _context: IntegrationContext,
    _idempotencyKey: string
  ): Promise<TOutput> {
    throw new IntegrationConnectionError(
      "connector_unconfigured",
      `${this.providerId}:${capabilityId}:live_connector_not_configured`
    );
  }

  async reconcile<TOutput = unknown>(
    capabilityId: string,
    _context: IntegrationContext,
    _idempotencyKey: string
  ): Promise<IntegrationReconcileResult<TOutput>> {
    return {
      status: "not_applied",
      reasonCode: `connector_unconfigured:${this.providerId}:${capabilityId}`,
    };
  }
}

/**
 * Base class for tenant-isolated, process-local idempotent M1-10 mock integration adapters.
 * Guarantees at-most-once execution per `(tenantId, capabilityId, idempotencyKey)` even under
 * concurrent in-flight requests (`G4`), clears failed keys safely for retry, rejects inline
 * credentials, and isolates execution state by tenant.
 */
export abstract class BaseMockIntegrationAdapter implements IntegrationAdapter {
  readonly adapterVersion = "1.0.0";
  readonly mode = "mock" as const;
  readonly authMode: IntegrationAuthMode = "api_key_ref";
  readonly rateLimitPolicy: IntegrationRateLimitPolicy = {
    requestsPerMinute: 60,
    maxConcurrent: 5,
  };
  readonly retryPolicy: IntegrationRetryPolicy = {
    maxAttempts: 2,
    initialBackoffMs: 50,
    retryOnlyWhenIdempotent: true,
  };
  abstract readonly providerId: string;
  abstract readonly capabilities: IntegrationCapability[];

  private healthy = true;
  private readonly executionsByKey = new Map<string, StoredMockExecution<unknown>>();
  private readonly inFlightByKey = new Map<string, InFlightMockExecution>();

  setHealthy(healthy: boolean): void {
    this.healthy = healthy;
  }

  async health(context: IntegrationContext): Promise<IntegrationHealthStatus> {
    try {
      assertOpaqueSecretRef(context.credentialRef);
    } catch {
      return {
        healthy: false,
        mode: "mock",
        reason: "invalid_credential_ref",
        checkedAt: new Date().toISOString(),
      };
    }
    return {
      healthy: this.healthy,
      mode: "mock",
      ...(this.healthy ? {} : { reason: "adapter_unhealthy" }),
      checkedAt: new Date().toISOString(),
    };
  }

  async execute<TInput, TOutput>(
    capabilityId: string,
    input: TInput,
    context: IntegrationContext,
    idempotencyKey: string
  ): Promise<TOutput> {
    if (!this.healthy) {
      throw new IntegrationConnectionError("adapter_unhealthy", this.providerId);
    }
    if (!this.capabilities.some((c) => c.id === capabilityId)) {
      throw new IntegrationConnectionError("unsupported_capability", capabilityId);
    }
    if (!context.tenantId || !context.tenantId.trim()) {
      throw new IntegrationConnectionError("tenant_required", "missing_tenant_id");
    }
    if (!idempotencyKey || !idempotencyKey.trim()) {
      throw new IntegrationConnectionError("idempotency_key_required", "missing_idempotency_key");
    }
    assertOpaqueSecretRef(context.credentialRef);

    const compositeKey = `${context.tenantId}\0${capabilityId}\0${idempotencyKey}`;
    const inputDigest = computeCanonicalInputDigest(input);

    const existing = this.executionsByKey.get(compositeKey);
    if (existing) {
      if (existing.inputDigest !== inputDigest) {
        throw new IntegrationConnectionError(
          "idempotency_conflict",
          `${this.providerId}:${capabilityId}:${idempotencyKey}`
        );
      }
      return structuredClone(existing.output) as TOutput;
    }

    const inFlight = this.inFlightByKey.get(compositeKey);
    if (inFlight) {
      if (inFlight.inputDigest !== inputDigest) {
        throw new IntegrationConnectionError(
          "idempotency_conflict",
          `${this.providerId}:${capabilityId}:${idempotencyKey}`
        );
      }
      const joined = await inFlight.promise;
      return structuredClone(joined) as TOutput;
    }

    const opPromise = (async () => {
      try {
        const result = await this.performMockOperation(capabilityId, input, context, idempotencyKey);
        this.executionsByKey.set(compositeKey, {
          inputDigest,
          output: structuredClone(result),
        });
        return result;
      } finally {
        this.inFlightByKey.delete(compositeKey);
      }
    })();

    this.inFlightByKey.set(compositeKey, { inputDigest, promise: opPromise });
    const resolved = await opPromise;
    return structuredClone(resolved) as TOutput;
  }

  async reconcile<TOutput = unknown>(
    capabilityId: string,
    context: IntegrationContext,
    idempotencyKey: string
  ): Promise<IntegrationReconcileResult<TOutput>> {
    if (!this.capabilities.some((c) => c.id === capabilityId)) {
      throw new IntegrationConnectionError("unsupported_capability", capabilityId);
    }
    assertOpaqueSecretRef(context.credentialRef);
    const compositeKey = `${context.tenantId}\0${capabilityId}\0${idempotencyKey}`;
    const existing = this.executionsByKey.get(compositeKey);
    if (!existing) {
      return {
        status: "not_applied",
        reasonCode: "mock_execution_not_recorded",
      };
    }
    return {
      status: "applied",
      output: structuredClone(existing.output) as TOutput,
    };
  }

  protected abstract performMockOperation(
    capabilityId: string,
    input: unknown,
    context: IntegrationContext,
    idempotencyKey: string
  ): Promise<unknown>;
}
