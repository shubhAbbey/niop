import crypto from "node:crypto";
import type { IdempotencyStore } from "@niop/storage-ports";
import {
  assertOpaqueSecretRef,
  isOpaqueSecretRef,
  type IntegrationAdapter,
  type IntegrationAuthMode,
  type IntegrationCapability,
  type IntegrationConnection,
  type IntegrationConnectionStatus,
  type IntegrationContext,
  type IntegrationHealthStatus,
  type IntegrationMode,
  type IntegrationReconcileResult,
  type IntegrationRegistryPort,
  type SecretMetadata,
  type SecretProviderPort,
  type WebhookVerificationInput,
  type WebhookVerificationResult,
  type WebhookVerifierPort,
} from "./index.js";
import { computeSha256Hex, deepFreezeToolValue, isValidCanonicalToolId } from "./tool-registry.js";

export class IntegrationConnectionError extends Error {
  readonly code: string;

  constructor(code: string, message?: string) {
    super(message ? `${code}:${message}` : code);
    this.name = "IntegrationConnectionError";
    this.code = code;
  }
}

const VALID_CONNECTION_TRANSITIONS: Readonly<
  Record<IntegrationConnectionStatus, readonly IntegrationConnectionStatus[]>
> = Object.freeze({
  not_connected: ["pending_oauth", "connected", "revoked", "error"],
  pending_oauth: ["connected", "error", "revoked"],
  connected: ["degraded", "revoked", "error"],
  degraded: ["connected", "revoked", "error"],
  error: ["pending_oauth", "connected", "revoked"],
  revoked: [],
});

/**
 * Process-local in-memory `IntegrationRegistryPort` (ADR-008 Option A).
 */
export class InMemoryIntegrationRegistry implements IntegrationRegistryPort {
  private readonly adapters = new Map<string, IntegrationAdapter>();

  registerAdapter(adapter: IntegrationAdapter): void {
    if (!adapter || !isValidCanonicalToolId(adapter.providerId)) {
      throw new IntegrationConnectionError("invalid_provider_id");
    }
    if (this.adapters.has(adapter.providerId)) {
      throw new IntegrationConnectionError("duplicate_provider_id", adapter.providerId);
    }
    if (!Array.isArray(adapter.capabilities)) {
      throw new IntegrationConnectionError("invalid_adapter_capabilities");
    }
    this.adapters.set(adapter.providerId, adapter);
  }

  getAdapter(providerId: string): IntegrationAdapter | undefined {
    return this.adapters.get(providerId);
  }

  listAdapters(): readonly IntegrationAdapter[] {
    return Object.freeze([...this.adapters.values()]);
  }
}

interface StoredSecretRecord {
  readonly metadata: SecretMetadata;
  readonly value: string;
}

/**
 * Ephemeral in-memory `SecretProviderPort` enforcing strict tenant scoping and opaque secret refs
 * (ADR-008 Option A). Rejects inline credential strings used as secret references.
 */
export class InMemorySecretProvider implements SecretProviderPort {
  readonly durability = "ephemeral" as const;

  private readonly entries = new Map<string, StoredSecretRecord>();
  private readonly nowProvider: () => string;

  constructor(nowProvider: () => string = () => new Date().toISOString()) {
    this.nowProvider = nowProvider;
  }

  private key(tenantId: string, secretRef: string): string {
    if (!isValidCanonicalToolId(tenantId)) {
      throw new IntegrationConnectionError("invalid_tenant_id");
    }
    assertOpaqueSecretRef(secretRef);
    return `${tenantId}\0${secretRef}`;
  }

  async putSecret(input: {
    readonly tenantId: string;
    readonly secretRef: string;
    readonly provider: string;
    readonly value: string;
  }): Promise<SecretMetadata> {
    if (!isValidCanonicalToolId(input.provider) || typeof input.value !== "string" || !input.value) {
      throw new IntegrationConnectionError("invalid_secret_input");
    }
    const k = this.key(input.tenantId, input.secretRef);
    const now = this.nowProvider();
    const existing = this.entries.get(k);
    const metadata: SecretMetadata = Object.freeze({
      secretRef: input.secretRef,
      tenantId: input.tenantId,
      provider: input.provider,
      createdAt: existing?.metadata.createdAt ?? now,
      ...(existing ? { rotatedAt: now } : {}),
    });
    this.entries.set(k, { metadata, value: input.value });
    return metadata;
  }

  async describe(tenantId: string, secretRef: string): Promise<SecretMetadata | undefined> {
    if (!tenantId.trim() || !isOpaqueSecretRef(secretRef)) {
      return undefined;
    }
    return this.entries.get(`${tenantId}\0${secretRef}`)?.metadata;
  }

  async resolveSecret(tenantId: string, secretRef: string): Promise<string | undefined> {
    if (!tenantId.trim() || !isOpaqueSecretRef(secretRef)) {
      return undefined;
    }
    const rec = this.entries.get(`${tenantId}\0${secretRef}`);
    if (!rec || rec.metadata.revokedAt !== undefined) {
      return undefined;
    }
    return rec.value;
  }

  async revokeSecret(tenantId: string, secretRef: string, _reason: string): Promise<void> {
    const k = this.key(tenantId, secretRef);
    const existing = this.entries.get(k);
    if (!existing) {
      throw new IntegrationConnectionError("secret_not_found", secretRef);
    }
    const now = this.nowProvider();
    this.entries.set(k, {
      value: existing.value,
      metadata: Object.freeze({
        ...existing.metadata,
        revokedAt: now,
      }),
    });
  }
}

export interface IntegrationConnectionManagerOptions {
  readonly secretProvider?: SecretProviderPort;
  readonly nowProvider?: () => string;
}

/**
 * Manages tenant-scoped integration connections (`not_connected -> connected | degraded | revoked`),
 * opaque secret-ref verification, and scope checks (ADR-008 Option A ephemeral storage).
 */
export class InMemoryIntegrationConnectionManager {
  readonly durability = "ephemeral" as const;

  private readonly connectionsById = new Map<string, IntegrationConnection>();
  private readonly secretProvider?: SecretProviderPort;
  private readonly nowProvider: () => string;

  constructor(options: IntegrationConnectionManagerOptions = {}) {
    this.secretProvider = options.secretProvider;
    this.nowProvider = options.nowProvider ?? (() => new Date().toISOString());
  }

  registerConnection(connection: IntegrationConnection): IntegrationConnection {
    if (
      !isValidCanonicalToolId(connection.id) ||
      !isValidCanonicalToolId(connection.tenantId) ||
      !isValidCanonicalToolId(connection.provider) ||
      !connection.displayName.trim() ||
      !isValidCanonicalToolId(connection.connectedBy)
    ) {
      throw new IntegrationConnectionError("invalid_connection_metadata");
    }
    if (!isOpaqueSecretRef(connection.secretRef)) {
      throw new IntegrationConnectionError("invalid_secret_reference");
    }
    if (this.connectionsById.has(connection.id)) {
      throw new IntegrationConnectionError("duplicate_connection_id", connection.id);
    }
    const stored: IntegrationConnection = deepFreezeToolValue({
      ...connection,
      grantedScopes: [...connection.grantedScopes],
    });
    this.connectionsById.set(stored.id, stored);
    return stored;
  }

  transitionStatus(
    tenantId: string,
    connectionId: string,
    nextStatus: IntegrationConnectionStatus
  ): IntegrationConnection {
    const existing = this.connectionsById.get(connectionId);
    if (!existing || existing.tenantId !== tenantId) {
      throw new IntegrationConnectionError("connection_not_found", connectionId);
    }
    const allowed = VALID_CONNECTION_TRANSITIONS[existing.status] ?? [];
    if (!allowed.includes(nextStatus)) {
      throw new IntegrationConnectionError(
        "illegal_connection_transition",
        `${existing.status}_to_${nextStatus}`
      );
    }
    const updated: IntegrationConnection = deepFreezeToolValue({
      ...existing,
      status: nextStatus,
      lastHealthCheckAt: this.nowProvider(),
    });
    this.connectionsById.set(existing.id, updated);
    return updated;
  }

  getConnection(tenantId: string, connectionId: string): IntegrationConnection | undefined {
    const conn = this.connectionsById.get(connectionId);
    if (!conn || conn.tenantId !== tenantId) {
      return undefined;
    }
    return conn;
  }

  findActiveConnectionForProvider(
    tenantId: string,
    providerId: string
  ): IntegrationConnection | undefined {
    for (const conn of this.connectionsById.values()) {
      if (conn.tenantId === tenantId && conn.provider === providerId && conn.status === "connected") {
        return conn;
      }
    }
    return undefined;
  }

  async verifyConnectionReady(input: {
    readonly tenantId: string;
    readonly providerId: string;
    readonly requiredScopes?: readonly string[];
  }): Promise<
    | { readonly ready: true; readonly connection: IntegrationConnection }
    | { readonly ready: false; readonly reasonCode: string }
  > {
    const conn = this.findActiveConnectionForProvider(input.tenantId, input.providerId);
    if (!conn) {
      return { ready: false, reasonCode: "integration_not_connected" };
    }
    if (!isOpaqueSecretRef(conn.secretRef)) {
      return { ready: false, reasonCode: "invalid_secret_reference" };
    }
    for (const scope of input.requiredScopes ?? []) {
      if (!conn.grantedScopes.includes(scope)) {
        return { ready: false, reasonCode: `missing_integration_scope:${scope}` };
      }
    }
    if (this.secretProvider) {
      const meta = await this.secretProvider.describe(input.tenantId, conn.secretRef);
      if (!meta || meta.revokedAt !== undefined) {
        return { ready: false, reasonCode: "integration_secret_revoked_or_missing" };
      }
    }
    return { ready: true, connection: conn };
  }
}

export interface HmacWebhookVerifierOptions {
  readonly providerId: string;
  readonly signingSecret: string;
  readonly installationResolver: (headers: Readonly<Record<string, string | undefined>>) => string | undefined;
  readonly idempotencyStore?: IdempotencyStore;
  readonly maxSkewMs?: number;
  readonly maxBodyBytes?: number;
}

/**
 * Constant-time HMAC-SHA256 webhook verifier with replay window and installation lookup
 * (INT-002). Never trusts tenant IDs embedded in unverified webhook JSON payloads.
 */
export class HmacWebhookVerifier implements WebhookVerifierPort {
  readonly providerId: string;
  private readonly signingSecret: string;
  private readonly installationResolver: (
    headers: Readonly<Record<string, string | undefined>>
  ) => string | undefined;
  private readonly idempotencyStore?: IdempotencyStore;
  private readonly seenEvents = new Set<string>();
  private readonly maxSkewMs: number;
  private readonly maxBodyBytes: number;

  constructor(options: HmacWebhookVerifierOptions) {
    if (!isValidCanonicalToolId(options.providerId) || !options.signingSecret.trim()) {
      throw new IntegrationConnectionError("invalid_webhook_verifier_config");
    }
    this.providerId = options.providerId;
    this.signingSecret = options.signingSecret;
    this.installationResolver = options.installationResolver;
    this.idempotencyStore = options.idempotencyStore;
    this.maxSkewMs = options.maxSkewMs ?? 300_000;
    this.maxBodyBytes = options.maxBodyBytes ?? 262_144;
  }

  static signPayload(
    signingSecret: string,
    timestampMs: number,
    eventId: string,
    rawBody: string
  ): string {
    return crypto
      .createHmac("sha256", signingSecret)
      .update(`${timestampMs}.${eventId}.${rawBody}`, "utf8")
      .digest("hex");
  }

  async verify(input: WebhookVerificationInput): Promise<WebhookVerificationResult> {
    if (input.provider !== this.providerId) {
      return { verified: false, reasonCode: "provider_mismatch" };
    }
    if (typeof input.rawBody !== "string" || Buffer.byteLength(input.rawBody, "utf8") > this.maxBodyBytes) {
      return { verified: false, reasonCode: "payload_too_large" };
    }

    const normalizedHeaders: Record<string, string | undefined> = {};
    for (const [k, v] of Object.entries(input.headers)) {
      normalizedHeaders[k.toLowerCase()] = v;
    }

    const signature = normalizedHeaders["x-niop-signature"];
    const tsRaw = normalizedHeaders["x-niop-timestamp"];
    const eventId = normalizedHeaders["x-niop-event-id"];
    if (!signature || !tsRaw || !eventId || !isValidCanonicalToolId(eventId)) {
      return { verified: false, reasonCode: "missing_webhook_security_headers" };
    }

    const timestampMs = Number(tsRaw);
    if (!Number.isFinite(timestampMs) || Math.abs(input.receivedAtMs - timestampMs) > this.maxSkewMs) {
      return { verified: false, reasonCode: "webhook_timestamp_out_of_window" };
    }

    const expectedHex = HmacWebhookVerifier.signPayload(
      this.signingSecret,
      timestampMs,
      eventId,
      input.rawBody
    );
    const sigBuf = Buffer.from(signature.trim().toLowerCase(), "utf8");
    const expBuf = Buffer.from(expectedHex, "utf8");
    if (sigBuf.length !== expBuf.length || !crypto.timingSafeEqual(sigBuf, expBuf)) {
      return { verified: false, reasonCode: "invalid_webhook_signature" };
    }

    const installationRef = this.installationResolver(normalizedHeaders);
    if (!installationRef || !installationRef.trim()) {
      return { verified: false, reasonCode: "unmapped_webhook_installation" };
    }

    if (this.idempotencyStore) {
      const digest = computeSha256Hex(input.rawBody);
      const reserve = await this.idempotencyStore.reserve({
        tenantId: installationRef,
        operationId: `webhook:${this.providerId}`,
        key: eventId,
        inputDigest: digest,
      });
      if (reserve !== "reserved") {
        return { verified: false, eventId, installationRef, reasonCode: "webhook_replay_detected" };
      }
      await this.idempotencyStore.complete(
        {
          tenantId: installationRef,
          operationId: `webhook:${this.providerId}`,
          key: eventId,
          inputDigest: digest,
        },
        eventId
      );
    } else {
      const replayKey = `${installationRef}\0${eventId}`;
      if (this.seenEvents.has(replayKey)) {
        return { verified: false, eventId, installationRef, reasonCode: "webhook_replay_detected" };
      }
      this.seenEvents.add(replayKey);
    }

    return {
      verified: true,
      eventId,
      installationRef,
    };
  }
}

export interface MockIntegrationAdapterOptions {
  readonly providerId: string;
  readonly adapterVersion?: string;
  readonly capabilities: readonly IntegrationCapability[];
  readonly authMode?: IntegrationAuthMode;
  readonly mode?: IntegrationMode;
  readonly healthy?: boolean;
  readonly onExecute?: <TInput>(
    capabilityId: string,
    input: TInput,
    context: IntegrationContext,
    idempotencyKey: string
  ) => unknown | Promise<unknown>;
  readonly onReconcile?: (
    capabilityId: string,
    context: IntegrationContext,
    idempotencyKey: string
  ) => IntegrationReconcileResult | Promise<IntegrationReconcileResult>;
}

/**
 * Explicit non-live integration adapter (`mode: "mock"` by default) for development and tests.
 * Rejects unconfigured secret refs and never claims live external execution when mock.
 */
export class MockIntegrationAdapter implements IntegrationAdapter {
  readonly providerId: string;
  readonly adapterVersion: string;
  readonly mode: IntegrationMode;
  readonly authMode: IntegrationAuthMode;
  readonly capabilities: IntegrationCapability[];
  private healthy: boolean;
  private readonly onExecute?: MockIntegrationAdapterOptions["onExecute"];
  private readonly onReconcile?: MockIntegrationAdapterOptions["onReconcile"];

  constructor(options: MockIntegrationAdapterOptions) {
    this.providerId = options.providerId;
    this.adapterVersion = options.adapterVersion ?? "1.0.0";
    this.mode = options.mode ?? "mock";
    this.authMode = options.authMode ?? "api_key_ref";
    this.capabilities = options.capabilities.map((c) => ({
      ...c,
      requiredScopes: [...c.requiredScopes],
    }));
    this.healthy = options.healthy ?? true;
    this.onExecute = options.onExecute;
    this.onReconcile = options.onReconcile;
    if (options.onReconcile) {
      this.reconcile = async <TOutput = unknown>(
        capabilityId: string,
        context: IntegrationContext,
        idempotencyKey: string
      ): Promise<IntegrationReconcileResult<TOutput>> => {
        if (!this.capabilities.some((c) => c.id === capabilityId)) {
          throw new IntegrationConnectionError("unsupported_capability", capabilityId);
        }
        if (this.authMode !== "none") {
          assertOpaqueSecretRef(context.credentialRef);
        }
        return (await this.onReconcile!(
          capabilityId,
          context,
          idempotencyKey
        )) as IntegrationReconcileResult<TOutput>;
      };
    }
  }

  reconcile?: <TOutput = unknown>(
    capabilityId: string,
    context: IntegrationContext,
    idempotencyKey: string
  ) => Promise<IntegrationReconcileResult<TOutput>>;

  setHealthy(healthy: boolean): void {
    this.healthy = healthy;
  }

  async health(context: IntegrationContext): Promise<IntegrationHealthStatus> {
    if (this.authMode !== "none" && !isOpaqueSecretRef(context.credentialRef)) {
      return { healthy: false, mode: this.mode, reason: "invalid_credential_ref" };
    }
    return {
      healthy: this.healthy,
      mode: this.mode,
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
    if (this.authMode !== "none") {
      assertOpaqueSecretRef(context.credentialRef);
    }
    if (this.onExecute) {
      return (await this.onExecute(capabilityId, input, context, idempotencyKey)) as TOutput;
    }
    return {
      mockExecuted: true,
      providerId: this.providerId,
      capabilityId,
      idempotencyKey,
      tenantId: context.tenantId,
    } as TOutput;
  }
}
