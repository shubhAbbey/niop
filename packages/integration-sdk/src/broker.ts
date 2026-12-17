import crypto from "node:crypto";
import {
  deriveVerifiedTenantContext,
  type IdentityAuthenticationResult,
} from "@niop/authorization";
import type {
  ApprovalPolicyPort,
  AuditEvent,
  AuditOutcome,
  AuditSinkPort,
  AuthorizationServicePort,
  EntitlementServicePort,
  Identifier,
  MfaAssuranceStatus,
  TenantContext,
  ToolExecutionBrokerPort,
  ToolExecutionRequest,
  ToolExecutionResult,
  ToolRegistryPort,
} from "@niop/core-contracts";
import type { IdempotencyStore } from "@niop/storage-ports";
import {
  redactIntegrationContext,
  type IntegrationAdapter,
  type IntegrationContext,
  type IntegrationRegistryPort,
  type SecretProviderPort,
} from "./index.js";
import {
  ApprovalServiceError,
  DefaultApprovalPolicyEvaluator,
  buildToolActionBindingPin,
  buildToolExecutionAuthorizationContext,
  getOwningAuthorizationConsistency,
  type ApprovalVerificationDetail,
  type AuthorizationConsistencyPort,
  type ExecutionClaimApprovalServicePort,
  type ToolActionBindingSpec,
  type ToolExecutionAuthorizationContext,
} from "./approvals.js";
import type { InMemoryIntegrationConnectionManager } from "./connections.js";
import {
  ToolValidationError,
  canonicalJsonStringify,
  clonePlainSafeToolValue,
  computeSha256Hex,
  extractResourceTypeFromToolOrInput,
  inspectPlainOwnRecord,
  isValidCanonicalToolId,
  validateAndNormalizeToolDefinition,
  validateToolPayloadAgainstSchema,
  type ToolJsonSchemaRegistryPort,
  type ValidatedToolDefinition,
} from "./tool-registry.js";

const MAX_SAFE_BROKER_TIMER_MS = 2_147_483_647;

function sanitizeBrokerText(raw: string): string {
  const firstLine = raw.split(/[\r\n]/)[0] ?? "";
  const redacted = firstLine
    .replace(/(bearer\s+)[A-Za-z0-9._-]+/gi, "$1[REDACTED]")
    .replace(/(basic\s+)[A-Za-z0-9+/=]+/gi, "$1[REDACTED]")
    .replace(/(token|secret|password|apikey|api_key|credential)\s*[:=]\s*\S+/gi, "$1=[REDACTED]");
  const trimmed = redacted.trim();
  if (!trimmed) {
    return "tool_execution_failed";
  }
  return trimmed.length <= 128 ? trimmed : `${trimmed.slice(0, 125)}...`;
}

export type CallerVerificationResult =
  | {
      readonly verified: true;
      readonly tenantContext: TenantContext;
      readonly mfaStatus?: MfaAssuranceStatus;
      readonly callerKind?: "human_actor" | "workflow_service";
      readonly approvedActionBinding?: {
        readonly approvalId: string;
        readonly tenantId: string;
        readonly executionId: string;
        readonly workflowId: string;
        readonly workflowVersion: string;
        readonly stepId: string;
        readonly toolId?: string;
        readonly resourceId?: string;
        readonly payloadDigest: string;
        readonly actionDigest: string;
      };
    }
  | {
      readonly verified: false;
      readonly reasonCode: string;
    };

export interface CallerContextVerifierPort {
  verify(request: ToolExecutionRequest): CallerVerificationResult | Promise<CallerVerificationResult>;
}

export interface ExtendedToolExecutionRequest extends ToolExecutionRequest {
  readonly resourceId?: Identifier;
  readonly resourceType?: string;
  readonly resourceTenantId?: Identifier;
  readonly moduleId?: string;
  readonly toolVersion?: string;
  readonly requestedBy?: Identifier;
}

export interface ResourceTenantResolution {
  readonly allowed: boolean;
  readonly resourceTenantId?: Identifier;
  readonly resourceType?: string;
  readonly reasonCode?: string;
}

export interface ToolResourceResolverPort {
  resolve(input: {
    readonly tenantContext: TenantContext;
    readonly tool: ValidatedToolDefinition;
    readonly resourceId?: Identifier;
    readonly resourceType?: string;
    readonly proposedResourceTenantId?: Identifier;
  }): Promise<ResourceTenantResolution>;
}

export interface ModuleCapabilityResolution {
  readonly moduleId: string;
  readonly capability: string;
}

export interface SecureToolExecutionBrokerOptions {
  readonly callerContextVerifier: CallerContextVerifierPort;
  readonly toolRegistry: ToolRegistryPort;
  readonly authorizationService: AuthorizationServicePort;
  readonly authorizationConsistency?: AuthorizationConsistencyPort;
  readonly entitlementService?: EntitlementServicePort;
  readonly requireEntitlement?: boolean;
  readonly resolveModuleCapability?: (
    tool: ValidatedToolDefinition,
    request: ExtendedToolExecutionRequest
  ) => ModuleCapabilityResolution | undefined;
  readonly approvalService: ExecutionClaimApprovalServicePort;
  readonly approvalPolicy?: ApprovalPolicyPort;
  readonly integrationRegistry: IntegrationRegistryPort;
  readonly connectionManager?: InMemoryIntegrationConnectionManager;
  readonly secretProvider?: SecretProviderPort;
  readonly schemaRegistry?: ToolJsonSchemaRegistryPort;
  readonly resourceResolver?: ToolResourceResolverPort;
  readonly idempotencyStore: IdempotencyStore;
  readonly auditSink?: AuditSinkPort;
  readonly failClosedOnAuditError?: boolean;
  readonly defaultMaxConcurrentPerTenantTool?: number;
  readonly defaultRequestsPerMinute?: number;
  readonly nowMsProvider?: () => number;
}

/**
 * Helper building a fail-closed WeakMap-backed caller context verifier compatible with
 * `@niop/authorization`'s `deriveVerifiedTenantContext` or custom WeakMap verifiers.
 * Raw/plain unsealed `TenantContext` objects always fail closed.
 */
export function createWeakMapCallerContextVerifier(
  verifySnapshot: (rawContext: unknown) =>
    | {
        readonly tenantContext: TenantContext;
        readonly mfaStatus?: MfaAssuranceStatus;
      }
    | undefined
): CallerContextVerifierPort {
  return {
    verify(request: ToolExecutionRequest): CallerVerificationResult {
      const inspected = inspectPlainOwnRecord(request.tenantContext);
      if (!inspected.ok) {
        return { verified: false, reasonCode: "untrusted_tenant_context" };
      }
      const verified = verifySnapshot(request.tenantContext);
      if (!verified) {
        return { verified: false, reasonCode: "unverified_caller_context" };
      }
      return {
        verified: true,
        tenantContext: Object.freeze({
          tenantId: verified.tenantContext.tenantId,
          actorId: verified.tenantContext.actorId,
          roles: Object.freeze<string[]>([]) as string[], // Never trust caller-supplied role arrays.
          channel: verified.tenantContext.channel,
          correlationId: verified.tenantContext.correlationId,
        }),
        mfaStatus: verified.mfaStatus,
        callerKind: "human_actor",
      };
    },
  };
}

/**
 * Combines multiple `CallerContextVerifierPort` strategies (e.g. M1-02 human caller
 * provenance and M1-07 workflow bridge provenance) and fails closed if none succeed.
 */
export function createCompositeCallerContextVerifier(
  verifiers: readonly CallerContextVerifierPort[]
): CallerContextVerifierPort {
  return {
    async verify(request: ToolExecutionRequest): Promise<CallerVerificationResult> {
      let lastReason = "unverified_caller_context";
      for (const verifier of verifiers) {
        const res = await verifier.verify(request);
        if (res.verified) {
          return res;
        }
        lastReason = res.reasonCode;
      }
      return { verified: false, reasonCode: lastReason };
    },
  };
}

export interface TrustedBrokerCallerBoundary {
  readonly verifier: CallerContextVerifierPort;
  issueFromAuthenticationResult(authResult: IdentityAuthenticationResult): TenantContext;
}

/**
 * Mints WeakMap-sealed `TenantContext` handles strictly from verified M1-02
 * `IdentityAuthenticationPipeline` results (`deriveVerifiedTenantContext`).
 * Rejects plain unsealed objects and post-authentication mutations.
 */
export function createTrustedBrokerCallerBoundary(): TrustedBrokerCallerBoundary {
  const sealed = new WeakMap<
    object,
    { readonly tenantContext: TenantContext; readonly mfaStatus: MfaAssuranceStatus }
  >();

  return Object.freeze({
    verifier: createWeakMapCallerContextVerifier((ctx) => {
      if (typeof ctx !== "object" || ctx === null) {
        return undefined;
      }
      return sealed.get(ctx);
    }),

    issueFromAuthenticationResult(authResult: IdentityAuthenticationResult): TenantContext {
      const derived = deriveVerifiedTenantContext(authResult);
      const handle: TenantContext = Object.freeze({
        tenantId: derived.tenantContext.tenantId,
        actorId: derived.tenantContext.actorId,
        roles: Object.freeze<string[]>([]) as string[],
        channel: derived.tenantContext.channel,
        correlationId: derived.tenantContext.correlationId,
      });
      sealed.set(handle, {
        tenantContext: handle,
        mfaStatus: derived.mfaStatus,
      });
      return handle;
    },
  });
}

interface CachedSuccessResult {
  readonly payloadDigest: string;
  readonly mode: "live" | "mock";
  readonly output: unknown;
}

class BrokerTimeoutError extends Error {
  readonly isAmbiguousTimeout = true;
  constructor(toolId: string) {
    super(`tool_timeout_exceeded:${toolId}`);
    this.name = "BrokerTimeoutError";
  }
}

/**
 * Authoritative M1-08 Secure Tool Execution Broker implementing `ToolExecutionBrokerPort`.
 * Enforces:
 * - Fail-closed caller authentication provenance & envelope hygiene
 * - Tool registry lifecycle readiness, schema/size caps & M1-08 tool-action pinning
 * - Separate module/capability entitlement (`ENT-001`)
 * - Execution-time RBAC, resource ownership & policy reauthorization
 * - Atomic `claimForExecution` coordinating dispatch against revocation/expiry/deactivation
 * - Adapter `supportsIdempotency` / `reconcile` enforcement & ambiguous-timeout safety
 * - Rate, concurrency & timeout limits + secret-redacted audit logging (ADR-008 Option A ephemeral)
 */
export class SecureToolExecutionBroker implements ToolExecutionBrokerPort {
  private readonly callerContextVerifier: CallerContextVerifierPort;
  private readonly toolRegistry: ToolRegistryPort;
  private readonly authorizationService: AuthorizationServicePort;
  private readonly authorizationConsistency?: AuthorizationConsistencyPort;
  private readonly entitlementService?: EntitlementServicePort;
  private readonly requireEntitlement: boolean;
  private readonly resolveModuleCapability?: SecureToolExecutionBrokerOptions["resolveModuleCapability"];
  private readonly approvalService: ExecutionClaimApprovalServicePort;
  private readonly approvalPolicy: ApprovalPolicyPort;
  private readonly integrationRegistry: IntegrationRegistryPort;
  private readonly connectionManager?: InMemoryIntegrationConnectionManager;
  private readonly secretProvider?: SecretProviderPort;
  private readonly schemaRegistry?: ToolJsonSchemaRegistryPort;
  private readonly resourceResolver?: ToolResourceResolverPort;
  private readonly idempotencyStore: IdempotencyStore;
  private readonly auditSink?: AuditSinkPort;
  private readonly failClosedOnAuditError: boolean;
  private readonly defaultMaxConcurrentPerTenantTool: number;
  private readonly defaultRequestsPerMinute: number;
  private readonly nowMsProvider: () => number;

  private readonly idempotencyLocks = new Map<string, Promise<void>>();
  private readonly cachedResults = new Map<string, CachedSuccessResult>();
  private readonly pendingReconciliationKeys = new Set<string>();
  private readonly activeConcurrentByKey = new Map<string, number>();
  private readonly requestWindowByKey = new Map<string, number[]>();

  constructor(options: SecureToolExecutionBrokerOptions) {
    if (!options || typeof options.callerContextVerifier?.verify !== "function") {
      throw new Error("caller_context_verifier_required");
    }
    this.callerContextVerifier = options.callerContextVerifier;
    this.toolRegistry = options.toolRegistry;
    this.authorizationService = options.authorizationService;
    this.entitlementService = options.entitlementService;
    this.requireEntitlement = options.requireEntitlement === true;
    this.resolveModuleCapability = options.resolveModuleCapability;
    this.approvalService = options.approvalService;
    const svcConsistency =
      options.approvalService && typeof options.approvalService.getAuthorizationConsistency === "function"
        ? options.approvalService.getAuthorizationConsistency()
        : undefined;
    const ownedByAuthView = getOwningAuthorizationConsistency(options.authorizationService);
    if (options.authorizationConsistency !== undefined) {
      if (
        !options.authorizationConsistency ||
        options.authorizationConsistency.consistencyCapabilities?.sharedLockSerialization !== true ||
        typeof options.authorizationConsistency.executeAuthorizedDispatchHandoff !== "function"
      ) {
        throw new ApprovalServiceError("validation_failed", "authorization_consistency_required");
      }
      if (svcConsistency !== undefined && svcConsistency !== options.authorizationConsistency) {
        throw new ApprovalServiceError("validation_failed", "uncoordinated_authority_source_rejected");
      }
      if (
        ownedByAuthView !== undefined &&
        ownedByAuthView !== options.authorizationConsistency &&
        options.authorizationConsistency.getAuthorizationService() !== options.authorizationService
      ) {
        throw new ApprovalServiceError("validation_failed", "uncoordinated_authority_source_rejected");
      }
    }
    this.authorizationConsistency = options.authorizationConsistency ?? svcConsistency ?? ownedByAuthView;
    this.approvalPolicy = options.approvalPolicy ?? new DefaultApprovalPolicyEvaluator();
    this.integrationRegistry = options.integrationRegistry;
    this.connectionManager = options.connectionManager;
    this.secretProvider = options.secretProvider;
    this.schemaRegistry = options.schemaRegistry;
    this.resourceResolver = options.resourceResolver;
    this.idempotencyStore = options.idempotencyStore;
    this.auditSink = options.auditSink;
    this.failClosedOnAuditError = options.failClosedOnAuditError ?? true;
    this.defaultMaxConcurrentPerTenantTool = options.defaultMaxConcurrentPerTenantTool ?? 16;
    this.defaultRequestsPerMinute = options.defaultRequestsPerMinute ?? 120;
    this.nowMsProvider = options.nowMsProvider ?? (() => Date.now());
  }

  private async withKeyLock<T>(key: string, fn: () => Promise<T>): Promise<T> {
    const previous = this.idempotencyLocks.get(key) ?? Promise.resolve();
    let release!: () => void;
    const gate = new Promise<void>((resolve) => {
      release = resolve;
    });
    const tail = previous.then(() => gate, () => gate);
    this.idempotencyLocks.set(key, tail);
    await previous.catch(() => undefined);
    try {
      return await fn();
    } finally {
      release();
      if (this.idempotencyLocks.get(key) === tail) {
        this.idempotencyLocks.delete(key);
      }
    }
  }

  private async recordAudit(
    event: Omit<AuditEvent, "id" | "occurredAt">,
    mustSucceed: boolean
  ): Promise<boolean> {
    if (!this.auditSink) {
      return true;
    }
    try {
      await this.auditSink.record({
        id: `aud_tol_${crypto.randomUUID()}`,
        occurredAt: new Date(this.nowMsProvider()).toISOString(),
        ...event,
      });
      return true;
    } catch {
      if (mustSucceed && this.failClosedOnAuditError) {
        return false;
      }
      return true;
    }
  }

  private readSafeRequestEnvelope(rawRequest: ToolExecutionRequest):
    | { readonly ok: true; readonly req: ExtendedToolExecutionRequest }
    | { readonly ok: false; readonly reasonCode: string } {
    const inspected = inspectPlainOwnRecord(rawRequest);
    if (!inspected.ok || !inspected.values) {
      return { ok: false, reasonCode: inspected.reason ?? "invalid_tool_request" };
    }
    const rawMap = inspected.values;
    if (
      "authorized" in rawMap ||
      "isApproved" in rawMap ||
      "bypassBroker" in rawMap ||
      "bypassAuthorization" in rawMap ||
      "grantPermissions" in rawMap ||
      "verifiedWorkflowBinding" in rawMap
    ) {
      return { ok: false, reasonCode: "forbidden_security_claim" };
    }
    if (!isValidCanonicalToolId(rawMap.executionId)) {
      return { ok: false, reasonCode: "invalid_execution_id" };
    }
    if (!isValidCanonicalToolId(rawMap.toolId)) {
      return { ok: false, reasonCode: "invalid_tool_id" };
    }
    if (typeof rawMap.idempotencyKey !== "string" || /[\r\n\0]/.test(rawMap.idempotencyKey)) {
      return { ok: false, reasonCode: "invalid_idempotency_key" };
    }
    return {
      ok: true,
      req: rawRequest as ExtendedToolExecutionRequest,
    };
  }

  private resolveModuleAndCapability(
    tool: ValidatedToolDefinition,
    req: ExtendedToolExecutionRequest
  ): ModuleCapabilityResolution | undefined {
    if (this.resolveModuleCapability) {
      return this.resolveModuleCapability(tool, req);
    }
    if (req.moduleId && tool.requiredCapability) {
      return { moduleId: req.moduleId, capability: tool.requiredCapability };
    }
    if (tool.requiredCapability && tool.requiredCapability.includes(":")) {
      const [moduleId, capability] = tool.requiredCapability.split(":", 2);
      if (moduleId && capability) {
        return { moduleId, capability };
      }
    }
    return undefined;
  }

  private acquireRateAndConcurrency(
    tenantId: string,
    tool: ValidatedToolDefinition,
    adapter: IntegrationAdapter
  ): { readonly ok: true; readonly slotKey: string } | { readonly ok: false; readonly reasonCode: string } {
    const slotKey = `${tenantId}\0${tool.id}\0${adapter.providerId}`;
    const maxConcurrent = Math.min(
      adapter.rateLimitPolicy?.maxConcurrent ?? this.defaultMaxConcurrentPerTenantTool,
      this.defaultMaxConcurrentPerTenantTool
    );
    const active = this.activeConcurrentByKey.get(slotKey) ?? 0;
    if (active >= maxConcurrent) {
      return { ok: false, reasonCode: "concurrency_limit_exceeded" };
    }

    const rpmLimit = Math.min(
      adapter.rateLimitPolicy?.requestsPerMinute ?? this.defaultRequestsPerMinute,
      this.defaultRequestsPerMinute
    );
    const nowMs = this.nowMsProvider();
    const cutoff = nowMs - 60_000;
    const timestamps = (this.requestWindowByKey.get(slotKey) ?? []).filter((ts) => ts > cutoff);
    if (timestamps.length >= rpmLimit) {
      this.requestWindowByKey.set(slotKey, timestamps);
      return { ok: false, reasonCode: "rate_limited" };
    }
    timestamps.push(nowMs);
    this.requestWindowByKey.set(slotKey, timestamps);
    this.activeConcurrentByKey.set(slotKey, active + 1);
    return { ok: true, slotKey };
  }

  private releaseConcurrencySlot(slotKey: string): void {
    const current = this.activeConcurrentByKey.get(slotKey) ?? 0;
    if (current <= 1) {
      this.activeConcurrentByKey.delete(slotKey);
    } else {
      this.activeConcurrentByKey.set(slotKey, current - 1);
    }
  }

  private validateAndSanitizeToolOutput(
    tool: ValidatedToolDefinition,
    rawOutput: unknown
  ): unknown {
    if (tool.outputSchemaRef) {
      if (!this.schemaRegistry) {
        throw new ToolValidationError("schema_not_found", "tool_schema_registry_missing");
      }
      const outSchema = this.schemaRegistry.get(tool.outputSchemaRef);
      if (!outSchema) {
        throw new ToolValidationError("schema_not_found", "tool_output_schema_not_found");
      }
      return validateToolPayloadAgainstSchema(rawOutput, outSchema, {
        rejectSecurityClaims: true,
        rejectSecrets: true,
      });
    }
    return clonePlainSafeToolValue(rawOutput ?? {}, {
      rejectSecurityClaims: true,
      rejectSecrets: true,
    });
  }

  async execute(rawRequest: ToolExecutionRequest): Promise<ToolExecutionResult> {
    // 1. Fail-closed envelope & forbidden claim inspection before reading untrusted fields.
    const safeEnv = this.readSafeRequestEnvelope(rawRequest);
    if (!safeEnv.ok) {
      return { status: "denied", reasonCode: safeEnv.reasonCode };
    }
    const req = safeEnv.req;

    // 2. Authenticate calling principal & derive trusted server-side TenantContext.
    let verifiedCaller: CallerVerificationResult;
    try {
      verifiedCaller = await this.callerContextVerifier.verify(req);
    } catch {
      return { status: "denied", reasonCode: "caller_authentication_failed" };
    }
    if (!verifiedCaller.verified) {
      return { status: "denied", reasonCode: verifiedCaller.reasonCode };
    }
    const trustedContext: TenantContext = Object.freeze({
      tenantId: verifiedCaller.tenantContext.tenantId,
      actorId: verifiedCaller.tenantContext.actorId,
      roles: Object.freeze<string[]>([]) as string[],
      channel: verifiedCaller.tenantContext.channel,
      correlationId: verifiedCaller.tenantContext.correlationId,
    });
    if (
      !isValidCanonicalToolId(trustedContext.tenantId) ||
      !trustedContext.actorId.trim() ||
      !trustedContext.correlationId.trim()
    ) {
      return { status: "denied", reasonCode: "invalid_trusted_context" };
    }

    const denyWithAudit = async (
      status: "denied" | "approval_required" | "failed",
      reasonCode: string,
      resourceType = `tool:${req.toolId}`,
      outcome: AuditOutcome = "denied"
    ): Promise<ToolExecutionResult> => {
      await this.recordAudit(
        {
          tenantId: trustedContext.tenantId,
          actorId: trustedContext.actorId,
          action: `tool.execute:${req.toolId}`,
          resourceType,
          ...(req.resourceId ? { resourceId: req.resourceId } : {}),
          outcome,
          reasonCode,
          correlationId: trustedContext.correlationId,
          metadataAllowlist: {
            executionId: req.executionId,
            toolId: req.toolId,
          },
        },
        false
      );
      return { status, reasonCode };
    };

    // 3. Resolve and validate tool definition & lifecycle status.
    const rawTool = this.toolRegistry.get(req.toolId);
    if (!rawTool) {
      return denyWithAudit("denied", "tool_not_found");
    }
    let tool: ValidatedToolDefinition;
    try {
      tool = validateAndNormalizeToolDefinition(rawTool);
    } catch (err) {
      const reason = err instanceof ToolValidationError ? err.reason : "invalid_tool_definition";
      return denyWithAudit("denied", reason);
    }
    if (req.toolVersion !== undefined && tool.version !== req.toolVersion) {
      return denyWithAudit("denied", "tool_version_mismatch");
    }
    if (tool.lifecycleStatus !== "enabled" && tool.lifecycleStatus !== "approved") {
      return denyWithAudit("denied", `tool_not_enabled:${tool.lifecycleStatus}`);
    }

    // 4. Resolve resource scope & verify tenant ownership (never trust cross-tenant claims).
    if (req.resourceTenantId !== undefined && req.resourceTenantId !== trustedContext.tenantId) {
      return denyWithAudit("denied", "tenant_scope_mismatch");
    }
    let resourceTenantId = trustedContext.tenantId;
    let resourceType = extractResourceTypeFromToolOrInput(tool, req.resourceType);
    if (this.resourceResolver) {
      const resolvedResource = await this.resourceResolver.resolve({
        tenantContext: trustedContext,
        tool,
        resourceId: req.resourceId,
        resourceType: req.resourceType,
        proposedResourceTenantId: req.resourceTenantId,
      });
      if (!resolvedResource.allowed || resolvedResource.resourceTenantId !== trustedContext.tenantId) {
        return denyWithAudit(
          "denied",
          resolvedResource.reasonCode ?? "resource_access_denied",
          resourceType
        );
      }
      resourceTenantId = resolvedResource.resourceTenantId;
      if (resolvedResource.resourceType) {
        resourceType = resolvedResource.resourceType;
      }
    }

    // 5. Verify separate module/capability entitlement (ENT-001).
    const moduleCap = this.resolveModuleAndCapability(tool, req);
    if (this.requireEntitlement && (!this.entitlementService || !moduleCap)) {
      return denyWithAudit("denied", "capability_not_enabled", resourceType);
    }
    if (this.entitlementService && moduleCap) {
      const entitled = await this.entitlementService.isEntitled(
        trustedContext.tenantId,
        moduleCap.moduleId,
        moduleCap.capability
      );
      if (!entitled) {
        return denyWithAudit("denied", "capability_not_enabled", resourceType);
      }
    }

    // 6. Execution-time reauthorization (RBAC + resource scope + contextual policy).
    const authDecision = await this.authorizationService.authorize({
      tenantContext: trustedContext,
      action: tool.permission,
      resourceType,
      resourceId: req.resourceId,
      resourceTenantId,
      riskLevel: tool.risk,
      mfaAssurance: verifiedCaller.mfaStatus,
      attributes: {
        ...(moduleCap ? { moduleId: moduleCap.moduleId, capability: moduleCap.capability } : {}),
        toolId: tool.id,
        toolVersion: tool.version,
      },
    });
    if (!authDecision.allowed) {
      return denyWithAudit(
        "denied",
        authDecision.reasonCode ?? authDecision.reason ?? "permission_denied",
        resourceType
      );
    }

    // 7. Clone & validate tool input payload + schema + byte cap + build canonical M1-08 tool pin.
    let safeInput: Record<string, unknown>;
    try {
      if (tool.inputSchemaRef) {
        if (!this.schemaRegistry) {
          return denyWithAudit("denied", "tool_schema_registry_missing", resourceType);
        }
        const schema = this.schemaRegistry.get(tool.inputSchemaRef);
        if (!schema) {
          return denyWithAudit("denied", "tool_input_schema_not_found", resourceType);
        }
        safeInput = validateToolPayloadAgainstSchema(req.input, schema, {
          rejectSecurityClaims: true,
          rejectSecrets: true,
        });
      } else {
        const cloned = clonePlainSafeToolValue(req.input ?? {}, {
          rejectSecurityClaims: true,
          rejectSecrets: true,
        });
        if (typeof cloned !== "object" || cloned === null || Array.isArray(cloned)) {
          return denyWithAudit("denied", "tool_input_must_be_object", resourceType);
        }
        safeInput = cloned as Record<string, unknown>;
      }
    } catch (err) {
      const reason = err instanceof ToolValidationError ? err.reason : "tool_input_validation_failed";
      return denyWithAudit("denied", reason, resourceType);
    }

    const currentToolBinding: ToolActionBindingSpec = buildToolActionBindingPin(tool, {
      tenantId: trustedContext.tenantId,
      executionId: req.executionId,
      resourceType,
      resourceId: req.resourceId,
      actionInput: safeInput,
    });
    const payloadDigest = currentToolBinding.payloadDigest;
    const brokerActionDigest = currentToolBinding.toolActionDigest;

    let toolAuthContext: ToolExecutionAuthorizationContext;
    try {
      toolAuthContext = buildToolExecutionAuthorizationContext({
        tenantContext: trustedContext,
        action: tool.permission,
        resourceType,
        resourceId: req.resourceId,
        resourceTenantId,
        riskLevel: tool.risk,
        sideEffectClass: tool.sideEffectClass,
        mfaAssurance: verifiedCaller.mfaStatus,
        attributes: {
          ...(moduleCap ? { moduleId: moduleCap.moduleId, capability: moduleCap.capability } : {}),
          toolId: tool.id,
          toolVersion: tool.version,
        },
        executionId: req.executionId,
        toolBinding: currentToolBinding,
      });
    } catch (err) {
      const reason =
        err instanceof ApprovalServiceError ? err.reason : "invalid_tool_authorization_context";
      return denyWithAudit("denied", reason, resourceType);
    }

    // 8. Risk policy & preflight approval validation (paired with atomic claim right before dispatch).
    let policyRequiresApproval = false;
    try {
      const policyMaybeDetailed = this.approvalPolicy as ApprovalPolicyPort & {
        evaluateRequirement?: (
          toolDef: ValidatedToolDefinition,
          context: TenantContext,
          resTenantId: Identifier,
          resId?: Identifier,
          resType?: string
        ) => Promise<{
          readonly allowed: boolean;
          readonly requiresApproval: boolean;
          readonly reason: string;
        }>;
      };
      if (typeof policyMaybeDetailed.evaluateRequirement === "function") {
        const policyDetail = await policyMaybeDetailed.evaluateRequirement(
          tool,
          trustedContext,
          resourceTenantId,
          req.resourceId,
          resourceType
        );
        const inspectedDetail = inspectPlainOwnRecord(policyDetail);
        if (
          !inspectedDetail.ok ||
          typeof policyDetail.allowed !== "boolean" ||
          typeof policyDetail.requiresApproval !== "boolean"
        ) {
          return denyWithAudit("denied", "approval_policy_evaluation_failed", resourceType);
        }
        if (!policyDetail.allowed) {
          return denyWithAudit(
            "denied",
            typeof policyDetail.reason === "string" && policyDetail.reason.trim()
              ? policyDetail.reason
              : "permission_denied",
            resourceType
          );
        }
        policyRequiresApproval = policyDetail.requiresApproval === true;
      } else {
        const reqRes = await this.approvalPolicy.requiresHumanApproval(tool, trustedContext);
        if (typeof reqRes !== "boolean") {
          return denyWithAudit("denied", "approval_policy_evaluation_failed", resourceType);
        }
        policyRequiresApproval = reqRes;
      }
    } catch {
      return denyWithAudit("denied", "approval_policy_evaluation_failed", resourceType);
    }
    const requiresApproval =
      tool.risk === "high_impact" ||
      tool.sideEffectClass === "irreversible" ||
      tool.requiresApproval === true ||
      tool.approvalPolicy.required === true ||
      authDecision.requiresApproval === true ||
      policyRequiresApproval;

    const trustedWorkflowBinding =
      verifiedCaller.callerKind === "workflow_service"
        ? verifiedCaller.approvedActionBinding
        : undefined;
    let approvalId: string | undefined;
    let expectedApprovalDigest: string | undefined;

    if (requiresApproval) {
      if (
        !this.approvalService ||
        typeof this.approvalService.claimForExecution !== "function" ||
        this.approvalService.claimConsistencyCapabilities?.atomicAuthorizationLinearization !== true
      ) {
        return denyWithAudit("denied", "atomic_approval_claim_unsupported", resourceType);
      }

      approvalId = req.approvalRequestId ?? trustedWorkflowBinding?.approvalId;
      if (!approvalId || !approvalId.trim()) {
        return denyWithAudit("approval_required", "approval_required", resourceType);
      }

      expectedApprovalDigest = brokerActionDigest;
      if (trustedWorkflowBinding) {
        if (
          trustedWorkflowBinding.executionId !== req.executionId ||
          trustedWorkflowBinding.tenantId !== trustedContext.tenantId ||
          trustedWorkflowBinding.payloadDigest !== payloadDigest ||
          (trustedWorkflowBinding.toolId !== undefined &&
            trustedWorkflowBinding.toolId !== tool.id) ||
          trustedWorkflowBinding.resourceId !== req.resourceId ||
          (req.approvalRequestId !== undefined &&
            req.approvalRequestId !== trustedWorkflowBinding.approvalId)
        ) {
          return denyWithAudit("denied", "approval_action_digest_mismatch", resourceType);
        }
        expectedApprovalDigest = trustedWorkflowBinding.actionDigest;
      }

      if (typeof this.approvalService.verifyDetailedForExecution === "function") {
        const detail = await this.approvalService.verifyDetailedForExecution({
          tenantId: trustedContext.tenantId,
          approvalId,
          expectedActionDigest: expectedApprovalDigest,
          expectedExecutionId: req.executionId,
          expectedToolBinding: currentToolBinding,
          toolAuthorization: toolAuthContext,
          requireToolBinding: Boolean(trustedWorkflowBinding),
          requiredApproverRoles: tool.approvalPolicy.approverRoles,
          maxApprovalAgeSeconds: tool.approvalPolicy.maxApprovalAgeSeconds,
        });
        if (!detail.valid) {
          return denyWithAudit("denied", detail.reasonCode, resourceType);
        }
      } else {
        const res = await this.approvalService.verifyForExecution(
          trustedContext.tenantId,
          approvalId,
          expectedApprovalDigest
        );
        if (!res.valid) {
          return denyWithAudit("denied", res.reasonCode ?? "approval_invalidated", resourceType);
        }
      }
    }

    // 9. Resolve integration adapter, enforce idempotency/reconciliation support, connection & health.
    const providerId = tool.adapterRef ?? tool.id;
    const adapter = this.integrationRegistry.getAdapter(providerId);
    if (!adapter) {
      return denyWithAudit("failed", "adapter_not_registered", resourceType, "failed");
    }
    if (adapter.mode === "unconfigured") {
      return denyWithAudit("failed", "adapter_unconfigured", resourceType, "failed");
    }
    const capabilityId = tool.requiredCapability ?? tool.id;
    const capDecl = adapter.capabilities.find((c) => c.id === capabilityId);
    if (!capDecl) {
      return denyWithAudit("denied", "adapter_capability_unsupported", resourceType);
    }

    // Finding 4: Verify adapter declares idempotency / reconciliation capability BEFORE dispatch.
    if (
      tool.sideEffectClass !== "none" &&
      (tool.idempotencyMode === "key_required" || tool.idempotencyMode === "reconciled") &&
      capDecl.supportsIdempotency !== true
    ) {
      return denyWithAudit("denied", "adapter_idempotency_not_supported", resourceType);
    }
    if (
      tool.sideEffectClass !== "none" &&
      tool.idempotencyMode === "reconciled" &&
      typeof adapter.reconcile !== "function"
    ) {
      return denyWithAudit("denied", "adapter_reconciliation_not_supported", resourceType);
    }

    let credentialRef = `sec_noop_${trustedContext.tenantId}`;
    if (adapter.authMode && adapter.authMode !== "none") {
      if (this.connectionManager) {
        const ready = await this.connectionManager.verifyConnectionReady({
          tenantId: trustedContext.tenantId,
          providerId: adapter.providerId,
          requiredScopes: capDecl.requiredScopes,
        });
        if (!ready.ready) {
          return denyWithAudit("failed", ready.reasonCode, resourceType, "failed");
        }
        credentialRef = ready.connection.secretRef;
      }
      if (this.secretProvider) {
        const secretMeta = await this.secretProvider.describe(trustedContext.tenantId, credentialRef);
        if (!secretMeta || secretMeta.revokedAt !== undefined) {
          return denyWithAudit("failed", "integration_secret_revoked_or_missing", resourceType, "failed");
        }
        const resolved = await this.secretProvider.resolveSecret(trustedContext.tenantId, credentialRef);
        if (!resolved) {
          return denyWithAudit("failed", "integration_secret_unavailable", resourceType, "failed");
        }
      }
    }

    const integrationContext: IntegrationContext = Object.freeze({
      tenantId: trustedContext.tenantId,
      credentialRef,
      correlationId: trustedContext.correlationId,
    });
    const health = await adapter.health(integrationContext);
    if (!health.healthy) {
      return denyWithAudit("failed", health.reason ?? "adapter_unhealthy", resourceType, "failed");
    }

    // 10. Validate idempotency key & acquire serialized per-key reservation (with reconciliation).
    const operationId = `tool:${tool.id}@${tool.version}`;
    const requiresIdempotencyKey =
      tool.idempotencyMode === "key_required" || tool.idempotencyMode === "reconciled";
    const idempotencyKey = req.idempotencyKey.trim()
      ? req.idempotencyKey.trim()
      : requiresIdempotencyKey
        ? ""
        : `ephemeral:${crypto.randomUUID()}`;

    if (requiresIdempotencyKey && !idempotencyKey) {
      return denyWithAudit("denied", "idempotency_key_required", resourceType);
    }

    const compositeKey = `${trustedContext.tenantId}\0${operationId}\0${idempotencyKey}`;
    const reservation = {
      tenantId: trustedContext.tenantId,
      operationId,
      key: idempotencyKey,
      inputDigest: payloadDigest,
    };

    return this.withKeyLock(compositeKey, async () => {
      let reserveRes = await this.idempotencyStore.reserve(reservation);

      if (reserveRes === "already_completed") {
        const cached = this.cachedResults.get(compositeKey);
        if (!cached || cached.payloadDigest !== payloadDigest) {
          return denyWithAudit("failed", "idempotency_conflict", resourceType, "failed");
        }
        const auditOk = await this.recordAudit(
          {
            tenantId: trustedContext.tenantId,
            actorId: trustedContext.actorId,
            action: `tool.execute:${tool.id}`,
            resourceType,
            ...(req.resourceId ? { resourceId: req.resourceId } : {}),
            outcome: "succeeded",
            reasonCode: "idempotent_replay",
            correlationId: trustedContext.correlationId,
            metadataAllowlist: {
              executionId: req.executionId,
              toolId: tool.id,
              mode: cached.mode,
              idempotentReplay: true,
            },
          },
          tool.sideEffectClass !== "none"
        );
        if (!auditOk) {
          return { status: "failed", reasonCode: "audit_write_failed" };
        }
        return {
          status: "succeeded",
          mode: cached.mode,
          output: clonePlainSafeToolValue(cached.output),
          reasonCode: "idempotent_replay",
        };
      }

      if (
        reserveRes === "conflict" &&
        tool.idempotencyMode === "reconciled" &&
        this.pendingReconciliationKeys.has(compositeKey) &&
        typeof adapter.reconcile === "function"
      ) {
        const lookupRec = await this.idempotencyStore.lookup(
          trustedContext.tenantId,
          operationId,
          idempotencyKey
        );
        if (!lookupRec || lookupRec.status !== "failed" || lookupRec.inputDigest !== payloadDigest) {
          return denyWithAudit("failed", "idempotency_conflict", resourceType, "failed");
        }
        const executionMode: "live" | "mock" = adapter.mode === "live" ? "live" : "mock";
        try {
          const recResult = await adapter.reconcile(capabilityId, integrationContext, idempotencyKey);
          if (recResult.status === "applied") {
            const safeOutput = this.validateAndSanitizeToolOutput(tool, recResult.output ?? {});
            const resultRef = computeSha256Hex(canonicalJsonStringify(safeOutput));
            this.pendingReconciliationKeys.delete(compositeKey);
            this.cachedResults.set(compositeKey, {
              payloadDigest,
              mode: executionMode,
              output: safeOutput,
            });
            await this.idempotencyStore.complete(reservation, resultRef);
            await this.recordAudit(
              {
                tenantId: trustedContext.tenantId,
                actorId: trustedContext.actorId,
                action: `tool.reconcile:${tool.id}`,
                resourceType,
                ...(req.resourceId ? { resourceId: req.resourceId } : {}),
                outcome: "succeeded",
                reasonCode: "reconciled_completed",
                correlationId: trustedContext.correlationId,
                metadataAllowlist: {
                  executionId: req.executionId,
                  toolId: tool.id,
                  mode: executionMode,
                  resultDigest: resultRef,
                },
              },
              false
            );
            return {
              status: "succeeded",
              mode: executionMode,
              output: clonePlainSafeToolValue(safeOutput),
              reasonCode: "reconciled_completed",
            };
          }
          if (recResult.status === "not_applied") {
            this.pendingReconciliationKeys.delete(compositeKey);
            await this.idempotencyStore.fail(reservation, "reconciled_not_applied", true);
            reserveRes = await this.idempotencyStore.reserve(reservation);
          } else {
            return denyWithAudit(
              "failed",
              recResult.reasonCode ?? "reconciliation_inconclusive",
              resourceType,
              "failed"
            );
          }
        } catch (err) {
          return denyWithAudit(
            "failed",
            sanitizeBrokerText(err instanceof Error ? err.message : "reconciliation_failed"),
            resourceType,
            "failed"
          );
        }
      }

      if (reserveRes !== "reserved") {
        return denyWithAudit("failed", "idempotency_conflict", resourceType, "failed");
      }

      // Enforce fail-closed pre-execution audit before acquiring slot / claiming approval.
      const executionMode: "live" | "mock" = adapter.mode === "live" ? "live" : "mock";
      const preExecAuditOk = await this.recordAudit(
        {
          tenantId: trustedContext.tenantId,
          actorId: trustedContext.actorId,
          action: `tool.dispatch:${tool.id}`,
          resourceType,
          ...(req.resourceId ? { resourceId: req.resourceId } : {}),
          outcome: "allowed",
          correlationId: trustedContext.correlationId,
          metadataAllowlist: {
            executionId: req.executionId,
            toolId: tool.id,
            toolVersion: tool.version,
            riskLevel: tool.risk,
            mode: executionMode,
            credentialRef: redactIntegrationContext(integrationContext).credentialRef,
            ...(approvalId ? { approvalRequestId: approvalId } : {}),
          },
        },
        tool.sideEffectClass !== "none"
      );
      if (!preExecAuditOk) {
        await this.idempotencyStore.fail(reservation, "audit_write_failed", true);
        return { status: "failed", reasonCode: "audit_write_failed" };
      }

      // 11. Acquire rate/concurrency slot, then atomically claim approval immediately before dispatch.
      const slot = this.acquireRateAndConcurrency(trustedContext.tenantId, tool, adapter);
      if (!slot.ok) {
        await this.idempotencyStore.fail(reservation, slot.reasonCode, true);
        return denyWithAudit("failed", slot.reasonCode, resourceType, "failed");
      }

      if (requiresApproval && approvalId && expectedApprovalDigest) {
        if (
          !this.approvalService ||
          typeof this.approvalService.claimForExecution !== "function" ||
          this.approvalService.claimConsistencyCapabilities?.atomicAuthorizationLinearization !== true
        ) {
          this.releaseConcurrencySlot(slot.slotKey);
          await this.idempotencyStore.fail(reservation, "atomic_approval_claim_unsupported", true);
          return denyWithAudit("denied", "atomic_approval_claim_unsupported", resourceType, "denied");
        }

        let claimOk = false;
        let claimFailReason = "approval_invalidated";
        const declaredConsistencyModel = this.approvalService.claimConsistencyCapabilities.model;
        try {
          const claimRes: ApprovalVerificationDetail = await this.approvalService.claimForExecution({
            tenantId: trustedContext.tenantId,
            approvalId,
            expectedActionDigest: expectedApprovalDigest,
            expectedExecutionId: req.executionId,
            expectedToolBinding: currentToolBinding,
            toolAuthorization: toolAuthContext,
            requireToolBinding: Boolean(trustedWorkflowBinding),
            requiredApproverRoles: tool.approvalPolicy.approverRoles,
            maxApprovalAgeSeconds: tool.approvalPolicy.maxApprovalAgeSeconds,
            claimId: `${req.executionId}:${idempotencyKey}:${crypto.randomUUID()}`,
          });
          const inspectedClaim = inspectPlainOwnRecord(claimRes);
          if (!inspectedClaim.ok) {
            claimOk = false;
            claimFailReason = "approval_claim_invalid_response";
          } else if (claimRes.valid === true) {
            const inspectedApr = inspectPlainOwnRecord(claimRes.approval);
            const inspectedAttestation = inspectPlainOwnRecord(claimRes.claimAttestation);
            if (
              !inspectedApr.ok ||
              claimRes.approval.tenantId !== trustedContext.tenantId ||
              claimRes.approval.id !== approvalId
            ) {
              claimOk = false;
              claimFailReason = "approval_claim_tenant_mismatch";
            } else if (
              !inspectedAttestation.ok ||
              claimRes.claimAttestation.tenantId !== trustedContext.tenantId ||
              claimRes.claimAttestation.approvalId !== claimRes.approval.id ||
              typeof claimRes.approval.decidedBy !== "string" ||
              !claimRes.approval.decidedBy.trim() ||
              claimRes.claimAttestation.approverId !== claimRes.approval.decidedBy ||
              typeof claimRes.claimAttestation.authorizationDecisionId !== "string" ||
              !claimRes.claimAttestation.authorizationDecisionId.trim() ||
              !(
                (typeof claimRes.claimAttestation.authorizationRevision === "number" &&
                  Number.isSafeInteger(claimRes.claimAttestation.authorizationRevision) &&
                  claimRes.claimAttestation.authorizationRevision >= 0) ||
                (typeof claimRes.claimAttestation.authorizationRevision === "string" &&
                  claimRes.claimAttestation.authorizationRevision.trim().length > 0)
              ) ||
              claimRes.claimAttestation.consistencyModel !== declaredConsistencyModel ||
              claimRes.claimAttestation.toolActionDigest !== currentToolBinding.toolActionDigest ||
              claimRes.claimAttestation.toolAuthDigest !== toolAuthContext.toolAuthDigest
            ) {
              claimOk = false;
              claimFailReason = "authorization_consistency_attestation_invalid";
            } else {
              claimOk = true;
            }
          } else {
            claimOk = false;
            claimFailReason =
              typeof claimRes.reasonCode === "string" && claimRes.reasonCode.trim()
                ? claimRes.reasonCode
                : "approval_invalidated";
          }
        } catch {
          claimOk = false;
          claimFailReason = "approver_authority_unavailable";
        }
        if (!claimOk) {
          this.releaseConcurrencySlot(slot.slotKey);
          await this.idempotencyStore.fail(reservation, claimFailReason, true);
          return denyWithAudit("denied", claimFailReason, resourceType, "denied");
        }
      }

      // Synchronous dispatch handoff under final authorization linearization without holding lock across adapter completion.
      let timerHandle: ReturnType<typeof setTimeout> | undefined;
      let dispatchPromises:
        | { readonly adapterPromise: Promise<unknown>; readonly timeoutPromise: Promise<never> }
        | undefined;
      const startDispatchSync = () => {
        const timeoutMs = Math.max(1, Math.min(tool.timeoutMs, MAX_SAFE_BROKER_TIMER_MS));
        const timeoutPromise = new Promise<never>((_, reject) => {
          timerHandle = setTimeout(() => {
            reject(new BrokerTimeoutError(tool.id));
          }, timeoutMs);
          timerHandle.unref?.();
        });
        let adapterPromise: Promise<unknown>;
        try {
          adapterPromise = Promise.resolve(
            adapter.execute(
              capabilityId,
              clonePlainSafeToolValue(safeInput),
              integrationContext,
              idempotencyKey
            )
          );
        } catch (syncErr) {
          adapterPromise = Promise.reject(syncErr);
        }
        adapterPromise.catch(() => undefined);
        timeoutPromise.catch(() => undefined);
        return { adapterPromise, timeoutPromise };
      };

      if (requiresApproval) {
        // Atomic approval claim just validated tool + approval authorization at linearization (zero extra awaits).
        dispatchPromises = startDispatchSync();
      } else {
        const dispatchConsistency =
          this.authorizationConsistency ??
          (this.approvalService && typeof this.approvalService.getAuthorizationConsistency === "function"
            ? this.approvalService.getAuthorizationConsistency()
            : undefined) ??
          getOwningAuthorizationConsistency(this.authorizationService);

        if (
          !dispatchConsistency ||
          typeof dispatchConsistency.executeAuthorizedDispatchHandoff !== "function" ||
          dispatchConsistency.consistencyCapabilities?.sharedLockSerialization !== true
        ) {
          this.releaseConcurrencySlot(slot.slotKey);
          await this.idempotencyStore.fail(reservation, "dispatch_linearization_unsupported", true);
          return denyWithAudit("denied", "dispatch_linearization_unsupported", resourceType, "denied");
        }

        let handoffRes;
        try {
          handoffRes = await dispatchConsistency.executeAuthorizedDispatchHandoff(
            {
              tenantId: trustedContext.tenantId,
              toolAuthorization: toolAuthContext,
            },
            async () => ({
              ok: true as const,
              value: startDispatchSync(),
            })
          );
        } catch {
          this.releaseConcurrencySlot(slot.slotKey);
          await this.idempotencyStore.fail(reservation, "tool_authority_unavailable", true);
          return denyWithAudit("denied", "tool_authority_unavailable", resourceType, "denied");
        }

        const inspectedHandoff = inspectPlainOwnRecord(handoffRes);
        if (!inspectedHandoff.ok) {
          this.releaseConcurrencySlot(slot.slotKey);
          await this.idempotencyStore.fail(reservation, "tool_authority_unavailable", true);
          return denyWithAudit("denied", "tool_authority_unavailable", resourceType, "denied");
        }
        if (!handoffRes.committed) {
          const reason =
            typeof handoffRes.reasonCode === "string" && handoffRes.reasonCode.trim()
              ? handoffRes.reasonCode
              : "permission_denied";
          this.releaseConcurrencySlot(slot.slotKey);
          await this.idempotencyStore.fail(reservation, reason, true);
          return denyWithAudit(
            reason === "approval_required" ? "approval_required" : "denied",
            reason,
            resourceType,
            "denied"
          );
        }
        dispatchPromises = handoffRes.value;
      }

      try {
        const rawOutput = await Promise.race([
          dispatchPromises.adapterPromise,
          dispatchPromises.timeoutPromise,
        ]);
        const safeOutput = this.validateAndSanitizeToolOutput(tool, rawOutput);

        const resultRef = computeSha256Hex(canonicalJsonStringify(safeOutput));
        this.cachedResults.set(compositeKey, {
          payloadDigest,
          mode: executionMode,
          output: safeOutput,
        });
        this.pendingReconciliationKeys.delete(compositeKey);
        await this.idempotencyStore.complete(reservation, resultRef);

        await this.recordAudit(
          {
            tenantId: trustedContext.tenantId,
            actorId: trustedContext.actorId,
            action: `tool.execute:${tool.id}`,
            resourceType,
            ...(req.resourceId ? { resourceId: req.resourceId } : {}),
            outcome: "succeeded",
            correlationId: trustedContext.correlationId,
            metadataAllowlist: {
              executionId: req.executionId,
              toolId: tool.id,
              mode: executionMode,
              resultDigest: resultRef,
            },
          },
          false
        );

        return {
          status: "succeeded",
          mode: executionMode,
          output: clonePlainSafeToolValue(safeOutput),
        };
      } catch (err) {
        const sanitized = sanitizeBrokerText(err instanceof Error ? err.message : "tool_execution_failed");
        const isAmbiguousTimeout = err instanceof BrokerTimeoutError;
        const explicitNonRetryable =
          err instanceof ToolValidationError ||
          (typeof err === "object" &&
            err !== null &&
            (err as { readonly retryable?: unknown }).retryable === false);

        // Distinguish ambiguous timeouts vs confirmed retryable failures (Finding 4).
        let retryable = false;
        if (tool.sideEffectClass === "none") {
          retryable = !explicitNonRetryable;
        } else if (isAmbiguousTimeout) {
          // Ambiguous timeout where external operation may still complete must NEVER blindly become retryable.
          retryable = false;
          if (tool.idempotencyMode === "reconciled") {
            this.pendingReconciliationKeys.add(compositeKey);
          }
        } else {
          // Confirmed failure returned cleanly from adapter execution.
          retryable =
            !explicitNonRetryable &&
            tool.idempotencyMode === "key_required" &&
            capDecl.supportsIdempotency === true;
          if (!explicitNonRetryable && tool.idempotencyMode === "reconciled") {
            this.pendingReconciliationKeys.add(compositeKey);
          }
        }

        await this.idempotencyStore.fail(reservation, sanitized, retryable);

        await this.recordAudit(
          {
            tenantId: trustedContext.tenantId,
            actorId: trustedContext.actorId,
            action: `tool.execute:${tool.id}`,
            resourceType,
            ...(req.resourceId ? { resourceId: req.resourceId } : {}),
            outcome: "failed",
            reasonCode: sanitized,
            correlationId: trustedContext.correlationId,
            metadataAllowlist: {
              executionId: req.executionId,
              toolId: tool.id,
              mode: executionMode,
              ambiguousTimeout: isAmbiguousTimeout,
            },
          },
          false
        );

        return {
          status: "failed",
          mode: executionMode,
          reasonCode: sanitized,
        };
      } finally {
        if (timerHandle !== undefined) {
          clearTimeout(timerHandle);
        }
        this.releaseConcurrencySlot(slot.slotKey);
      }
    });
  }
}

export interface WorkflowExecutionSnapshotForBroker {
  readonly id: Identifier;
  readonly tenantId: Identifier;
  readonly workflowId: string;
  readonly workflowVersion?: string;
  readonly status: string;
  readonly currentStep: string;
  readonly stepExecutions?: ReadonlyArray<{
    readonly stepId: string;
    readonly state: string;
  }>;
  readonly approvedActionBinding?: {
    readonly approvalId: string;
    readonly tenantId: string;
    readonly executionId: string;
    readonly workflowId: string;
    readonly workflowVersion: string;
    readonly stepId: string;
    readonly toolId?: string;
    readonly resourceId?: string;
    readonly payloadDigest: string;
    readonly actionDigest: string;
  };
}

export interface WorkflowExecutionLookupPort {
  get(tenantId: string, executionId: string): Promise<WorkflowExecutionSnapshotForBroker | undefined>;
}

export interface WorkflowToolBrokerBridgeOptions {
  readonly workflowState: WorkflowExecutionLookupPort;
  readonly resolveInitiatingActor: (
    tenantId: string,
    executionId: string
  ) =>
    | {
        readonly actorId: Identifier;
        readonly mfaStatus?: MfaAssuranceStatus;
      }
    | Promise<
        | {
            readonly actorId: Identifier;
            readonly mfaStatus?: MfaAssuranceStatus;
          }
        | undefined
      >;
  readonly resolveModuleCapability?: (
    execution: WorkflowExecutionSnapshotForBroker,
    toolId: string
  ) => ModuleCapabilityResolution | undefined;
}

/**
 * Authenticates M1-07 `ManagedWorkflowEngine` calls against authoritative `WorkflowStatePort`
 * state and server-tracked initiating actor identity using a private `WeakMap` handle, so
 * frozen M1-07 integrates cleanly with `SecureToolExecutionBroker` while keeping forged plain
 * caller objects blocked.
 */
export function createWorkflowToolBrokerBridge(
  options: WorkflowToolBrokerBridgeOptions
): {
  readonly callerContextVerifier: CallerContextVerifierPort;
  readonly bindBroker: (broker: SecureToolExecutionBroker) => ToolExecutionBrokerPort;
} {
  const sealedWorkflowContexts = new WeakMap<
    object,
    {
      readonly tenantContext: TenantContext;
      readonly mfaStatus?: MfaAssuranceStatus;
      readonly approvedActionBinding?: WorkflowExecutionSnapshotForBroker["approvedActionBinding"];
    }
  >();

  const callerContextVerifier: CallerContextVerifierPort = {
    verify(request: ToolExecutionRequest): CallerVerificationResult {
      const entry = sealedWorkflowContexts.get(request.tenantContext);
      if (!entry) {
        return { verified: false, reasonCode: "unverified_workflow_caller_context" };
      }
      return {
        verified: true,
        tenantContext: entry.tenantContext,
        mfaStatus: entry.mfaStatus,
        callerKind: "workflow_service",
        ...(entry.approvedActionBinding
          ? { approvedActionBinding: entry.approvedActionBinding }
          : {}),
      };
    },
  };

  const bindBroker = (broker: SecureToolExecutionBroker): ToolExecutionBrokerPort => ({
    async execute(request: ToolExecutionRequest): Promise<ToolExecutionResult> {
      const inspected = inspectPlainOwnRecord(request);
      if (!inspected.ok) {
        return { status: "denied", reasonCode: "invalid_workflow_tool_request" };
      }
      const rawTenantId = request.tenantContext?.tenantId;
      const executionId = request.executionId;
      if (!isValidCanonicalToolId(rawTenantId) || !isValidCanonicalToolId(executionId)) {
        return { status: "denied", reasonCode: "invalid_workflow_execution_scope" };
      }
      const execution = await options.workflowState.get(rawTenantId, executionId);
      if (!execution || execution.tenantId !== rawTenantId || execution.status !== "running") {
        return { status: "denied", reasonCode: "workflow_execution_not_active" };
      }
      const activeStep = execution.stepExecutions?.find(
        (s) => s.stepId === execution.currentStep && s.state === "started"
      );
      if (!activeStep) {
        return { status: "denied", reasonCode: "workflow_step_not_claimed" };
      }

      const initiator = await options.resolveInitiatingActor(rawTenantId, executionId);
      if (!initiator || !initiator.actorId.trim()) {
        return { status: "denied", reasonCode: "workflow_actor_unverified" };
      }

      const ext = request as ExtendedToolExecutionRequest;
      if (
        execution.approvedActionBinding &&
        ext.approvalRequestId !== undefined &&
        ext.approvalRequestId !== execution.approvedActionBinding.approvalId
      ) {
        return { status: "denied", reasonCode: "approval_action_digest_mismatch" };
      }

      const sealedContext: TenantContext = Object.freeze({
        tenantId: execution.tenantId,
        actorId: initiator.actorId,
        roles: Object.freeze<string[]>([]) as string[],
        channel: "workflow",
        correlationId: request.tenantContext.correlationId,
      });
      sealedWorkflowContexts.set(sealedContext, {
        tenantContext: sealedContext,
        mfaStatus: initiator.mfaStatus,
        ...(execution.approvedActionBinding
          ? { approvedActionBinding: execution.approvedActionBinding }
          : {}),
      });

      const modCap = options.resolveModuleCapability?.(execution, request.toolId);
      const bridgedRequest: ExtendedToolExecutionRequest = {
        ...request,
        tenantContext: sealedContext,
        requestedBy: initiator.actorId,
        ...(modCap ? { moduleId: modCap.moduleId } : {}),
        ...(execution.approvedActionBinding
          ? {
              approvalRequestId: ext.approvalRequestId ?? execution.approvedActionBinding.approvalId,
              ...(execution.approvedActionBinding.resourceId && !ext.resourceId
                ? { resourceId: execution.approvedActionBinding.resourceId }
                : {}),
            }
          : {}),
      };
      return broker.execute(bridgedRequest);
    },
  });

  return { callerContextVerifier, bindBroker };
}
