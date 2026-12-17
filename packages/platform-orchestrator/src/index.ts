import type {
  AuthorizationDecision,
  RequestEnvelope,
  TenantContext,
} from "@niop/core-contracts";
import {
  DEFAULT_CONFIDENCE_THRESHOLD,
  type IntentCapabilityRequirement,
} from "./preflight.js";

export {
  DEFAULT_MAX_ATTACHMENT_REFS,
  DEFAULT_MAX_CHANNEL_CLOCK_SKEW_MS,
  DEFAULT_MAX_REF_LENGTH,
  DEFAULT_MAX_REPLAY_ENTRIES,
  DEFAULT_MAX_TEXT_LENGTH,
  EXTENDED_FORBIDDEN_SECURITY_FIELDS,
  HmacChannelBoundaryVerifier,
  MAX_ALLOWED_CLOCK_SKEW_MS,
  MAX_ALLOWED_REPLAY_ENTRIES,
  MAX_CANONICAL_JSON_DEPTH,
  WebChannelAdapter,
  canonicalJsonStringify,
  canonicalizeRawWebEventPayload,
  canonicalizeRequestEnvelope,
  collectForbiddenSecurityFields,
  createNormalizedEnvelopeSignatureHeaders,
  createWebChannelSignatureHeaders,
  inspectPlainOwnRecord,
  isNonEmptyTrimmedString,
  readOwnDataProperty,
  validateAndFreezeRequestEnvelope,
  validateChannelVerificationResult,
  type ChannelBoundaryVerificationInput,
  type ChannelBoundaryVerifierPort,
  type EnvelopeValidationResult,
  type HmacChannelBoundaryVerifierOptions,
  type OwnPropertyReadResult,
  type RawWebChannelEvent,
  type SafeRecordInspectResult,
  type WebChannelAdapterOptions,
} from "./channel.js";
export * from "./preflight.js";
export * from "./gateway.js";

export interface ClassifiedIntent {
  capability: string;
  moduleId: string;
  confidence: number;
  requiredCapabilities?: readonly IntentCapabilityRequirement[];
  requiredPermissions?: readonly string[];
}

export interface OrchestratorPorts {
  classify(text: string): Promise<ClassifiedIntent | undefined>;
  isEntitled(tenantId: string, moduleId: string, capability: string): Promise<boolean>;
  isModuleEnabled(tenantId: string, moduleId: string): Promise<boolean>;
  isIntegrationReady(tenantId: string, capability: string): Promise<boolean>;
  authorize(context: TenantContext, permission: string): Promise<AuthorizationDecision>;
  execute(context: TenantContext, intent: ClassifiedIntent): Promise<{ executionId: string }>;
  recordDenied(context: TenantContext, reason: string): Promise<void>;
}

export type OrchestrationResult =
  | { status: "denied"; reason: string }
  | { status: "needs_clarification" }
  | {
      status: "approval_required";
      reason: string;
      policyIds?: readonly string[];
      obligations?: readonly string[];
    }
  | { status: "accepted"; executionId: string };

export interface RequestGatewayPort {
  accept(
    envelope: RequestEnvelope,
    rawCredential: unknown,
    channelEvidence?: unknown
  ): Promise<OrchestrationResult>;
}

/**
 * Platform-controlled request orchestration. The classifier has no action tools.
 * No execution port is called until entitlement, module, dependency and authorization checks pass
 * across every required capability and permission.
 */
export class PlatformOrchestrator {
  constructor(private readonly ports: OrchestratorPorts) {}

  async handle(context: TenantContext, text: string, permission: string): Promise<OrchestrationResult> {
    if (!context || !context.tenantId?.trim() || !context.actorId?.trim()) {
      return { status: "denied", reason: "tenant_context_missing" };
    }

    const intent = await this.ports.classify(text);
    if (!intent || !Number.isFinite(intent.confidence) || intent.confidence < DEFAULT_CONFIDENCE_THRESHOLD) {
      return { status: "needs_clarification" };
    }

    const capabilities: readonly IntentCapabilityRequirement[] =
      intent.requiredCapabilities && intent.requiredCapabilities.length > 0
        ? intent.requiredCapabilities
        : [{ moduleId: intent.moduleId, capability: intent.capability }];

    const integrationsToCheck: string[] = [];
    for (const cap of capabilities) {
      if (!(await this.ports.isEntitled(context.tenantId, cap.moduleId, cap.capability))) {
        await this.ports.recordDenied(context, "organization_entitlement_missing");
        return { status: "denied", reason: "organization_entitlement_missing" };
      }
      if (!(await this.ports.isModuleEnabled(context.tenantId, cap.moduleId))) {
        await this.ports.recordDenied(context, "module_disabled");
        return { status: "denied", reason: "module_disabled" };
      }
      const integrations = cap.requiredIntegrations ?? [cap.capability];
      for (const integrationId of integrations) {
        if (!integrationsToCheck.includes(integrationId)) {
          integrationsToCheck.push(integrationId);
        }
      }
    }

    for (const integrationId of integrationsToCheck) {
      if (!(await this.ports.isIntegrationReady(context.tenantId, integrationId))) {
        await this.ports.recordDenied(context, "integration_unavailable");
        return { status: "denied", reason: "integration_unavailable" };
      }
    }

    const permissionsToCheck: string[] = [];
    if (permission?.trim()) {
      permissionsToCheck.push(permission.trim());
    }
    for (const cap of capabilities) {
      for (const p of cap.requiredPermissions ?? []) {
        if (p?.trim() && !permissionsToCheck.includes(p.trim())) {
          permissionsToCheck.push(p.trim());
        }
      }
    }
    for (const p of intent.requiredPermissions ?? []) {
      if (p?.trim() && !permissionsToCheck.includes(p.trim())) {
        permissionsToCheck.push(p.trim());
      }
    }

    if (permissionsToCheck.length === 0) {
      await this.ports.recordDenied(context, "missing_permission_requirement");
      return { status: "denied", reason: "missing_permission_requirement" };
    }

    for (const perm of permissionsToCheck) {
      const decision = await this.ports.authorize(context, perm);
      if (!decision.allowed) {
        await this.ports.recordDenied(context, decision.reason);
        return { status: "denied", reason: decision.reason };
      }
      if (decision.requiresApproval) {
        await this.ports.recordDenied(context, decision.reason || "approval_required");
        return {
          status: "approval_required",
          reason: decision.reason || "approval_required",
          policyIds: [...(decision.policyIds ?? [])],
          obligations: [...(decision.obligations ?? [])],
        };
      }
    }

    const result = await this.ports.execute(context, intent);
    return { status: "accepted", executionId: result.executionId };
  }
}
