import crypto from "node:crypto";
import {
  createApiErrorEnvelope,
  type ApiErrorCode,
  type ApiErrorDetail,
  type ApiErrorEnvelope,
  type AuditEvent,
  type AuditOutcome,
  type AuditSinkPort,
  type AuthorizationServicePort,
  type ChannelAdapterPort,
  type ChannelVerificationResult,
  type Identifier,
  type MfaAssuranceStatus,
  type OrganizationBrand,
  type PlatformResult,
  type RequestEnvelope,
  type TenantContext,
} from "@niop/core-contracts";
import {
  inspectPlainOwnRecord,
  isNonEmptyTrimmedString,
  readVerifiedChannelEnvelopeSeal,
  validateAndFreezeRequestEnvelope,
  validateChannelVerificationResult,
  type ChannelBoundaryVerifierPort,
} from "./channel.js";
import {
  DEFAULT_CONFIDENCE_THRESHOLD,
  evaluateMultiCapabilityPreflight,
  type CapabilityDefinitionRegistryPort,
  type CapabilityReadinessPort,
  type IntentClassificationInput,
  type IntentClassifierPort,
  type MultiCapabilityClassifiedIntent,
  type MultiCapabilityPreflightResult,
  type TenantResourceResolverPort,
} from "./preflight.js";

export type GatewayIdentityResolutionResult =
  | {
      readonly authenticated: true;
      readonly tenantContext: TenantContext;
      readonly externalActorRef: string;
      readonly tenantInstallationId: Identifier;
      readonly mfaStatus?: MfaAssuranceStatus;
      readonly verifiedProof: unknown;
    }
  | {
      readonly authenticated: false;
      readonly reasonCode: ApiErrorCode;
      readonly reason: string;
    };

export interface GatewayIdentityAuthenticatorPort {
  authenticate(input: {
    readonly envelope: RequestEnvelope;
    readonly verification: ChannelVerificationResult;
    readonly rawCredential: unknown;
  }): Promise<GatewayIdentityResolutionResult>;
  verifyProvenance(proof: unknown, context: TenantContext): boolean;
}

export interface GatewayExecutionInput {
  readonly tenantContext: TenantContext;
  readonly envelope: RequestEnvelope;
  readonly intent: MultiCapabilityClassifiedIntent;
  readonly preflight: Extract<MultiCapabilityPreflightResult, { allowed: true }>;
}

export interface GatewayExecutionOutput {
  readonly executionId: Identifier;
  readonly message?: string;
  readonly status?: "completed" | "accepted";
}

export interface GatewayExecutionPort {
  execute(input: GatewayExecutionInput): Promise<GatewayExecutionOutput>;
}

export type GatewayDecisionOutcome =
  | {
      readonly status: "accepted";
      readonly httpStatus: 200 | 202;
      readonly requestId: Identifier;
      readonly correlationId: Identifier;
      readonly executionId: Identifier;
      readonly tenantId: Identifier;
      readonly channel: string;
      readonly auditRecorded: boolean;
      readonly intent: MultiCapabilityClassifiedIntent;
      readonly preflight: Extract<MultiCapabilityPreflightResult, { allowed: true }>;
      readonly response: PlatformResult;
    }
  | {
      readonly status: "needs_clarification";
      readonly httpStatus: 200;
      readonly requestId: Identifier;
      readonly correlationId: Identifier;
      readonly tenantId: Identifier;
      readonly channel: string;
      readonly confidence?: number;
      readonly message: string;
    }
  | {
      readonly status: "approval_required";
      readonly httpStatus: 403;
      readonly requestId: Identifier;
      readonly correlationId: Identifier;
      readonly tenantId: Identifier;
      readonly channel: string;
      readonly reasonCode: "approval_required";
      readonly requiresApproval: true;
      readonly policyIds: readonly string[];
      readonly obligations: readonly string[];
      readonly intent: MultiCapabilityClassifiedIntent;
      readonly preflight: Extract<MultiCapabilityPreflightResult, { allowed: true }>;
      readonly errorEnvelope: ApiErrorEnvelope;
      readonly message: string;
    }
  | {
      readonly status: "denied";
      readonly httpStatus: 400 | 401 | 403 | 500 | 503;
      readonly requestId: Identifier;
      readonly correlationId: Identifier;
      readonly reasonCode: ApiErrorCode;
      readonly reason: string;
      readonly errorEnvelope: ApiErrorEnvelope;
      readonly tenantId?: Identifier;
      readonly message: string;
    };

export interface RequestGatewayOptions<TRawEvent = unknown> {
  readonly channelAdapter?: ChannelAdapterPort<TRawEvent>;
  readonly channelVerifier: ChannelBoundaryVerifierPort;
  readonly expectedChannel?: string;
  readonly identityAuthenticator: GatewayIdentityAuthenticatorPort;
  readonly classifier: IntentClassifierPort;
  readonly capabilityRegistry: CapabilityDefinitionRegistryPort;
  readonly readiness: CapabilityReadinessPort;
  readonly authorizationService: AuthorizationServicePort;
  readonly executionPort: GatewayExecutionPort;
  readonly tenantResourceResolver?: TenantResourceResolverPort;
  readonly auditSink?: AuditSinkPort;
  readonly confidenceThreshold?: number;
  readonly resolveBrand?: (tenantId: Identifier) => OrganizationBrand | undefined;
  readonly nowProvider?: () => string;
  readonly idGenerator?: () => Identifier;
}

const SAFE_AUDIT_REASON_REGEX = /^[a-zA-Z0-9._:-]{1,64}$/;

function sanitizeReasonTag(reason: string): string {
  const trimmed = reason.trim();
  if (SAFE_AUDIT_REASON_REGEX.test(trimmed)) {
    return trimmed;
  }
  const head = trimmed.split(":")[0]?.trim() ?? "denied";
  return SAFE_AUDIT_REASON_REGEX.test(head) ? head : "denied";
}

function freezeValidatedTenantContext(context: unknown, expectedChannel: string): TenantContext | undefined {
  if (typeof context !== "object" || context === null) {
    return undefined;
  }
  const candidate = context as TenantContext;
  if (
    !isNonEmptyTrimmedString(candidate.tenantId, 256) ||
    !isNonEmptyTrimmedString(candidate.actorId, 256) ||
    !isNonEmptyTrimmedString(candidate.channel, 64) ||
    !isNonEmptyTrimmedString(candidate.correlationId, 256) ||
    !Array.isArray(candidate.roles)
  ) {
    return undefined;
  }
  if (candidate.channel.trim() !== expectedChannel.trim()) {
    return undefined;
  }
  const frozenRoles: string[] = [];
  for (const role of candidate.roles) {
    if (!isNonEmptyTrimmedString(role, 128)) {
      return undefined;
    }
    frozenRoles.push(role.trim());
  }
  return Object.freeze({
    tenantId: candidate.tenantId.trim(),
    actorId: candidate.actorId.trim(),
    roles: Object.freeze(frozenRoles) as string[],
    channel: candidate.channel.trim(),
    correlationId: candidate.correlationId.trim(),
  });
}

function mapReasonCodeToHttpStatus(code: ApiErrorCode): 400 | 401 | 403 | 500 | 503 {
  switch (code) {
    case "validation_failed":
      return 400;
    case "authentication_required":
      return 401;
    case "internal_error":
      return 500;
    case "provider_unavailable":
      return 503;
    default:
      return 403;
  }
}

function mapChannelFailureToApiCode(reasonCode: string | undefined): ApiErrorCode {
  if (!reasonCode) {
    return "validation_failed";
  }
  if (
    reasonCode === "authentication_required" ||
    reasonCode === "channel_verifier_missing" ||
    reasonCode === "channel_verification_failed" ||
    reasonCode === "channel_verification_error" ||
    reasonCode === "channel_verification_malformed" ||
    reasonCode === "missing_channel_verification_evidence" ||
    reasonCode === "missing_channel_signature" ||
    reasonCode === "invalid_channel_signature" ||
    reasonCode === "invalid_channel_evidence" ||
    reasonCode === "invalid_channel_headers" ||
    reasonCode === "channel_evidence_identity_mismatch" ||
    reasonCode === "channel_timestamp_invalid" ||
    reasonCode === "channel_timestamp_expired" ||
    reasonCode === "channel_replay_detected" ||
    reasonCode === "channel_replay_capacity_exceeded" ||
    reasonCode === "channel_mismatch" ||
    reasonCode === "invalid_signature"
  ) {
    return "authentication_required";
  }
  return "validation_failed";
}

function buildDeniedMessage(
  reasonCode: ApiErrorCode,
  brand: OrganizationBrand | undefined
): string {
  const prefix = brand?.assistantName ? `${brand.assistantName}: ` : "";
  switch (reasonCode) {
    case "approval_required":
      return `${prefix}Human approval is required before this action can run.`;
    case "capability_not_enabled":
      return `${prefix}This capability is not enabled for your organization. Please contact your administrator.`;
    case "module_suspended":
      return `${prefix}This capability is currently unavailable because its module is disabled or suspended.`;
    case "dependency_unavailable":
      return `${prefix}A required dependency or routing target is unavailable for this organization.`;
    case "permission_denied":
      return `${prefix}You do not have permission to use this capability.`;
    case "authentication_required":
      return "Authentication or channel verification failed.";
    case "membership_inactive":
    case "tenant_context_missing":
      return "Tenant membership or context verification failed.";
    case "provider_unavailable":
      return "Identity provider is currently unavailable.";
    case "validation_failed":
      return "Request validation failed.";
    case "internal_error":
      return "Request processing failed due to an internal error.";
    default:
      return "Request denied.";
  }
}

/**
 * Constructs an authoritative intent snapshot exclusively from verified preflight
 * capabilities, permissions, and server-owned routing metadata. Classifier-supplied
 * `workflowId`, `agentId`, and `readOnly` claims are never copied.
 */
function createAuthoritativeIntentSnapshot(
  classified: MultiCapabilityClassifiedIntent,
  preflight: Extract<MultiCapabilityPreflightResult, { allowed: true }>
): MultiCapabilityClassifiedIntent {
  return Object.freeze({
    intentId: isNonEmptyTrimmedString(classified.intentId, 256)
      ? classified.intentId.trim()
      : "classified_intent",
    ...(isNonEmptyTrimmedString(classified.summary, 1024)
      ? { summary: classified.summary.trim() }
      : {}),
    confidence: classified.confidence,
    capabilities: preflight.checkedCapabilities,
    requiredPermissions: preflight.checkedPermissions,
    workflowId: preflight.routing.workflowId,
    ...(preflight.routing.agentId !== undefined ? { agentId: preflight.routing.agentId } : {}),
    readOnly: preflight.routing.readOnly,
  });
}

/**
 * Product-agnostic M1-06 request gateway boundary enforcing:
 * 1. Mandatory inbound channel verification & normalized request envelope binding
 * 2. Server-derived authentication & mandatory provenance verification
 * 3. Tool-free intent classification & confidence gating
 * 4. Authoritative capability/routing/resource resolution & deeply immutable multi-capability preflight
 * 5. Approval-required non-executable gate prior to downstream execution
 * 6. Fail-closed pre-execution audit, safe execution error containment, and non-throwing audit recording
 */
export class RequestGateway<TRawEvent = unknown> {
  private readonly confidenceThreshold: number;
  private readonly nowProvider: () => string;
  private readonly idGenerator: () => Identifier;

  constructor(private readonly options: RequestGatewayOptions<TRawEvent>) {
    const threshold = options.confidenceThreshold ?? DEFAULT_CONFIDENCE_THRESHOLD;
    if (!Number.isFinite(threshold) || threshold <= 0 || threshold > 1) {
      throw new Error("invalid_confidence_threshold");
    }
    this.confidenceThreshold = threshold;
    this.nowProvider = options.nowProvider ?? (() => new Date().toISOString());
    this.idGenerator = options.idGenerator ?? (() => crypto.randomUUID());
  }

  private getExpectedChannel(): string {
    const explicit = this.options.expectedChannel?.trim();
    if (explicit) {
      return explicit;
    }
    const adapterChannel = this.options.channelAdapter?.channelId?.trim();
    return adapterChannel || "web";
  }

  /**
   * Accepts an untrusted raw channel event via `ChannelAdapterPort` and verifies
   * the configured channel boundary before authentication, classification, or execution.
   */
  async processRawEvent(
    rawEvent: TRawEvent,
    rawCredential: unknown
  ): Promise<GatewayDecisionOutcome> {
    if (!this.options.channelAdapter) {
      const correlationId = this.idGenerator();
      return this.denyWithoutContext(
        correlationId,
        correlationId,
        "authentication_required",
        "channel_adapter_not_configured",
        [{ issue: "channel_adapter_not_configured" }]
      );
    }

    if (!this.options.channelVerifier || typeof this.options.channelVerifier.verify !== "function") {
      const correlationId = this.idGenerator();
      await this.recordAudit({
        action: "gateway.channel.verify",
        resourceType: "request_gateway",
        outcome: "denied",
        reasonCode: "channel_verifier_missing",
        correlationId,
        metadata: { channel: this.options.channelAdapter.channelId },
      });
      return this.denyWithoutContext(
        correlationId,
        correlationId,
        "authentication_required",
        "channel_verifier_missing",
        [{ issue: "channel_verifier_missing" }]
      );
    }

    let normalized: {
      verification: ChannelVerificationResult;
      envelope?: RequestEnvelope;
    };
    try {
      normalized = await this.options.channelAdapter.verifyAndNormalize(rawEvent);
    } catch {
      const correlationId = this.idGenerator();
      await this.recordAudit({
        action: "gateway.channel.verify",
        resourceType: "request_gateway",
        outcome: "denied",
        reasonCode: "channel_adapter_error",
        correlationId,
        metadata: { channel: this.options.channelAdapter.channelId },
      });
      return this.denyWithoutContext(
        correlationId,
        correlationId,
        "authentication_required",
        "channel_adapter_error",
        [{ issue: "channel_adapter_error" }]
      );
    }

    const requestId = normalized?.verification?.eventId ?? this.idGenerator();
    if (!normalized?.verification?.verified || !normalized.envelope) {
      const rawReason = normalized?.verification?.reasonCode ?? "channel_verification_failed";
      const apiCode = mapChannelFailureToApiCode(rawReason);
      const details: ApiErrorDetail[] = [];
      if (rawReason.startsWith("forbidden_security_fields:")) {
        const fields = rawReason.slice("forbidden_security_fields:".length).split(",");
        for (const f of fields) {
          if (f) {
            details.push({ field: f, issue: "forbidden_security_field" });
          }
        }
      } else if (rawReason === "message_required" || rawReason === "message_too_long") {
        details.push({ field: "text", issue: rawReason });
      } else {
        details.push({ issue: sanitizeReasonTag(rawReason) });
      }
      await this.recordAudit({
        action: "gateway.channel.verify",
        resourceType: "request_gateway",
        resourceId: requestId,
        outcome: "denied",
        reasonCode: sanitizeReasonTag(rawReason),
        correlationId: requestId,
        metadata: { channel: this.options.channelAdapter.channelId },
      });
      return this.denyWithoutContext(requestId, requestId, apiCode, rawReason, details);
    }

    const expectedChannel = this.getExpectedChannel();
    if (normalized.envelope.channel !== expectedChannel) {
      await this.recordAudit({
        action: "gateway.channel.verify",
        resourceType: "request_gateway",
        resourceId: normalized.envelope.requestId,
        outcome: "denied",
        reasonCode: "channel_mismatch",
        correlationId: normalized.envelope.correlationId,
        metadata: { channel: normalized.envelope.channel },
      });
      return this.denyWithoutContext(
        normalized.envelope.requestId,
        normalized.envelope.correlationId,
        "authentication_required",
        "channel_mismatch",
        [{ issue: "channel_mismatch" }]
      );
    }

    const sealedVerification = readVerifiedChannelEnvelopeSeal(
      normalized.envelope,
      this.options.channelAdapter,
      this.options.channelVerifier,
      expectedChannel
    );

    if (!sealedVerification) {
      try {
        const gwVerifyRaw = await this.options.channelVerifier.verify({
          channelId: expectedChannel,
          rawEvent,
          requestId: normalized.envelope.requestId,
          correlationId: normalized.envelope.correlationId,
        });
        const gwVerify = validateChannelVerificationResult(gwVerifyRaw, normalized.envelope.requestId);
        if (!gwVerify.verified) {
          const reason = gwVerify.reasonCode ?? "channel_verification_failed";
          await this.recordAudit({
            action: "gateway.channel.verify",
            resourceType: "request_gateway",
            resourceId: normalized.envelope.requestId,
            outcome: "denied",
            reasonCode: sanitizeReasonTag(reason),
            correlationId: normalized.envelope.correlationId,
            metadata: { channel: expectedChannel },
          });
          return this.denyWithoutContext(
            normalized.envelope.requestId,
            normalized.envelope.correlationId,
            mapChannelFailureToApiCode(reason),
            reason,
            [{ issue: sanitizeReasonTag(reason) }]
          );
        }
      } catch {
        await this.recordAudit({
          action: "gateway.channel.verify",
          resourceType: "request_gateway",
          resourceId: normalized.envelope.requestId,
          outcome: "denied",
          reasonCode: "channel_verification_error",
          correlationId: normalized.envelope.correlationId,
          metadata: { channel: expectedChannel },
        });
        return this.denyWithoutContext(
          normalized.envelope.requestId,
          normalized.envelope.correlationId,
          "authentication_required",
          "channel_verification_error",
          [{ issue: "channel_verification_error" }]
        );
      }
    }

    return this.executeEnvelopePipeline(
      normalized.envelope,
      normalized.verification,
      rawCredential
    );
  }

  /**
   * Implements `RequestGatewayPort.accept()` using mandatory channel verification
   * (either sealed adapter provenance or explicit verifiable canonical envelope evidence).
   */
  async accept(
    envelope: RequestEnvelope,
    rawCredential: unknown,
    channelEvidence?: unknown
  ): Promise<
    | { status: "denied"; reason: string }
    | { status: "needs_clarification" }
    | {
        status: "approval_required";
        reason: string;
        policyIds?: readonly string[];
        obligations?: readonly string[];
      }
    | { status: "accepted"; executionId: string }
  > {
    const outcome = await this.processEnvelope(envelope, rawCredential, channelEvidence);
    if (outcome.status === "accepted") {
      return { status: "accepted", executionId: outcome.executionId };
    }
    if (outcome.status === "needs_clarification") {
      return { status: "needs_clarification" };
    }
    if (outcome.status === "approval_required") {
      return {
        status: "approval_required",
        reason: outcome.reasonCode,
        policyIds: outcome.policyIds,
        obligations: outcome.obligations,
      };
    }
    return { status: "denied", reason: outcome.reason };
  }

  /**
   * Processes a normalized `RequestEnvelope` ONLY when backed by either:
   * - an unforgeable WeakMap channel seal minted by this gateway's verified `WebChannelAdapter`, OR
   * - explicit channel verification evidence cryptographically bound to the canonical envelope.
   */
  async processEnvelope(
    envelope: RequestEnvelope,
    rawCredential: unknown,
    channelEvidence?: unknown
  ): Promise<GatewayDecisionOutcome> {
    const validated = validateAndFreezeRequestEnvelope(envelope);
    if (!validated.valid || !validated.envelope) {
      const correlationId = this.idGenerator();
      const reason = validated.reasonCode ?? "invalid_request_envelope";
      const details: ApiErrorDetail[] = (validated.forbiddenFields ?? []).length > 0
        ? (validated.forbiddenFields ?? []).map((field) => ({
            field,
            issue: "forbidden_security_field",
          }))
        : [{ issue: sanitizeReasonTag(reason) }];
      await this.recordAudit({
        action: "gateway.envelope.validate",
        resourceType: "request_gateway",
        outcome: "denied",
        reasonCode: sanitizeReasonTag(reason),
        correlationId,
        metadata: {},
      });
      return this.denyWithoutContext(
        correlationId,
        correlationId,
        "validation_failed",
        reason,
        details
      );
    }

    const expectedChannel = this.getExpectedChannel();
    if (validated.envelope.channel !== expectedChannel) {
      await this.recordAudit({
        action: "gateway.channel.verify",
        resourceType: "request_gateway",
        resourceId: validated.envelope.requestId,
        outcome: "denied",
        reasonCode: "channel_mismatch",
        correlationId: validated.envelope.correlationId,
        metadata: { channel: validated.envelope.channel },
      });
      return this.denyWithoutContext(
        validated.envelope.requestId,
        validated.envelope.correlationId,
        "authentication_required",
        "channel_mismatch",
        [{ issue: "channel_mismatch" }]
      );
    }

    if (!this.options.channelVerifier || typeof this.options.channelVerifier.verify !== "function") {
      await this.recordAudit({
        action: "gateway.channel.verify",
        resourceType: "request_gateway",
        resourceId: validated.envelope.requestId,
        outcome: "denied",
        reasonCode: "channel_verifier_missing",
        correlationId: validated.envelope.correlationId,
        metadata: { channel: expectedChannel },
      });
      return this.denyWithoutContext(
        validated.envelope.requestId,
        validated.envelope.correlationId,
        "authentication_required",
        "channel_verifier_missing",
        [{ issue: "channel_verifier_missing" }]
      );
    }

    const adapterSeal = readVerifiedChannelEnvelopeSeal(
      envelope,
      this.options.channelAdapter,
      this.options.channelVerifier,
      expectedChannel
    );

    let verification: ChannelVerificationResult;
    if (adapterSeal) {
      verification = adapterSeal;
    } else {
      if (channelEvidence === undefined || channelEvidence === null) {
        await this.recordAudit({
          action: "gateway.channel.verify",
          resourceType: "request_gateway",
          resourceId: validated.envelope.requestId,
          outcome: "denied",
          reasonCode: "missing_channel_verification_evidence",
          correlationId: validated.envelope.correlationId,
          metadata: { channel: expectedChannel },
        });
        return this.denyWithoutContext(
          validated.envelope.requestId,
          validated.envelope.correlationId,
          "authentication_required",
          "missing_channel_verification_evidence",
          [{ issue: "missing_channel_verification_evidence" }]
        );
      }

      // Inspect caller-supplied channelEvidence safely before calling verifier so Proxies/getters fail closed.
      const evInspect = inspectPlainOwnRecord(channelEvidence);
      if (!evInspect.ok) {
        await this.recordAudit({
          action: "gateway.channel.verify",
          resourceType: "request_gateway",
          resourceId: validated.envelope.requestId,
          outcome: "denied",
          reasonCode: "invalid_channel_evidence",
          correlationId: validated.envelope.correlationId,
          metadata: { channel: expectedChannel, inspectIssue: evInspect.reasonCode },
        });
        return this.denyWithoutContext(
          validated.envelope.requestId,
          validated.envelope.correlationId,
          "authentication_required",
          "invalid_channel_evidence",
          [{ issue: "invalid_channel_evidence" }]
        );
      }

      try {
        const rawResult = await this.options.channelVerifier.verify({
          channelId: expectedChannel,
          rawEvent: validated.envelope,
          requestId: validated.envelope.requestId,
          correlationId: validated.envelope.correlationId,
          evidence: evInspect.values,
          isEnvelopeVerification: true,
        });
        verification = validateChannelVerificationResult(rawResult, validated.envelope.requestId);
        if (!verification.verified) {
          const reason = verification.reasonCode ?? "channel_verification_failed";
          await this.recordAudit({
            action: "gateway.channel.verify",
            resourceType: "request_gateway",
            resourceId: validated.envelope.requestId,
            outcome: "denied",
            reasonCode: sanitizeReasonTag(reason),
            correlationId: validated.envelope.correlationId,
            metadata: { channel: expectedChannel },
          });
          return this.denyWithoutContext(
            validated.envelope.requestId,
            validated.envelope.correlationId,
            mapChannelFailureToApiCode(reason),
            reason,
            [{ issue: sanitizeReasonTag(reason) }]
          );
        }
      } catch {
        await this.recordAudit({
          action: "gateway.channel.verify",
          resourceType: "request_gateway",
          resourceId: validated.envelope.requestId,
          outcome: "denied",
          reasonCode: "channel_verification_error",
          correlationId: validated.envelope.correlationId,
          metadata: { channel: expectedChannel },
        });
        return this.denyWithoutContext(
          validated.envelope.requestId,
          validated.envelope.correlationId,
          "authentication_required",
          "channel_verification_error",
          [{ issue: "channel_verification_error" }]
        );
      }
    }

    return this.executeEnvelopePipeline(validated.envelope, verification, rawCredential);
  }

  private async executeEnvelopePipeline(
    envelope: RequestEnvelope,
    verification: ChannelVerificationResult,
    rawCredential: unknown
  ): Promise<GatewayDecisionOutcome> {
    // Stage 2: Mandatory authentication & mandatory provenance verification.
    if (
      !this.options.identityAuthenticator ||
      typeof this.options.identityAuthenticator.authenticate !== "function"
    ) {
      return this.denyWithoutContext(
        envelope.requestId,
        envelope.correlationId,
        "authentication_required",
        "identity_authenticator_missing",
        [{ issue: "identity_authenticator_missing" }]
      );
    }

    if (typeof this.options.identityAuthenticator.verifyProvenance !== "function") {
      await this.recordAudit({
        action: "gateway.identity.verify_provenance",
        resourceType: "request_gateway",
        resourceId: envelope.requestId,
        outcome: "denied",
        reasonCode: "provenance_verifier_missing",
        correlationId: envelope.correlationId,
        metadata: { channel: envelope.channel },
      });
      return this.denyWithoutContext(
        envelope.requestId,
        envelope.correlationId,
        "authentication_required",
        "provenance_verifier_missing",
        [{ issue: "provenance_verifier_missing" }]
      );
    }

    let authResult: GatewayIdentityResolutionResult;
    try {
      authResult = await this.options.identityAuthenticator.authenticate({
        envelope,
        verification,
        rawCredential,
      });
    } catch {
      await this.recordAudit({
        action: "gateway.identity.authenticate",
        resourceType: "request_gateway",
        resourceId: envelope.requestId,
        outcome: "denied",
        reasonCode: "authentication_error",
        correlationId: envelope.correlationId,
        metadata: { channel: envelope.channel },
      });
      return this.denyWithoutContext(
        envelope.requestId,
        envelope.correlationId,
        "authentication_required",
        "authentication_error",
        [{ issue: "authentication_error" }]
      );
    }

    if (!authResult || authResult.authenticated !== true) {
      const code = authResult?.reasonCode ?? "authentication_required";
      const reason = authResult?.reason ?? code;
      await this.recordAudit({
        action: "gateway.identity.authenticate",
        resourceType: "request_gateway",
        resourceId: envelope.requestId,
        outcome: "denied",
        reasonCode: sanitizeReasonTag(reason),
        correlationId: envelope.correlationId,
        metadata: { channel: envelope.channel },
      });
      return this.denyWithoutContext(
        envelope.requestId,
        envelope.correlationId,
        code,
        reason,
        [{ issue: sanitizeReasonTag(reason) }]
      );
    }

    const trustedContext = freezeValidatedTenantContext(authResult.tenantContext, envelope.channel);
    if (!trustedContext) {
      await this.recordAudit({
        action: "gateway.identity.validate_context",
        resourceType: "request_gateway",
        resourceId: envelope.requestId,
        outcome: "denied",
        reasonCode: "tenant_context_missing",
        correlationId: envelope.correlationId,
        metadata: { channel: envelope.channel },
      });
      return this.denyWithoutContext(
        envelope.requestId,
        envelope.correlationId,
        "tenant_context_missing",
        "tenant_context_missing",
        [{ issue: "tenant_context_missing" }]
      );
    }

    if (authResult.verifiedProof === undefined || authResult.verifiedProof === null) {
      await this.recordAudit({
        action: "gateway.identity.verify_provenance",
        resourceType: "request_gateway",
        resourceId: envelope.requestId,
        outcome: "denied",
        reasonCode: "untrusted_authentication_context",
        correlationId: envelope.correlationId,
        metadata: { channel: envelope.channel },
      });
      return this.denyWithoutContext(
        envelope.requestId,
        envelope.correlationId,
        "authentication_required",
        "untrusted_authentication_context",
        [{ issue: "untrusted_authentication_context" }]
      );
    }

    let provenanceValid = false;
    try {
      provenanceValid =
        this.options.identityAuthenticator.verifyProvenance(
          authResult.verifiedProof,
          trustedContext
        ) === true;
    } catch {
      provenanceValid = false;
    }
    if (!provenanceValid) {
      await this.recordAudit({
        action: "gateway.identity.verify_provenance",
        resourceType: "request_gateway",
        resourceId: envelope.requestId,
        outcome: "denied",
        reasonCode: "untrusted_authentication_context",
        correlationId: envelope.correlationId,
        metadata: { channel: envelope.channel },
      });
      return this.denyWithoutContext(
        envelope.requestId,
        envelope.correlationId,
        "authentication_required",
        "untrusted_authentication_context",
        [{ issue: "untrusted_authentication_context" }]
      );
    }

    const verifiedEnvelope: RequestEnvelope = Object.freeze({
      ...envelope,
      attachmentRefs: Object.freeze([...envelope.attachmentRefs]),
      externalActorRef: isNonEmptyTrimmedString(authResult.externalActorRef, 256)
        ? authResult.externalActorRef.trim()
        : envelope.externalActorRef,
      installationRef: isNonEmptyTrimmedString(authResult.tenantInstallationId, 256)
        ? authResult.tenantInstallationId.trim()
        : envelope.installationRef,
      correlationId: trustedContext.correlationId,
    });

    let brand: OrganizationBrand | undefined;
    try {
      brand = this.options.resolveBrand?.(trustedContext.tenantId);
    } catch {
      brand = undefined;
    }
    const orgName = brand?.organizationName ?? "Organization";
    const assistantPrefix = brand?.assistantName ? `${brand.assistantName}: ` : "";

    // Stage 3: Tool-free intent classification (zero business tools, zero secrets).
    const classifierInput: IntentClassificationInput = Object.freeze({
      requestId: verifiedEnvelope.requestId,
      channel: trustedContext.channel,
      text: verifiedEnvelope.text,
      ...(verifiedEnvelope.locale !== undefined ? { locale: verifiedEnvelope.locale } : {}),
      attachmentRefs: Object.freeze([...verifiedEnvelope.attachmentRefs]),
      correlationId: trustedContext.correlationId,
    });

    let classified: MultiCapabilityClassifiedIntent | undefined;
    try {
      classified = await this.options.classifier.classify(classifierInput);
    } catch {
      await this.recordAudit({
        tenantId: trustedContext.tenantId,
        actorId: trustedContext.actorId,
        action: "gateway.intent.classify",
        resourceType: "request_gateway",
        resourceId: verifiedEnvelope.requestId,
        outcome: "failed",
        reasonCode: "classification_error",
        correlationId: trustedContext.correlationId,
        metadata: { channel: trustedContext.channel },
      });
      return this.denyWithContext(
        verifiedEnvelope.requestId,
        trustedContext,
        "internal_error",
        "classification_error",
        brand
      );
    }

    if (
      !classified ||
      !Number.isFinite(classified.confidence) ||
      classified.confidence < this.confidenceThreshold ||
      !Array.isArray(classified.capabilities) ||
      classified.capabilities.length === 0
    ) {
      await this.recordAudit({
        tenantId: trustedContext.tenantId,
        actorId: trustedContext.actorId,
        action: "gateway.intent.clarify",
        resourceType: "request_gateway",
        resourceId: verifiedEnvelope.requestId,
        outcome: "denied",
        reasonCode: "needs_clarification",
        correlationId: trustedContext.correlationId,
        metadata: {
          channel: trustedContext.channel,
          confidence: classified?.confidence ?? 0,
        },
      });
      return {
        status: "needs_clarification",
        httpStatus: 200,
        requestId: verifiedEnvelope.requestId,
        correlationId: trustedContext.correlationId,
        tenantId: trustedContext.tenantId,
        channel: trustedContext.channel,
        ...(classified ? { confidence: classified.confidence } : {}),
        message: `${assistantPrefix}Please clarify what you would like help with.`,
      };
    }

    // Stage 4: Authoritative capability, routing, resource, readiness & policy preflight.
    let preflight: MultiCapabilityPreflightResult;
    try {
      preflight = await evaluateMultiCapabilityPreflight({
        tenantContext: trustedContext,
        intent: classified,
        capabilityRegistry: this.options.capabilityRegistry,
        readiness: this.options.readiness,
        authorizationService: this.options.authorizationService,
        tenantResourceResolver: this.options.tenantResourceResolver,
        mfaAssurance: authResult.mfaStatus,
      });
    } catch {
      await this.recordAudit({
        tenantId: trustedContext.tenantId,
        actorId: trustedContext.actorId,
        action: "gateway.preflight.evaluate",
        resourceType: "capability_preflight",
        resourceId: verifiedEnvelope.requestId,
        outcome: "failed",
        reasonCode: "preflight_error",
        correlationId: trustedContext.correlationId,
        metadata: { channel: trustedContext.channel },
      });
      return this.denyWithContext(
        verifiedEnvelope.requestId,
        trustedContext,
        "internal_error",
        "preflight_error",
        brand
      );
    }

    if (!preflight.allowed) {
      await this.recordAudit({
        tenantId: trustedContext.tenantId,
        actorId: trustedContext.actorId,
        action: "gateway.preflight.evaluate",
        resourceType: preflight.failedCapability?.capability ?? "capability",
        resourceId: preflight.failedCapability?.moduleId,
        outcome: "denied",
        reasonCode: sanitizeReasonTag(preflight.reason),
        correlationId: trustedContext.correlationId,
        metadata: {
          channel: trustedContext.channel,
          intentId: isNonEmptyTrimmedString(classified.intentId, 128)
            ? classified.intentId.trim()
            : "classified_intent",
          ...(preflight.failedCapability
            ? {
                moduleId: preflight.failedCapability.moduleId,
                capability: preflight.failedCapability.capability,
              }
            : {}),
          ...(preflight.failedPermission ? { permission: preflight.failedPermission } : {}),
          ...(preflight.failedIntegration ? { integration: preflight.failedIntegration } : {}),
        },
      });
      return this.denyWithContext(
        verifiedEnvelope.requestId,
        trustedContext,
        preflight.reasonCode,
        preflight.reason,
        brand
      );
    }

    const frozenIntent = createAuthoritativeIntentSnapshot(classified, preflight);

    // Stage 5: Approval-required actions are strictly non-executable in M1-06.
    if (preflight.requiresApproval) {
      const approvalMessage = buildDeniedMessage("approval_required", brand);
      const errorEnvelope = createApiErrorEnvelope(
        "approval_required",
        approvalMessage,
        trustedContext.correlationId,
        [{ issue: "approval_required" }]
      );
      await this.recordAudit({
        tenantId: trustedContext.tenantId,
        actorId: trustedContext.actorId,
        action: "gateway.preflight.approval_required",
        resourceType: "capability_preflight",
        resourceId: verifiedEnvelope.requestId,
        outcome: "denied",
        reasonCode: "approval_required",
        correlationId: trustedContext.correlationId,
        metadata: {
          channel: trustedContext.channel,
          intentId: frozenIntent.intentId,
          requiresApproval: true,
          capabilityCount: preflight.checkedCapabilities.length,
        },
      });
      return Object.freeze({
        status: "approval_required",
        httpStatus: 403,
        requestId: verifiedEnvelope.requestId,
        correlationId: trustedContext.correlationId,
        tenantId: trustedContext.tenantId,
        channel: trustedContext.channel,
        reasonCode: "approval_required",
        requiresApproval: true,
        policyIds: preflight.policyIds,
        obligations: preflight.obligations,
        intent: frozenIntent,
        preflight,
        errorEnvelope,
        message: approvalMessage,
      });
    }

    // Pre-execution audit check: fail closed before invoking executionPort if configured sink rejects.
    if (this.options.auditSink) {
      const preAuditOk = await this.recordAudit({
        tenantId: trustedContext.tenantId,
        actorId: trustedContext.actorId,
        action: "gateway.request.authorized",
        resourceType: "capability_preflight",
        resourceId: verifiedEnvelope.requestId,
        outcome: "allowed",
        correlationId: trustedContext.correlationId,
        metadata: {
          channel: trustedContext.channel,
          intentId: frozenIntent.intentId,
          workflowId: preflight.routing.workflowId,
          capabilityCount: preflight.checkedCapabilities.length,
          permissionCount: preflight.checkedPermissions.length,
        },
      });
      if (!preAuditOk) {
        return this.denyWithContext(
          verifiedEnvelope.requestId,
          trustedContext,
          "internal_error",
          "audit_recording_failed",
          brand
        );
      }
    }

    // Stage 6: Allowed-path handoff under safe execution error containment.
    let execution: GatewayExecutionOutput;
    try {
      execution = await this.options.executionPort.execute({
        tenantContext: trustedContext,
        envelope: verifiedEnvelope,
        intent: frozenIntent,
        preflight,
      });
      if (!execution || !isNonEmptyTrimmedString(execution.executionId, 256)) {
        throw new Error("invalid_execution_output");
      }
    } catch {
      await this.recordAudit({
        tenantId: trustedContext.tenantId,
        actorId: trustedContext.actorId,
        action: "gateway.request.execute",
        resourceType: "workflow_execution",
        resourceId: verifiedEnvelope.requestId,
        outcome: "failed",
        reasonCode: "execution_failed",
        correlationId: trustedContext.correlationId,
        metadata: {
          channel: trustedContext.channel,
          intentId: frozenIntent.intentId,
          workflowId: preflight.routing.workflowId,
        },
      });
      return this.denyWithContext(
        verifiedEnvelope.requestId,
        trustedContext,
        "internal_error",
        "execution_failed",
        brand
      );
    }

    const executionId = execution.executionId.trim();
    const response: PlatformResult = Object.freeze({
      requestId: verifiedEnvelope.requestId,
      status: execution.status ?? "accepted",
      message:
        execution.message ??
        `${assistantPrefix}Your request has been accepted for execution.`,
      organizationName: orgName,
      executionId,
      correlationId: trustedContext.correlationId,
    });

    // Post-execution audit failures do not discard a completed execution outcome or forge audit success.
    const auditRecorded = this.options.auditSink
      ? await this.recordAudit({
          tenantId: trustedContext.tenantId,
          actorId: trustedContext.actorId,
          action: "gateway.request.accepted",
          resourceType: "workflow_execution",
          resourceId: executionId,
          outcome: "succeeded",
          correlationId: trustedContext.correlationId,
          metadata: {
            channel: trustedContext.channel,
            intentId: frozenIntent.intentId,
            workflowId: preflight.routing.workflowId,
            capabilityCount: preflight.checkedCapabilities.length,
            permissionCount: preflight.checkedPermissions.length,
          },
        })
      : false;

    return {
      status: "accepted",
      httpStatus: 200,
      requestId: verifiedEnvelope.requestId,
      correlationId: trustedContext.correlationId,
      executionId,
      tenantId: trustedContext.tenantId,
      channel: trustedContext.channel,
      auditRecorded,
      intent: frozenIntent,
      preflight,
      response,
    };
  }

  private denyWithoutContext(
    requestId: Identifier,
    correlationId: Identifier,
    reasonCode: ApiErrorCode,
    reason: string,
    details: readonly ApiErrorDetail[]
  ): Extract<GatewayDecisionOutcome, { status: "denied" }> {
    const message = buildDeniedMessage(reasonCode, undefined);
    const errorEnvelope = createApiErrorEnvelope(reasonCode, message, correlationId, details);
    return {
      status: "denied",
      httpStatus: mapReasonCodeToHttpStatus(reasonCode),
      requestId,
      correlationId,
      reasonCode,
      reason,
      errorEnvelope,
      message,
    };
  }

  private denyWithContext(
    requestId: Identifier,
    context: TenantContext,
    reasonCode: ApiErrorCode,
    reason: string,
    brand: OrganizationBrand | undefined
  ): Extract<GatewayDecisionOutcome, { status: "denied" }> {
    const message = buildDeniedMessage(reasonCode, brand);
    const errorEnvelope = createApiErrorEnvelope(
      reasonCode,
      message,
      context.correlationId,
      [{ issue: sanitizeReasonTag(reason) }]
    );
    return {
      status: "denied",
      httpStatus: mapReasonCodeToHttpStatus(reasonCode),
      requestId,
      correlationId: context.correlationId,
      reasonCode,
      reason,
      errorEnvelope,
      tenantId: context.tenantId,
      message,
    };
  }

  /**
   * Contained, non-throwing audit helper: catches sink rejections without propagating
   * internal exception messages or recursively emitting secondary audit failures.
   */
  private async recordAudit(input: {
    readonly tenantId?: Identifier;
    readonly actorId?: Identifier;
    readonly action: string;
    readonly resourceType: string;
    readonly resourceId?: Identifier;
    readonly outcome: AuditOutcome;
    readonly reasonCode?: string;
    readonly correlationId: Identifier;
    readonly metadata: Readonly<Record<string, string | number | boolean>>;
  }): Promise<boolean> {
    if (!this.options.auditSink) {
      return false;
    }
    try {
      const event: AuditEvent = Object.freeze({
        id: this.idGenerator(),
        ...(input.tenantId ? { tenantId: input.tenantId } : {}),
        ...(input.actorId ? { actorId: input.actorId } : {}),
        action: input.action,
        resourceType: input.resourceType,
        ...(input.resourceId ? { resourceId: input.resourceId } : {}),
        outcome: input.outcome,
        ...(input.reasonCode ? { reasonCode: input.reasonCode } : {}),
        correlationId: input.correlationId,
        occurredAt: this.nowProvider(),
        metadataAllowlist: Object.freeze({ ...input.metadata }),
      });
      await this.options.auditSink.record(event);
      return true;
    } catch {
      return false;
    }
  }
}
