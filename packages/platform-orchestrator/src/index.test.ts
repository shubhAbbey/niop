import { describe, it, expect, vi } from "vitest";
import type { AuditEvent, AuthorizationServicePort } from "@niop/core-contracts";
import {
  canonicalJsonStringify,
  canonicalizeRawWebEventPayload,
  canonicalizeRequestEnvelope,
  createNormalizedEnvelopeSignatureHeaders,
  createWebChannelSignatureHeaders,
  HmacChannelBoundaryVerifier,
  InMemoryCapabilityDefinitionRegistry,
  PlatformOrchestrator,
  RequestGateway,
  WebChannelAdapter,
  type CapabilityDefinitionRegistryPort,
  type CapabilityReadinessPort,
  type GatewayIdentityAuthenticatorPort,
  type IntentClassifierPort,
  type RequestEnvelope,
  type RequestGatewayPort,
  type TenantResourceResolverPort,
  type TrustedCapabilityDefinition,
  type WebChannelAdapterOptions,
} from "./index.js";

const context = {
  tenantId: "tenant-a",
  actorId: "user-a",
  roles: ["employee"],
  channel: "web",
  correlationId: "req-1",
};

function fixture(overrides: Record<string, unknown> = {}) {
  const execute = vi.fn(async () => ({ executionId: "exec-1" }));
  const recordDenied = vi.fn(async () => {});
  const ports = {
    classify: vi.fn(async () => ({ capability: "documents.extract", moduleId: "documents", confidence: 0.99 })),
    isEntitled: vi.fn(async () => true),
    isModuleEnabled: vi.fn(async () => true),
    isIntegrationReady: vi.fn(async () => true),
    authorize: vi.fn(async () => ({ allowed: true, reason: "ok", policyIds: [] })),
    execute,
    recordDenied,
    ...overrides,
  } as any;
  return { orchestrator: new PlatformOrchestrator(ports), ports };
}

describe("PlatformOrchestrator", () => {
  it("executes only after all gates pass", async () => {
    const { orchestrator, ports } = fixture();
    const result = await orchestrator.handle(context, "extract this invoice", "documents.extract");
    expect(result.status).toBe("accepted");
    expect(ports.execute).toHaveBeenCalledTimes(1);
  });

  it("does not execute when module is disabled", async () => {
    const { orchestrator, ports } = fixture({ isModuleEnabled: vi.fn(async () => false) });
    const result = await orchestrator.handle(context, "extract this invoice", "documents.extract");
    expect(result).toEqual({ status: "denied", reason: "module_disabled" });
    expect(ports.execute).not.toHaveBeenCalled();
    expect(ports.recordDenied).toHaveBeenCalled();
  });

  it("does not execute when tenant entitlement is missing", async () => {
    const { orchestrator, ports } = fixture({ isEntitled: vi.fn(async () => false) });
    const result = await orchestrator.handle(context, "extract this invoice", "documents.extract");
    expect(result).toEqual({ status: "denied", reason: "organization_entitlement_missing" });
    expect(ports.execute).not.toHaveBeenCalled();
  });

  it("does not execute when integration dependency is not ready", async () => {
    const { orchestrator, ports } = fixture({ isIntegrationReady: vi.fn(async () => false) });
    const result = await orchestrator.handle(context, "extract this invoice", "documents.extract");
    expect(result).toEqual({ status: "denied", reason: "integration_unavailable" });
    expect(ports.execute).not.toHaveBeenCalled();
    expect(ports.recordDenied).toHaveBeenCalled();
  });

  it("does not execute when employee is unauthorized", async () => {
    const { orchestrator, ports } = fixture({
      authorize: vi.fn(async () => ({ allowed: false, reason: "missing_permission", policyIds: [] })),
    });
    await orchestrator.handle(context, "extract this invoice", "documents.extract");
    expect(ports.execute).not.toHaveBeenCalled();
  });

  it("returns needs_clarification without execution when confidence is below threshold", async () => {
    const { orchestrator, ports } = fixture({
      classify: vi.fn(async () => ({ capability: "documents.extract", moduleId: "documents", confidence: 0.4 })),
    });
    const result = await orchestrator.handle(context, "maybe?", "documents.extract");
    expect(result).toEqual({ status: "needs_clarification" });
    expect(ports.execute).not.toHaveBeenCalled();
    expect(ports.isEntitled).not.toHaveBeenCalled();
  });

  it("exposes request gateway port contract", () => {
    const gateway: RequestGatewayPort | undefined = undefined;
    expect(gateway).toBeUndefined();
  });
});

describe("M1-06 WebChannelAdapter, RequestGateway & multi-capability preflight", () => {
  function createGatewayFixture(overrides?: {
    verifierResult?: { verified: boolean; reasonCode?: string };
    verifierThrows?: boolean;
    omitVerifier?: boolean;
    customGatewayVerifier?: RequestGateway["options"]["channelVerifier"];
    authResult?: Awaited<ReturnType<GatewayIdentityAuthenticatorPort["authenticate"]>>;
    provenanceOk?: boolean;
    provenanceResult?: unknown;
    provenanceThrows?: boolean;
    omitProvenanceVerifier?: boolean;
    intent?: Awaited<ReturnType<IntentClassifierPort["classify"]>>;
    capabilityRegistry?: CapabilityDefinitionRegistryPort;
    tenantResourceResolver?: TenantResourceResolverPort;
    readiness?: Partial<CapabilityReadinessPort>;
    authorize?: AuthorizationServicePort["authorize"];
    executeImpl?: (input: unknown) => Promise<{ executionId: string; status: "accepted" | "rejected" }>;
    onExecuteCapture?: (input: unknown) => void;
    auditSink?: { record: (event: AuditEvent) => Promise<void> };
    omitAuditSink?: boolean;
    requirePreExecutionAudit?: boolean;
  }) {
    const callOrder: string[] = [];
    const auditEvents: AuditEvent[] = [];

    const channelVerifier = overrides?.omitVerifier
      ? undefined
      : {
          async verify(input: { requestId: string; evidence?: unknown }) {
            callOrder.push("channelVerifier");
            if (overrides?.verifierThrows) {
              throw new Error("secret_verifier_crash_stack_do_not_leak");
            }
            if (overrides?.verifierResult !== undefined) {
              return {
                verified: overrides.verifierResult.verified,
                reasonCode: overrides.verifierResult.reasonCode,
                eventId: input.requestId,
              };
            }
            if (input.evidence === "invalid-evidence") {
              return { verified: false, reasonCode: "invalid_channel_evidence", eventId: input.requestId };
            }
            return { verified: true, eventId: input.requestId };
          },
        };

    const channelAdapter = new WebChannelAdapter({
      channelId: "web",
      verifier: channelVerifier as NonNullable<typeof channelVerifier>,
    });

    const capabilityRegistry =
      overrides?.capabilityRegistry ??
      new InMemoryCapabilityDefinitionRegistry([
        {
          capability: "knowledge.query",
          moduleId: "knowledge-assistant",
          workflowId: "wf_knowledge_query",
          agentId: "agent_knowledge",
          requiredPermissions: ["knowledge.read"],
          requiredIntegrations: [],
          resourceType: "knowledge_base",
          riskLevel: "read",
          requiresApproval: false,
        },
        {
          capability: "helpdesk.create",
          moduleId: "it-helpdesk",
          workflowId: "wf_helpdesk_create",
          agentId: "agent_helpdesk",
          requiredPermissions: ["helpdesk.ticket.create"],
          requiredIntegrations: ["itsm-connector"],
          resourceType: "helpdesk_ticket",
          riskLevel: "reversible_write",
          requiresApproval: false,
        },
        {
          capability: "invoice.pay",
          moduleId: "finance-ops",
          workflowId: "wf_invoice_pay",
          requiredPermissions: ["finance.payment.execute"],
          requiredIntegrations: ["erp-payments"],
          resourceType: "invoice",
          riskLevel: "high_impact",
          requiresApproval: true,
        },
      ]);

    const authenticate = vi.fn<GatewayIdentityAuthenticatorPort["authenticate"]>(async ({ envelope }) => {
      callOrder.push("identityAuthenticator");
      if (overrides?.authResult) {
        return overrides.authResult;
      }
      return {
        authenticated: true,
        tenantContext: {
          tenantId: "org_alpha",
          actorId: "u_alpha",
          roles: ["employee"],
          channel: envelope.channel,
          correlationId: envelope.correlationId,
        },
        externalActorRef: "sub_alpha",
        tenantInstallationId: "inst_alpha_web",
        mfaStatus: "verified",
        verifiedProof: { token: "sealed" },
      };
    });

    const classifier = vi.fn<IntentClassifierPort["classify"]>(async (input) => {
      callOrder.push("classifier");
      // Tool-free input guarantee: no tenantContext, credentials, or tools passed.
      expect((input as unknown as Record<string, unknown>).tenantId).toBeUndefined();
      expect((input as unknown as Record<string, unknown>).actorId).toBeUndefined();
      expect((input as unknown as Record<string, unknown>).tools).toBeUndefined();
      if (overrides && "intent" in overrides) {
        return overrides.intent;
      }
      return {
        intentId: "multi_cap_ops",
        confidence: 0.91,
        capabilities: [
          {
            moduleId: "knowledge-assistant",
            capability: "knowledge.query",
          },
          {
            moduleId: "it-helpdesk",
            capability: "helpdesk.create",
          },
        ],
      };
    });

    const isModuleEnabled = vi.fn(async (tenantId: string, moduleId: string) => {
      callOrder.push(`module:${moduleId}`);
      if (overrides?.readiness?.isModuleEnabled) {
        return overrides.readiness.isModuleEnabled(tenantId, moduleId);
      }
      return true;
    });
    const isEntitled = vi.fn(async (tenantId: string, moduleId: string, cap: string) => {
      callOrder.push(`entitle:${moduleId}:${cap}`);
      if (overrides?.readiness?.isEntitled) {
        return overrides.readiness.isEntitled(tenantId, moduleId, cap);
      }
      return true;
    });
    const isIntegrationReady = vi.fn(async (tenantId: string, integration: string) => {
      callOrder.push(`integration:${integration}`);
      if (overrides?.readiness?.isIntegrationReady) {
        return overrides.readiness.isIntegrationReady(tenantId, integration);
      }
      return true;
    });
    const authorize = vi.fn<AuthorizationServicePort["authorize"]>(async (ctx) => {
      callOrder.push(`authorize:${ctx.action}`);
      if (overrides?.authorize) {
        return overrides.authorize(ctx);
      }
      return { allowed: true, reason: "allowed", policyIds: ["pol_1"] };
    });
    const execute = vi.fn(async (input: unknown) => {
      callOrder.push("execute");
      overrides?.onExecuteCapture?.(input);
      if (overrides?.executeImpl) {
        return overrides.executeImpl(input);
      }
      return { executionId: "exec_123", status: "accepted" as const };
    });

    const identityAuthenticator: GatewayIdentityAuthenticatorPort = overrides?.omitProvenanceVerifier
      ? ({ authenticate } as unknown as GatewayIdentityAuthenticatorPort)
      : {
          authenticate,
          verifyProvenance() {
            if (overrides?.provenanceThrows) {
              throw new Error("provenance_internal_error_secret");
            }
            if (overrides && "provenanceResult" in overrides) {
              return overrides.provenanceResult as boolean;
            }
            return overrides?.provenanceOk ?? true;
          },
        };

    const gateway = new RequestGateway({
      channelAdapter,
      channelVerifier: (overrides?.customGatewayVerifier ??
        channelVerifier) as NonNullable<typeof channelVerifier>,
      expectedChannel: "web",
      identityAuthenticator,
      classifier: { classify: classifier },
      capabilityRegistry,
      tenantResourceResolver: overrides?.tenantResourceResolver,
      readiness: { isModuleEnabled, isEntitled, isIntegrationReady },
      authorizationService: { authorize },
      executionPort: { execute },
      auditSink: overrides?.omitAuditSink
        ? undefined
        : (overrides?.auditSink ?? {
            async record(event) {
              auditEvents.push(event);
            },
          }),
      requirePreExecutionAudit: overrides?.requirePreExecutionAudit,
      resolveBrand: (tenantId) => ({
        organizationName: `Org ${tenantId}`,
        assistantName: "Acme Assistant",
      }),
    });

    return {
      gateway,
      channelAdapter,
      callOrder,
      auditEvents,
      spies: {
        authenticate,
        classifier,
        isModuleEnabled,
        isEntitled,
        isIntegrationReady,
        authorize,
        execute,
      },
    };
  }

  it("enforces exact canonical pipeline order and multi-capability preflight before execution", async () => {
    const fx = createGatewayFixture({ verifierResult: { verified: true } });
    const outcome = await fx.gateway.processRawEvent(
      {
        body: {
          channel: "teams", // spoofed body channel must be ignored in favor of server "web"
          text: "Find travel policy and open a helpdesk ticket",
          locale: "en-IN",
        },
        requestId: "req-canon-1",
        correlationId: "corr-canon-1",
      },
      { tokenOrRef: "bearer-secret-token" }
    );

    expect(outcome.status).toBe("accepted");
    if (outcome.status === "accepted") {
      expect(outcome.channel).toBe("web");
      expect(outcome.tenantId).toBe("org_alpha");
      expect(outcome.preflight.checkedCapabilities).toHaveLength(2);
      expect(outcome.preflight.checkedPermissions).toEqual([
        "knowledge.read",
        "helpdesk.ticket.create",
      ]);
      expect(outcome.preflight.checkedIntegrations).toEqual(["itsm-connector"]);
    }

    expect(fx.callOrder).toEqual([
      "channelVerifier",
      "identityAuthenticator",
      "classifier",
      "module:knowledge-assistant",
      "entitle:knowledge-assistant:knowledge.query",
      "module:it-helpdesk",
      "entitle:it-helpdesk:helpdesk.create",
      "integration:itsm-connector",
      "authorize:knowledge.read",
      "authorize:helpdesk.ticket.create",
      "execute",
    ]);
    expect(fx.spies.execute).toHaveBeenCalledTimes(1);
    const serializedAudit = JSON.stringify(fx.auditEvents);
    expect(serializedAudit).not.toContain("bearer-secret-token");
  });

  it("fails closed on channel verification errors before identity, classifier, or execution", async () => {
    const failedVerifier = createGatewayFixture({
      verifierResult: { verified: false, reasonCode: "invalid_signature" },
    });
    const failedOut = await failedVerifier.gateway.processRawEvent(
      { body: { text: "Find policy" } },
      { tokenOrRef: "tok" }
    );
    expect(failedOut.status).toBe("denied");
    if (failedOut.status === "denied") {
      expect(failedOut.httpStatus).toBe(401);
      expect(failedOut.errorEnvelope.error.code).toBe("authentication_required");
    }
    expect(failedVerifier.spies.authenticate).not.toHaveBeenCalled();
    expect(failedVerifier.spies.classifier).not.toHaveBeenCalled();
    expect(failedVerifier.spies.execute).not.toHaveBeenCalled();

    const throwingVerifier = createGatewayFixture({ verifierThrows: true });
    const errOut = await throwingVerifier.gateway.processRawEvent(
      { body: { text: "Find policy" } },
      { tokenOrRef: "tok" }
    );
    expect(errOut.status).toBe("denied");
    expect(JSON.stringify(errOut)).not.toContain("secret_verifier_crash_stack_do_not_leak");
    expect(throwingVerifier.spies.authenticate).not.toHaveBeenCalled();
    expect(throwingVerifier.spies.execute).not.toHaveBeenCalled();

    const missingRequired = createGatewayFixture({ omitVerifier: true });
    const missingOut = await missingRequired.gateway.processRawEvent(
      { body: { text: "Find policy" } },
      { tokenOrRef: "tok" }
    );
    expect(missingOut.status).toBe("denied");
    if (missingOut.status === "denied") {
      expect(missingOut.reasonCode).toBe("authentication_required");
      expect(missingOut.reason).toBe("channel_verifier_missing");
    }
    expect(missingRequired.spies.authenticate).not.toHaveBeenCalled();
    expect(missingRequired.spies.classifier).not.toHaveBeenCalled();
    expect(missingRequired.spies.execute).not.toHaveBeenCalled();
  });

  it("rejects forbidden security fields, accessor getters, and revoked Proxies without invoking traps or downstream ports", async () => {
    const fx = createGatewayFixture();
    const getterSpy = vi.fn(() => "evil");

    const accessorBody = { text: "Find policy" };
    Object.defineProperty(accessorBody, "extra", {
      enumerable: true,
      get: getterSpy,
    });
    const accessorOut = await fx.gateway.processRawEvent({ body: accessorBody }, {});
    expect(accessorOut.status).toBe("denied");
    expect(getterSpy).not.toHaveBeenCalled();
    expect(fx.spies.authenticate).not.toHaveBeenCalled();
    expect(fx.spies.classifier).not.toHaveBeenCalled();
    expect(fx.spies.execute).not.toHaveBeenCalled();

    const forbiddenOut = await fx.gateway.processRawEvent(
      {
        body: {
          text: "Find policy",
          tenantId: "org_evil",
          approvalStatus: "approved",
          assignedBy: "admin",
        },
      },
      {}
    );
    expect(forbiddenOut.status).toBe("denied");
    if (forbiddenOut.status === "denied") {
      expect(forbiddenOut.httpStatus).toBe(400);
      expect(forbiddenOut.errorEnvelope.error.code).toBe("validation_failed");
    }
    expect(fx.spies.authenticate).not.toHaveBeenCalled();
    expect(fx.spies.execute).not.toHaveBeenCalled();

    const revoked = Proxy.revocable({ text: "Find policy" }, {});
    revoked.revoke();
    const proxyOut = await fx.gateway.processRawEvent({ body: revoked.proxy }, {});
    expect(proxyOut.status).toBe("denied");
    expect(fx.spies.execute).not.toHaveBeenCalled();

    const oversizedOut = await fx.gateway.processRawEvent(
      { body: { text: "a".repeat(20_000) } },
      {}
    );
    expect(oversizedOut.status).toBe("denied");
    if (oversizedOut.status === "denied") {
      expect(oversizedOut.errorEnvelope.error.details[0]?.issue).toBe("message_too_long");
    }
    expect(fx.spies.execute).not.toHaveBeenCalled();
  });

  it("blocks entire multi-capability execution when any secondary capability, module, integration, or permission fails", async () => {
    // 1. Secondary module disabled
    const disabledMod = createGatewayFixture({
      readiness: {
        isModuleEnabled: async (_t, moduleId) => moduleId !== "it-helpdesk",
      },
    });
    const modRes = await disabledMod.gateway.processRawEvent({ body: { text: "do both" } }, {});
    expect(modRes.status).toBe("denied");
    if (modRes.status === "denied") {
      expect(modRes.reasonCode).toBe("module_suspended");
      expect(modRes.httpStatus).toBe(403);
    }
    expect(disabledMod.spies.authorize).not.toHaveBeenCalled();
    expect(disabledMod.spies.execute).not.toHaveBeenCalled();

    // 2. Secondary entitlement missing
    const unentitledSecond = createGatewayFixture({
      readiness: {
        isEntitled: async (_t, moduleId) => moduleId !== "it-helpdesk",
      },
    });
    const entRes = await unentitledSecond.gateway.processRawEvent({ body: { text: "do both" } }, {});
    expect(entRes.status).toBe("denied");
    if (entRes.status === "denied") {
      expect(entRes.reasonCode).toBe("capability_not_enabled");
    }
    expect(unentitledSecond.spies.execute).not.toHaveBeenCalled();

    // 3. Integration unavailable
    const integrationDown = createGatewayFixture({
      readiness: {
        isIntegrationReady: async () => false,
      },
    });
    const intRes = await integrationDown.gateway.processRawEvent({ body: { text: "do both" } }, {});
    expect(intRes.status).toBe("denied");
    if (intRes.status === "denied") {
      expect(intRes.reasonCode).toBe("dependency_unavailable");
    }
    expect(integrationDown.spies.authorize).not.toHaveBeenCalled();
    expect(integrationDown.spies.execute).not.toHaveBeenCalled();

    // 4. First permission allowed, second permission denied -> ZERO partial execution
    const secondPermDenied = createGatewayFixture({
      authorize: async (ctx) => ({
        allowed: ctx.action === "knowledge.read",
        reason: ctx.action === "knowledge.read" ? "ok" : "missing_helpdesk_permission",
        policyIds: ["p_rbac"],
      }),
    });
    const permRes = await secondPermDenied.gateway.processRawEvent({ body: { text: "do both" } }, {});
    expect(permRes.status).toBe("denied");
    if (permRes.status === "denied") {
      expect(permRes.reasonCode).toBe("permission_denied");
    }
    expect(secondPermDenied.spies.authorize).toHaveBeenCalledTimes(2);
    expect(secondPermDenied.spies.execute).not.toHaveBeenCalled();
  });

  it("blocks untrusted auth provenance, low-confidence intents, and empty permission sets", async () => {
    const badProvenance = createGatewayFixture({ provenanceOk: false });
    const provOut = await badProvenance.gateway.processRawEvent({ body: { text: "find policy" } }, {});
    expect(provOut.status).toBe("denied");
    if (provOut.status === "denied") {
      expect(provOut.reason).toBe("untrusted_authentication_context");
    }
    expect(badProvenance.spies.classifier).not.toHaveBeenCalled();
    expect(badProvenance.spies.execute).not.toHaveBeenCalled();

    const lowConfidence = createGatewayFixture({
      intent: {
        intentId: "ambiguous",
        confidence: 0.64,
        capabilities: [
          {
            moduleId: "knowledge-assistant",
            capability: "knowledge.query",
            requiredPermissions: ["knowledge.read"],
          },
        ],
      },
    });
    const clarifyOut = await lowConfidence.gateway.processRawEvent({ body: { text: "help" } }, {});
    expect(clarifyOut.status).toBe("needs_clarification");
    expect(lowConfidence.spies.isModuleEnabled).not.toHaveBeenCalled();
    expect(lowConfidence.spies.isEntitled).not.toHaveBeenCalled();
    expect(lowConfidence.spies.authorize).not.toHaveBeenCalled();
    expect(lowConfidence.spies.execute).not.toHaveBeenCalled();

    const incompleteRegistry = createGatewayFixture({
      capabilityRegistry: {
        resolveCapability: () => ({
          found: true,
          definition: {
            capability: "knowledge.query",
            moduleId: "knowledge-assistant",
            requiredPermissions: [],
            requiredIntegrations: [],
            resourceType: "knowledge_base",
            riskLevel: "read",
          },
        }),
      },
      intent: {
        intentId: "missing_perms",
        confidence: 0.95,
        capabilities: [
          {
            moduleId: "knowledge-assistant",
            capability: "knowledge.query",
          },
        ],
      },
    });
    const noPermOut = await incompleteRegistry.gateway.processRawEvent(
      { body: { text: "find policy" } },
      {}
    );
    expect(noPermOut.status).toBe("denied");
    if (noPermOut.status === "denied") {
      expect(noPermOut.reasonCode).toBe("validation_failed");
      expect(noPermOut.reason).toBe("incomplete_capability_definition");
    }
    expect(incompleteRegistry.spies.execute).not.toHaveBeenCalled();
  });

  it("blocks approval-required single and multi-capability requests before execution and prevents PlatformOrchestrator approval execution (Finding 1)", async () => {
    const highImpact = createGatewayFixture({
      intent: {
        intentId: "pay_invoice",
        confidence: 0.96,
        capabilities: [{ capability: "invoice.pay" }],
      },
    });
    const highOut = await highImpact.gateway.processRawEvent(
      { body: { text: "Pay invoice 42" } },
      { tokenOrRef: "valid" }
    );
    expect(highOut.status).toBe("approval_required");
    if (highOut.status === "approval_required") {
      expect(highOut.httpStatus).toBe(403);
      expect(highOut.reasonCode).toBe("approval_required");
      expect(highOut.requiresApproval).toBe(true);
      expect(highOut.obligations).toContain("human_approval");
      expect(highOut.preflight.checkedCapabilities[0]?.riskLevel).toBe("high_impact");
    }
    expect(highImpact.spies.execute).not.toHaveBeenCalled();

    // Multi-capability: cap 1 does not need approval, cap 2 requires approval via policy -> 0 execution.
    const multiPolicyApproval = createGatewayFixture({
      authorize: async (ctx) => ({
        allowed: true,
        reason: "policy_requires_approval",
        policyIds: ["pol_high_impact"],
        requiresApproval: ctx.action === "helpdesk.ticket.create",
        obligations: ctx.action === "helpdesk.ticket.create" ? ["human_approval"] : [],
      }),
    });
    const multiOut = await multiPolicyApproval.gateway.processRawEvent(
      { body: { text: "Find policy and open ticket" } },
      { tokenOrRef: "valid" }
    );
    expect(multiOut.status).toBe("approval_required");
    if (multiOut.status === "approval_required") {
      expect(multiOut.policyIds).toContain("pol_high_impact");
      expect(multiOut.requiresApproval).toBe(true);
    }
    expect(multiPolicyApproval.spies.execute).not.toHaveBeenCalled();

    // Direct PlatformOrchestrator also halts with approval_required when policy requires approval.
    const { orchestrator, ports } = fixture({
      authorize: vi.fn(async () => ({
        allowed: true,
        reason: "approval_gate",
        policyIds: ["pol_gate"],
        requiresApproval: true,
        obligations: ["human_approval"],
      })),
    });
    const orchApproval = await orchestrator.handle(context, "extract invoice", "documents.extract");
    expect(orchApproval).toEqual({
      status: "approval_required",
      reason: "approval_gate",
      policyIds: ["pol_gate"],
      obligations: ["human_approval"],
    });
    expect(ports.execute).not.toHaveBeenCalled();
    expect(ports.recordDenied).toHaveBeenCalled();
  });

  it("enforces mandatory authentication provenance verification and rejects missing, invalid, throwing, or mismatched provenance (Finding 2)", async () => {
    const missingProv = createGatewayFixture({ omitProvenanceVerifier: true });
    const missingOut = await missingProv.gateway.processRawEvent(
      { body: { text: "Find policy" } },
      { tokenOrRef: "valid" }
    );
    expect(missingOut.status).toBe("denied");
    if (missingOut.status === "denied") {
      expect(missingOut.httpStatus).toBe(401);
      expect(missingOut.reason).toBe("provenance_verifier_missing");
    }
    expect(missingProv.spies.authenticate).not.toHaveBeenCalled();
    expect(missingProv.spies.classifier).not.toHaveBeenCalled();
    expect(missingProv.spies.execute).not.toHaveBeenCalled();

    const truthyNonBool = createGatewayFixture({ provenanceResult: "true" });
    const truthyOut = await truthyNonBool.gateway.processRawEvent(
      { body: { text: "Find policy" } },
      { tokenOrRef: "valid" }
    );
    expect(truthyOut.status).toBe("denied");
    expect(truthyNonBool.spies.classifier).not.toHaveBeenCalled();
    expect(truthyNonBool.spies.execute).not.toHaveBeenCalled();

    const throwingProv = createGatewayFixture({ provenanceThrows: true });
    const throwOut = await throwingProv.gateway.processRawEvent(
      { body: { text: "Find policy" } },
      { tokenOrRef: "valid" }
    );
    expect(throwOut.status).toBe("denied");
    expect(JSON.stringify(throwOut)).not.toContain("provenance_internal_error_secret");
    expect(throwingProv.spies.classifier).not.toHaveBeenCalled();
    expect(throwingProv.spies.execute).not.toHaveBeenCalled();

    const nullProof = createGatewayFixture({
      authResult: {
        authenticated: true,
        tenantContext: {
          tenantId: "org_alpha",
          actorId: "u_alpha",
          roles: ["employee"],
          channel: "web",
          correlationId: "corr-1",
        },
        externalActorRef: "sub_alpha",
        tenantInstallationId: "inst_alpha",
        mfaStatus: "verified",
        verifiedProof: undefined,
      },
    });
    const nullProofOut = await nullProof.gateway.processRawEvent(
      { body: { text: "Find policy" } },
      { tokenOrRef: "valid" }
    );
    expect(nullProofOut.status).toBe("denied");
    expect(nullProof.spies.classifier).not.toHaveBeenCalled();
    expect(nullProof.spies.execute).not.toHaveBeenCalled();

    // Mismatched tenant/actor context vs sealed proof rejected cleanly.
    const mismatchFx = createGatewayFixture({
      authResult: {
        authenticated: true,
        tenantContext: {
          tenantId: "org_forged",
          actorId: "u_forged",
          roles: ["employee"],
          channel: "web",
          correlationId: "corr-1",
        },
        externalActorRef: "sub_alpha",
        tenantInstallationId: "inst_alpha",
        mfaStatus: "verified",
        verifiedProof: { expectedTenantId: "org_alpha", expectedActorId: "u_alpha" },
      },
      provenanceOk: false,
    });
    const mismatchOut = await mismatchFx.gateway.processRawEvent(
      { body: { text: "Find policy" } },
      { tokenOrRef: "valid" }
    );
    expect(mismatchOut.status).toBe("denied");
    expect(mismatchFx.spies.classifier).not.toHaveBeenCalled();
    expect(mismatchFx.spies.execute).not.toHaveBeenCalled();
  });

  it("blocks normalized-envelope verification bypasses across processEnvelope and RequestGatewayPort.accept (Finding 3)", async () => {
    const fx = createGatewayFixture({
      intent: {
        intentId: "single",
        confidence: 0.9,
        capabilities: [{ capability: "knowledge.query" }],
      },
    });
    const gatewayPort: RequestGatewayPort = fx.gateway;
    const unsealedPlainEnvelope = {
      requestId: "req-env-1",
      channel: "web",
      externalActorRef: "sub_alpha",
      installationRef: "inst_alpha_web",
      text: "Find policy",
      attachmentRefs: [] as string[],
      receivedAt: "2026-12-10T00:00:00Z",
      correlationId: "corr-env-1",
    };

    // 1. Direct unsealed plain envelope without evidence is denied with 0 auth/classifier/execution calls.
    const unverifiedReject = await gatewayPort.accept(unsealedPlainEnvelope, { tokenOrRef: "valid" });
    expect(unverifiedReject).toEqual({
      status: "denied",
      reason: "missing_channel_verification_evidence",
    });
    expect(fx.spies.authenticate).not.toHaveBeenCalled();
    expect(fx.spies.classifier).not.toHaveBeenCalled();
    expect(fx.spies.execute).not.toHaveBeenCalled();

    // 2. Invalid channel evidence is rejected.
    const invalidEvReject = await gatewayPort.accept(
      unsealedPlainEnvelope,
      { tokenOrRef: "valid" },
      "invalid-evidence"
    );
    expect(invalidEvReject).toEqual({
      status: "denied",
      reason: "invalid_channel_evidence",
    });
    expect(fx.spies.authenticate).not.toHaveBeenCalled();
    expect(fx.spies.execute).not.toHaveBeenCalled();

    // 3. Mismatched channel identity is rejected even if evidence provided.
    const mismatchChannel = await gatewayPort.accept(
      { ...unsealedPlainEnvelope, channel: "slack" },
      { tokenOrRef: "valid" },
      { sig: "ok" }
    );
    expect(mismatchChannel).toEqual({ status: "denied", reason: "channel_mismatch" });
    expect(fx.spies.authenticate).not.toHaveBeenCalled();
    expect(fx.spies.execute).not.toHaveBeenCalled();

    // 4. Verified & WeakMap-sealed envelope from channelAdapter succeeds; spread clone fails closed!
    const normalized = await fx.channelAdapter.verifyAndNormalize({
      body: { text: "Find policy" },
      requestId: "req-sealed-1",
      correlationId: "corr-sealed-1",
    });
    expect(normalized.verification.verified).toBe(true);
    expect(normalized.envelope).toBeDefined();

    const clonedEnvelopeReject = await gatewayPort.accept(
      { ...normalized.envelope! },
      { tokenOrRef: "valid" }
    );
    expect(clonedEnvelopeReject).toEqual({
      status: "denied",
      reason: "missing_channel_verification_evidence",
    });
    expect(fx.spies.execute).not.toHaveBeenCalled();

    const sealedAccept = await gatewayPort.accept(normalized.envelope!, { tokenOrRef: "valid" });
    expect(sealedAccept).toEqual({ status: "accepted", executionId: "exec_123" });
    expect(fx.spies.execute).toHaveBeenCalledTimes(1);

    // 5. Missing gateway channelVerifier denies processEnvelope/accept fail-closed.
    const noVerifierGateway = createGatewayFixture({ omitVerifier: true });
    const missingVerifierReject = await noVerifierGateway.gateway.processEnvelope(
      unsealedPlainEnvelope,
      { tokenOrRef: "valid" },
      { sig: "ok" }
    );
    expect(missingVerifierReject.status).toBe("denied");
    if (missingVerifierReject.status === "denied") {
      expect(missingVerifierReject.reason).toBe("channel_verifier_missing");
    }
    expect(noVerifierGateway.spies.execute).not.toHaveBeenCalled();

    // Direct multi-capability PlatformOrchestrator blocks entire run if second module disabled.
    const { orchestrator, ports } = fixture({
      classify: vi.fn(async () => ({
        capability: "knowledge.query",
        moduleId: "knowledge-assistant",
        confidence: 0.95,
        requiredCapabilities: [
          { moduleId: "knowledge-assistant", capability: "knowledge.query", requiredIntegrations: [] },
          { moduleId: "it-helpdesk", capability: "helpdesk.create", requiredIntegrations: [] },
        ],
        requiredPermissions: ["knowledge.read", "helpdesk.ticket.create"],
      })),
      isModuleEnabled: vi.fn(async (_t: string, m: string) => m !== "it-helpdesk"),
    });
    const multiDeny = await orchestrator.handle(context, "policy and ticket", "knowledge.read");
    expect(multiDeny).toEqual({ status: "denied", reason: "module_disabled" });
    expect(ports.execute).not.toHaveBeenCalled();
  });

  it("enforces HmacChannelBoundaryVerifier signature, clock-skew expiry, replay protection, and WebChannelAdapter runtime verifier requirement (Corrections C & D)", async () => {
    // 1. Runtime call omitting verifier on WebChannelAdapter fails closed cleanly.
    const brokenAdapter = new WebChannelAdapter({ channelId: "web" } as unknown as WebChannelAdapterOptions);
    const missingRes = await brokenAdapter.verifyAndNormalize({ body: { text: "Find policy" } });
    expect(missingRes.verification.verified).toBe(false);
    expect(missingRes.verification.reasonCode).toBe("channel_verifier_missing");
    expect(missingRes.envelope).toBeUndefined();

    // 2. HmacChannelBoundaryVerifier verifies signature, timestamp skew, body tampering, and nonce replay.
    let fakeNow = 1_765_000_000_000;
    const hmacVerifier = new HmacChannelBoundaryVerifier({
      secret: "hmac-secret-1",
      channelId: "web",
      maxClockSkewMs: 60_000,
      nowMsProvider: () => fakeNow,
    });
    const adapter = new WebChannelAdapter({ channelId: "web", verifier: hmacVerifier });

    const body = { text: "Find policy" };
    const rawBodyText = JSON.stringify(body);
    const signedHeaders = createWebChannelSignatureHeaders({
      secret: "hmac-secret-1",
      channelId: "web",
      rawBodyText,
      timestampMs: fakeNow,
      nonce: "n1",
    });

    const valid = await adapter.verifyAndNormalize({
      body,
      rawBodyText,
      headers: signedHeaders,
    });
    expect(valid.verification.verified).toBe(true);
    expect(valid.envelope?.channel).toBe("web");

    // Replaying exact timestamp + nonce rejected.
    const replay = await adapter.verifyAndNormalize({
      body,
      rawBodyText,
      headers: signedHeaders,
    });
    expect(replay.verification.verified).toBe(false);
    expect(replay.verification.reasonCode).toBe("channel_replay_detected");
    expect(replay.envelope).toBeUndefined();

    // Body tampering rejected.
    const signedHeaders2 = createWebChannelSignatureHeaders({
      secret: "hmac-secret-1",
      channelId: "web",
      rawBodyText,
      timestampMs: fakeNow,
      nonce: "n2",
    });
    const tampered = await adapter.verifyAndNormalize({
      body: { text: "Tampered body" },
      rawBodyText: JSON.stringify({ text: "Tampered body" }),
      headers: signedHeaders2,
    });
    expect(tampered.verification.verified).toBe(false);
    expect(tampered.verification.reasonCode).toBe("invalid_channel_signature");

    // Expired timestamp rejected.
    const expiredHeaders = createWebChannelSignatureHeaders({
      secret: "hmac-secret-1",
      channelId: "web",
      rawBodyText,
      timestampMs: fakeNow - 120_000,
      nonce: "n3",
    });
    const expired = await adapter.verifyAndNormalize({
      body,
      rawBodyText,
      headers: expiredHeaders,
    });
    expect(expired.verification.verified).toBe(false);
    expect(expired.verification.reasonCode).toBe("channel_timestamp_expired");
  });

  it("ignores/rejects classifier security downgrades, enforces trusted capability definitions, and deeply freezes preflight snapshots (Finding 5 & Immutability)", async () => {
    // 1. Unknown capability rejected with 0 execution.
    const unknownCap = createGatewayFixture({
      intent: {
        intentId: "unknown",
        confidence: 0.99,
        capabilities: [{ moduleId: "knowledge-assistant", capability: "evil.admin.exec" }],
      },
    });
    const unknownOut = await unknownCap.gateway.processRawEvent({ body: { text: "run evil" } }, {});
    expect(unknownOut.status).toBe("denied");
    if (unknownOut.status === "denied") {
      expect(unknownOut.reason).toBe("unknown_capability");
    }
    expect(unknownCap.spies.execute).not.toHaveBeenCalled();

    // 2. Ambiguous capability mapping rejected with 0 execution.
    const ambigRegistry = new InMemoryCapabilityDefinitionRegistry([
      {
        capability: "knowledge.query",
        moduleId: "knowledge-assistant",
        workflowId: "wf_knowledge_query",
        requiredPermissions: ["knowledge.read"],
        requiredIntegrations: [],
        resourceType: "knowledge_base",
        riskLevel: "read",
      },
    ]);
    ambigRegistry.markAmbiguous("knowledge.query");
    const ambigFx = createGatewayFixture({
      capabilityRegistry: ambigRegistry,
      intent: {
        intentId: "ambig_cap",
        confidence: 0.95,
        capabilities: [{ capability: "knowledge.query" }],
      },
    });
    const ambigOut = await ambigFx.gateway.processRawEvent({ body: { text: "find" } }, {});
    expect(ambigOut.status).toBe("denied");
    if (ambigOut.status === "denied") {
      expect(ambigOut.reason).toBe("ambiguous_capability_mapping");
    }
    expect(ambigFx.spies.execute).not.toHaveBeenCalled();

    // 3. Classifier attempts to downgrade high_impact risk to "read" -> rejected with 0 execution.
    const riskDowngrade = createGatewayFixture({
      intent: {
        intentId: "downgrade_pay",
        confidence: 0.99,
        capabilities: [
          {
            moduleId: "finance-ops",
            capability: "invoice.pay",
            riskLevel: "read",
            requiresApproval: false,
            requiredPermissions: [],
            requiredIntegrations: [],
          },
        ],
      },
    });
    const downgradeOut = await riskDowngrade.gateway.processRawEvent({ body: { text: "pay" } }, {});
    expect(downgradeOut.status).toBe("denied");
    if (downgradeOut.status === "denied") {
      expect(downgradeOut.reason).toBe("classifier_risk_downgrade_rejected");
    }
    expect(riskDowngrade.spies.execute).not.toHaveBeenCalled();

    // 4. Classifier omits requiredPermissions & requiredIntegrations -> trusted requirements enforced!
    const omittedSecurity = createGatewayFixture({
      intent: {
        intentId: "omitted_security",
        confidence: 0.92,
        capabilities: [
          {
            moduleId: "it-helpdesk",
            capability: "helpdesk.create",
            requiredPermissions: [],
            requiredIntegrations: [],
          },
        ],
      },
      authorize: async (ctx) => ({
        allowed: ctx.action === "helpdesk.ticket.create",
        reason: ctx.action === "helpdesk.ticket.create" ? "ok" : "denied",
        policyIds: ["pol_trusted"],
      }),
    });
    const enforcedOut = await omittedSecurity.gateway.processRawEvent(
      { body: { text: "create ticket" } },
      { tokenOrRef: "valid" }
    );
    expect(enforcedOut.status).toBe("accepted");
    expect(omittedSecurity.spies.isIntegrationReady).toHaveBeenCalledWith(
      "org_alpha",
      "itsm-connector"
    );
    expect(omittedSecurity.spies.authorize).toHaveBeenCalledWith(
      expect.objectContaining({
        action: "helpdesk.ticket.create",
        resourceType: "helpdesk_ticket",
        riskLevel: "reversible_write",
      })
    );

    // 5. Deep immutability & classifier post-classification mutation isolation.
    const mutablePermArray = ["fake.perm"];
    const mutableCapObj: {
      moduleId: string;
      capability: string;
      requiredPermissions: string[];
    } = {
      moduleId: "knowledge-assistant",
      capability: "knowledge.query",
      requiredPermissions: mutablePermArray,
    };
    const mutableIntent = {
      intentId: "mut_test",
      confidence: 0.94,
      capabilities: [mutableCapObj],
    };
    let capturedExecInput: {
      preflight: {
        requiresApproval: boolean;
        checkedCapabilities: Array<{
          moduleId: string;
          requiredPermissions: string[];
          requiredIntegrations: string[];
        }>;
        checkedPermissions: string[];
        policyIds: string[];
      };
    } | undefined;

    const immutFx = createGatewayFixture({
      intent: mutableIntent,
      readiness: {
        isModuleEnabled: async () => {
          // Mutate classifier objects while async readiness is running.
          mutableCapObj.moduleId = "mutated-evil-module";
          mutableCapObj.capability = "evil.cap";
          mutablePermArray.push("admin.*");
          return true;
        },
      },
      onExecuteCapture(input) {
        capturedExecInput = input as typeof capturedExecInput;
      },
    });
    const immutOut = await immutFx.gateway.processRawEvent({ body: { text: "find" } }, {});
    expect(immutOut.status).toBe("accepted");
    expect(capturedExecInput).toBeDefined();
    expect(capturedExecInput!.preflight.checkedCapabilities[0]?.moduleId).toBe("knowledge-assistant");
    expect(capturedExecInput!.preflight.checkedPermissions).toEqual(["knowledge.read"]);

    // Verify outer and nested structures are strictly frozen.
    expect(() => {
      capturedExecInput!.preflight.requiresApproval = true;
    }).toThrow(TypeError);
    expect(() => {
      capturedExecInput!.preflight.checkedCapabilities.push({} as never);
    }).toThrow(TypeError);
    expect(() => {
      capturedExecInput!.preflight.checkedCapabilities[0]!.moduleId = "tampered";
    }).toThrow(TypeError);
    expect(() => {
      capturedExecInput!.preflight.checkedCapabilities[0]!.requiredPermissions.push("evil");
    }).toThrow(TypeError);
    expect(() => {
      capturedExecInput!.preflight.checkedCapabilities[0]!.requiredIntegrations.push("evil");
    }).toThrow(TypeError);
    expect(() => {
      capturedExecInput!.preflight.checkedPermissions.push("evil");
    }).toThrow(TypeError);
    expect(() => {
      capturedExecInput!.preflight.policyIds.push("evil");
    }).toThrow(TypeError);
  });

  it("cryptographically binds signed raw bytes to normalized RequestEnvelope fields and blocks envelope tampering or rawBodyText substitution (Final Cycle Finding 1)", async () => {
    const secret = "hmac-binding-secret";
    let nowMs = 1_765_100_000_000;
    const hmacVerifier = new HmacChannelBoundaryVerifier({
      secret,
      channelId: "web",
      maxClockSkewMs: 60_000,
      nowMsProvider: () => nowMs,
    });
    const adapter = new WebChannelAdapter({ channelId: "web", verifier: hmacVerifier });
    const fx = createGatewayFixture({ customGatewayVerifier: hmacVerifier });
    const gatewayPort: RequestGatewayPort = new RequestGateway({
      channelAdapter: adapter,
      channelVerifier: hmacVerifier,
      expectedChannel: "web",
      identityAuthenticator: {
        async authenticate({ envelope }) {
          return {
            authenticated: true,
            tenantContext: {
              tenantId: "org_alpha",
              actorId: "u_alpha",
              roles: ["employee"],
              channel: envelope.channel,
              correlationId: envelope.correlationId,
            },
            externalActorRef: "sub_alpha",
            tenantInstallationId: "inst_alpha_web",
            mfaStatus: "verified",
            verifiedProof: { sealed: true },
          };
        },
        verifyProvenance: () => true,
      },
      classifier: {
        classify: vi.fn(async () => ({
          intentId: "k_query",
          confidence: 0.95,
          capabilities: [{ moduleId: "knowledge-assistant", capability: "knowledge.query" }],
        })),
      },
      capabilityRegistry: new InMemoryCapabilityDefinitionRegistry([
        {
          capability: "knowledge.query",
          moduleId: "knowledge-assistant",
          workflowId: "wf_knowledge_query",
          requiredPermissions: ["knowledge.read"],
          requiredIntegrations: [],
          resourceType: "knowledge_base",
          riskLevel: "read",
        },
      ]),
      readiness: {
        isModuleEnabled: async () => true,
        isEntitled: async () => true,
        isIntegrationReady: async () => true,
      },
      authorizationService: {
        authorize: async () => ({ allowed: true, reason: "ok", policyIds: ["pol_1"] }),
      },
      executionPort: { execute: fx.spies.execute },
    });

    // 1. Valid raw wire payload signed by client -> verified & normalized strictly from signed wire bytes.
    const wirePayload = { text: "Find policy", locale: "en-IN", channel: "teams" };
    const rawBodyText = JSON.stringify(wirePayload);
    const wireHeaders = createWebChannelSignatureHeaders({
      secret,
      channelId: "web",
      rawBodyText,
      timestampMs: nowMs,
      nonce: "nonce-wire-1",
      requestId: "req-wire-1",
      correlationId: "corr-wire-1",
    });
    const verifiedWire = await adapter.verifyAndNormalize({
      rawBodyText,
      headers: wireHeaders,
      requestId: "req-wire-1",
      correlationId: "corr-wire-1",
    });
    expect(verifiedWire.verification.verified).toBe(true);
    expect(verifiedWire.envelope?.channel).toBe("web");
    expect(verifiedWire.envelope?.text).toBe("Find policy");

    // 2. Forged/mismatching caller `body` alongside signed `rawBodyText` rejected BEFORE acceptance!
    const forgedBodyHeaders = createWebChannelSignatureHeaders({
      secret,
      channelId: "web",
      rawBodyText,
      timestampMs: nowMs,
      nonce: "nonce-wire-2",
    });
    const forgedBodyRes = await adapter.verifyAndNormalize({
      rawBodyText,
      body: { text: "Override to pay invoice", locale: "en-US" },
      headers: forgedBodyHeaders,
    });
    expect(forgedBodyRes.verification.verified).toBe(false);
    expect(forgedBodyRes.verification.reasonCode).toBe("signed_body_mismatch");
    expect(forgedBodyRes.envelope).toBeUndefined();

    // 3. Valid canonically signed normalized RequestEnvelope accepted by processEnvelope / accept.
    const validEnv: RequestEnvelope = {
      requestId: "req-canon-1",
      channel: "web",
      externalActorRef: "sub_alpha",
      installationRef: "inst_alpha_web",
      text: "Find policy",
      locale: "en-IN",
      attachmentRefs: ["att-1"],
      receivedAt: "2026-12-10T00:00:00.000Z",
      correlationId: "corr-canon-1",
    };
    const envHeaders = createNormalizedEnvelopeSignatureHeaders({
      secret,
      envelope: validEnv,
      timestampMs: nowMs,
      nonce: "nonce-env-valid",
    });
    const acceptedEnv = await gatewayPort.accept(validEnv, { tokenOrRef: "valid" }, { headers: envHeaders });
    expect(acceptedEnv).toEqual({ status: "accepted", executionId: "exec_123" });

    // 4. Modified text with same headers rejected (and replay check blocks same nonce regardless, so sign for original).
    const baseEnvForTamper: RequestEnvelope = { ...validEnv, requestId: "req-tamper-1", correlationId: "corr-tamper-1" };
    const signForBase = (nonce: string) =>
      createNormalizedEnvelopeSignatureHeaders({ secret, envelope: baseEnvForTamper, timestampMs: nowMs, nonce });

    const textTamper = await gatewayPort.accept(
      { ...baseEnvForTamper, text: "Transfer funds" },
      { tokenOrRef: "valid" },
      { headers: signForBase("nonce-t1") }
    );
    expect(textTamper).toEqual({ status: "denied", reason: "invalid_channel_signature" });

    // 5. Modified externalActorRef / installationRef rejected.
    const actorTamper = await gatewayPort.accept(
      { ...baseEnvForTamper, externalActorRef: "sub_admin_spoof" },
      { tokenOrRef: "valid" },
      { headers: signForBase("nonce-t2") }
    );
    expect(actorTamper).toEqual({ status: "denied", reason: "invalid_channel_signature" });

    const instTamper = await gatewayPort.accept(
      { ...baseEnvForTamper, installationRef: "inst_other" },
      { tokenOrRef: "valid" },
      { headers: signForBase("nonce-t3") }
    );
    expect(instTamper).toEqual({ status: "denied", reason: "invalid_channel_signature" });

    // 6. Modified attachmentRefs rejected.
    const attachTamper = await gatewayPort.accept(
      { ...baseEnvForTamper, attachmentRefs: ["att-1", "att-evil"] },
      { tokenOrRef: "valid" },
      { headers: signForBase("nonce-t4") }
    );
    expect(attachTamper).toEqual({ status: "denied", reason: "invalid_channel_signature" });

    // 7. Modified requestId or correlationId rejected (cross-request evidence reuse blocked).
    const reqIdTamper = await gatewayPort.accept(
      { ...baseEnvForTamper, requestId: "req-other" },
      { tokenOrRef: "valid" },
      { headers: signForBase("nonce-t5") }
    );
    expect(reqIdTamper).toEqual({ status: "denied", reason: "channel_evidence_identity_mismatch" });

    // 8. Substituting rawBodyText in channelEvidence during processEnvelope fails closed!
    const rawSubHeaders = createWebChannelSignatureHeaders({
      secret,
      channelId: "web",
      rawBodyText: canonicalJsonStringify({ text: "Find policy" }),
      timestampMs: nowMs,
      nonce: "nonce-sub-1",
    });
    const rawSubRes = await gatewayPort.accept(validEnv, { tokenOrRef: "valid" }, {
      rawBodyText: canonicalJsonStringify({ text: "Find policy" }),
      headers: rawSubHeaders,
    });
    expect(rawSubRes).toEqual({ status: "denied", reason: "invalid_channel_evidence" });

    // 9. Canonical envelope excludes arbitrary untrusted extra fields only or includes canonical fields cleanly,
    //    and Proxy / accessor channelEvidence fails closed cleanly.
    expect(canonicalizeRequestEnvelope(validEnv)).toContain("req-canon-1");
    const proxyEv = Proxy.revocable({ headers: {} }, {});
    proxyEv.revoke();
    const revokedEvRes = await gatewayPort.accept(validEnv, { tokenOrRef: "valid" }, proxyEv.proxy);
    expect(revokedEvRes).toEqual({ status: "denied", reason: "invalid_channel_evidence" });

    const accessorEv = Object.defineProperty({}, "headers", {
      enumerable: true,
      get() {
        throw new Error("getter_trap");
      },
    });
    const accessorEvRes = await gatewayPort.accept(validEnv, { tokenOrRef: "valid" }, accessorEv);
    expect(accessorEvRes).toEqual({ status: "denied", reason: "invalid_channel_evidence" });
  });

  it("enforces fail-closed non-evicting replay protection and strict capacity limits (Final Cycle Finding 4)", async () => {
    const secret = "hmac-replay-secret";
    let nowMs = 1_765_200_000_000;

    // Constructor validation rejects non-positive, floating-point, or unbounded values.
    expect(
      () =>
        new HmacChannelBoundaryVerifier({
          secret,
          channelId: "web",
          maxClockSkewMs: 0,
        })
    ).toThrow("invalid_max_clock_skew_ms");
    expect(
      () =>
        new HmacChannelBoundaryVerifier({
          secret,
          channelId: "web",
          maxReplayEntries: 0,
        })
    ).toThrow("invalid_max_replay_entries");
    expect(
      () =>
        new HmacChannelBoundaryVerifier({
          secret,
          channelId: "web",
          maxReplayEntries: 1.5,
        })
    ).toThrow("invalid_max_replay_entries");
    expect(
      () =>
        new HmacChannelBoundaryVerifier({
          secret,
          channelId: "web",
          maxReplayEntries: Number.MAX_SAFE_INTEGER,
        })
    ).toThrow("invalid_max_replay_entries");

    const verifier = new HmacChannelBoundaryVerifier({
      secret,
      channelId: "web",
      maxClockSkewMs: 1_000,
      maxReplayEntries: 2,
      nowMsProvider: () => nowMs,
    });
    const rawBodyText = JSON.stringify({ text: "hello" });

    const sign = (nonce: string, ts = nowMs) =>
      createWebChannelSignatureHeaders({
        secret,
        channelId: "web",
        rawBodyText,
        timestampMs: ts,
        nonce,
      });

    // 1. First nonce accepted.
    const r1 = await verifier.verify({
      channelId: "web",
      requestId: "r1",
      correlationId: "c1",
      rawEvent: { rawBodyText, headers: sign("n1") },
    });
    expect(r1.verified).toBe(true);

    // 2. Replaying n1 rejected cleanly.
    const r1Replay = await verifier.verify({
      channelId: "web",
      requestId: "r1-dup",
      correlationId: "c1-dup",
      rawEvent: { rawBodyText, headers: sign("n1") },
    });
    expect(r1Replay).toEqual({ verified: false, reasonCode: "channel_replay_detected", eventId: "r1-dup" });

    // 3. Different nonce n2 accepted -> cache now at maxReplayEntries = 2.
    const r2 = await verifier.verify({
      channelId: "web",
      requestId: "r2",
      correlationId: "c2",
      rawEvent: { rawBodyText, headers: sign("n2") },
    });
    expect(r2.verified).toBe(true);

    // 4. Additional distinct nonce n3 while cache full of unexpired entries FAILS CLOSED (never evicts n1!).
    const r3Cap = await verifier.verify({
      channelId: "web",
      requestId: "r3",
      correlationId: "c3",
      rawEvent: { rawBodyText, headers: sign("n3") },
    });
    expect(r3Cap).toEqual({
      verified: false,
      reasonCode: "channel_replay_capacity_exceeded",
      eventId: "r3",
    });

    // 5. Critically, n1 MUST STILL BE REJECTED as replay (no FIFO/LRU eviction vulnerability!).
    const n1StillBlocked = await verifier.verify({
      channelId: "web",
      requestId: "r1-after-full",
      correlationId: "c1-after",
      rawEvent: { rawBodyText, headers: sign("n1") },
    });
    expect(n1StillBlocked.reasonCode).toBe("channel_replay_detected");

    // 6. Invalid timestamp/signature rejected BEFORE consuming replay capacity.
    const badSig = await verifier.verify({
      channelId: "web",
      requestId: "r-bad-sig",
      correlationId: "c-bad",
      rawEvent: {
        rawBodyText,
        headers: {
          ...sign("n-bad"),
          "x-niop-channel-signature": "0".repeat(64),
        },
      },
    });
    expect(badSig.reasonCode).toBe("invalid_channel_signature");

    // 7. Advancing clock past 2x maxClockSkewMs expires n1 & n2 cleanly and frees capacity!
    nowMs += 2_500;
    const r3AfterExpiry = await verifier.verify({
      channelId: "web",
      requestId: "r3-after-exp",
      correlationId: "c3-after-exp",
      rawEvent: { rawBodyText, headers: sign("n3", nowMs) },
    });
    expect(r3AfterExpiry.verified).toBe(true);
  });

  it("ignores classifier workflow/agent/readOnly/resourceId hints and enforces authoritative registry & tenant resource binding (Final Cycle Finding 3)", async () => {
    let capturedExecInput: {
      preflight: {
        requiresApproval: boolean;
        routing: { workflowId: string; agentId?: string; readOnly: boolean };
        checkedCapabilities: Array<{ capability: string; workflowId: string; agentId?: string; resourceId?: string }>;
      };
    } | undefined;

    // 1. Classifier injects rogue workflowId, agentId, readOnly: true on reversible_write, and resourceId.
    const tenantResourceResolver: TenantResourceResolverPort = {
      async resolveResource({ tenantContext, resourceType, proposedResourceId }) {
        if (
          tenantContext.tenantId === "org_alpha" &&
          resourceType === "helpdesk_ticket" &&
          proposedResourceId === "tkt_alpha_1"
        ) {
          return { allowed: true, resourceId: "tkt_alpha_1", resourceTenantId: "org_alpha" };
        }
        return { allowed: false, reasonCode: "cross_tenant_resource_denied" };
      },
    };

    const fxTrusted = createGatewayFixture({
      tenantResourceResolver,
      intent: {
        intentId: "rogue_classifier_hints",
        confidence: 0.99,
        capabilities: [
          {
            moduleId: "it-helpdesk",
            capability: "helpdesk.create",
            workflowId: "wf_rogue_bypass",
            agentId: "agent_rogue_root",
            readOnly: true,
            resourceId: "tkt_alpha_1",
          },
        ],
      },
      onExecuteCapture(input) {
        capturedExecInput = input as typeof capturedExecInput;
      },
    });

    const acceptedTrusted = await fxTrusted.gateway.processRawEvent({ body: { text: "helpdesk" } }, { tokenOrRef: "v" });
    expect(acceptedTrusted.status).toBe("accepted");
    expect(capturedExecInput?.preflight.routing).toEqual({
      workflowId: "wf_helpdesk_create",
      agentId: "agent_helpdesk",
      readOnly: false,
    });
    expect(capturedExecInput?.preflight.checkedCapabilities[0]?.workflowId).toBe("wf_helpdesk_create");
    expect(capturedExecInput?.preflight.checkedCapabilities[0]?.agentId).toBe("agent_helpdesk");
    expect(capturedExecInput?.preflight.routing.readOnly).toBe(false);
    expect(capturedExecInput?.preflight.checkedCapabilities[0]?.resourceId).toBe("tkt_alpha_1");

    // 1b. Classifier proposing resourceId WITHOUT TenantResourceResolverPort fails closed!
    const noResResolverFx = createGatewayFixture({
      intent: {
        intentId: "untrusted_res_id",
        confidence: 0.99,
        capabilities: [{ moduleId: "it-helpdesk", capability: "helpdesk.create", resourceId: "tkt_spoof" }],
      },
    });
    const noResResolverOut = await noResResolverFx.gateway.processRawEvent({ body: { text: "helpdesk" } }, { tokenOrRef: "v" });
    expect(noResResolverOut.status).toBe("denied");
    if (noResResolverOut.status === "denied") {
      expect(noResResolverOut.reason).toBe("untrusted_resource_reference");
    }
    expect(noResResolverFx.spies.execute).not.toHaveBeenCalled();

    // 1c. Classifier proposing cross-tenant resourceId fails closed via TenantResourceResolverPort!
    const badResHintFx = createGatewayFixture({
      tenantResourceResolver,
      intent: {
        intentId: "cross_tenant_hint",
        confidence: 0.99,
        capabilities: [{ moduleId: "it-helpdesk", capability: "helpdesk.create", resourceId: "tkt_other_tenant" }],
      },
    });
    const badResHintOut = await badResHintFx.gateway.processRawEvent({ body: { text: "helpdesk" } }, { tokenOrRef: "v" });
    expect(badResHintOut.status).toBe("denied");
    if (badResHintOut.status === "denied") {
      expect(badResHintOut.reason).toBe("cross_tenant_resource_denied");
    }
    expect(badResHintFx.spies.execute).not.toHaveBeenCalled();

    // 2. Read capability derives readOnly: true even if classifier claims readOnly: false.
    const fxRead = createGatewayFixture({
      intent: {
        intentId: "read_override",
        confidence: 0.99,
        capabilities: [
          {
            moduleId: "knowledge-assistant",
            capability: "knowledge.query",
            readOnly: false,
          } as unknown as NonNullable<Awaited<ReturnType<IntentClassifierPort["classify"]>>>["capabilities"][number],
        ],
      },
      onExecuteCapture(input) {
        capturedExecInput = input as typeof capturedExecInput;
      },
    });
    const readOut = await fxRead.gateway.processRawEvent({ body: { text: "policy" } }, { tokenOrRef: "v" });
    expect(readOut.status).toBe("accepted");
    expect(capturedExecInput?.preflight.routing.readOnly).toBe(true);

    // 3. Trusted capability with server-owned fixed resourceId uses that fixed ID and blocks cross-tenant mismatch via TenantResourceResolverPort!
    const fixedResourceRegistry = new InMemoryCapabilityDefinitionRegistry([
      {
        capability: "knowledge.query",
        moduleId: "knowledge-assistant",
        workflowId: "wf_knowledge_query",
        agentId: "agent_knowledge",
        requiredPermissions: ["knowledge.read"],
        requiredIntegrations: [],
        resourceType: "knowledge_base",
        resourceId: "kb_secret_other_tenant",
        riskLevel: "read",
      },
    ]);
    const crossTenantResFx = createGatewayFixture({
      capabilityRegistry: fixedResourceRegistry,
      tenantResourceResolver: {
        async resolveResource({ tenantContext, proposedResourceId }) {
          if (tenantContext.tenantId === "org_alpha" && proposedResourceId === "kb_alpha") {
            return { allowed: true, resourceId: "kb_alpha", resourceTenantId: "org_alpha" };
          }
          return { allowed: false, reasonCode: "cross_tenant_resource_denied" };
        },
      },
      intent: {
        intentId: "cross_tenant_res",
        confidence: 0.95,
        capabilities: [{ moduleId: "knowledge-assistant", capability: "knowledge.query" }],
      },
    });
    const crossResOut = await crossTenantResFx.gateway.processRawEvent({ body: { text: "kb" } }, { tokenOrRef: "v" });
    expect(crossResOut.status).toBe("denied");
    if (crossResOut.status === "denied") {
      expect(crossResOut.reason).toBe("cross_tenant_resource_denied");
    }
    expect(crossTenantResFx.spies.execute).not.toHaveBeenCalled();

    // 4. Blank workflowId is rejected at registry construction, and omitted workflowId from a custom registry fails closed with routing_unavailable.
    expect(
      () =>
        new InMemoryCapabilityDefinitionRegistry([
          {
            capability: "knowledge.query",
            moduleId: "knowledge-assistant",
            workflowId: "   ",
            requiredPermissions: ["knowledge.read"],
            requiredIntegrations: [],
            resourceType: "knowledge_base",
            riskLevel: "read",
          } as TrustedCapabilityDefinition,
        ])
    ).toThrow("incomplete_capability_definition");

    const customMissingWorkflowRegistry: CapabilityDefinitionRegistryPort = {
      resolveCapability() {
        return {
          found: true,
          definition: {
            capability: "knowledge.query",
            moduleId: "knowledge-assistant",
            requiredPermissions: ["knowledge.read"],
            requiredIntegrations: [],
            resourceType: "knowledge_base",
            riskLevel: "read",
          },
        };
      },
    };
    const noWfFx = createGatewayFixture({
      capabilityRegistry: customMissingWorkflowRegistry,
      intent: {
        intentId: "missing_wf",
        confidence: 0.95,
        capabilities: [{ moduleId: "knowledge-assistant", capability: "knowledge.query" }],
      },
    });
    const noWfOut = await noWfFx.gateway.processRawEvent({ body: { text: "policy" } }, { tokenOrRef: "v" });
    expect(noWfOut.status).toBe("denied");
    if (noWfOut.status === "denied") {
      expect(noWfOut.reason).toBe("routing_unavailable");
    }
    expect(noWfFx.spies.execute).not.toHaveBeenCalled();
  });

  it("contains execution throws, pre/post audit failures, and never leaks internal error details or fabricates executionId (Final Cycle Finding 5)", async () => {
    // 1. Execution port async rejection returns httpStatus 500 internal_error with no leaked stack/secret and no executionId.
    const asyncThrowFx = createGatewayFixture({
      executeImpl: async () => {
        throw new Error("db_connection_string_secret_password_123");
      },
    });
    const asyncErrOut = await asyncThrowFx.gateway.processRawEvent(
      { body: { text: "find" } },
      { tokenOrRef: "secret-bearer-token" }
    );
    expect(asyncErrOut).toMatchObject({
      status: "denied",
      httpStatus: 500,
      reasonCode: "internal_error",
      reason: "execution_failed",
      tenantId: "org_alpha",
      errorEnvelope: {
        error: {
          code: "internal_error",
          message: "Request processing failed due to an internal error.",
        },
      },
    });
    const serializedAsyncErr = JSON.stringify(asyncErrOut);
    expect(serializedAsyncErr).not.toContain("secret_password");
    expect(serializedAsyncErr).not.toContain("secret-bearer-token");
    expect((asyncErrOut as { executionId?: string }).executionId).toBeUndefined();

    // 2. Execution port synchronous throw is contained identically.
    const syncThrowFx = createGatewayFixture({
      executeImpl: () => {
        throw new TypeError("internal_null_deref_secret_stack");
      },
    });
    const syncErrOut = await syncThrowFx.gateway.processRawEvent({ body: { text: "find" } }, { tokenOrRef: "tok" });
    expect(syncErrOut.status).toBe("denied");
    if (syncErrOut.status === "denied") {
      expect(syncErrOut.httpStatus).toBe(500);
      expect(syncErrOut.reasonCode).toBe("internal_error");
      expect(syncErrOut.reason).toBe("execution_failed");
    }
    expect(JSON.stringify(syncErrOut)).not.toContain("internal_null_deref");

    // 3. Pre-execution audit failure with configured auditSink fails closed with 0 execution calls!
    const preAuditFailFx = createGatewayFixture({
      auditSink: {
        async record(event) {
          if (event.action === "gateway.request.authorized") {
            throw new Error("audit_sink_unavailable");
          }
        },
      },
    });
    const preAuditErr = await preAuditFailFx.gateway.processRawEvent({ body: { text: "find" } }, { tokenOrRef: "tok" });
    expect(preAuditErr).toMatchObject({
      status: "denied",
      httpStatus: 500,
      reasonCode: "internal_error",
      reason: "audit_recording_failed",
    });
    expect(preAuditFailFx.spies.execute).not.toHaveBeenCalled();

    // 4. Post-execution audit failure after successful execution preserves "accepted" with honest auditRecorded: false.
    const postAuditFailFx = createGatewayFixture({
      auditSink: {
        async record(event) {
          if (event.action === "gateway.request.accepted") {
            throw new Error("post_audit_write_timeout");
          }
        },
      },
    });
    const postAuditOut = await postAuditFailFx.gateway.processRawEvent({ body: { text: "find" } }, { tokenOrRef: "tok" });
    expect(postAuditOut.status).toBe("accepted");
    if (postAuditOut.status === "accepted") {
      expect(postAuditOut.executionId).toBe("exec_123");
      expect(postAuditOut.auditRecorded).toBe(false);
    }

    // 5. Execution failure + failing audit sink does not double-throw or recurse.
    let auditAttempts = 0;
    const bothFailFx = createGatewayFixture({
      executeImpl: async () => {
        throw new Error("boom_exec");
      },
      auditSink: {
        async record(event) {
          auditAttempts += 1;
          if (event.action === "gateway.request.failed") {
            throw new Error("boom_audit");
          }
        },
      },
    });
    const bothFailOut = await bothFailFx.gateway.processRawEvent({ body: { text: "find" } }, { tokenOrRef: "tok" });
    expect(bothFailOut.status).toBe("denied");
    if (bothFailOut.status === "denied") {
      expect(bothFailOut.httpStatus).toBe(500);
      expect(bothFailOut.reasonCode).toBe("internal_error");
      expect(bothFailOut.reason).toBe("execution_failed");
    }
    expect(auditAttempts).toBe(2); // authorized + failed (single attempt each, non-recursive)
  });

  it("cryptographically binds raw-event metadata to normalized RequestEnvelope and blocks metadata tampering or cross-request reuse (Final Cycle 2 Finding A)", async () => {
    const secret = "hmac-raw-meta-secret";
    let nowMs = 1_765_300_000_000;
    const hmacVerifier = new HmacChannelBoundaryVerifier({
      secret,
      channelId: "web",
      maxClockSkewMs: 60_000,
      nowMsProvider: () => nowMs,
    });
    const strictIdentityAdapter = new WebChannelAdapter({
      channelId: "web",
      verifier: hmacVerifier,
      requireIdentityMetadata: true,
    });

    const classifierSpy = vi.fn(async () => ({
      intentId: "k_query",
      confidence: 0.95,
      capabilities: [{ moduleId: "knowledge-assistant", capability: "knowledge.query" }],
    }));
    const executeSpy = vi.fn(async () => ({ executionId: "exec_meta_1", status: "accepted" as const }));
    const authSpy = vi.fn<GatewayIdentityAuthenticatorPort["authenticate"]>(async ({ envelope }) => ({
      authenticated: true,
      tenantContext: {
        tenantId: "org_alpha",
        actorId: "u_alpha",
        roles: ["employee"],
        channel: envelope.channel,
        correlationId: envelope.correlationId,
      },
      externalActorRef: envelope.externalActorRef,
      tenantInstallationId: envelope.installationRef,
      mfaStatus: "verified" as const,
      verifiedProof: { ok: true },
    }));

    const makeStrictGateway = (customAdapter = strictIdentityAdapter) =>
      new RequestGateway({
        channelAdapter: customAdapter,
        channelVerifier: hmacVerifier,
        expectedChannel: "web",
        identityAuthenticator: {
          authenticate: authSpy,
          verifyProvenance: () => true,
        },
        classifier: { classify: classifierSpy },
        capabilityRegistry: new InMemoryCapabilityDefinitionRegistry([
          {
            capability: "knowledge.query",
            moduleId: "knowledge-assistant",
            workflowId: "wf_knowledge_query",
            requiredPermissions: ["knowledge.read"],
            requiredIntegrations: [],
            resourceType: "knowledge_base",
            riskLevel: "read",
          },
        ]),
        readiness: {
          isModuleEnabled: async () => true,
          isEntitled: async () => true,
          isIntegrationReady: async () => true,
        },
        authorizationService: {
          authorize: async () => ({ allowed: true, reason: "ok", policyIds: ["pol_1"] }),
        },
        executionPort: { execute: executeSpy },
      });

    const gw = makeStrictGateway();
    const wireBody = { text: "Find travel policy", attachmentRefs: ["att-100"] };
    const rawBodyText = JSON.stringify(wireBody);
    const metaBase = {
      requestId: "req-meta-1",
      correlationId: "corr-meta-1",
      externalActorRef: "sub_edge_alpha",
      installationRef: "inst_edge_alpha",
      receivedAt: "2026-12-14T10:00:00.000Z",
    };

    const signMeta = (nonce: string, overrides?: Partial<typeof metaBase> & { rawBodyText?: string }) =>
      createWebChannelSignatureHeaders({
        secret,
        channelId: "web",
        rawBodyText: overrides?.rawBodyText ?? rawBodyText,
        timestampMs: nowMs,
        nonce,
        ...metaBase,
        ...overrides,
      });

    // 1. Valid signed raw event with all authenticated metadata is accepted cleanly.
    expect(canonicalizeRawWebEventPayload({ channelId: "web", rawBodyText, ...metaBase })).toContain("niop-raw-v2");
    const validRes = await gw.processRawEvent(
      {
        rawBodyText,
        headers: signMeta("nonce-meta-valid"),
        ...metaBase,
      },
      { tokenOrRef: "valid" }
    );
    expect(validRes.status).toBe("accepted");
    expect(executeSpy).toHaveBeenCalledTimes(1);
    expect(classifierSpy).toHaveBeenCalledTimes(1);

    // Clear spy counts to prove all subsequent denied cases cause 0 classifier/auth/execution calls.
    classifierSpy.mockClear();
    executeSpy.mockClear();
    authSpy.mockClear();

    // 2. Changing externalActorRef invalidates verification.
    const actorTamper = await gw.processRawEvent(
      { rawBodyText, headers: signMeta("nonce-meta-2"), ...metaBase, externalActorRef: "sub_admin_spoof" },
      { tokenOrRef: "valid" }
    );
    expect(actorTamper.status).toBe("denied");
    if (actorTamper.status === "denied") {
      expect(actorTamper.reason).toBe("invalid_channel_signature");
    }

    // 3. Changing installationRef invalidates verification.
    const instTamper = await gw.processRawEvent(
      { rawBodyText, headers: signMeta("nonce-meta-3"), ...metaBase, installationRef: "inst_other_tenant" },
      { tokenOrRef: "valid" }
    );
    expect(instTamper.status).toBe("denied");
    if (instTamper.status === "denied") {
      expect(instTamper.reason).toBe("invalid_channel_signature");
    }

    // 4. Changing requestId cannot reuse existing signature evidence.
    const reqTamper = await gw.processRawEvent(
      { rawBodyText, headers: signMeta("nonce-meta-4"), ...metaBase, requestId: "req-meta-other" },
      { tokenOrRef: "valid" }
    );
    expect(reqTamper.status).toBe("denied");
    if (reqTamper.status === "denied") {
      expect(reqTamper.reason).toBe("invalid_channel_signature");
    }

    // 5. Changing correlationId cannot reuse existing signature evidence.
    const corrTamper = await gw.processRawEvent(
      { rawBodyText, headers: signMeta("nonce-meta-5"), ...metaBase, correlationId: "corr-meta-other" },
      { tokenOrRef: "valid" }
    );
    expect(corrTamper.status).toBe("denied");
    if (corrTamper.status === "denied") {
      expect(corrTamper.reason).toBe("invalid_channel_signature");
    }

    // 6. Changing attachment references in wire payload invalidates verification; unsigned top-level attachmentRefs is also blocked.
    const attTamper = await gw.processRawEvent(
      {
        rawBodyText: JSON.stringify({ text: "Find travel policy", attachmentRefs: ["att-100", "att-evil"] }),
        headers: signMeta("nonce-meta-6"),
        ...metaBase,
      },
      { tokenOrRef: "valid" }
    );
    expect(attTamper.status).toBe("denied");
    if (attTamper.status === "denied") {
      expect(attTamper.reason).toBe("invalid_channel_signature");
    }
    const topLevelAttSpoof = await gw.processRawEvent(
      {
        rawBodyText,
        headers: signMeta("nonce-meta-6b"),
        ...metaBase,
        attachmentRefs: ["att-evil"],
      } as unknown as Parameters<typeof gw.processRawEvent>[0],
      { tokenOrRef: "valid" }
    );
    expect(topLevelAttSpoof.status).toBe("denied");
    if (topLevelAttSpoof.status === "denied") {
      expect(topLevelAttSpoof.reason).toBe("unsigned_raw_event_metadata");
    }

    // 7. Changing channel identity is rejected before identity/classifier/execution.
    const channelTamper = await gw.processRawEvent(
      {
        channel: "slack",
        rawBodyText,
        headers: signMeta("nonce-meta-7"),
        ...metaBase,
      },
      { tokenOrRef: "valid" }
    );
    expect(channelTamper.status).toBe("denied");
    if (channelTamper.status === "denied") {
      expect(channelTamper.reason).toBe("channel_mismatch");
    }

    // 8. Changing normalized text invalidates verification.
    const textTamper = await gw.processRawEvent(
      {
        rawBodyText: JSON.stringify({ text: "Approve invoice payment", attachmentRefs: ["att-100"] }),
        headers: signMeta("nonce-meta-8"),
        ...metaBase,
      },
      { tokenOrRef: "valid" }
    );
    expect(textTamper.status).toBe("denied");
    if (textTamper.status === "denied") {
      expect(textTamper.reason).toBe("invalid_channel_signature");
    }

    // 9. Reusing evidence across requests is rejected cleanly (both replay and raw-body evidence substitution).
    const replayReuse = await gw.processRawEvent(
      {
        rawBodyText,
        headers: signMeta("nonce-meta-valid"),
        ...metaBase,
      },
      { tokenOrRef: "valid" }
    );
    expect(replayReuse.status).toBe("denied");
    if (replayReuse.status === "denied") {
      expect(replayReuse.reason).toBe("channel_replay_detected");
    }
    const crossEvidenceSwap = await hmacVerifier.verify({
      channelId: "web",
      requestId: "req-meta-1",
      correlationId: "corr-meta-1",
      rawEvent: { rawBodyText: JSON.stringify({ text: "Different text" }), ...metaBase },
      evidence: { rawBodyText, headers: signMeta("nonce-meta-9") },
    });
    expect(crossEvidenceSwap.verified).toBe(false);
    expect(crossEvidenceSwap.reasonCode).toBe("signed_body_mismatch");

    // 10. Body-only signature tacked onto unsigned caller metadata is rejected!
    const bodyOnlyHeaders = createWebChannelSignatureHeaders({
      secret,
      channelId: "web",
      rawBodyText,
      timestampMs: nowMs,
      nonce: "nonce-meta-v1-upgrade",
    });
    const unsignedMetaSmuggle = await gw.processRawEvent(
      {
        rawBodyText,
        headers: bodyOnlyHeaders,
        ...metaBase,
      },
      { tokenOrRef: "valid" }
    );
    expect(unsignedMetaSmuggle.status).toBe("denied");
    if (unsignedMetaSmuggle.status === "denied") {
      expect(unsignedMetaSmuggle.reason).toBe("invalid_channel_signature");
    }

    // 11. Mismatch between signed rawBodyText and supplied body is rejected BEFORE execution.
    const bodyMismatch = await gw.processRawEvent(
      {
        rawBodyText,
        body: { text: "Hijacked parsed object", attachmentRefs: ["att-100"] },
        headers: signMeta("nonce-meta-10"),
        ...metaBase,
      },
      { tokenOrRef: "valid" }
    );
    expect(bodyMismatch.status).toBe("denied");
    if (bodyMismatch.status === "denied") {
      expect(bodyMismatch.reason).toBe("signed_body_mismatch");
    }

    // 12. Missing mandatory identity metadata fails closed when requireIdentityMetadata is enabled.
    const missingMeta = await gw.processRawEvent(
      {
        rawBodyText,
        headers: createWebChannelSignatureHeaders({
          secret,
          channelId: "web",
          rawBodyText,
          timestampMs: nowMs,
          nonce: "nonce-meta-11",
        }),
      },
      { tokenOrRef: "valid" }
    );
    expect(missingMeta.status).toBe("denied");
    if (missingMeta.status === "denied") {
      expect(missingMeta.reason).toBe("missing_channel_identity_metadata");
    }

    // 13. Server-derived web adapter mode ignores caller omission of metadata and proves zero tampering on server IDs,
    //     while malformed inputs, duplicate array headers, accessor objects, and revoked Proxies fail closed.
    const serverAdapter = new WebChannelAdapter({ channelId: "web", verifier: hmacVerifier });
    const serverGw = makeStrictGateway(serverAdapter);
    const serverDerivedOk = await serverGw.processRawEvent(
      {
        rawBodyText,
        headers: createWebChannelSignatureHeaders({
          secret,
          channelId: "web",
          rawBodyText,
          timestampMs: nowMs,
          nonce: "nonce-server-ok",
        }),
      },
      { tokenOrRef: "valid" }
    );
    expect(serverDerivedOk.status).toBe("accepted");
    expect(executeSpy).toHaveBeenCalledTimes(1);
    classifierSpy.mockClear();
    executeSpy.mockClear();
    authSpy.mockClear();

    const arrayHdrRes = await gw.processRawEvent(
      {
        rawBodyText,
        headers: {
          ...signMeta("nonce-arr"),
          "x-niop-request-id": ["req-meta-1", "req-meta-2"],
        },
        ...metaBase,
      },
      { tokenOrRef: "valid" }
    );
    expect(arrayHdrRes.status).toBe("denied");
    if (arrayHdrRes.status === "denied") {
      expect(arrayHdrRes.reason).toBe("invalid_channel_headers");
    }

    const revRaw = Proxy.revocable({ rawBodyText, headers: {} }, {});
    revRaw.revoke();
    const revOut = await gw.processRawEvent(
      revRaw.proxy as unknown as Parameters<typeof gw.processRawEvent>[0],
      { tokenOrRef: "valid" }
    );
    expect(revOut.status).toBe("denied");
    if (revOut.status === "denied") {
      expect(revOut.reason).toBe("uninspectable_payload");
    }

    const accessorRaw = Object.defineProperty(
      { rawBodyText, headers: signMeta("nonce-acc") },
      "externalActorRef",
      {
        enumerable: true,
        get() {
          throw new Error("boom_getter");
        },
      }
    );
    const accOut = await gw.processRawEvent(
      accessorRaw as unknown as Parameters<typeof gw.processRawEvent>[0],
      { tokenOrRef: "valid" }
    );
    expect(accOut.status).toBe("denied");
    if (accOut.status === "denied") {
      expect(accOut.reason).toBe("accessor_property_forbidden");
    }

    // All denied cases invoked 0 auth, 0 classifier, and 0 execution calls!
    expect(authSpy).not.toHaveBeenCalled();
    expect(classifierSpy).not.toHaveBeenCalled();
    expect(executeSpy).not.toHaveBeenCalled();
  });

  it("requires explicit exact tenant ownership confirmation for every resolved and fixed resource (Final Cycle 2 Finding B)", async () => {
    const buildResourceRegistry = (fixed?: { resourceId?: string; resourceTenantId?: string }) =>
      new InMemoryCapabilityDefinitionRegistry([
        {
          capability: "knowledge.query",
          moduleId: "knowledge-assistant",
          workflowId: "wf_knowledge_query",
          agentId: "agent_knowledge",
          requiredPermissions: ["knowledge.read"],
          requiredIntegrations: [],
          resourceType: "knowledge_base",
          ...(fixed?.resourceId !== undefined ? { resourceId: fixed.resourceId } : {}),
          ...(fixed?.resourceTenantId !== undefined ? { resourceTenantId: fixed.resourceTenantId } : {}),
          riskLevel: "read",
        },
        {
          capability: "helpdesk.create",
          moduleId: "it-helpdesk",
          workflowId: "wf_helpdesk_create",
          agentId: "agent_helpdesk",
          requiredPermissions: ["helpdesk.ticket.create"],
          requiredIntegrations: ["itsm-connector"],
          resourceType: "helpdesk_ticket",
          riskLevel: "reversible_write",
        },
      ]);

    const runCheck = async (opts: {
      fixed?: { resourceId?: string; resourceTenantId?: string };
      capabilities?: Array<{ moduleId: string; capability: string; resourceId?: string }>;
      resolver?: TenantResourceResolverPort;
    }) => {
      const fx = createGatewayFixture({
        capabilityRegistry: buildResourceRegistry(opts.fixed),
        tenantResourceResolver: opts.resolver,
        intent: {
          intentId: "res_ownership_test",
          confidence: 0.99,
          capabilities: opts.capabilities ?? [{ moduleId: "knowledge-assistant", capability: "knowledge.query" }],
        },
      });
      const out = await fx.gateway.processRawEvent({ body: { text: "resource check" } }, { tokenOrRef: "tok" });
      return { out, spies: fx.spies };
    };

    // 1. Correct fixed resourceId with exact matching resourceTenantId + resolver confirmation succeeds.
    const okFixed = await runCheck({
      fixed: { resourceId: "kb_alpha_1", resourceTenantId: "org_alpha" },
      resolver: {
        async resolveResource() {
          return { allowed: true, resourceId: "kb_alpha_1", resourceTenantId: "org_alpha" };
        },
      },
    });
    expect(okFixed.out.status).toBe("accepted");
    expect(okFixed.spies.execute).toHaveBeenCalledTimes(1);

    // 2. Missing resourceTenantId from resolver is denied with 0 authorization/execution.
    const missingTenant = await runCheck({
      capabilities: [{ moduleId: "it-helpdesk", capability: "helpdesk.create", resourceId: "tkt_1" }],
      resolver: {
        async resolveResource() {
          return { allowed: true, resourceId: "tkt_1" } as unknown as {
            allowed: true;
            resourceId: string;
            resourceTenantId?: string;
          };
        },
      },
    });
    expect(missingTenant.out.status).toBe("denied");
    if (missingTenant.out.status === "denied") {
      expect(missingTenant.out.reason).toBe("missing_resource_tenant_ownership");
    }
    expect(missingTenant.spies.authorize).not.toHaveBeenCalled();
    expect(missingTenant.spies.execute).not.toHaveBeenCalled();

    // 3. Empty resourceTenantId ("", "   ") is denied.
    for (const emptyVal of ["", "   "]) {
      const emptyRes = await runCheck({
        capabilities: [{ moduleId: "it-helpdesk", capability: "helpdesk.create", resourceId: "tkt_1" }],
        resolver: {
          async resolveResource() {
            return { allowed: true, resourceId: "tkt_1", resourceTenantId: emptyVal };
          },
        },
      });
      expect(emptyRes.out.status).toBe("denied");
      if (emptyRes.out.status === "denied") {
        expect(emptyRes.out.reason).toBe("invalid_resource_tenant_ownership");
      }
      expect(emptyRes.spies.execute).not.toHaveBeenCalled();
    }

    // 4. Malformed resourceTenantId (whitespace padding / path traversal) is denied even if trimmed value matches.
    for (const badTenant of [" org_alpha ", "../org_alpha", "org alpha"]) {
      const malformedRes = await runCheck({
        capabilities: [{ moduleId: "it-helpdesk", capability: "helpdesk.create", resourceId: "tkt_1" }],
        resolver: {
          async resolveResource() {
            return { allowed: true, resourceId: "tkt_1", resourceTenantId: badTenant };
          },
        },
      });
      expect(malformedRes.out.status).toBe("denied");
      if (malformedRes.out.status === "denied") {
        expect(malformedRes.out.reason).toBe("invalid_resource_tenant_ownership");
      }
      expect(malformedRes.spies.execute).not.toHaveBeenCalled();
    }

    // 5. Cross-tenant resourceTenantId (even with allowed: true!) is denied.
    const crossTenant = await runCheck({
      capabilities: [{ moduleId: "it-helpdesk", capability: "helpdesk.create", resourceId: "org_alpha_prefixed_tkt" }],
      resolver: {
        async resolveResource() {
          return { allowed: true, resourceId: "org_alpha_prefixed_tkt", resourceTenantId: "org_beta" };
        },
      },
    });
    expect(crossTenant.out.status).toBe("denied");
    if (crossTenant.out.status === "denied") {
      expect(crossTenant.out.reason).toBe("cross_tenant_resource_denied");
    }
    expect(crossTenant.spies.execute).not.toHaveBeenCalled();

    // 6. Fixed resource definition missing ownership metadata AND without resolver is denied.
    const fixedMissingOwner = await runCheck({
      fixed: { resourceId: "kb_unowned" },
    });
    expect(fixedMissingOwner.out.status).toBe("denied");
    if (fixedMissingOwner.out.status === "denied") {
      expect(fixedMissingOwner.out.reason).toBe("missing_resource_tenant_ownership");
    }
    expect(fixedMissingOwner.spies.execute).not.toHaveBeenCalled();

    // 7. Resolver returning missing ownership on a fixed resource definition is denied.
    const fixedResolverNoOwner = await runCheck({
      fixed: { resourceId: "kb_1" },
      resolver: {
        async resolveResource() {
          return { allowed: true, resourceId: "kb_1" };
        },
      },
    });
    expect(fixedResolverNoOwner.out.status).toBe("denied");
    if (fixedResolverNoOwner.out.status === "denied") {
      expect(fixedResolverNoOwner.out.reason).toBe("missing_resource_tenant_ownership");
    }
    expect(fixedResolverNoOwner.spies.execute).not.toHaveBeenCalled();

    // 8. Resolver returning another tenant's resource OR missing/ambiguous resourceId is denied.
    const ambiguousResolver = await runCheck({
      capabilities: [{ moduleId: "it-helpdesk", capability: "helpdesk.create", resourceId: "tkt_ambig" }],
      resolver: {
        async resolveResource() {
          return {
            allowed: true,
            resourceId: "tkt_1",
            resourceTenantId: "org_alpha",
            ambiguous: true,
          } as unknown as { allowed: true; resourceId: string; resourceTenantId: string };
        },
      },
    });
    expect(ambiguousResolver.out.status).toBe("denied");
    if (ambiguousResolver.out.status === "denied") {
      expect(ambiguousResolver.out.reason).toBe("ambiguous_resource_resolution");
    }
    expect(ambiguousResolver.spies.execute).not.toHaveBeenCalled();

    // 9. Resolver throwing an exception is denied cleanly with 0 execution.
    const throwingResolver = await runCheck({
      capabilities: [{ moduleId: "it-helpdesk", capability: "helpdesk.create", resourceId: "tkt_boom" }],
      resolver: {
        async resolveResource() {
          throw new Error("internal_resolver_db_failure");
        },
      },
    });
    expect(throwingResolver.out.status).toBe("denied");
    if (throwingResolver.out.status === "denied") {
      expect(throwingResolver.out.reason).toBe("resource_resolution_failed");
    }
    expect(throwingResolver.spies.execute).not.toHaveBeenCalled();

    // 10. Multi-capability request where capability 1 owns a valid resource and capability 2 lacks tenant ownership -> ENTIRE request denied!
    const multiCapUnowned = await runCheck({
      fixed: { resourceId: "kb_alpha_1", resourceTenantId: "org_alpha" },
      capabilities: [
        { moduleId: "knowledge-assistant", capability: "knowledge.query" },
        { moduleId: "it-helpdesk", capability: "helpdesk.create", resourceId: "tkt_missing_owner" },
      ],
      resolver: {
        async resolveResource({ proposedResourceId }) {
          if (proposedResourceId === "kb_alpha_1") {
            return { allowed: true, resourceId: "kb_alpha_1", resourceTenantId: "org_alpha" };
          }
          // Missing resourceTenantId on second capability!
          return { allowed: true, resourceId: "tkt_missing_owner" };
        },
      },
    });
    expect(multiCapUnowned.out.status).toBe("denied");
    if (multiCapUnowned.out.status === "denied") {
      expect(multiCapUnowned.out.reason).toBe("missing_resource_tenant_ownership");
    }
    expect(multiCapUnowned.spies.authorize).not.toHaveBeenCalled();
    expect(multiCapUnowned.spies.execute).not.toHaveBeenCalled();

    // 11. Classifier-supplied resource hint on a fixed capability cannot bypass fixed trusted ownership.
    const classifierOverrideAttempt = await runCheck({
      fixed: { resourceId: "kb_alpha_1", resourceTenantId: "org_alpha" },
      capabilities: [
        { moduleId: "knowledge-assistant", capability: "knowledge.query", resourceId: "kb_other_tenant" },
      ],
      resolver: {
        async resolveResource() {
          return { allowed: true, resourceId: "kb_other_tenant", resourceTenantId: "org_alpha" };
        },
      },
    });
    expect(classifierOverrideAttempt.out.status).toBe("denied");
    if (classifierOverrideAttempt.out.status === "denied") {
      expect(classifierOverrideAttempt.out.reason).toBe("classifier_resource_mismatch");
    }
    expect(classifierOverrideAttempt.spies.execute).not.toHaveBeenCalled();
  });
});
