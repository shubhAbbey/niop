import { describe, it, expect, vi } from "vitest";
import type { AuditEvent, AuthorizationServicePort } from "@niop/core-contracts";
import {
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
  type RequestGatewayPort,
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
    readiness?: Partial<CapabilityReadinessPort>;
    authorize?: AuthorizationServicePort["authorize"];
    onExecuteCapture?: (input: unknown) => void;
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
          requiredPermissions: ["knowledge.read"],
          requiredIntegrations: [],
          resourceType: "knowledge_base",
          riskLevel: "read",
          requiresApproval: false,
        },
        {
          capability: "helpdesk.create",
          moduleId: "it-helpdesk",
          requiredPermissions: ["helpdesk.ticket.create"],
          requiredIntegrations: ["itsm-connector"],
          resourceType: "helpdesk_ticket",
          riskLevel: "reversible_write",
          requiresApproval: false,
        },
        {
          capability: "invoice.pay",
          moduleId: "finance-ops",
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
      readiness: { isModuleEnabled, isEntitled, isIntegrationReady },
      authorizationService: { authorize },
      executionPort: { execute },
      auditSink: {
        async record(event) {
          auditEvents.push(event);
        },
      },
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
});
