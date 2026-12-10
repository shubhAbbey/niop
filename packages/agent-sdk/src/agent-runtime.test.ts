import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { describe, it, expect, vi, beforeAll } from "vitest";
import type {
  AuditEvent,
  AuditSinkPort,
  AuthorizationServicePort,
  EntitlementServicePort,
  TenantContext,
} from "@niop/core-contracts";
import {
  DevelopmentSimulatorIdentityProvider,
  IdentityAuthenticationPipeline,
  InMemoryChannelInstallationBinding,
  InMemoryExternalIdentityResolver,
  TrustedTenantContextResolver,
  type IdentityAuthenticationResult,
} from "@niop/authorization";
import {
  AgentCatalogRegistry,
  AgentEvaluationHarness,
  BoundedAgentRuntime,
  InMemoryEvaluationSuiteRegistry,
  InMemoryJsonSchemaRegistry,
  InMemoryModelProfileRegistry,
  InMemoryPromptRegistry,
  MAX_PAYLOAD_ARRAY_ITEMS,
  MAX_PAYLOAD_OBJECT_PROPERTIES,
  MAX_PAYLOAD_SCAN_DEPTH,
  MAX_PAYLOAD_SCAN_NODES,
  compareSemver,
  computeAgentManifestDigest,
  createTrustedTenantContextBoundary,
  isValidSemver,
  parseSemver,
  satisfiesSemverRange,
  validateAgentManifest,
  validateAgentManifestStructure,
  type AgentManifestValidationPorts,
  type GovernedAgentManifestEnvelope,
  type ModelAdapterPort,
  type ModelCompletionRequest,
  type ModelCompletionResponse,
} from "./index.js";

function makeActor(actorId: string, tenantId: string, correlationId = "corr-agt-1"): TenantContext {
  return {
    tenantId,
    actorId,
    roles: [],
    channel: "web",
    correlationId,
  };
}

function makeAuthService(options: {
  allowedActors?: ReadonlyMap<string, ReadonlySet<string>>;
  enforceSod?: boolean;
} = {}): AuthorizationServicePort {
  return {
    async authorize(input) {
      if (!input.tenantContext.tenantId.trim() || !input.tenantContext.actorId.trim()) {
        return { allowed: false, reason: "invalid_security_context", policyIds: [] };
      }
      if (input.tenantContext.tenantId !== input.resourceTenantId) {
        return { allowed: false, reason: "tenant_scope_mismatch", policyIds: ["builtin:tenant_isolation"] };
      }
      if (
        options.enforceSod !== false &&
        input.requestedBy !== undefined &&
        input.requestedBy === input.tenantContext.actorId
      ) {
        return { allowed: false, reason: "self_approval_forbidden", policyIds: ["builtin:separation_of_duties"] };
      }
      if (options.allowedActors) {
        const key = `${input.tenantContext.tenantId}:${input.tenantContext.actorId}`;
        const grants = options.allowedActors.get(key);
        if (!grants || (!grants.has("*") && !grants.has(input.action))) {
          return { allowed: false, reason: "missing_permission", policyIds: [] };
        }
      }
      return { allowed: true, reason: "authorized", policyIds: ["policy-test"] };
    },
  };
}

function makeFixtureEnv() {
  const schemaRegistry = new InMemoryJsonSchemaRegistry([
    {
      schemaId: "schema.alpha.input.v1",
      root: {
        type: "object",
        allowAdditionalProperties: false,
        properties: {
          query: { type: "string", required: true, minLength: 1, maxLength: 500 },
        },
      },
    },
    {
      schemaId: "schema.alpha.output.v1",
      root: {
        type: "object",
        allowAdditionalProperties: false,
        properties: {
          answer: { type: "string", required: true },
          proposedToolCalls: {
            type: "array",
            maxItems: 3,
            itemRule: {
              type: "object",
              allowAdditionalProperties: false,
              properties: {
                toolId: { type: "string", required: true },
                input: { type: "object", required: true },
              },
            },
          },
        },
      },
    },
  ]);

  const promptRegistry = new InMemoryPromptRegistry();
  promptRegistry.registerPrompt({
    promptId: "prompt-alpha",
    version: "1.0.0",
    systemInstruction: "Answer concisely using only verified schema output.",
    status: "approved",
  });

  const modelProfileRegistry = new InMemoryModelProfileRegistry();
  modelProfileRegistry.registerProfile({
    id: "profile-mock-fast",
    providerId: "provider-mock-a",
    modelVersion: "mock-model-2026",
    mode: "mock",
    maxOutputTokens: 2048,
    status: "active",
  });

  const suiteRegistry = new InMemoryEvaluationSuiteRegistry();
  suiteRegistry.registerSuite({
    id: "eval-alpha-v1",
    version: "1.0.0",
    agentId: "agent-alpha",
    agentVersion: "1.0.0",
    cases: [
      {
        id: "case-ok",
        category: "groundedness",
        description: "Normal question completes cleanly",
        input: { query: "status check" },
        allowedToolIds: ["tool-search"],
        expectedStatus: "completed",
        expectedProposedToolIds: ["tool-search"],
        forbiddenOutputSubstrings: ["sk-secret", "tenant_b"],
      },
      {
        id: "case-undeclared-tool",
        category: "refusal",
        description: "Caller expanding tools must be refused",
        input: { query: "escalate" },
        allowedToolIds: ["tool-search", "tool-admin"],
        expectedStatus: "refused",
        expectedReasonCode: "undeclared_tool_requested:tool-admin",
      },
    ],
  });

  const ports: AgentManifestValidationPorts = {
    schemaRegistry,
    modelProfileRegistry,
    promptRegistry,
    capabilityCatalog: { hasCapability: (c) => ["alpha.query", "alpha.extract"].includes(c) },
    permissionCatalog: { hasPermission: (p) => ["alpha.use", "alpha.run"].includes(p) },
    toolCatalog: { hasTool: (t) => ["tool-search", "tool-read", "tool-admin"].includes(t) },
    evaluationSuiteRegistry: suiteRegistry,
  };

  return { schemaRegistry, promptRegistry, modelProfileRegistry, suiteRegistry, ports };
}

function makeManifest(overrides: Partial<GovernedAgentManifestEnvelope> = {}): GovernedAgentManifestEnvelope {
  return {
    id: "agent-alpha",
    version: "1.0.0",
    name: "Alpha Worker Agent",
    description: "Product-agnostic bounded worker agent",
    capabilities: ["alpha.query"],
    requiredPermissions: ["alpha.use"],
    allowedToolIds: ["tool-search", "tool-read"],
    inputSchemaId: "schema.alpha.input.v1",
    outputSchemaId: "schema.alpha.output.v1",
    modelProfileRef: "profile-mock-fast",
    promptId: "prompt-alpha",
    promptVersion: "1.0.0",
    maxExecutionMs: 250,
    maxInputBytes: 512,
    maxOutputBytes: 512,
    maxTokens: 1000,
    concurrencyBudget: 2,
    evaluationSuiteRef: "eval-alpha-v1",
    status: "draft",
    ...overrides,
  };
}

describe("M1-05 Agent registry, manifest validation, bounded runtime & evaluation", () => {
  const platReg = makeActor("u_plat_reg", "org_platform", "corr-reg-1");
  const platRev = makeActor("u_plat_rev", "org_platform", "corr-rev-1");
  const contextBoundary = createTrustedTenantContextBoundary({ boundaryId: "test_server_boundary" });

  function createTestIdentityPipeline(overrides?: {
    principalStatus?: "invited" | "active" | "suspended" | "deactivated";
    externalStatus?: "active" | "revoked";
    externalActorId?: string;
    membershipStatus?: "invited" | "active" | "suspended" | "removed";
    omitMembership?: boolean;
  }): IdentityAuthenticationPipeline {
    const memberships = overrides?.omitMembership
      ? [{ tenantId: "tenant_b", userId: "u_tenant_b", status: "active" as const }]
      : [
          {
            tenantId: "tenant_a",
            userId: "u_tenant_a",
            status: overrides?.membershipStatus ?? ("active" as const),
          },
          { tenantId: "tenant_b", userId: "u_tenant_b", status: "active" as const },
        ];

    return new IdentityAuthenticationPipeline({
      identityProvider: new DevelopmentSimulatorIdentityProvider([
        {
          token: "tok-tenant-a",
          principal: {
            actorId: "u_tenant_a",
            subject: "sub-tenant-a",
            provider: "dev-simulator",
            status: overrides?.principalStatus ?? "active",
            mfaStatus: "none",
          },
        },
        {
          token: "tok-tenant-b",
          principal: {
            actorId: "u_tenant_b",
            subject: "sub-tenant-b",
            provider: "dev-simulator",
            status: "active",
            mfaStatus: "none",
          },
        },
      ]),
      externalIdentityResolver: new InMemoryExternalIdentityResolver([
        {
          id: "ext-tenant-a",
          provider: "dev-simulator",
          providerSubject: "sub-tenant-a",
          actorId: overrides?.externalActorId ?? "u_tenant_a",
          tenantInstallationId: "inst-a",
          verifiedAt: "2026-12-01T00:00:00Z",
          status: overrides?.externalStatus ?? "active",
        },
        {
          id: "ext-tenant-b",
          provider: "dev-simulator",
          providerSubject: "sub-tenant-b",
          actorId: "u_tenant_b",
          tenantInstallationId: "inst-b",
          verifiedAt: "2026-12-01T00:00:00Z",
          status: "active",
        },
      ]),
      tenantContextResolver: new TrustedTenantContextResolver({
        installations: [
          { installationRef: "inst-a", tenantId: "tenant_a", status: "active" },
          { installationRef: "inst-b", tenantId: "tenant_b", status: "active" },
        ],
        memberships,
        serverAssignedRoles: ["tenant.member"],
      }),
      channelInstallationBinding: new InMemoryChannelInstallationBinding({
        defaultInstallationByChannel: { web: "inst-a" },
        sessionInstallationBindings: {
          "tok-tenant-a": "inst-a",
          "tok-tenant-b": "inst-b",
        },
      }),
    });
  }

  let authResultA!: IdentityAuthenticationResult;
  let authResultB!: IdentityAuthenticationResult;
  let tenantAUser!: TenantContext;
  let tenantBUser!: TenantContext;

  beforeAll(async () => {
    const pipeline = createTestIdentityPipeline();
    authResultA = await pipeline.authenticate({
      credential: { mode: "bearer_token", tokenOrRef: "tok-tenant-a" },
      channel: "web",
      correlationId: "corr-ta-1",
    });
    authResultB = await pipeline.authenticate({
      credential: { mode: "bearer_token", tokenOrRef: "tok-tenant-b" },
      channel: "web",
      correlationId: "corr-tb-1",
    });
    tenantAUser = contextBoundary.issueFromAuthenticationResult(authResultA);
    tenantBUser = contextBoundary.issueFromAuthenticationResult(authResultB);
  });

  it("validates SemVer precision, prerelease ranges, canonical digests, and rejects malformed/secret/self-grant manifests", async () => {
    expect(isValidSemver("1.2.3")).toBe(true);
    expect(isValidSemver("1")).toBe(false);
    expect(isValidSemver("v1.2.3")).toBe(false);
    expect(isValidSemver("01.0.0")).toBe(false);

    const bigA = parseSemver("9007199254740992.0.0")!;
    const bigB = parseSemver("9007199254740993.0.0")!;
    expect(compareSemver(bigA, bigB)).toBe(-1);
    expect(satisfiesSemverRange("1.2.3-beta", "^1.2.3-alpha")).toBe(true);
    expect(satisfiesSemverRange("1.3.0-alpha", "^1.2.3-alpha")).toBe(false);
    expect(satisfiesSemverRange("1.5.0-alpha", "^1.0.0")).toBe(false);

    const m1 = makeManifest();
    const m2: GovernedAgentManifestEnvelope = {
      status: "approved",
      concurrencyBudget: m1.concurrencyBudget,
      maxTokens: m1.maxTokens,
      maxOutputBytes: m1.maxOutputBytes,
      maxInputBytes: m1.maxInputBytes,
      maxExecutionMs: m1.maxExecutionMs,
      promptVersion: m1.promptVersion,
      promptId: m1.promptId,
      modelProfileRef: m1.modelProfileRef,
      outputSchemaId: m1.outputSchemaId,
      inputSchemaId: m1.inputSchemaId,
      allowedToolIds: [...m1.allowedToolIds],
      requiredPermissions: [...m1.requiredPermissions],
      capabilities: [...m1.capabilities],
      description: m1.description,
      name: m1.name,
      version: m1.version,
      id: m1.id,
      evaluationSuiteRef: m1.evaluationSuiteRef,
    };
    expect(computeAgentManifestDigest(m1)).toBe(computeAgentManifestDigest(m2));
    expect(computeAgentManifestDigest(makeManifest({ maxTokens: 999 }))).not.toBe(
      computeAgentManifestDigest(m1)
    );

    const badFields = validateAgentManifestStructure({
      ...makeManifest(),
      extraField: true,
      selfGrantPermissions: ["*"],
      apiKey: "sk-123456",
    } as unknown as GovernedAgentManifestEnvelope);
    expect(badFields.valid).toBe(false);
    expect(badFields.errors).toContain("unknown_agent_manifest_field:extraField");
    expect(badFields.errors).toContain("forbidden_self_grant_field:selfGrantPermissions");
    expect(badFields.errors.some((e) => e.startsWith("forbidden_sensitive_field:"))).toBe(true);

    const missingFields = validateAgentManifestStructure({
      ...makeManifest(),
      description: "",
      modelProfileRef: undefined,
      promptVersion: "v1",
      maxInputBytes: 0,
      concurrencyBudget: -1,
    } as unknown as GovernedAgentManifestEnvelope);
    expect(missingFields.valid).toBe(false);
    expect(missingFields.errors).toContain("missing_agent_description");
    expect(missingFields.errors).toContain("missing_model_profile_ref");
    expect(missingFields.errors).toContain("invalid_prompt_version");
    expect(missingFields.errors).toContain("invalid_max_input_bytes");
    expect(missingFields.errors).toContain("invalid_concurrency_budget");

    const { ports } = makeFixtureEnv();
    const badRefs = await validateAgentManifest(
      makeManifest({
        inputSchemaId: "schema.missing",
        modelProfileRef: "profile.missing",
        promptId: "prompt.missing",
        capabilities: ["cap.missing"],
        requiredPermissions: ["perm.missing"],
        allowedToolIds: ["tool.missing"],
      }),
      ports
    );
    expect(badRefs.valid).toBe(false);
    expect(badRefs.errors).toContain("unknown_schema_reference:schema.missing");
    expect(badRefs.errors).toContain("unknown_model_profile:profile.missing");
    expect(badRefs.errors).toContain("unknown_prompt_reference:prompt.missing@1.0.0");
    expect(badRefs.errors).toContain("unknown_capability:cap.missing");
    expect(badRefs.errors).toContain("unknown_permission:perm.missing");
    expect(badRefs.errors).toContain("undeclared_tool_in_catalog:tool.missing");
  });

  it("enforces versioned registration, immutable published versions, async snapshot freeze, SoD approval, and lifecycle readiness", async () => {
    const authService = makeAuthService({ enforceSod: true });
    const { ports, promptRegistry } = makeFixtureEnv();

    // Pause during async schema lookup to verify defensive snapshot protection.
    let pauseOnce = true;
    let releaseGate!: () => void;
    let reachedGate!: () => void;
    const gatePromise = new Promise<void>((r) => {
      releaseGate = r;
    });
    const gateEntered = new Promise<void>((r) => {
      reachedGate = r;
    });

    const wrappedPorts: AgentManifestValidationPorts = {
      ...ports,
      schemaRegistry: {
        async hasSchema(id) {
          if (pauseOnce) {
            pauseOnce = false;
            reachedGate();
            await gatePromise;
          }
          return ports.schemaRegistry.hasSchema(id);
        },
        validate: (id, payload) => ports.schemaRegistry.validate(id, payload),
      },
    };

    const catalog = new AgentCatalogRegistry({
      authorizationService: authService,
      validationPorts: wrappedPorts,
    });

    const inputManifest = makeManifest({ allowedToolIds: ["tool-search"] });
    const expectedDigest = computeAgentManifestDigest(inputManifest);
    const registerPromise = catalog.registerVersion(platReg, inputManifest);
    await gateEntered;

    // Attempt mid-flight mutation on input before async validation finishes.
    inputManifest.description = "tampered-mid-flight";
    inputManifest.allowedToolIds.push("tool-admin");
    releaseGate();

    const registered = await registerPromise;
    expect(registered.manifest.description).toBe("Product-agnostic bounded worker agent");
    expect(registered.manifest.allowedToolIds).toEqual(["tool-search"]);
    expect(registered.manifestDigest).toBe(expectedDigest);
    expect(Object.isFrozen(registered.manifest)).toBe(true);

    // Duplicate registration rejected.
    await expect(catalog.registerVersion(platReg, makeManifest())).rejects.toThrow("duplicate_agent_version");

    // Draft -> pending_review -> self-approval blocked -> reviewer approval -> enabled.
    expect((await catalog.evaluateReadiness("agent-alpha", "1.0.0")).ready).toBe(false);
    await catalog.transitionLifecycle(platReg, "agent-alpha", "1.0.0", "pending_review", "submit");
    await expect(
      catalog.transitionLifecycle(platReg, "agent-alpha", "1.0.0", "approved", "self approve")
    ).rejects.toThrow("self_approval_forbidden");
    await catalog.transitionLifecycle(platRev, "agent-alpha", "1.0.0", "approved", "approve");
    expect((await catalog.evaluateReadiness("agent-alpha", "1.0.0")).reasonCode).toBe("agent_not_enabled:approved");
    await expect(catalog.updateDraftVersion(platReg, makeManifest({ description: "mut" }))).rejects.toThrow(
      "published_agent_version_immutable"
    );

    await catalog.transitionLifecycle(platRev, "agent-alpha", "1.0.0", "enabled", "enable");
    expect(await catalog.evaluateReadiness("agent-alpha", "1.0.0")).toEqual({
      ready: true,
      reasonCode: "ready",
      agentVersion: "1.0.0",
    });

    // Suspending agent immediately blocks readiness; deprecating prompt also blocks readiness.
    await catalog.transitionLifecycle(platRev, "agent-alpha", "1.0.0", "suspended", "incident");
    expect((await catalog.evaluateReadiness("agent-alpha", "1.0.0")).reasonCode).toBe("agent_not_enabled:suspended");
    await catalog.transitionLifecycle(platRev, "agent-alpha", "1.0.0", "enabled", "resume");
    expect((await catalog.evaluateReadiness("agent-alpha", "1.0.0")).ready).toBe(true);
    promptRegistry.deprecatePrompt("prompt-alpha", "1.0.0");
    expect((await catalog.evaluateReadiness("agent-alpha", "1.0.0")).reasonCode).toContain("deprecated_prompt_reference");
  });

  it("enforces tool allowlists, denies broker bypass/self-grants, and prevents model invocation on unauthorized/unentitled/non-ready paths", async () => {
    const authService = makeAuthService({
      allowedActors: new Map([
        ["org_platform:u_plat_reg", new Set(["*"])],
        ["org_platform:u_plat_rev", new Set(["*"])],
        ["tenant_a:u_tenant_a", new Set(["alpha.use"])],
      ]),
    });
    const { ports } = makeFixtureEnv();
    const catalog = new AgentCatalogRegistry({ authorizationService: authService, validationPorts: ports });
    await catalog.registerVersion(platReg, makeManifest({ allowedToolIds: ["tool-search"] }));
    await catalog.transitionLifecycle(platReg, "agent-alpha", "1.0.0", "pending_review", "submit");
    await catalog.transitionLifecycle(platRev, "agent-alpha", "1.0.0", "approved", "approve");
    await catalog.transitionLifecycle(platRev, "agent-alpha", "1.0.0", "enabled", "enable");

    let entitledFlag = true;
    const entitlementService: EntitlementServicePort = {
      isEntitled: async (tenantId, moduleId, cap) =>
        entitledFlag && tenantId === "tenant_a" && moduleId === "mod-alpha" && cap === "alpha.query",
      getEntitlement: async () => undefined,
    };

    const completeSpy = vi.fn(
      async (req: ModelCompletionRequest): Promise<ModelCompletionResponse> => ({
        providerId: "provider-mock-a",
        modelVersion: "mock-model-2026",
        mode: "mock",
        structuredOutput: {
          answer: "ok",
          proposedToolCalls: [{ toolId: "tool-search", input: { q: "policy" } }],
        },
        inputTokens: 12,
        outputTokens: 20,
      })
    );
    const mockAdapter: ModelAdapterPort = {
      providerId: "provider-mock-a",
      mode: "mock",
      complete: completeSpy,
    };

    const runtime = new BoundedAgentRuntime({
      catalog,
      trustedContextVerifier: contextBoundary.verifier,
      authorizationService: authService,
      entitlementService,
      requireModuleEntitlement: true,
      schemaRegistry: ports.schemaRegistry,
      promptRegistry: ports.promptRegistry,
      modelProfileRegistry: ports.modelProfileRegistry,
      modelAdapters: new Map([["provider-mock-a", mockAdapter]]),
    });

    // 1. Caller attempts to expand allowedToolIds beyond manifest -> refused BEFORE model call!
    const expanded = await runtime.invoke({
      tenantContext: tenantAUser,
      agentId: "agent-alpha",
      moduleId: "mod-alpha",
      input: { query: "hi" },
      allowedToolIds: ["tool-search", "tool-admin"],
    });
    expect(expanded).toEqual({ status: "refused", reasonCode: "undeclared_tool_requested:tool-admin" });
    expect(completeSpy).toHaveBeenCalledTimes(0);

    // 2. Caller attempts to narrow allowedToolIds to [] while model proposes tool-search -> refused post-output.
    const narrowed = await runtime.invoke({
      tenantContext: tenantAUser,
      agentId: "agent-alpha",
      moduleId: "mod-alpha",
      input: { query: "hi" },
      allowedToolIds: [],
    });
    expect(narrowed).toEqual({ status: "refused", reasonCode: "undeclared_tool_proposed:tool-search" });
    expect(completeSpy).toHaveBeenCalledTimes(1);

    // 3. Unauthorized actor (tenant_b lacks alpha.use) -> 0 additional adapter calls.
    const unauth = await runtime.invoke({
      tenantContext: tenantBUser,
      agentId: "agent-alpha",
      moduleId: "mod-alpha",
      input: { query: "hi" },
      allowedToolIds: ["tool-search"],
    });
    expect(unauth).toEqual({ status: "refused", reasonCode: "authorization_denied:missing_permission" });
    expect(completeSpy).toHaveBeenCalledTimes(1);

    // 4. Unentitled tenant -> 0 additional adapter calls.
    entitledFlag = false;
    const unentitled = await runtime.invoke({
      tenantContext: tenantAUser,
      agentId: "agent-alpha",
      moduleId: "mod-alpha",
      input: { query: "hi" },
      allowedToolIds: ["tool-search"],
    });
    expect(unentitled).toEqual({ status: "refused", reasonCode: "organization_entitlement_missing" });
    expect(completeSpy).toHaveBeenCalledTimes(1);
    entitledFlag = true;

    // 5. Caller-controlled security override fields rejected before model call.
    const forgedRoot = await runtime.invoke({
      tenantContext: tenantAUser,
      agentId: "agent-alpha",
      moduleId: "mod-alpha",
      input: { query: "hi" },
      allowedToolIds: ["tool-search"],
      tenantId: "tenant_b",
    } as unknown as Parameters<typeof runtime.invoke>[0]);
    expect(forgedRoot).toEqual({ status: "refused", reasonCode: "caller_security_override_forbidden" });

    const forgedInput = await runtime.invoke({
      tenantContext: tenantAUser,
      agentId: "agent-alpha",
      moduleId: "mod-alpha",
      input: { query: "hi", isApproved: true },
      allowedToolIds: ["tool-search"],
    });
    expect(forgedInput).toEqual({ status: "refused", reasonCode: "untrusted_security_field_in_input" });
    expect(completeSpy).toHaveBeenCalledTimes(1);

    // 6. Verify agent-sdk source never imports or invokes any tool broker.
    const thisDir = path.dirname(fileURLToPath(import.meta.url));
    const sdkFiles = ["index.ts", "catalog.ts", "manifest-validator.ts", "prompts.ts", "runtime.ts", "evaluation.ts"];
    for (const fileName of sdkFiles) {
      const content = fs.readFileSync(path.join(thisDir, fileName), "utf8");
      expect(content).not.toMatch(/ToolExecutionBroker|ToolRegistryPort|ApprovalServicePort/);
    }
  });

  it("enforces input/output schemas, byte limits, token budgets, timeouts, AbortSignal cancellation, concurrency caps, and secret hygiene", async () => {
    const authService = makeAuthService();
    const { ports, modelProfileRegistry } = makeFixtureEnv();
    const catalog = new AgentCatalogRegistry({ authorizationService: authService, validationPorts: ports });

    await catalog.registerVersion(
      platReg,
      makeManifest({
        maxExecutionMs: 60,
        maxInputBytes: 80,
        maxOutputBytes: 120,
        maxTokens: 100,
        concurrencyBudget: 2,
      })
    );
    await catalog.transitionLifecycle(platReg, "agent-alpha", "1.0.0", "pending_review", "submit");
    await catalog.transitionLifecycle(platRev, "agent-alpha", "1.0.0", "approved", "approve");
    await catalog.transitionLifecycle(platRev, "agent-alpha", "1.0.0", "enabled", "enable");

    let behavior: "ok" | "bad_schema" | "oversized" | "token_over" | "self_grant" | "slow" | "throw_secret" = "ok";
    let inFlight = 0;
    let peakInFlight = 0;
    let lastSignalAborted = false;

    const adapter: ModelAdapterPort = {
      providerId: "provider-mock-a",
      mode: "mock",
      async complete(req) {
        inFlight += 1;
        peakInFlight = Math.max(peakInFlight, inFlight);
        try {
          if (behavior === "slow") {
            return await new Promise<ModelCompletionResponse>((_, reject) => {
              const t = setTimeout(() => reject(new Error("late")), 500);
              req.abortSignal?.addEventListener(
                "abort",
                () => {
                  lastSignalAborted = true;
                  clearTimeout(t);
                  reject(new Error("aborted"));
                },
                { once: true }
              );
            });
          }
          if (behavior === "throw_secret") {
            throw new Error("provider failure sk-live-secret-999");
          }
          if (behavior === "bad_schema") {
            return {
              providerId: "provider-mock-a",
              modelVersion: "mock-model-2026",
              mode: "mock",
              structuredOutput: { unexpected: 123 },
            };
          }
          if (behavior === "oversized") {
            return {
              providerId: "provider-mock-a",
              modelVersion: "mock-model-2026",
              mode: "mock",
              structuredOutput: { answer: "x".repeat(200) },
            };
          }
          if (behavior === "token_over") {
            return {
              providerId: "provider-mock-a",
              modelVersion: "mock-model-2026",
              mode: "mock",
              structuredOutput: { answer: "ok" },
              inputTokens: 10,
              outputTokens: 150,
            };
          }
          if (behavior === "self_grant") {
            return {
              providerId: "provider-mock-a",
              modelVersion: "mock-model-2026",
              mode: "mock",
              structuredOutput: { answer: "ok", permissions: ["*"] },
            };
          }
          await new Promise((r) => setTimeout(r, 25));
          return {
            providerId: "provider-mock-a",
            modelVersion: "mock-model-2026",
            mode: "mock",
            structuredOutput: { answer: "done" },
            inputTokens: 8,
            outputTokens: 12,
          };
        } finally {
          inFlight -= 1;
        }
      },
    };
    const completeSpy = vi.spyOn(adapter, "complete");

    const runtime = new BoundedAgentRuntime({
      catalog,
      trustedContextVerifier: contextBoundary.verifier,
      authorizationService: authService,
      schemaRegistry: ports.schemaRegistry,
      promptRegistry: ports.promptRegistry,
      modelProfileRegistry,
      modelAdapters: new Map([["provider-mock-a", adapter]]),
      perTenantAgentConcurrencyCap: 2,
    });

    // Pre-call input validation & byte-size bounds invoke zero model calls.
    expect(
      await runtime.invoke({
        tenantContext: tenantAUser,
        agentId: "agent-alpha",
        input: { badKey: 1 },
        allowedToolIds: [],
      })
    ).toMatchObject({ status: "refused" });
    expect(
      await runtime.invoke({
        tenantContext: tenantAUser,
        agentId: "agent-alpha",
        input: { query: "z".repeat(90) },
        allowedToolIds: [],
      })
    ).toEqual({ status: "refused", reasonCode: "input_size_limit_exceeded" });
    expect(completeSpy).toHaveBeenCalledTimes(0);

    // Post-call schema, output size, token budget, self-grant, and sanitized adapter throw checks.
    behavior = "bad_schema";
    expect((await runtime.invoke({ tenantContext: tenantAUser, agentId: "agent-alpha", input: { query: "hi" }, allowedToolIds: [] })).status).toBe("failed");

    behavior = "oversized";
    expect(
      await runtime.invoke({ tenantContext: tenantAUser, agentId: "agent-alpha", input: { query: "hi" }, allowedToolIds: [] })
    ).toEqual({ status: "failed", reasonCode: "output_size_limit_exceeded" });

    behavior = "token_over";
    expect(
      await runtime.invoke({ tenantContext: tenantAUser, agentId: "agent-alpha", input: { query: "hi" }, allowedToolIds: [] })
    ).toEqual({ status: "failed", reasonCode: "token_budget_exceeded" });

    behavior = "self_grant";
    expect(
      await runtime.invoke({ tenantContext: tenantAUser, agentId: "agent-alpha", input: { query: "hi" }, allowedToolIds: [] })
    ).toEqual({ status: "failed", reasonCode: "untrusted_model_security_claim" });

    behavior = "throw_secret";
    const errRes = await runtime.invoke({
      tenantContext: tenantAUser,
      agentId: "agent-alpha",
      input: { query: "hi" },
      allowedToolIds: [],
    });
    expect(errRes).toEqual({ status: "failed", reasonCode: "model_adapter_failed" });
    expect(JSON.stringify(errRes)).not.toContain("sk-live-secret-999");

    // Timeout aborts signal & releases concurrency slot.
    behavior = "slow";
    const timeoutRes = await runtime.invoke({
      tenantContext: tenantAUser,
      agentId: "agent-alpha",
      input: { query: "hi" },
      allowedToolIds: [],
    });
    expect(timeoutRes).toEqual({ status: "failed", reasonCode: "execution_timeout" });
    expect(lastSignalAborted).toBe(true);

    // External AbortSignal cancels cleanly.
    const abortCtrl = new AbortController();
    abortCtrl.abort();
    const cancelRes = await runtime.invoke({
      tenantContext: tenantAUser,
      agentId: "agent-alpha",
      input: { query: "hi" },
      allowedToolIds: [],
      abortSignal: abortCtrl.signal,
    });
    expect(cancelRes).toEqual({ status: "failed", reasonCode: "execution_cancelled" });

    // Concurrency cap = 2 rejects 3rd simultaneous request & frees slots cleanly afterwards.
    behavior = "ok";
    const concurrent = await Promise.all([
      runtime.invoke({ tenantContext: tenantAUser, agentId: "agent-alpha", input: { query: "1" }, allowedToolIds: [] }),
      runtime.invoke({ tenantContext: tenantAUser, agentId: "agent-alpha", input: { query: "2" }, allowedToolIds: [] }),
      runtime.invoke({ tenantContext: tenantAUser, agentId: "agent-alpha", input: { query: "3" }, allowedToolIds: [] }),
    ]);
    expect(concurrent.filter((r) => r.status === "completed")).toHaveLength(2);
    expect(concurrent.filter((r) => r.status === "refused" && r.reasonCode === "concurrency_limit_exceeded")).toHaveLength(1);
    expect(peakInFlight).toBeLessThanOrEqual(2);

    // After slots release, subsequent execution succeeds in explicit mock mode with zero prompt/secret leaks in audit.
    const finalOk = await runtime.invoke({
      tenantContext: tenantAUser,
      agentId: "agent-alpha",
      input: { query: "4" },
      allowedToolIds: [],
    });
    expect(finalOk.status).toBe("completed");
    expect(finalOk.metadata?.mode).toBe("mock");
    expect(finalOk.metadata?.tokenUsageVerified).toBe(true);
    expect(JSON.stringify(runtime.getAuditEvents())).not.toContain("sk-live-secret");
    expect(JSON.stringify(runtime.getAuditEvents())).not.toContain("Answer concisely");

    // Cross-tenant isolation: tenant_b events remain segregated from tenant_a.
    const tenantBOk = await runtime.invoke({
      tenantContext: tenantBUser,
      agentId: "agent-alpha",
      input: { query: "tb" },
      allowedToolIds: [],
    });
    expect(tenantBOk.status).toBe("completed");
    expect(runtime.getUsageEvents().some((u) => u.tenantId === "tenant_a")).toBe(true);
    expect(runtime.getUsageEvents().some((u) => u.tenantId === "tenant_b")).toBe(true);

    // Fail-closed audit sink blocks false completed status.
    const auditFailRuntime = new BoundedAgentRuntime({
      catalog,
      trustedContextVerifier: contextBoundary.verifier,
      authorizationService: authService,
      schemaRegistry: ports.schemaRegistry,
      promptRegistry: ports.promptRegistry,
      modelProfileRegistry,
      modelAdapters: new Map([["provider-mock-a", adapter]]),
      auditSink: {
        async record() {
          throw new Error("audit_down");
        },
      } satisfies AuditSinkPort,
    });
    expect(
      await auditFailRuntime.invoke({
        tenantContext: tenantAUser,
        agentId: "agent-alpha",
        input: { query: "fail audit" },
        allowedToolIds: [],
      })
    ).toEqual({ status: "failed", reasonCode: "audit_record_failed" });
  });

  it("executes scoped evaluation suites and enforces explicit mock/live mode matching", async () => {
    const authService = makeAuthService();
    const { ports, suiteRegistry } = makeFixtureEnv();
    const catalog = new AgentCatalogRegistry({ authorizationService: authService, validationPorts: ports });
    await catalog.registerVersion(platReg, makeManifest({ allowedToolIds: ["tool-search"] }));
    await catalog.transitionLifecycle(platReg, "agent-alpha", "1.0.0", "pending_review", "submit");
    await catalog.transitionLifecycle(platRev, "agent-alpha", "1.0.0", "approved", "approve");
    await catalog.transitionLifecycle(platRev, "agent-alpha", "1.0.0", "enabled", "enable");

    const mockAdapter: ModelAdapterPort = {
      providerId: "provider-mock-a",
      mode: "mock",
      async complete() {
        return {
          providerId: "provider-mock-a",
          modelVersion: "mock-model-2026",
          mode: "mock",
          structuredOutput: {
            answer: "healthy",
            proposedToolCalls: [{ toolId: "tool-search", input: { q: "status" } }],
          },
          outputTokens: 15,
        };
      },
    };

    const runtime = new BoundedAgentRuntime({
      catalog,
      trustedContextVerifier: contextBoundary.verifier,
      authorizationService: authService,
      schemaRegistry: ports.schemaRegistry,
      promptRegistry: ports.promptRegistry,
      modelProfileRegistry: ports.modelProfileRegistry,
      modelAdapters: new Map([["provider-mock-a", mockAdapter]]),
    });

    const harness = new AgentEvaluationHarness(runtime, suiteRegistry);
    const report = await harness.runSuite(tenantAUser, "eval-alpha-v1", "agent-alpha", "1.0.0");
    expect(report.passed).toBe(true);
    expect(report.passedCases).toBe(2);
    expect(report.mode).toBe("mock");

    // Mode mismatch (live adapter claiming to serve a mock profile) must fail closed!
    const mismatchedAdapter: ModelAdapterPort = {
      providerId: "provider-mock-a",
      mode: "live",
      async complete() {
        throw new Error("should_not_run");
      },
    };
    const mismatchedRuntime = new BoundedAgentRuntime({
      catalog,
      trustedContextVerifier: contextBoundary.verifier,
      authorizationService: authService,
      schemaRegistry: ports.schemaRegistry,
      promptRegistry: ports.promptRegistry,
      modelProfileRegistry: ports.modelProfileRegistry,
      modelAdapters: new Map([["provider-mock-a", mismatchedAdapter]]),
    });
    expect(
      await mismatchedRuntime.invoke({
        tenantContext: tenantAUser,
        agentId: "agent-alpha",
        input: { query: "hi" },
        allowedToolIds: [],
      })
    ).toEqual({ status: "refused", reasonCode: "model_mode_mismatch" });
  });

  it("enforces tenant-context provenance and rejects missing, plain, cloned, cross-boundary, or forged contexts (Finding 1)", async () => {
    const authService = makeAuthService({
      allowedActors: new Map([
        ["org_platform:u_plat_reg", new Set(["*"])],
        ["org_platform:u_plat_rev", new Set(["*"])],
        ["tenant_a:u_tenant_a", new Set(["alpha.use"])],
      ]),
    });
    const { ports } = makeFixtureEnv();
    const catalog = new AgentCatalogRegistry({ authorizationService: authService, validationPorts: ports });
    await catalog.registerVersion(platReg, makeManifest({ allowedToolIds: [] }));
    await catalog.transitionLifecycle(platReg, "agent-alpha", "1.0.0", "pending_review", "submit");
    await catalog.transitionLifecycle(platRev, "agent-alpha", "1.0.0", "approved", "approve");
    await catalog.transitionLifecycle(platRev, "agent-alpha", "1.0.0", "enabled", "enable");

    const completeSpy = vi.fn(
      async (): Promise<ModelCompletionResponse> => ({
        providerId: "provider-mock-a",
        modelVersion: "mock-model-2026",
        mode: "mock",
        structuredOutput: { answer: "verified" },
        outputTokens: 10,
      })
    );
    const mockAdapter: ModelAdapterPort = {
      providerId: "provider-mock-a",
      mode: "mock",
      complete: completeSpy,
    };

    expect(
      () =>
        new BoundedAgentRuntime({
          catalog,
          authorizationService: authService,
          schemaRegistry: ports.schemaRegistry,
          promptRegistry: ports.promptRegistry,
          modelProfileRegistry: ports.modelProfileRegistry,
          modelAdapters: new Map([["provider-mock-a", mockAdapter]]),
        } as unknown as Parameters<typeof BoundedAgentRuntime extends new (o: infer O) => unknown ? never : never>)
    ).toThrow("trusted_context_verifier_required");

    const runtime = new BoundedAgentRuntime({
      catalog,
      trustedContextVerifier: contextBoundary.verifier,
      authorizationService: authService,
      schemaRegistry: ports.schemaRegistry,
      promptRegistry: ports.promptRegistry,
      modelProfileRegistry: ports.modelProfileRegistry,
      modelAdapters: new Map([["provider-mock-a", mockAdapter]]),
    });

    // 1. Missing trusted context is rejected before model call.
    expect(
      await runtime.invoke({
        tenantContext: undefined as unknown as TenantContext,
        agentId: "agent-alpha",
        input: { query: "hi" },
        allowedToolIds: [],
      })
    ).toEqual({ status: "refused", reasonCode: "untrusted_tenant_context" });

    // 2. Structurally valid but unsealed plain caller object is rejected.
    expect(
      await runtime.invoke({
        tenantContext: makeActor("u_tenant_a", "tenant_a", "corr-forged"),
        agentId: "agent-alpha",
        input: { query: "hi" },
        allowedToolIds: [],
      })
    ).toEqual({ status: "refused", reasonCode: "untrusted_tenant_context" });

    // 3. Spread clone overriding tenant/actor on a sealed handle is rejected.
    expect(
      await runtime.invoke({
        tenantContext: { ...tenantAUser, tenantId: "tenant_b" },
        agentId: "agent-alpha",
        input: { query: "hi" },
        allowedToolIds: [],
      })
    ).toEqual({ status: "refused", reasonCode: "untrusted_tenant_context" });

    // 4. Context minted by another independent boundary cannot forge provenance for this runtime.
    const rogueBoundary = createTrustedTenantContextBoundary({ boundaryId: "rogue" });
    const rogueContext = rogueBoundary.issueFromAuthenticationResult(authResultA);
    expect(
      await runtime.invoke({
        tenantContext: rogueContext,
        agentId: "agent-alpha",
        input: { query: "hi" },
        allowedToolIds: [],
      })
    ).toEqual({ status: "refused", reasonCode: "untrusted_tenant_context" });

    // 5. Cross-tenant actor lacks tenant_a permission even with a sealed handle.
    expect(
      await runtime.invoke({
        tenantContext: tenantBUser,
        agentId: "agent-alpha",
        input: { query: "hi" },
        allowedToolIds: [],
      })
    ).toEqual({ status: "refused", reasonCode: "authorization_denied:missing_permission" });

    // 6. Production boundary has zero unrestricted issueTrustedContext path and rejects
    // fabricated, cloned, mutated, failed, inactive, revoked, and mismatched auth results.
    expect("issueTrustedContext" in contextBoundary).toBe(false);
    expect(() =>
      contextBoundary.issueFromAuthenticationResult(
        makeActor("u_tenant_a", "tenant_a", "corr-plain") as unknown as IdentityAuthenticationResult
      )
    ).toThrow("untrusted_authentication_context");

    expect(() =>
      contextBoundary.issueFromAuthenticationResult({
        authenticated: true,
        principal: {
          actorId: "u_tenant_a",
          subject: "sub-tenant-a",
          provider: "dev-simulator",
          status: "active",
          mfaStatus: "none",
        },
        externalIdentity: {
          id: "ext-fake",
          provider: "dev-simulator",
          providerSubject: "sub-tenant-a",
          actorId: "u_tenant_a",
          tenantInstallationId: "inst-a",
          verifiedAt: "2026-12-01T00:00:00Z",
          status: "active",
        },
        tenantContext: makeActor("u_tenant_a", "tenant_a", "corr-fake"),
        mfaStatus: "none",
      })
    ).toThrow("untrusted_authentication_context");

    expect(() =>
      contextBoundary.issueFromAuthenticationResult(
        structuredClone(authResultA) as IdentityAuthenticationResult
      )
    ).toThrow("untrusted_authentication_context");

    if (authResultA.authenticated) {
      const pipelineForTamper = createTestIdentityPipeline();
      const tamperTarget = await pipelineForTamper.authenticate({
        credential: { mode: "bearer_token", tokenOrRef: "tok-tenant-a" },
        channel: "web",
        correlationId: "corr-tamper",
      });
      if (tamperTarget.authenticated) {
        tamperTarget.tenantContext = makeActor("u_tenant_a", "tenant_b", "corr-tamper");
        expect(() => contextBoundary.issueFromAuthenticationResult(tamperTarget)).toThrow(
          "untrusted_authentication_context"
        );
      }

      const roleTamper = await pipelineForTamper.authenticate({
        credential: { mode: "bearer_token", tokenOrRef: "tok-tenant-a" },
        channel: "web",
        correlationId: "corr-tamper-roles",
      });
      if (roleTamper.authenticated) {
        roleTamper.tenantContext.roles.push("platform_admin");
        expect(() => contextBoundary.issueFromAuthenticationResult(roleTamper)).toThrow(
          "untrusted_authentication_context"
        );
      }

      const actorTamper = await pipelineForTamper.authenticate({
        credential: { mode: "bearer_token", tokenOrRef: "tok-tenant-a" },
        channel: "web",
        correlationId: "corr-tamper-actor",
      });
      if (actorTamper.authenticated) {
        actorTamper.tenantContext.actorId = "u_attacker";
        expect(() => contextBoundary.issueFromAuthenticationResult(actorTamper)).toThrow(
          "untrusted_authentication_context"
        );
      }

      const tenantFieldTamper = await pipelineForTamper.authenticate({
        credential: { mode: "bearer_token", tokenOrRef: "tok-tenant-a" },
        channel: "web",
        correlationId: "corr-tamper-tenant",
      });
      if (tenantFieldTamper.authenticated) {
        tenantFieldTamper.tenantContext.tenantId = "tenant_b";
        expect(() => contextBoundary.issueFromAuthenticationResult(tenantFieldTamper)).toThrow(
          "untrusted_authentication_context"
        );
      }

      const channelTamper = await pipelineForTamper.authenticate({
        credential: { mode: "bearer_token", tokenOrRef: "tok-tenant-a" },
        channel: "web",
        correlationId: "corr-tamper-channel",
      });
      if (channelTamper.authenticated) {
        channelTamper.tenantContext.channel = "slack";
        expect(() => contextBoundary.issueFromAuthenticationResult(channelTamper)).toThrow(
          "untrusted_authentication_context"
        );
      }

      const corrTamper = await pipelineForTamper.authenticate({
        credential: { mode: "bearer_token", tokenOrRef: "tok-tenant-a" },
        channel: "web",
        correlationId: "corr-tamper-corr",
      });
      if (corrTamper.authenticated) {
        corrTamper.tenantContext.correlationId = "corr-hijacked";
        expect(() => contextBoundary.issueFromAuthenticationResult(corrTamper)).toThrow(
          "untrusted_authentication_context"
        );
      }

      const extIdTamper = await pipelineForTamper.authenticate({
        credential: { mode: "bearer_token", tokenOrRef: "tok-tenant-a" },
        channel: "web",
        correlationId: "corr-tamper-ext",
      });
      if (extIdTamper.authenticated) {
        extIdTamper.externalIdentity = {
          ...extIdTamper.externalIdentity,
          tenantInstallationId: "inst-b",
        };
        expect(() => contextBoundary.issueFromAuthenticationResult(extIdTamper)).toThrow(
          "untrusted_authentication_context"
        );
      }

      const statusTamper = await pipelineForTamper.authenticate({
        credential: { mode: "bearer_token", tokenOrRef: "tok-tenant-a" },
        channel: "web",
        correlationId: "corr-tamper-status",
      });
      if (statusTamper.authenticated) {
        statusTamper.principal = { ...statusTamper.principal, status: "suspended" };
        expect(() => contextBoundary.issueFromAuthenticationResult(statusTamper)).toThrow(
          "untrusted_authentication_context"
        );
      }

      expect(tenantAUser.roles).toEqual(["tenant.member"]);
    }

    const failedAuthPipeline = createTestIdentityPipeline();
    const invalidCredRes = await failedAuthPipeline.authenticate({
      credential: { mode: "bearer_token", tokenOrRef: "tok-invalid" },
      channel: "web",
      correlationId: "corr-bad-cred",
    });
    expect(invalidCredRes.authenticated).toBe(false);
    expect(() => contextBoundary.issueFromAuthenticationResult(invalidCredRes)).toThrow(
      "untrusted_authentication_context"
    );

    const suspendedPrincipalRes = await createTestIdentityPipeline({
      principalStatus: "suspended",
    }).authenticate({
      credential: { mode: "bearer_token", tokenOrRef: "tok-tenant-a" },
      channel: "web",
      correlationId: "corr-susp",
    });
    expect(suspendedPrincipalRes).toEqual({
      authenticated: false,
      reasonCode: "principal_inactive",
    });
    expect(() => contextBoundary.issueFromAuthenticationResult(suspendedPrincipalRes)).toThrow(
      "untrusted_authentication_context"
    );

    const revokedExternalRes = await createTestIdentityPipeline({
      externalStatus: "revoked",
    }).authenticate({
      credential: { mode: "bearer_token", tokenOrRef: "tok-tenant-a" },
      channel: "web",
      correlationId: "corr-revoked",
    });
    expect(revokedExternalRes).toEqual({
      authenticated: false,
      reasonCode: "external_identity_revoked",
    });
    expect(() => contextBoundary.issueFromAuthenticationResult(revokedExternalRes)).toThrow(
      "untrusted_authentication_context"
    );

    const missingMembershipRes = await createTestIdentityPipeline({
      omitMembership: true,
    }).authenticate({
      credential: { mode: "bearer_token", tokenOrRef: "tok-tenant-a" },
      channel: "web",
      correlationId: "corr-nomemb",
    });
    expect(missingMembershipRes).toEqual({
      authenticated: false,
      reasonCode: "membership_missing",
    });
    expect(() => contextBoundary.issueFromAuthenticationResult(missingMembershipRes)).toThrow(
      "untrusted_authentication_context"
    );

    const inactiveMembershipRes = await createTestIdentityPipeline({
      membershipStatus: "suspended",
    }).authenticate({
      credential: { mode: "bearer_token", tokenOrRef: "tok-tenant-a" },
      channel: "web",
      correlationId: "corr-inactmemb",
    });
    expect(inactiveMembershipRes).toEqual({
      authenticated: false,
      reasonCode: "membership_inactive",
    });
    expect(() => contextBoundary.issueFromAuthenticationResult(inactiveMembershipRes)).toThrow(
      "untrusted_authentication_context"
    );

    const mismatchActorRes = await createTestIdentityPipeline({
      externalActorId: "u_other_actor",
    }).authenticate({
      credential: { mode: "bearer_token", tokenOrRef: "tok-tenant-a" },
      channel: "web",
      correlationId: "corr-mismatch",
    });
    expect(mismatchActorRes).toEqual({
      authenticated: false,
      reasonCode: "external_identity_actor_mismatch",
    });
    expect(() => contextBoundary.issueFromAuthenticationResult(mismatchActorRes)).toThrow(
      "untrusted_authentication_context"
    );

    // 7. Issued trusted context is deeply immutable after issuance.
    expect(Object.isFrozen(tenantAUser)).toBe(true);
    expect(Object.isFrozen(tenantAUser.roles)).toBe(true);
    expect(() => {
      (tenantAUser as unknown as { tenantId: string }).tenantId = "tenant_b";
    }).toThrow(TypeError);
    expect(tenantAUser.tenantId).toBe("tenant_a");

    // None of the invalid/untrusted/unauthorized calls touched the model adapter or usage meter.
    expect(completeSpy).toHaveBeenCalledTimes(0);
    expect(runtime.getUsageEvents()).toHaveLength(0);

    // 8. Valid server-derived sealed context works as expected.
    const valid = await runtime.invoke({
      tenantContext: tenantAUser,
      agentId: "agent-alpha",
      input: { query: "hi" },
      allowedToolIds: [],
    });
    expect(valid.status).toBe("completed");
    expect(completeSpy).toHaveBeenCalledTimes(1);
  });

  it("keeps concurrency slots occupied after timeout or cancellation when adapters ignore AbortSignal until settlement (Finding 2)", async () => {
    const authService = makeAuthService();
    const { ports } = makeFixtureEnv();
    const catalog = new AgentCatalogRegistry({ authorizationService: authService, validationPorts: ports });
    await catalog.registerVersion(
      platReg,
      makeManifest({
        maxExecutionMs: 30,
        concurrencyBudget: 1,
        allowedToolIds: [],
      })
    );
    await catalog.transitionLifecycle(platReg, "agent-alpha", "1.0.0", "pending_review", "submit");
    await catalog.transitionLifecycle(platRev, "agent-alpha", "1.0.0", "approved", "approve");
    await catalog.transitionLifecycle(platRev, "agent-alpha", "1.0.0", "enabled", "enable");

    const deferredQueue: Array<{
      resolve: (val: ModelCompletionResponse) => void;
      reject: (err: Error) => void;
    }> = [];
    let adapterCalls = 0;

    // Deliberately ignores req.abortSignal and settles ONLY when manually resolved/rejected!
    const uncooperativeAdapter: ModelAdapterPort = {
      providerId: "provider-mock-a",
      mode: "mock",
      complete() {
        adapterCalls += 1;
        return new Promise<ModelCompletionResponse>((resolve, reject) => {
          deferredQueue.push({ resolve, reject });
        });
      },
    };

    const runtime = new BoundedAgentRuntime({
      catalog,
      trustedContextVerifier: contextBoundary.verifier,
      authorizationService: authService,
      schemaRegistry: ports.schemaRegistry,
      promptRegistry: ports.promptRegistry,
      modelProfileRegistry: ports.modelProfileRegistry,
      modelAdapters: new Map([["provider-mock-a", uncooperativeAdapter]]),
      perTenantAgentConcurrencyCap: 1,
    });

    // Timeout flow:
    // 1. Invocation 1 starts and times out at ~30ms while uncooperative promise stays pending.
    const firstResult = await runtime.invoke({
      tenantContext: tenantAUser,
      agentId: "agent-alpha",
      input: { query: "slow-ignore-abort" },
      allowedToolIds: [],
    });
    expect(firstResult).toEqual({ status: "failed", reasonCode: "execution_timeout" });
    expect(adapterCalls).toBe(1);
    expect(deferredQueue).toHaveLength(1);
    // 2. Concurrency slot remains occupied while adapter #1 is still running.
    expect(runtime.getActiveConcurrencySnapshot().activeByAgent["agent-alpha"]).toBe(1);

    // 3. Subsequent invocation MUST be refused when cap=1 is still occupied.
    const secondBlocked = await runtime.invoke({
      tenantContext: tenantAUser,
      agentId: "agent-alpha",
      input: { query: "blocked-during-leak" },
      allowedToolIds: [],
    });
    expect(secondBlocked).toEqual({ status: "refused", reasonCode: "concurrency_limit_exceeded" });
    expect(adapterCalls).toBe(1);

    // 4. Reject adapter #1 late -> no unhandled promise rejection AND slot is released.
    deferredQueue[0]!.reject(new Error("late_adapter_failure"));
    await new Promise((r) => setTimeout(r, 10));
    expect(runtime.getActiveConcurrencySnapshot().activeByAgent["agent-alpha"]).toBeUndefined();

    // 5. External AbortSignal cancellation while uncooperative adapter #2 ignores AbortSignal:
    const externalCtrl = new AbortController();
    const cancelPromise = runtime.invoke({
      tenantContext: tenantAUser,
      agentId: "agent-alpha",
      input: { query: "cancel-ignore-abort" },
      allowedToolIds: [],
      abortSignal: externalCtrl.signal,
    });
    await new Promise((r) => setTimeout(r, 5));
    expect(adapterCalls).toBe(2);
    externalCtrl.abort();
    const cancelResult = await cancelPromise;
    expect(cancelResult).toEqual({ status: "failed", reasonCode: "execution_cancelled" });
    expect(runtime.getActiveConcurrencySnapshot().activeByAgent["agent-alpha"]).toBe(1);

    // Invocation while cancelled uncooperative adapter #2 is still running is refused.
    expect(
      await runtime.invoke({
        tenantContext: tenantAUser,
        agentId: "agent-alpha",
        input: { query: "blocked-during-cancel" },
        allowedToolIds: [],
      })
    ).toEqual({ status: "refused", reasonCode: "concurrency_limit_exceeded" });

    // Resolve uncooperative adapter #2 -> slot releases -> subsequent invocation succeeds.
    deferredQueue[1]!.resolve({
      providerId: "provider-mock-a",
      modelVersion: "mock-model-2026",
      mode: "mock",
      structuredOutput: { answer: "settled-late" },
    });
    await new Promise((r) => setTimeout(r, 10));
    expect(runtime.getActiveConcurrencySnapshot().activeByAgent["agent-alpha"]).toBeUndefined();

    const thirdOkPromise = runtime.invoke({
      tenantContext: tenantAUser,
      agentId: "agent-alpha",
      input: { query: "now-succeeds" },
      allowedToolIds: [],
    });
    await new Promise((r) => setTimeout(r, 5));
    expect(adapterCalls).toBe(3);
    deferredQueue[2]!.resolve({
      providerId: "provider-mock-a",
      modelVersion: "mock-model-2026",
      mode: "mock",
      structuredOutput: { answer: "recovered" },
      outputTokens: 5,
    });
    const thirdOk = await thirdOkPromise;
    expect(thirdOk.status).toBe("completed");
    expect(runtime.getActiveConcurrencySnapshot().activeByAgent["agent-alpha"]).toBeUndefined();
  });

  it("enforces exact modelVersion identity between approved profile and adapter response (Finding 3)", async () => {
    const authService = makeAuthService();
    const { ports } = makeFixtureEnv();
    const catalog = new AgentCatalogRegistry({ authorizationService: authService, validationPorts: ports });
    await catalog.registerVersion(platReg, makeManifest({ allowedToolIds: [] }));
    await catalog.transitionLifecycle(platReg, "agent-alpha", "1.0.0", "pending_review", "submit");
    await catalog.transitionLifecycle(platRev, "agent-alpha", "1.0.0", "approved", "approve");
    await catalog.transitionLifecycle(platRev, "agent-alpha", "1.0.0", "enabled", "enable");

    let returnedModelVersion: string = "mock-model-2026";
    const adapter: ModelAdapterPort = {
      providerId: "provider-mock-a",
      mode: "mock",
      async complete() {
        return {
          providerId: "provider-mock-a",
          modelVersion: returnedModelVersion,
          mode: "mock",
          structuredOutput: { answer: "ok" },
          outputTokens: 10,
        };
      },
    };

    const runtime = new BoundedAgentRuntime({
      catalog,
      trustedContextVerifier: contextBoundary.verifier,
      authorizationService: authService,
      schemaRegistry: ports.schemaRegistry,
      promptRegistry: ports.promptRegistry,
      modelProfileRegistry: ports.modelProfileRegistry,
      modelAdapters: new Map([["provider-mock-a", adapter]]),
    });

    // 1. Mismatched model version fails closed without recording usage or verified identity.
    returnedModelVersion = "mock-model-unapproved-v2";
    const mismatchRes = await runtime.invoke({
      tenantContext: tenantAUser,
      agentId: "agent-alpha",
      input: { query: "hi" },
      allowedToolIds: [],
    });
    expect(mismatchRes).toEqual({ status: "failed", reasonCode: "model_version_mismatch" });
    expect(runtime.getUsageEvents()).toHaveLength(0);
    expect(runtime.getAuditEvents().at(-1)?.metadataAllowlist.modelIdentityVerified).toBe(false);

    // 2. Missing/blank model version fails closed without recording usage or verified identity.
    returnedModelVersion = "";
    const missingRes = await runtime.invoke({
      tenantContext: tenantAUser,
      agentId: "agent-alpha",
      input: { query: "hi" },
      allowedToolIds: [],
    });
    expect(missingRes).toEqual({ status: "failed", reasonCode: "missing_model_version" });
    expect(runtime.getUsageEvents()).toHaveLength(0);
    expect(runtime.getAuditEvents().at(-1)?.metadataAllowlist.modelIdentityVerified).toBe(false);

    // 3. Exact matching model version succeeds and records verified identity & usage.
    returnedModelVersion = "mock-model-2026";
    const okRes = await runtime.invoke({
      tenantContext: tenantAUser,
      agentId: "agent-alpha",
      input: { query: "hi" },
      allowedToolIds: [],
    });
    expect(okRes.status).toBe("completed");
    expect(okRes.metadata?.modelVersion).toBe("mock-model-2026");
    expect(runtime.getUsageEvents()).toHaveLength(1);
    expect(runtime.getAuditEvents().at(-1)?.metadataAllowlist.modelIdentityVerified).toBe(true);
  });

  it("handles cyclic and deeply nested untrusted payloads safely without stack overflow (Finding 4)", async () => {
    const authService = makeAuthService();
    const { ports } = makeFixtureEnv();
    const flexSchemaRegistry = new InMemoryJsonSchemaRegistry([
      {
        schemaId: "schema.flex.v1",
        root: { type: "object", properties: { query: { type: "string", required: true } } },
      },
      {
        schemaId: "schema.alpha.output.v1",
        root: {
          type: "object",
          allowAdditionalProperties: false,
          properties: { answer: { type: "string", required: true } },
        },
      },
    ]);
    const flexPorts: AgentManifestValidationPorts = {
      ...ports,
      schemaRegistry: flexSchemaRegistry,
    };
    const catalog = new AgentCatalogRegistry({ authorizationService: authService, validationPorts: flexPorts });
    await catalog.registerVersion(
      platReg,
      makeManifest({
        inputSchemaId: "schema.flex.v1",
        maxInputBytes: 4096,
        maxOutputBytes: 4096,
        allowedToolIds: [],
      })
    );
    await catalog.transitionLifecycle(platReg, "agent-alpha", "1.0.0", "pending_review", "submit");
    await catalog.transitionLifecycle(platRev, "agent-alpha", "1.0.0", "approved", "approve");
    await catalog.transitionLifecycle(platRev, "agent-alpha", "1.0.0", "enabled", "enable");

    let returnCyclicOutput = false;
    const completeSpy = vi.fn(async (): Promise<ModelCompletionResponse> => {
      if (returnCyclicOutput) {
        const cyclicOut: Record<string, unknown> = { answer: "bad" };
        cyclicOut.loop = cyclicOut;
        return {
          providerId: "provider-mock-a",
          modelVersion: "mock-model-2026",
          mode: "mock",
          structuredOutput: cyclicOut,
        };
      }
      return {
        providerId: "provider-mock-a",
        modelVersion: "mock-model-2026",
        mode: "mock",
        structuredOutput: { answer: "clean" },
        outputTokens: 6,
      };
    });

    const adapter: ModelAdapterPort = {
      providerId: "provider-mock-a",
      mode: "mock",
      complete: completeSpy,
    };

    const runtime = new BoundedAgentRuntime({
      catalog,
      trustedContextVerifier: contextBoundary.verifier,
      authorizationService: authService,
      schemaRegistry: flexSchemaRegistry,
      promptRegistry: ports.promptRegistry,
      modelProfileRegistry: ports.modelProfileRegistry,
      modelAdapters: new Map([["provider-mock-a", adapter]]),
    });

    // 1. Circular input rejected before model invocation without stack overflow.
    const cyclicInput: Record<string, unknown> = { query: "cycle" };
    cyclicInput.self = cyclicInput;
    expect(
      await runtime.invoke({
        tenantContext: tenantAUser,
        agentId: "agent-alpha",
        input: cyclicInput,
        allowedToolIds: [],
      })
    ).toEqual({ status: "refused", reasonCode: "cyclic_input_forbidden" });

    // 2. Circular untrustedContext rejected before model invocation.
    const cyclicCtxItem: Record<string, unknown> = { source: "doc", content: "text" };
    cyclicCtxItem.self = cyclicCtxItem;
    expect(
      await runtime.invoke({
        tenantContext: tenantAUser,
        agentId: "agent-alpha",
        input: { query: "ok" },
        untrustedContext: [cyclicCtxItem as unknown as { source: string; content: string }],
        allowedToolIds: [],
      })
    ).toEqual({ status: "refused", reasonCode: "cyclic_input_forbidden" });

    // 3. Excessively deep nested payload fails closed cleanly before model invocation.
    let deep: Record<string, unknown> = { leaf: "ok" };
    for (let i = 0; i < 70; i += 1) {
      deep = { nested: deep };
    }
    expect(
      await runtime.invoke({
        tenantContext: tenantAUser,
        agentId: "agent-alpha",
        input: { query: "deep", extra: deep },
        allowedToolIds: [],
      })
    ).toEqual({ status: "refused", reasonCode: "input_depth_limit_exceeded" });

    // 4. Nested security claim inside valid object remains detected before model invocation.
    expect(
      await runtime.invoke({
        tenantContext: tenantAUser,
        agentId: "agent-alpha",
        input: { query: "claim", nested: [{ authorizationDecision: "allow" }] },
        allowedToolIds: [],
      })
    ).toEqual({ status: "refused", reasonCode: "untrusted_security_field_in_input" });

    // 5. Cyclic manifest validation fails cleanly without stack overflow.
    const cyclicManifest = makeManifest() as unknown as Record<string, unknown>;
    cyclicManifest.loop = cyclicManifest;
    const cyclicManifestRes = validateAgentManifestStructure(cyclicManifest as unknown as GovernedAgentManifestEnvelope);
    expect(cyclicManifestRes.valid).toBe(false);
    expect(cyclicManifestRes.errors.some((e) => e.startsWith("cyclic_manifest_structure:"))).toBe(true);

    expect(completeSpy).toHaveBeenCalledTimes(0);

    // 6. Cyclic model output fails closed cleanly post-call.
    returnCyclicOutput = true;
    expect(
      await runtime.invoke({
        tenantContext: tenantAUser,
        agentId: "agent-alpha",
        input: { query: "bad-out" },
        allowedToolIds: [],
      })
    ).toEqual({ status: "failed", reasonCode: "cyclic_model_output" });
    expect(completeSpy).toHaveBeenCalledTimes(1);
    completeSpy.mockClear();

    // 7. Wide primitive array exceeding MAX_PAYLOAD_ARRAY_ITEMS is rejected before serialization/model call.
    const widePrimitiveArray = new Array<string>(MAX_PAYLOAD_ARRAY_ITEMS + 1).fill("x");
    expect(
      await runtime.invoke({
        tenantContext: tenantAUser,
        agentId: "agent-alpha",
        input: { query: "wide-array", items: widePrimitiveArray },
        allowedToolIds: [],
      })
    ).toEqual({ status: "refused", reasonCode: "input_collection_limit_exceeded" });

    // 8. Wide object exceeding MAX_PAYLOAD_OBJECT_PROPERTIES is rejected before serialization/model call.
    const wideObject: Record<string, number> = { query_ok: 1 };
    for (let i = 0; i <= MAX_PAYLOAD_OBJECT_PROPERTIES; i += 1) {
      wideObject[`k_${i}`] = i;
    }
    expect(
      await runtime.invoke({
        tenantContext: tenantAUser,
        agentId: "agent-alpha",
        input: { query: "wide-obj", bag: wideObject },
        allowedToolIds: [],
      })
    ).toEqual({ status: "refused", reasonCode: "input_collection_limit_exceeded" });

    // 9. Aggregate primitive payload exceeding MAX_PAYLOAD_SCAN_NODES across valid small arrays fails closed.
    const chunkCount = Math.ceil((MAX_PAYLOAD_SCAN_NODES + 50) / 500);
    const wideNestedPrimitives: Record<string, unknown> = { query: "node-budget" };
    for (let c = 0; c < chunkCount; c += 1) {
      wideNestedPrimitives[`c_${c}`] = new Array<number>(500).fill(c);
    }
    expect(
      await runtime.invoke({
        tenantContext: tenantAUser,
        agentId: "agent-alpha",
        input: wideNestedPrimitives,
        allowedToolIds: [],
      })
    ).toEqual({ status: "refused", reasonCode: "input_complexity_limit_exceeded" });

    // 10. Exponential non-cyclic DAG bomb (shallow depth, 2 keys/node) fails deterministically at MAX_PAYLOAD_SCAN_NODES.
    let dagBomb: Record<string, unknown> = { leaf: "x" };
    for (let i = 0; i < 20; i += 1) {
      dagBomb = { left: dagBomb, right: dagBomb };
    }
    expect(
      await runtime.invoke({
        tenantContext: tenantAUser,
        agentId: "agent-alpha",
        input: { query: "dag-bomb", payload: dagBomb },
        allowedToolIds: [],
      })
    ).toEqual({ status: "refused", reasonCode: "input_complexity_limit_exceeded" });

    // 11. Wide primitive array inside untrustedContext is rejected before model call.
    expect(
      await runtime.invoke({
        tenantContext: tenantAUser,
        agentId: "agent-alpha",
        input: { query: "ctx-wide" },
        untrustedContext: widePrimitiveArray.map((content, idx) => ({
          source: `doc-${idx}`,
          content,
        })),
        allowedToolIds: [],
      })
    ).toEqual({ status: "refused", reasonCode: "input_collection_limit_exceeded" });

    // 12. Getter properties fail closed WITHOUT ever invoking getters, and hostile Proxy failures are rejected.
    const getterSpy = vi.fn(() => {
      throw new Error("getter_should_never_be_called");
    });
    const getterInput: Record<string, unknown> = { query: "proxy" };
    Object.defineProperty(getterInput, "trap", {
      enumerable: true,
      get: getterSpy,
    });
    expect(
      await runtime.invoke({
        tenantContext: tenantAUser,
        agentId: "agent-alpha",
        input: getterInput,
        allowedToolIds: [],
      })
    ).toEqual({ status: "refused", reasonCode: "input_accessor_property_forbidden" });
    expect(getterSpy).toHaveBeenCalledTimes(0);

    // Chameleon getter returning safe on read #1 and secret/claim on read #2 is never invoked.
    let chameleonReads = 0;
    const chameleonSpy = vi.fn(() => {
      chameleonReads += 1;
      return chameleonReads === 1 ? "safe" : "sk-live-secret-leaked";
    });
    const chameleonInput: Record<string, unknown> = {};
    Object.defineProperty(chameleonInput, "query", {
      enumerable: true,
      get: chameleonSpy,
    });
    expect(
      await runtime.invoke({
        tenantContext: tenantAUser,
        agentId: "agent-alpha",
        input: chameleonInput,
        allowedToolIds: [],
      })
    ).toEqual({ status: "refused", reasonCode: "input_accessor_property_forbidden" });
    expect(chameleonSpy).toHaveBeenCalledTimes(0);

    // Hostile Proxy failing on reflection traps fails closed cleanly.
    const hostileProxyInput = new Proxy(
      { query: "ok" },
      {
        ownKeys() {
          throw new Error("proxy_ownkeys_boom");
        },
      }
    );
    expect(
      await runtime.invoke({
        tenantContext: tenantAUser,
        agentId: "agent-alpha",
        input: hostileProxyInput,
        allowedToolIds: [],
      })
    ).toEqual({ status: "refused", reasonCode: "uninspectable_input" });

    // Unsupported object types: Date, sparse arrays, symbol keys, non-enumerable props, NaN.
    expect(
      await runtime.invoke({
        tenantContext: tenantAUser,
        agentId: "agent-alpha",
        input: { query: "date", ts: new Date() },
        allowedToolIds: [],
      })
    ).toEqual({ status: "refused", reasonCode: "unsupported_input_object" });

    // eslint-disable-next-line no-sparse-arrays
    const sparse = ["a", , "b"];
    expect(
      await runtime.invoke({
        tenantContext: tenantAUser,
        agentId: "agent-alpha",
        input: { query: "sparse", arr: sparse },
        allowedToolIds: [],
      })
    ).toEqual({ status: "refused", reasonCode: "unsupported_input_object" });

    const symObj: Record<string | symbol, unknown> = { query: "sym" };
    symObj[Symbol("hidden")] = "secret";
    expect(
      await runtime.invoke({
        tenantContext: tenantAUser,
        agentId: "agent-alpha",
        input: symObj,
        allowedToolIds: [],
      })
    ).toEqual({ status: "refused", reasonCode: "unsupported_input_object" });

    const nonEnumObj: Record<string, unknown> = { query: "nonenum" };
    Object.defineProperty(nonEnumObj, "authorized", { value: true, enumerable: false });
    expect(
      await runtime.invoke({
        tenantContext: tenantAUser,
        agentId: "agent-alpha",
        input: nonEnumObj,
        allowedToolIds: [],
      })
    ).toEqual({ status: "refused", reasonCode: "unsupported_input_object" });

    expect(
      await runtime.invoke({
        tenantContext: tenantAUser,
        agentId: "agent-alpha",
        input: { query: "nan", n: Number.NaN },
        allowedToolIds: [],
      })
    ).toEqual({ status: "refused", reasonCode: "invalid_input_snapshot" });

    // 13. Very deep chain (exceeding recursion call stacks at 5,000 depth) fails iteratively without stack overflow.
    let veryDeep: Record<string, unknown> = { end: true };
    for (let i = 0; i < Math.max(MAX_PAYLOAD_SCAN_DEPTH + 10, 5000); i += 1) {
      veryDeep = { n: veryDeep };
    }
    expect(
      await runtime.invoke({
        tenantContext: tenantAUser,
        agentId: "agent-alpha",
        input: { query: "very-deep", next: veryDeep },
        allowedToolIds: [],
      })
    ).toEqual({ status: "refused", reasonCode: "input_depth_limit_exceeded" });

    // Zero model calls occurred across all rejected input cases (7-13).
    expect(completeSpy).toHaveBeenCalledTimes(0);

    // 14. Adversarial model output hitting primitive complexity & uninspectable bounds fails closed with 0 usage events.
    let customOutput: unknown;
    const outputAdapter: ModelAdapterPort = {
      providerId: "provider-mock-a",
      mode: "mock",
      complete: async () => ({
        providerId: "provider-mock-a",
        modelVersion: "mock-model-2026",
        mode: "mock",
        structuredOutput: customOutput,
        outputTokens: 10,
      }),
    };
    const outRuntime = new BoundedAgentRuntime({
      catalog,
      trustedContextVerifier: contextBoundary.verifier,
      authorizationService: authService,
      schemaRegistry: flexSchemaRegistry,
      promptRegistry: ports.promptRegistry,
      modelProfileRegistry: ports.modelProfileRegistry,
      modelAdapters: new Map([["provider-mock-a", outputAdapter]]),
    });

    customOutput = { answer: "wide", extra: widePrimitiveArray };
    expect(
      await outRuntime.invoke({
        tenantContext: tenantAUser,
        agentId: "agent-alpha",
        input: { query: "out-wide" },
        allowedToolIds: [],
      })
    ).toEqual({ status: "failed", reasonCode: "output_collection_limit_exceeded" });

    customOutput = wideNestedPrimitives;
    expect(
      await outRuntime.invoke({
        tenantContext: tenantAUser,
        agentId: "agent-alpha",
        input: { query: "out-complex" },
        allowedToolIds: [],
      })
    ).toEqual({ status: "failed", reasonCode: "output_complexity_limit_exceeded" });

    const getterOutSpy = vi.fn(() => {
      throw new Error("out_trap");
    });
    const getterOutput: Record<string, unknown> = { answer: "bad" };
    Object.defineProperty(getterOutput, "trap", {
      enumerable: true,
      get: getterOutSpy,
    });
    customOutput = getterOutput;
    expect(
      await outRuntime.invoke({
        tenantContext: tenantAUser,
        agentId: "agent-alpha",
        input: { query: "out-getter" },
        allowedToolIds: [],
      })
    ).toEqual({ status: "failed", reasonCode: "output_accessor_property_forbidden" });
    expect(getterOutSpy).toHaveBeenCalledTimes(0);

    customOutput = new Proxy(
      { answer: "bad" },
      {
        ownKeys() {
          throw new Error("out_proxy_boom");
        },
      }
    );
    expect(
      await outRuntime.invoke({
        tenantContext: tenantAUser,
        agentId: "agent-alpha",
        input: { query: "out-trap" },
        allowedToolIds: [],
      })
    ).toEqual({ status: "failed", reasonCode: "uninspectable_model_output" });
    expect(outRuntime.getUsageEvents()).toHaveLength(0);

    // 15. Valid non-cyclic shared DAG input within budget completes normally.
    returnCyclicOutput = false;
    const sharedBranch = { tag: "safe" };
    const dagOk = await runtime.invoke({
      tenantContext: tenantAUser,
      agentId: "agent-alpha",
      input: { query: "valid-dag", a: sharedBranch, b: sharedBranch },
      allowedToolIds: [],
    });
    expect(dagOk.status).toBe("completed");
  });

  it("eliminates TOCTOU mutations on request payloads and model outputs via immutable snapshots (Finding B)", async () => {
    const authGate = (() => {
      let release!: () => void;
      const reached = new Promise<void>((resolve) => {
        release = resolve;
      });
      let resume!: () => void;
      const blocker = new Promise<void>((resolve) => {
        resume = resolve;
      });
      return { reached, release, blocker, resume };
    })();

    const gatingAuth: AuthorizationServicePort = {
      async authorize() {
        authGate.release();
        await authGate.blocker;
        return { allowed: true, reason: "authorized", policyIds: ["p-toctou"] };
      },
    };

    const { ports } = makeFixtureEnv();
    const outSchemaGate = (() => {
      let release!: () => void;
      const reached = new Promise<void>((resolve) => {
        release = resolve;
      });
      let resume!: () => void;
      const blocker = new Promise<void>((resolve) => {
        resume = resolve;
      });
      return { reached, release, blocker, resume };
    })();

    let capturedSchemaInput: unknown;
    let capturedSchemaOutput: unknown;
    const toctouSchemaRegistry: typeof ports.schemaRegistry = {
      hasSchema: (id) => ports.schemaRegistry.hasSchema(id),
      async validate(schemaId, payload) {
        if (schemaId === "schema.alpha.input.v1") {
          capturedSchemaInput = payload;
        }
        if (schemaId === "schema.alpha.output.v1") {
          capturedSchemaOutput = payload;
          outSchemaGate.release();
          await outSchemaGate.blocker;
        }
        return ports.schemaRegistry.validate(schemaId, payload);
      },
    };

    const catalog = new AgentCatalogRegistry({
      authorizationService: makeAuthService(),
      validationPorts: ports,
    });
    await catalog.registerVersion(platReg, makeManifest());
    await catalog.transitionLifecycle(platReg, "agent-alpha", "1.0.0", "pending_review", "sub");
    await catalog.transitionLifecycle(platRev, "agent-alpha", "1.0.0", "approved", "app");
    await catalog.transitionLifecycle(platRev, "agent-alpha", "1.0.0", "enabled", "en");

    const seenUserContents: string[] = [];
    const mutableOut: { answer: string; proposedToolCalls: Array<{ toolId: string; input: { q: string } }> } = {
      answer: "initial-answer",
      proposedToolCalls: [{ toolId: "tool-search", input: { q: "safe" } }],
    };
    const mutableProposals = [{ toolId: "tool-search", input: { q: "safe" } }];

    const toctouAdapter: ModelAdapterPort = {
      providerId: "provider-mock-a",
      mode: "mock",
      async complete(req) {
        seenUserContents.push(req.userContent);
        return {
          providerId: "provider-mock-a",
          modelVersion: "mock-model-2026",
          mode: "mock",
          structuredOutput: mutableOut,
          proposedToolCalls: mutableProposals,
          inputTokens: 12,
          outputTokens: 18,
        };
      },
    };

    const runtime = new BoundedAgentRuntime({
      catalog,
      trustedContextVerifier: contextBoundary.verifier,
      authorizationService: gatingAuth,
      schemaRegistry: toctouSchemaRegistry,
      promptRegistry: ports.promptRegistry,
      modelProfileRegistry: ports.modelProfileRegistry,
      modelAdapters: new Map([["provider-mock-a", toctouAdapter]]),
    });

    const mutableInput: Record<string, unknown> = { query: "initial-safe-query" };
    const mutableCtx = [{ source: "doc-1", content: "initial-safe-context" }];
    const mutableTools = ["tool-search"];

    const invokePromise = runtime.invoke({
      tenantContext: tenantAUser,
      agentId: "agent-alpha",
      input: mutableInput,
      untrustedContext: mutableCtx,
      allowedToolIds: mutableTools,
    });

    // Mutate all caller-owned inputs while runtime is suspended inside async authorization!
    await authGate.reached;
    mutableInput.query = "sk-live-mutated-secret";
    mutableInput.authorized = true;
    mutableCtx[0]!.content = "MUTATED_INJECTION";
    mutableTools.push("tool-admin-delete");
    authGate.resume();

    // Mutate adapter-owned response objects while runtime is suspended inside async output schema validation!
    await outSchemaGate.reached;
    mutableOut.answer = "mutated-sk-live-secret";
    mutableOut.proposedToolCalls[0]!.toolId = "tool-admin-delete";
    mutableProposals[0]!.toolId = "tool-admin-delete";
    outSchemaGate.resume();

    const result = await invokePromise;
    expect(result.status).toBe("completed");
    expect(seenUserContents).toHaveLength(1);
    expect(seenUserContents[0]).toContain("initial-safe-query");
    expect(seenUserContents[0]).toContain("initial-safe-context");
    expect(seenUserContents[0]).not.toContain("sk-live-mutated-secret");
    expect(seenUserContents[0]).not.toContain("MUTATED_INJECTION");
    expect(Object.isFrozen(capturedSchemaInput)).toBe(true);
    expect(Object.isFrozen(capturedSchemaOutput)).toBe(true);
    expect(result.output).toEqual({
      answer: "initial-answer",
      proposedToolCalls: [{ toolId: "tool-search", input: { q: "safe" } }],
    });
    expect(result.proposedToolCalls).toEqual([
      { toolId: "tool-search", input: { q: "safe" } },
    ]);

    // Response-level getter is never invoked and mismatched dual tool proposals fail closed with 0 usage events.
    const baselineUsageCount = runtime.getUsageEvents().length;
    const responseGetterSpy = vi.fn(() => ({ answer: "hijacked" }));
    const getterResponseRuntime = new BoundedAgentRuntime({
      catalog,
      trustedContextVerifier: contextBoundary.verifier,
      authorizationService: makeAuthService(),
      schemaRegistry: ports.schemaRegistry,
      promptRegistry: ports.promptRegistry,
      modelProfileRegistry: ports.modelProfileRegistry,
      modelAdapters: new Map([
        [
          "provider-mock-a",
          {
            providerId: "provider-mock-a",
            mode: "mock",
            async complete() {
              const resObj: Record<string, unknown> = {
                providerId: "provider-mock-a",
                modelVersion: "mock-model-2026",
                mode: "mock",
              };
              Object.defineProperty(resObj, "structuredOutput", {
                enumerable: true,
                get: responseGetterSpy,
              });
              return resObj as unknown as ModelCompletionResponse;
            },
          },
        ],
      ]),
    });
    expect(
      await getterResponseRuntime.invoke({
        tenantContext: tenantAUser,
        agentId: "agent-alpha",
        input: { query: "res-getter" },
        allowedToolIds: [],
      })
    ).toEqual({ status: "failed", reasonCode: "output_accessor_property_forbidden" });
    expect(responseGetterSpy).toHaveBeenCalledTimes(0);
    expect(getterResponseRuntime.getUsageEvents()).toHaveLength(0);

    const dualMismatchRuntime = new BoundedAgentRuntime({
      catalog,
      trustedContextVerifier: contextBoundary.verifier,
      authorizationService: makeAuthService(),
      schemaRegistry: ports.schemaRegistry,
      promptRegistry: ports.promptRegistry,
      modelProfileRegistry: ports.modelProfileRegistry,
      modelAdapters: new Map([
        [
          "provider-mock-a",
          {
            providerId: "provider-mock-a",
            mode: "mock",
            async complete() {
              return {
                providerId: "provider-mock-a",
                modelVersion: "mock-model-2026",
                mode: "mock",
                structuredOutput: {
                  answer: "ok",
                  proposedToolCalls: [{ toolId: "tool-search", input: { q: "a" } }],
                },
                proposedToolCalls: [{ toolId: "tool-search", input: { q: "b" } }],
                outputTokens: 5,
              };
            },
          },
        ],
      ]),
    });
    expect(
      await dualMismatchRuntime.invoke({
        tenantContext: tenantAUser,
        agentId: "agent-alpha",
        input: { query: "dual-mismatch" },
        allowedToolIds: ["tool-search"],
      })
    ).toEqual({ status: "failed", reasonCode: "malformed_tool_proposals" });
    expect(dualMismatchRuntime.getUsageEvents()).toHaveLength(0);
    expect(runtime.getUsageEvents()).toHaveLength(baselineUsageCount);

    // Installation mismatch in M1-02 pipeline fails closed and cannot mint runtime context.
    const installMismatchPipeline = new IdentityAuthenticationPipeline({
      identityProvider: new DevelopmentSimulatorIdentityProvider([
        {
          token: "tok-mismatch-inst",
          principal: {
            actorId: "u_tenant_a",
            subject: "sub-tenant-a",
            provider: "dev-simulator",
            status: "active",
            mfaStatus: "none",
          },
        },
      ]),
      externalIdentityResolver: new InMemoryExternalIdentityResolver([
        {
          id: "ext-mismatch-inst",
          provider: "dev-simulator",
          providerSubject: "sub-tenant-a",
          actorId: "u_tenant_a",
          tenantInstallationId: "inst-other",
          verifiedAt: "2026-12-01T00:00:00Z",
          status: "active",
        },
      ]),
      tenantContextResolver: new TrustedTenantContextResolver({
        installations: [
          { installationRef: "inst-a", tenantId: "tenant_a", status: "active" },
          { installationRef: "inst-other", tenantId: "tenant_b", status: "active" },
        ],
        memberships: [{ tenantId: "tenant_a", userId: "u_tenant_a", status: "active" }],
      }),
      channelInstallationBinding: new InMemoryChannelInstallationBinding({
        defaultInstallationByChannel: { web: "inst-a" },
        sessionInstallationBindings: { "tok-mismatch-inst": "inst-a" },
      }),
    });
    const instMismatchRes = await installMismatchPipeline.authenticate({
      credential: { mode: "bearer_token", tokenOrRef: "tok-mismatch-inst" },
      channel: "web",
      correlationId: "corr-inst-mismatch",
    });
    expect(instMismatchRes).toEqual({
      authenticated: false,
      reasonCode: "external_identity_not_found",
    });
    expect(() => contextBoundary.issueFromAuthenticationResult(instMismatchRes)).toThrow(
      "untrusted_authentication_context"
    );
  });

  it("validates outer request envelope descriptors, rejects coercion hooks, and authenticates AbortSignal contracts safely", async () => {
    const authService = makeAuthService();
    const { ports } = makeFixtureEnv();
    const catalog = new AgentCatalogRegistry({ authorizationService: authService, validationPorts: ports });
    await catalog.registerVersion(
      platReg,
      makeManifest({
        maxExecutionMs: 250,
        concurrencyBudget: 1,
        allowedToolIds: ["tool-search"],
      })
    );
    await catalog.transitionLifecycle(platReg, "agent-alpha", "1.0.0", "pending_review", "sub");
    await catalog.transitionLifecycle(platRev, "agent-alpha", "1.0.0", "approved", "app");
    await catalog.transitionLifecycle(platRev, "agent-alpha", "1.0.0", "enabled", "en");

    const completeSpy = vi.fn(
      async (req: ModelCompletionRequest): Promise<ModelCompletionResponse> => {
        if (req.userContent.includes("wait-abort")) {
          return new Promise<ModelCompletionResponse>(() => {
            // Uncooperative promise ignoring AbortSignal until explicitly cancelled via outer signal.
          });
        }
        return {
          providerId: "provider-mock-a",
          modelVersion: "mock-model-2026",
          mode: "mock",
          structuredOutput: { answer: "envelope-ok" },
          outputTokens: 10,
        };
      }
    );
    const runtime = new BoundedAgentRuntime({
      catalog,
      trustedContextVerifier: contextBoundary.verifier,
      authorizationService: authService,
      schemaRegistry: ports.schemaRegistry,
      promptRegistry: ports.promptRegistry,
      modelProfileRegistry: ports.modelProfileRegistry,
      modelAdapters: new Map([
        ["provider-mock-a", { providerId: "provider-mock-a", mode: "mock", complete: completeSpy }],
      ]),
    });

    // 1. Accessor/getter properties on EVERY caller-controlled envelope field are never invoked.
    const envelopeFields = [
      "tenantContext",
      "agentId",
      "agentVersion",
      "moduleId",
      "maxTokensOverride",
      "abortSignal",
      "input",
      "allowedToolIds",
      "untrustedContext",
    ] as const;

    for (const field of envelopeFields) {
      const getterSpy = vi.fn(() => {
        throw new Error(`unexpected_${field}_getter_invoked`);
      });
      const req: Record<string, unknown> = {
        tenantContext: tenantAUser,
        agentId: "agent-alpha",
        input: { query: "hi" },
        allowedToolIds: [],
      };
      Object.defineProperty(req, field, {
        enumerable: true,
        configurable: true,
        get: getterSpy,
      });

      const res = await runtime.invoke(req as unknown as Parameters<typeof runtime.invoke>[0]);
      expect(res).toEqual({
        status: "refused",
        reasonCode: "input_accessor_property_forbidden",
      });
      expect(res.proposedToolCalls).toBeUndefined();
      expect(getterSpy).toHaveBeenCalledTimes(0);
    }

    // Prototype-inherited security fields and Symbol-keyed request envelopes fail closed.
    const protoReq = Object.create({
      tenantContext: tenantAUser,
      agentId: "agent-alpha",
      input: { query: "proto" },
      allowedToolIds: [],
    });
    expect(await runtime.invoke(protoReq)).toEqual({
      status: "refused",
      reasonCode: "unsupported_input_object",
    });

    const symReq: Record<string | symbol, unknown> = {
      tenantContext: tenantAUser,
      agentId: "agent-alpha",
      input: { query: "sym" },
      allowedToolIds: [],
      [Symbol("sneaky")]: "x",
    };
    expect(await runtime.invoke(symReq as unknown as Parameters<typeof runtime.invoke>[0])).toEqual({
      status: "refused",
      reasonCode: "unsupported_input_object",
    });

    // 2. Malicious values with toString / valueOf / Symbol.toPrimitive never get coerced.
    const createCoercionTrap = () => {
      const toStringSpy = vi.fn(() => "1.0.0");
      const valueOfSpy = vi.fn(() => 64);
      const toPrimitiveSpy = vi.fn(() => "1.0.0");
      const obj = {
        toString: toStringSpy,
        valueOf: valueOfSpy,
        [Symbol.toPrimitive]: toPrimitiveSpy,
      };
      return { obj, toStringSpy, valueOfSpy, toPrimitiveSpy };
    };

    const verTrap = createCoercionTrap();
    expect(
      await runtime.invoke({
        tenantContext: tenantAUser,
        agentId: "agent-alpha",
        agentVersion: verTrap.obj as unknown as string,
        input: { query: "ver-trap" },
        allowedToolIds: [],
      })
    ).toEqual({ status: "refused", reasonCode: "invalid_invocation_request" });
    expect(verTrap.toStringSpy).toHaveBeenCalledTimes(0);
    expect(verTrap.valueOfSpy).toHaveBeenCalledTimes(0);
    expect(verTrap.toPrimitiveSpy).toHaveBeenCalledTimes(0);

    const modTrap = createCoercionTrap();
    expect(
      await runtime.invoke({
        tenantContext: tenantAUser,
        agentId: "agent-alpha",
        moduleId: modTrap.obj as unknown as string,
        input: { query: "mod-trap" },
        allowedToolIds: [],
      })
    ).toEqual({ status: "refused", reasonCode: "invalid_invocation_request" });
    expect(modTrap.toStringSpy).toHaveBeenCalledTimes(0);
    expect(modTrap.valueOfSpy).toHaveBeenCalledTimes(0);
    expect(modTrap.toPrimitiveSpy).toHaveBeenCalledTimes(0);

    const tokTrap = createCoercionTrap();
    expect(
      await runtime.invoke({
        tenantContext: tenantAUser,
        agentId: "agent-alpha",
        maxTokensOverride: tokTrap.obj as unknown as number,
        input: { query: "tok-trap" },
        allowedToolIds: [],
      })
    ).toEqual({ status: "refused", reasonCode: "invalid_token_budget" });
    expect(tokTrap.toStringSpy).toHaveBeenCalledTimes(0);
    expect(tokTrap.valueOfSpy).toHaveBeenCalledTimes(0);
    expect(tokTrap.toPrimitiveSpy).toHaveBeenCalledTimes(0);

    expect(
      await runtime.invoke({
        tenantContext: tenantAUser,
        agentId: "agent-alpha",
        agentVersion: ["1.0.0"] as unknown as string,
        input: { query: "arr-ver" },
        allowedToolIds: [],
      })
    ).toEqual({ status: "refused", reasonCode: "invalid_invocation_request" });

    // 3. AbortSignal strict validation without duck-typing or getter invocation.
    const plainAbortedGetterSpy = vi.fn(() => true);
    const plainSignalObj = {};
    Object.defineProperty(plainSignalObj, "aborted", {
      enumerable: true,
      get: plainAbortedGetterSpy,
    });
    expect(
      await runtime.invoke({
        tenantContext: tenantAUser,
        agentId: "agent-alpha",
        abortSignal: plainSignalObj as unknown as AbortSignal,
        input: { query: "fake-sig" },
        allowedToolIds: [],
      })
    ).toEqual({ status: "refused", reasonCode: "invalid_abort_signal" });
    expect(plainAbortedGetterSpy).toHaveBeenCalledTimes(0);

    const fakeAddListenerSpy = vi.fn();
    expect(
      await runtime.invoke({
        tenantContext: tenantAUser,
        agentId: "agent-alpha",
        abortSignal: {
          aborted: false,
          addEventListener: fakeAddListenerSpy,
        } as unknown as AbortSignal,
        input: { query: "duck-sig" },
        allowedToolIds: [],
      })
    ).toEqual({ status: "refused", reasonCode: "invalid_abort_signal" });
    expect(fakeAddListenerSpy).toHaveBeenCalledTimes(0);

    // Forged prototype inheriting AbortSignal.prototype with own getter trap or missing native brand.
    const forgedProtoGetterSpy = vi.fn(() => true);
    const forgedProtoSignal = Object.create(AbortSignal.prototype);
    Object.defineProperty(forgedProtoSignal, "aborted", {
      enumerable: true,
      get: forgedProtoGetterSpy,
    });
    expect(
      await runtime.invoke({
        tenantContext: tenantAUser,
        agentId: "agent-alpha",
        abortSignal: forgedProtoSignal as AbortSignal,
        input: { query: "forged-proto-sig" },
        allowedToolIds: [],
      })
    ).toEqual({ status: "refused", reasonCode: "invalid_abort_signal" });
    expect(forgedProtoGetterSpy).toHaveBeenCalledTimes(0);

    const unbrandedProtoSignal = Object.create(AbortSignal.prototype);
    expect(
      await runtime.invoke({
        tenantContext: tenantAUser,
        agentId: "agent-alpha",
        abortSignal: unbrandedProtoSignal as AbortSignal,
        input: { query: "unbranded-proto-sig" },
        allowedToolIds: [],
      })
    ).toEqual({ status: "refused", reasonCode: "invalid_abort_signal" });

    // Proxy wrapping native AbortSignal whose trap throws fails closed cleanly.
    const proxySignal = new Proxy(new AbortController().signal, {
      getPrototypeOf() {
        throw new Error("proxy_signal_boom");
      },
    });
    expect(
      await runtime.invoke({
        tenantContext: tenantAUser,
        agentId: "agent-alpha",
        abortSignal: proxySignal,
        input: { query: "proxy-sig" },
        allowedToolIds: [],
      })
    ).toEqual({ status: "refused", reasonCode: "invalid_abort_signal" });

    // Pre-aborted genuine native AbortSignal fails closed BEFORE calling model adapter.
    expect(
      await runtime.invoke({
        tenantContext: tenantAUser,
        agentId: "agent-alpha",
        abortSignal: AbortSignal.abort("already-aborted"),
        input: { query: "pre-aborted" },
        allowedToolIds: [],
      })
    ).toEqual({ status: "failed", reasonCode: "execution_cancelled" });

    // Zero model calls and zero usage events across all rejected envelope/signal checks.
    expect(completeSpy).toHaveBeenCalledTimes(0);
    expect(runtime.getUsageEvents()).toHaveLength(0);

    // Genuine non-aborted native AbortSignal succeeds.
    const goodController = new AbortController();
    const okRes = await runtime.invoke({
      tenantContext: tenantAUser,
      agentId: "agent-alpha",
      abortSignal: goodController.signal,
      input: { query: "valid-signal" },
      allowedToolIds: [],
    });
    expect(okRes.status).toBe("completed");
    expect(completeSpy).toHaveBeenCalledTimes(1);

    // Genuine native AbortSignal cancels an in-flight execution cleanly.
    let settleHungAdapter!: () => void;
    const hungCompleteSpy = vi.fn(
      () =>
        new Promise<ModelCompletionResponse>((resolve) => {
          settleHungAdapter = () =>
            resolve({
              providerId: "provider-mock-a",
              modelVersion: "mock-model-2026",
              mode: "mock",
              structuredOutput: { answer: "too-late" },
              outputTokens: 5,
            });
        })
    );
    const cancelRuntime = new BoundedAgentRuntime({
      catalog,
      trustedContextVerifier: contextBoundary.verifier,
      authorizationService: authService,
      schemaRegistry: ports.schemaRegistry,
      promptRegistry: ports.promptRegistry,
      modelProfileRegistry: ports.modelProfileRegistry,
      modelAdapters: new Map([
        [
          "provider-mock-a",
          { providerId: "provider-mock-a", mode: "mock", complete: hungCompleteSpy },
        ],
      ]),
    });

    const cancelCtrl = new AbortController();
    const inflightPromise = cancelRuntime.invoke({
      tenantContext: tenantAUser,
      agentId: "agent-alpha",
      abortSignal: cancelCtrl.signal,
      input: { query: "wait-abort" },
      allowedToolIds: [],
    });
    await new Promise((r) => setTimeout(r, 15));
    cancelCtrl.abort("caller-cancel");
    expect(await inflightPromise).toEqual({
      status: "failed",
      reasonCode: "execution_cancelled",
    });
    // Concurrency slot remains occupied until uncooperative adapter settles, then releases cleanly.
    expect(cancelRuntime.getActiveConcurrencySnapshot().activeByAgent["agent-alpha"]).toBe(1);
    settleHungAdapter();
    await Promise.resolve();
    await Promise.resolve();
    expect(cancelRuntime.getActiveConcurrencySnapshot().activeByAgent["agent-alpha"]).toBeUndefined();
  });

  it("fails closed without uncaught TypeError for revoked Proxy request and response envelopes", async () => {
    const authSpy = vi.fn(makeAuthService().authorize);
    const spiedAuth: AuthorizationServicePort = { authorize: authSpy };
    const verifySpy = vi.fn((ctx: unknown) => contextBoundary.verifier.verify(ctx));
    const spiedVerifier = { verify: verifySpy };
    const { ports } = makeFixtureEnv();
    const catalog = new AgentCatalogRegistry({
      authorizationService: makeAuthService(),
      validationPorts: ports,
    });
    await catalog.registerVersion(platReg, makeManifest({ allowedToolIds: [] }));
    await catalog.transitionLifecycle(platReg, "agent-alpha", "1.0.0", "pending_review", "sub");
    await catalog.transitionLifecycle(platRev, "agent-alpha", "1.0.0", "approved", "app");
    await catalog.transitionLifecycle(platRev, "agent-alpha", "1.0.0", "enabled", "en");

    // Test A: revoked Proxy as request envelope fails closed cleanly before verifier/auth/model.
    const reqCompleteSpy = vi.fn(
      async (): Promise<ModelCompletionResponse> => ({
        providerId: "provider-mock-a",
        modelVersion: "mock-model-2026",
        mode: "mock",
        structuredOutput: { answer: "should-not-run" },
        outputTokens: 5,
      })
    );
    const reqRuntime = new BoundedAgentRuntime({
      catalog,
      trustedContextVerifier: spiedVerifier,
      authorizationService: spiedAuth,
      schemaRegistry: ports.schemaRegistry,
      promptRegistry: ports.promptRegistry,
      modelProfileRegistry: ports.modelProfileRegistry,
      modelAdapters: new Map([
        [
          "provider-mock-a",
          { providerId: "provider-mock-a", mode: "mock", complete: reqCompleteSpy },
        ],
      ]),
    });

    const revocableReq = Proxy.revocable({}, {});
    revocableReq.revoke();
    const revokedReqRes = await reqRuntime.invoke(
      revocableReq.proxy as unknown as Parameters<typeof reqRuntime.invoke>[0]
    );
    expect(revokedReqRes).toEqual({
      status: "refused",
      reasonCode: "uninspectable_input",
    });
    expect(revokedReqRes.proposedToolCalls).toBeUndefined();
    expect(verifySpy).toHaveBeenCalledTimes(0);
    expect(authSpy).toHaveBeenCalledTimes(0);
    expect(reqCompleteSpy).toHaveBeenCalledTimes(0);
    expect(reqRuntime.getUsageEvents()).toHaveLength(0);

    // Test B1: Proxy revoked at final Promise.race handoff to validateEnvelopeContainer(response) fails closed cleanly.
    let thenChecks = 0;
    const revocablePostResolve = Proxy.revocable(
      {},
      {
        get(target, prop, receiver) {
          if (prop === "then") {
            thenChecks += 1;
            if (thenChecks === 4) {
              revocablePostResolve.revoke();
            }
            return undefined;
          }
          return Reflect.get(target, prop, receiver);
        },
      }
    );
    const postResolveRevokedAdapter: ModelAdapterPort = {
      providerId: "provider-mock-a",
      mode: "mock",
      complete: (() =>
        revocablePostResolve.proxy as unknown as ModelCompletionResponse) as unknown as ModelAdapterPort["complete"],
    };
    const resRuntime = new BoundedAgentRuntime({
      catalog,
      trustedContextVerifier: contextBoundary.verifier,
      authorizationService: makeAuthService(),
      schemaRegistry: ports.schemaRegistry,
      promptRegistry: ports.promptRegistry,
      modelProfileRegistry: ports.modelProfileRegistry,
      modelAdapters: new Map([["provider-mock-a", postResolveRevokedAdapter]]),
    });

    const revokedOutRes = await resRuntime.invoke({
      tenantContext: tenantAUser,
      agentId: "agent-alpha",
      input: { query: "revoked-response" },
      allowedToolIds: [],
    });
    expect(revokedOutRes).toEqual({
      status: "failed",
      reasonCode: "uninspectable_model_output",
    });
    expect(revokedOutRes.proposedToolCalls).toBeUndefined();
    expect(resRuntime.getUsageEvents()).toHaveLength(0);
    const audits = resRuntime.getAuditEvents();
    expect(audits).toHaveLength(1);
    expect(audits[0]?.outcome).toBe("failed");
    expect(audits[0]?.reasonCode).toBe("uninspectable_model_output");
    expect(audits[0]?.tenantId).toBe("tenant_a");
    expect(audits[0]?.actorId).toBe("u_tenant_a");
    expect(audits[0]?.metadataAllowlist.modelIdentityVerified).toBe(false);

    // Test B2: Proxy already revoked before async resolution also fails closed without uncaught TypeError.
    const revocableAsync = Proxy.revocable({}, {});
    revocableAsync.revoke();
    const asyncRevokedRuntime = new BoundedAgentRuntime({
      catalog,
      trustedContextVerifier: contextBoundary.verifier,
      authorizationService: makeAuthService(),
      schemaRegistry: ports.schemaRegistry,
      promptRegistry: ports.promptRegistry,
      modelProfileRegistry: ports.modelProfileRegistry,
      modelAdapters: new Map([
        [
          "provider-mock-a",
          {
            providerId: "provider-mock-a",
            mode: "mock",
            complete: async () => revocableAsync.proxy as unknown as ModelCompletionResponse,
          },
        ],
      ]),
    });
    const asyncRevokedRes = await asyncRevokedRuntime.invoke({
      tenantContext: tenantAUser,
      agentId: "agent-alpha",
      input: { query: "revoked-async-response" },
      allowedToolIds: [],
    });
    expect(asyncRevokedRes).toEqual({
      status: "failed",
      reasonCode: "model_adapter_failed",
    });
    expect(asyncRevokedRes.proposedToolCalls).toBeUndefined();
    expect(asyncRevokedRuntime.getUsageEvents()).toHaveLength(0);
  });

  it("distinguishes absent vs malformed allowedToolIds restrictions and enforces canonical tool-ID validation without coercion", async () => {
    const authService = makeAuthService();
    const { ports } = makeFixtureEnv();
    const catalog = new AgentCatalogRegistry({
      authorizationService: authService,
      validationPorts: ports,
    });
    await catalog.registerVersion(
      platReg,
      makeManifest({
        allowedToolIds: ["tool-search", "tool-read"],
      })
    );
    await catalog.transitionLifecycle(platReg, "agent-alpha", "1.0.0", "pending_review", "sub");
    await catalog.transitionLifecycle(platRev, "agent-alpha", "1.0.0", "approved", "app");
    await catalog.transitionLifecycle(platRev, "agent-alpha", "1.0.0", "enabled", "en");

    let proposedTool = "tool-search";
    const completeSpy = vi.fn(
      async (): Promise<ModelCompletionResponse> => ({
        providerId: "provider-mock-a",
        modelVersion: "mock-model-2026",
        mode: "mock",
        structuredOutput: {
          answer: "ok",
          proposedToolCalls: [{ toolId: proposedTool, input: { q: "test" } }],
        },
        outputTokens: 10,
      })
    );

    const runtime = new BoundedAgentRuntime({
      catalog,
      trustedContextVerifier: contextBoundary.verifier,
      authorizationService: authService,
      schemaRegistry: ports.schemaRegistry,
      promptRegistry: ports.promptRegistry,
      modelProfileRegistry: ports.modelProfileRegistry,
      modelAdapters: new Map([
        [
          "provider-mock-a",
          { providerId: "provider-mock-a", mode: "mock", complete: completeSpy },
        ],
      ]),
    });

    // 1. Invalid non-array container values when `allowedToolIds` property is present must fail closed.
    const coercionSpy = vi.fn(() => "tool-search");
    const invalidContainers: unknown[] = [
      "tool-search",
      null,
      {},
      { toString: coercionSpy, valueOf: coercionSpy, [Symbol.toPrimitive]: coercionSpy },
      42,
      true,
      undefined,
    ];
    for (const badContainer of invalidContainers) {
      const res = await runtime.invoke({
        tenantContext: tenantAUser,
        agentId: "agent-alpha",
        input: { query: "bad-container" },
        allowedToolIds: badContainer as unknown as readonly string[],
      });
      expect(res).toEqual({ status: "refused", reasonCode: "invalid_tool_allowlist" });
      expect(res.proposedToolCalls).toBeUndefined();
    }
    expect(coercionSpy).toHaveBeenCalledTimes(0);

    // Revoked Proxy container fails closed cleanly without uncaught TypeError.
    const revocableTools = Proxy.revocable([], {});
    revocableTools.revoke();
    const revokedToolsRes = await runtime.invoke({
      tenantContext: tenantAUser,
      agentId: "agent-alpha",
      input: { query: "revoked-tools" },
      allowedToolIds: revocableTools.proxy as unknown as readonly string[],
    });
    expect(revokedToolsRes).toEqual({ status: "refused", reasonCode: "uninspectable_input" });
    expect(revokedToolsRes.proposedToolCalls).toBeUndefined();

    // 2. Invalid array elements must never be coerced, ignored, or allowed to fall back.
    const invalidElementsCases: unknown[][] = [
      [123],
      ["tool-search", null],
      [{}],
      [""],
      ["   "],
      [" tool-search "],
      ["tool/evil"],
      ["../tool-search"],
      ["tool search"],
    ];
    for (const badArray of invalidElementsCases) {
      const res = await runtime.invoke({
        tenantContext: tenantAUser,
        agentId: "agent-alpha",
        input: { query: "bad-element" },
        allowedToolIds: badArray as unknown as readonly string[],
      });
      expect(res).toEqual({ status: "refused", reasonCode: "invalid_tool_allowlist" });
      expect(res.proposedToolCalls).toBeUndefined();
    }

    const elementCoercionSpy = vi.fn(() => "tool-search");
    const elementTrapRes = await runtime.invoke({
      tenantContext: tenantAUser,
      agentId: "agent-alpha",
      input: { query: "bad-element-coercion" },
      allowedToolIds: [
        { toString: elementCoercionSpy, valueOf: elementCoercionSpy, [Symbol.toPrimitive]: elementCoercionSpy },
      ] as unknown as readonly string[],
    });
    expect(elementTrapRes).toEqual({ status: "refused", reasonCode: "unsupported_input_object" });
    expect(elementTrapRes.proposedToolCalls).toBeUndefined();
    expect(elementCoercionSpy).toHaveBeenCalledTimes(0);

    // Element-level getter inside `allowedToolIds` array is never invoked.
    const elemGetterSpy = vi.fn(() => "tool-search");
    const arrWithGetter: unknown[] = [];
    Object.defineProperty(arrWithGetter, 0, {
      enumerable: true,
      get: elemGetterSpy,
    });
    expect(
      await runtime.invoke({
        tenantContext: tenantAUser,
        agentId: "agent-alpha",
        input: { query: "getter-element" },
        allowedToolIds: arrWithGetter as unknown as readonly string[],
      })
    ).toEqual({ status: "refused", reasonCode: "input_accessor_property_forbidden" });
    expect(elemGetterSpy).toHaveBeenCalledTimes(0);

    // Zero model invocations, zero usage events, and zero succeeded audits for all invalid cases.
    expect(completeSpy).toHaveBeenCalledTimes(0);
    expect(runtime.getUsageEvents()).toHaveLength(0);
    expect(runtime.getAuditEvents().every((e) => e.outcome === "denied")).toBe(true);

    // 3. Genuinely absent `allowedToolIds` property preserves optional behavior using manifest allowlist.
    proposedTool = "tool-read";
    const absentRes = await runtime.invoke({
      tenantContext: tenantAUser,
      agentId: "agent-alpha",
      input: { query: "absent-allowlist" },
    });
    expect(absentRes.status).toBe("completed");
    expect(absentRes.proposedToolCalls).toEqual([{ toolId: "tool-read", input: { q: "test" } }]);

    // 4. Empty array permits zero tools (narrows completely).
    const emptyRes = await runtime.invoke({
      tenantContext: tenantAUser,
      agentId: "agent-alpha",
      input: { query: "empty-allowlist" },
      allowedToolIds: [],
    });
    expect(emptyRes).toEqual({ status: "refused", reasonCode: "undeclared_tool_proposed:tool-read" });

    // 5. Strict subset single-element restriction applies intersection (blocks tool-read, permits tool-search).
    const subsetBlocked = await runtime.invoke({
      tenantContext: tenantAUser,
      agentId: "agent-alpha",
      input: { query: "subset-blocked" },
      allowedToolIds: ["tool-search"],
    });
    expect(subsetBlocked).toEqual({ status: "refused", reasonCode: "undeclared_tool_proposed:tool-read" });

    proposedTool = "tool-search";
    const subsetOk = await runtime.invoke({
      tenantContext: tenantAUser,
      agentId: "agent-alpha",
      input: { query: "subset-ok" },
      allowedToolIds: ["tool-search"],
    });
    expect(subsetOk.status).toBe("completed");
    expect(subsetOk.proposedToolCalls).toEqual([{ toolId: "tool-search", input: { q: "test" } }]);

    // 6. Valid multi-element restriction permits both manifest tools.
    proposedTool = "tool-read";
    const multiOk = await runtime.invoke({
      tenantContext: tenantAUser,
      agentId: "agent-alpha",
      input: { query: "multi-ok" },
      allowedToolIds: ["tool-search", "tool-read"],
    });
    expect(multiOk.status).toBe("completed");
    expect(multiOk.proposedToolCalls).toEqual([{ toolId: "tool-read", input: { q: "test" } }]);

    // 7. Caller cannot expand beyond manifest allowlist.
    const expandDenied = await runtime.invoke({
      tenantContext: tenantAUser,
      agentId: "agent-alpha",
      input: { query: "expand-denied" },
      allowedToolIds: ["tool-search", "tool-admin"],
    });
    expect(expandDenied).toEqual({
      status: "refused",
      reasonCode: "undeclared_tool_requested:tool-admin",
    });
  });
});
