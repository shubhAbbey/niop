import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { describe, it, expect, vi } from "vitest";
import type {
  AuditEvent,
  AuditSinkPort,
  AuthorizationServicePort,
  EntitlementServicePort,
  TenantContext,
} from "@niop/core-contracts";
import {
  AgentCatalogRegistry,
  AgentEvaluationHarness,
  BoundedAgentRuntime,
  InMemoryEvaluationSuiteRegistry,
  InMemoryJsonSchemaRegistry,
  InMemoryModelProfileRegistry,
  InMemoryPromptRegistry,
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
  const tenantAUser = contextBoundary.issueTrustedContext(makeActor("u_tenant_a", "tenant_a", "corr-ta-1"));
  const tenantBUser = contextBoundary.issueTrustedContext(makeActor("u_tenant_b", "tenant_b", "corr-tb-1"));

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
    expect(
      await runtime.invoke({
        tenantContext: rogueBoundary.issueTrustedContext(makeActor("u_tenant_a", "tenant_a", "corr-r")),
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

    // None of the invalid/untrusted/unauthorized calls touched the model adapter.
    expect(completeSpy).toHaveBeenCalledTimes(0);

    // 6. Valid server-derived sealed context works as expected.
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

    // 7. Valid non-cyclic shared DAG input completes normally.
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
});
