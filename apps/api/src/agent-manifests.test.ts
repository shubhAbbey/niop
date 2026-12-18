import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { describe, it, expect, vi } from "vitest";
import type { ModuleManifest, TenantContext } from "@niop/core-contracts";
import {
  AgentCatalogRegistry,
  BoundedAgentRuntime,
  InMemoryJsonSchemaRegistry,
  InMemoryModelProfileRegistry,
  InMemoryPromptRegistry,
  createTrustedTenantContextBoundary,
  validateAgentManifestStructure,
  type AgentManifestValidationPorts,
  type GovernedAgentManifestEnvelope,
  type ModelAdapterPort,
} from "@niop/agent-sdk";
import {
  DevelopmentSimulatorIdentityProvider,
  IdentityAuthenticationPipeline,
  InMemoryChannelInstallationBinding,
  InMemoryExternalIdentityResolver,
  InMemoryRbacDirectory,
  RbacAuthorizationService,
  TrustedTenantContextResolver,
  deriveAssignRoleActorContext,
} from "@niop/authorization";
import {
  ExtensionCatalogRegistry,
  ExtensionLifecycleService,
  InMemoryConfigSchemaRegistry,
  TenantEntitlementManager,
} from "@niop/module-sdk";

const THIS_DIR = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(THIS_DIR, "..", "..", "..");

function readJson<T>(relativePath: string): T {
  return JSON.parse(fs.readFileSync(path.join(REPO_ROOT, relativePath), "utf8")) as T;
}

function makeCtx(actorId: string, tenantId: string, correlationId: string): TenantContext {
  return {
    tenantId,
    actorId,
    roles: [],
    channel: "web",
    correlationId,
  };
}

describe("M1-05 Repository agent manifests & end-to-end RBAC + entitlement + bounded agent gating", () => {
  it("validates all four repository agent manifests against M1-05 governance rules and fails closed on tampered manifests", () => {
    const agentDirs = fs
      .readdirSync(path.join(REPO_ROOT, "agents"), { withFileTypes: true })
      .filter((d) => d.isDirectory())
      .map((d) => d.name)
      .sort();
    expect(agentDirs).toEqual(["document-agent", "intent-classifier", "it-support-agent", "knowledge-agent"]);

    for (const agentName of agentDirs) {
      const manifest = readJson<GovernedAgentManifestEnvelope>(`agents/${agentName}/agent.json`);
      expect(manifest.status).toBe("approved");
      const validation = validateAgentManifestStructure(manifest);
      expect(validation.valid).toBe(true);
      expect(validation.errors).toEqual([]);
      expect(validation.digest).toMatch(/^[0-9a-f]{64}$/);
      if (agentName !== "knowledge-agent") {
        expect(manifest.allowedToolIds).toEqual([]);
      }
    }

    // Negative check: incomplete or tampered manifests fail closed.
    const incomplete = validateAgentManifestStructure({
      id: "broken-agent",
      version: "0.1.0",
      name: "Broken",
      capabilities: ["intent.classify"],
      requiredPermissions: [],
      allowedToolIds: [],
      inputSchemaId: "broken.input.v1",
      outputSchemaId: "broken.output.v1",
      maxExecutionMs: 1000,
    });
    expect(incomplete.valid).toBe(false);
    expect(incomplete.errors).toContain("missing_model_profile_ref");
    expect(incomplete.errors).toContain("missing_prompt_id");
    expect(incomplete.errors).toContain("invalid_max_tokens");

    const baseSupport = readJson<GovernedAgentManifestEnvelope>("agents/it-support-agent/agent.json");
    const tampered = validateAgentManifestStructure({
      ...baseSupport,
      bypassBroker: true,
    } as unknown as GovernedAgentManifestEnvelope);
    expect(tampered.valid).toBe(false);
    expect(tampered.errors).toContain("forbidden_self_grant_field:bypassBroker");
  });

  it("gates bounded agent execution behind real M1-03 RBAC, M1-04 entitlement, and M1-05 catalog/tool boundaries", async () => {
    const knowledgeModuleManifest = readJson<ModuleManifest>("modules/knowledge-assistant/module.json");
    const rawAgentManifest = readJson<GovernedAgentManifestEnvelope>("agents/knowledge-agent/agent.json");

    const rbac = new InMemoryRbacDirectory({
      permissions: [
        { id: "module.catalog.register", resource: "module_catalog", action: "register", description: "Reg" },
        { id: "module.catalog.submit", resource: "module_catalog", action: "submit", description: "Sub" },
        { id: "module.catalog.approve", resource: "module_catalog", action: "approve", description: "App" },
        { id: "module.entitlement.request", resource: "entitlement", action: "request", description: "Req" },
        { id: "module.entitlement.review", resource: "entitlement", action: "review", description: "Rev" },
        { id: "module.entitlement.provision", resource: "entitlement", action: "provision", description: "Prov" },
        { id: "module.entitlement.enable", resource: "entitlement", action: "enable", description: "En" },
        { id: "module.install", resource: "module", action: "install", description: "Inst" },
        { id: "module.enable", resource: "module", action: "enable", description: "EnMod" },
        { id: "agent.catalog.register", resource: "agent_catalog", action: "register", description: "RegA" },
        { id: "agent.catalog.submit", resource: "agent_catalog", action: "submit", description: "SubA" },
        { id: "agent.catalog.approve", resource: "agent_catalog", action: "approve", description: "AppA" },
        { id: "agent.catalog.enable", resource: "agent_catalog", action: "enable", description: "EnA" },
        { id: "agent.catalog.suspend", resource: "agent_catalog", action: "suspend", description: "SuspA" },
        { id: "knowledge.read", resource: "knowledge", action: "read", description: "Use knowledge" },
      ],
      roles: [
        { id: "r_plat_reg", scope: "platform", name: "Platform Registrar", description: "Reg", isSystem: true, status: "active" },
        { id: "r_plat_rev", scope: "platform", name: "Platform Reviewer", description: "Rev", isSystem: true, status: "active" },
        { id: "r_ten_req", scope: "tenant", name: "Tenant Requester", description: "Req", isSystem: false, status: "active" },
        { id: "r_ten_own", scope: "tenant", name: "Tenant Owner", description: "Own", isSystem: true, status: "active" },
        { id: "r_ten_emp", scope: "tenant", name: "Employee", description: "Emp", isSystem: false, status: "active" },
      ],
      rolePermissions: [
        { roleId: "r_plat_reg", permissionId: "module.catalog.register" },
        { roleId: "r_plat_reg", permissionId: "module.catalog.submit" },
        { roleId: "r_plat_reg", permissionId: "agent.catalog.register" },
        { roleId: "r_plat_reg", permissionId: "agent.catalog.submit" },
        { roleId: "r_plat_rev", permissionId: "module.catalog.approve" },
        { roleId: "r_plat_rev", permissionId: "agent.catalog.approve" },
        { roleId: "r_plat_rev", permissionId: "agent.catalog.enable" },
        { roleId: "r_plat_rev", permissionId: "agent.catalog.suspend" },
        { roleId: "r_ten_req", permissionId: "module.entitlement.request" },
        { roleId: "r_ten_own", permissionId: "module.entitlement.review" },
        { roleId: "r_ten_own", permissionId: "module.entitlement.provision" },
        { roleId: "r_ten_own", permissionId: "module.entitlement.enable" },
        { roleId: "r_ten_own", permissionId: "module.install" },
        { roleId: "r_ten_own", permissionId: "module.enable" },
        { roleId: "r_ten_emp", permissionId: "knowledge.read" },
      ],
      assignments: [
        { id: "a1", userId: "u_plat_reg", roleId: "r_plat_reg", scopeType: "platform", assignedBy: "boot", assignedAt: "2026-12-01T00:00:00Z" },
        { id: "a2", userId: "u_plat_rev", roleId: "r_plat_rev", scopeType: "platform", assignedBy: "boot", assignedAt: "2026-12-01T00:00:00Z" },
        { id: "a3", tenantId: "tenant_a", userId: "u_req_a", roleId: "r_ten_req", scopeType: "tenant", assignedBy: "boot", assignedAt: "2026-12-01T00:00:00Z" },
        { id: "a4", tenantId: "tenant_a", userId: "u_owner_a", roleId: "r_ten_own", scopeType: "tenant", assignedBy: "boot", assignedAt: "2026-12-01T00:00:00Z" },
        { id: "a5", tenantId: "tenant_a", userId: "u_emp_a", roleId: "r_ten_emp", scopeType: "tenant", assignedBy: "boot", assignedAt: "2026-12-01T00:00:00Z" },
        { id: "a6", tenantId: "tenant_b", userId: "u_emp_b", roleId: "r_ten_emp", scopeType: "tenant", assignedBy: "boot", assignedAt: "2026-12-01T00:00:00Z" },
      ],
    });

    const rbacAuth = new RbacAuthorizationService({ rbac });
    const moduleCatalog = new ExtensionCatalogRegistry({
      authorizationService: rbacAuth,
      validationPorts: {
        capabilityCatalog: { hasCapability: (c) => knowledgeModuleManifest.capabilities.includes(c) },
        permissionCatalog: { hasPermission: (p) => knowledgeModuleManifest.requiredPermissions.includes(p) },
        packageCatalog: { getPackageVersion: () => "0.1.0" },
        agentResolver: { hasApprovedAgent: (id) => id === "knowledge-agent" },
        workflowResolver: { hasApprovedWorkflow: (wfId) => wfId === "knowledge-query" },
      },
    });
    const entitlements = new TenantEntitlementManager({ catalog: moduleCatalog, authorizationService: rbacAuth });
    const moduleLifecycle = new ExtensionLifecycleService({
      catalog: moduleCatalog,
      entitlementService: entitlements,
      authorizationService: rbacAuth,
      validationPorts: {
        capabilityCatalog: { hasCapability: (c) => knowledgeModuleManifest.capabilities.includes(c) },
        permissionCatalog: { hasPermission: (p) => knowledgeModuleManifest.requiredPermissions.includes(p) },
        packageCatalog: { getPackageVersion: () => "0.1.0" },
        agentResolver: { hasApprovedAgent: (id) => id === "knowledge-agent" },
        workflowResolver: { hasApprovedWorkflow: (wfId) => wfId === "knowledge-query" },
      },
      configSchemaRegistry: new InMemoryConfigSchemaRegistry(),
    });
    entitlements.setInstalledVersionProvider((t, m) => moduleLifecycle.getInstalledVersion(t, m));

    const platRegCtx = makeCtx("u_plat_reg", "org_platform", "corr-pr");
    const platRevCtx = makeCtx("u_plat_rev", "org_platform", "corr-pv");
    const reqACtx = makeCtx("u_req_a", "tenant_a", "corr-ra");
    const ownerACtx = makeCtx("u_owner_a", "tenant_a", "corr-oa");

    const agentContextBoundary = createTrustedTenantContextBoundary({
      boundaryId: "niop_api_server_boundary",
      assertUpstreamAuthentication: (authResult) => {
        deriveAssignRoleActorContext(authResult as Parameters<typeof deriveAssignRoleActorContext>[0]);
      },
    });

    const empAuthPipeline = new IdentityAuthenticationPipeline({
      identityProvider: new DevelopmentSimulatorIdentityProvider([
        {
          token: "tok-emp-a",
          principal: {
            actorId: "u_emp_a",
            subject: "sub-emp-a",
            provider: "dev-simulator",
            status: "active",
            mfaStatus: "none",
          },
        },
        {
          token: "tok-emp-b",
          principal: {
            actorId: "u_emp_b",
            subject: "sub-emp-b",
            provider: "dev-simulator",
            status: "active",
            mfaStatus: "none",
          },
        },
      ]),
      externalIdentityResolver: new InMemoryExternalIdentityResolver([
        {
          id: "ext-emp-a",
          provider: "dev-simulator",
          providerSubject: "sub-emp-a",
          actorId: "u_emp_a",
          tenantInstallationId: "inst-a",
          verifiedAt: "2026-12-01T00:00:00Z",
          status: "active",
        },
        {
          id: "ext-emp-b",
          provider: "dev-simulator",
          providerSubject: "sub-emp-b",
          actorId: "u_emp_b",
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
        memberships: [
          { tenantId: "tenant_a", userId: "u_emp_a", status: "active" },
          { tenantId: "tenant_b", userId: "u_emp_b", status: "active" },
        ],
      }),
      channelInstallationBinding: new InMemoryChannelInstallationBinding({
        defaultInstallationByChannel: { web: "inst-a" },
        sessionInstallationBindings: {
          "tok-emp-a": "inst-a",
          "tok-emp-b": "inst-b",
        },
      }),
    });

    const authResA = await empAuthPipeline.authenticate({
      credential: { mode: "bearer_token", tokenOrRef: "tok-emp-a" },
      channel: "web",
      correlationId: "corr-ea",
    });
    const authResB = await empAuthPipeline.authenticate({
      credential: { mode: "bearer_token", tokenOrRef: "tok-emp-b" },
      channel: "web",
      correlationId: "corr-eb",
    });
    const empACtx = agentContextBoundary.issueFromAuthenticationResult(authResA);
    const empBCtx = agentContextBoundary.issueFromAuthenticationResult(authResB);

    // Prepare agent governance registries.
    const schemaRegistry = new InMemoryJsonSchemaRegistry([
      {
        schemaId: "knowledge.input.v1",
        root: {
          type: "object",
          allowAdditionalProperties: false,
          properties: { question: { type: "string", required: true, minLength: 1, maxLength: 300 } },
        },
      },
      {
        schemaId: "knowledge.output.v1",
        root: {
          type: "object",
          allowAdditionalProperties: false,
          properties: {
            summary: { type: "string", required: true },
            proposedToolCalls: {
              type: "array",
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
      promptId: "knowledge-qa",
      version: "1.0.0",
      systemInstruction: "Summarize only retrieved workspace passages.",
      status: "approved",
    });
    const modelProfileRegistry = new InMemoryModelProfileRegistry();
    modelProfileRegistry.registerProfile({
      id: "niop-mock-profile",
      providerId: "mock-llm",
      modelVersion: "mock-1.0",
      mode: "mock",
      maxOutputTokens: 1024,
      status: "active",
    });

    const validationPorts: AgentManifestValidationPorts = {
      schemaRegistry,
      modelProfileRegistry,
      promptRegistry,
      capabilityCatalog: { hasCapability: (c) => c === "knowledge.query" },
      permissionCatalog: { hasPermission: (p) => p === "knowledge.read" },
      toolCatalog: { hasTool: (t) => t === "knowledge.search" },
    };

    const agentCatalog = new AgentCatalogRegistry({
      authorizationService: rbacAuth,
      validationPorts,
    });

    const governedAgentManifest: GovernedAgentManifestEnvelope = {
      ...rawAgentManifest,
      description: rawAgentManifest.purpose,
      modelProfileRef: "niop-mock-profile",
      promptId: "knowledge-qa",
      promptVersion: "1.0.0",
      maxInputBytes: 1024,
      maxOutputBytes: 2048,
      maxTokens: 512,
      concurrencyBudget: 4,
    };

    const completeSpy = vi.fn(async () => ({
      providerId: "mock-llm",
      modelVersion: "mock-1.0",
      mode: "mock" as const,
      structuredOutput: {
        summary: "Leave policy summary",
        proposedToolCalls: [{ toolId: "knowledge.search", input: { query: "leave policy" } }],
      },
      inputTokens: 20,
      outputTokens: 30,
    }));
    const mockAdapter: ModelAdapterPort = {
      providerId: "mock-llm",
      mode: "mock",
      complete: completeSpy,
    };

    const runtime = new BoundedAgentRuntime({
      catalog: agentCatalog,
      trustedContextVerifier: agentContextBoundary.verifier,
      authorizationService: rbacAuth,
      entitlementService: entitlements,
      requireModuleEntitlement: true,
      schemaRegistry,
      promptRegistry,
      modelProfileRegistry,
      modelAdapters: new Map([["mock-llm", mockAdapter]]),
    });

    // Default boundary without extra options still requires sealed M1-02 authentication provenance.
    const defaultBoundary = createTrustedTenantContextBoundary();
    expect(() =>
      defaultBoundary.issueFromAuthenticationResult({
        authenticated: true,
        principal: {
          actorId: "u_emp_a",
          subject: "sub-emp-a",
          provider: "dev-simulator",
          status: "active",
          mfaStatus: "none",
        },
        externalIdentity: {
          id: "ext-fake",
          provider: "dev-simulator",
          providerSubject: "sub-emp-a",
          actorId: "u_emp_a",
          tenantInstallationId: "inst-a",
          verifiedAt: "2026-12-01T00:00:00Z",
          status: "active",
        },
        tenantContext: makeCtx("u_emp_a", "tenant_a", "corr-forged"),
        mfaStatus: "none",
      })
    ).toThrow("untrusted_authentication_context");

    // Unsealed plain object cannot bypass trusted server-derived context provenance.
    const unsealedDenied = await runtime.invoke({
      tenantContext: makeCtx("u_emp_a", "tenant_a", "corr-forged"),
      agentId: "knowledge-agent",
      moduleId: "knowledge-assistant",
      input: { question: "What is leave policy?" },
      allowedToolIds: ["knowledge.search"],
    });
    expect(unsealedDenied).toEqual({ status: "refused", reasonCode: "untrusted_tenant_context" });
    expect(completeSpy).toHaveBeenCalledTimes(0);

    // 1. Before agent enablement & module entitlement -> refused with 0 adapter calls.
    await agentCatalog.registerVersion(platRegCtx, governedAgentManifest);
    const beforeEnable = await runtime.invoke({
      tenantContext: empACtx,
      agentId: "knowledge-agent",
      moduleId: "knowledge-assistant",
      input: { question: "What is leave policy?" },
      allowedToolIds: ["knowledge.search"],
    });
    expect(beforeEnable).toEqual({ status: "refused", reasonCode: "agent_not_enabled:draft" });
    expect(completeSpy).toHaveBeenCalledTimes(0);

    // Enable agent in catalog, still missing module entitlement for tenant_a -> refused with 0 adapter calls!
    await agentCatalog.transitionLifecycle(platRegCtx, "knowledge-agent", "0.1.0", "pending_review", "sub");
    await agentCatalog.transitionLifecycle(platRevCtx, "knowledge-agent", "0.1.0", "approved", "app");
    await agentCatalog.transitionLifecycle(platRevCtx, "knowledge-agent", "0.1.0", "enabled", "en");

    const beforeEntitlement = await runtime.invoke({
      tenantContext: empACtx,
      agentId: "knowledge-agent",
      moduleId: "knowledge-assistant",
      input: { question: "What is leave policy?" },
      allowedToolIds: ["knowledge.search"],
    });
    expect(beforeEntitlement).toEqual({ status: "refused", reasonCode: "organization_entitlement_missing" });
    expect(completeSpy).toHaveBeenCalledTimes(0);

    // Publish, entitle, install & enable knowledge-assistant for tenant_a.
    await moduleCatalog.registerVersion(platRegCtx, { ...knowledgeModuleManifest, status: "draft" });
    await moduleCatalog.transitionLifecycle(platRegCtx, "knowledge-assistant", "0.1.0", "pending_review", "sub");
    await moduleCatalog.transitionLifecycle(platRevCtx, "knowledge-assistant", "0.1.0", "approved", "app");
    const ent = await entitlements.requestEntitlement(reqACtx, {
      targetTenantId: "tenant_a",
      moduleId: "knowledge-assistant",
      moduleVersionConstraint: "^0.1.0",
      grantedCapabilities: ["knowledge.query"],
      reason: "Enable for test",
    });
    await entitlements.transitionEntitlement(ownerACtx, "tenant_a", ent.id, "under_review", "rev");
    await entitlements.transitionEntitlement(ownerACtx, "tenant_a", ent.id, "approved", "app");
    await entitlements.transitionEntitlement(ownerACtx, "tenant_a", ent.id, "provisioning", "prov");
    await entitlements.transitionEntitlement(ownerACtx, "tenant_a", ent.id, "enabled", "en");
    await moduleLifecycle.installForTenant(ownerACtx, "tenant_a", "knowledge-assistant");
    await moduleLifecycle.enableForTenant(ownerACtx, "tenant_a", "knowledge-assistant");

    // 2. Tenant B employee (has knowledge.read role, lacks entitlement) -> refused with 0 adapter calls!
    const tenantBDenied = await runtime.invoke({
      tenantContext: empBCtx,
      agentId: "knowledge-agent",
      moduleId: "knowledge-assistant",
      input: { question: "What is leave policy?" },
      allowedToolIds: ["knowledge.search"],
    });
    expect(tenantBDenied).toEqual({ status: "refused", reasonCode: "organization_entitlement_missing" });
    expect(completeSpy).toHaveBeenCalledTimes(0);

    // 3. Authorized + entitled Tenant A employee executes cleanly in explicit mock mode with tool proposal only.
    const ok = await runtime.invoke({
      tenantContext: empACtx,
      agentId: "knowledge-agent",
      moduleId: "knowledge-assistant",
      input: { question: "What is leave policy?" },
      allowedToolIds: ["knowledge.search"],
    });
    expect(ok.status).toBe("completed");
    expect(ok.reasonCode).toBe("completed_mock");
    expect(ok.metadata?.mode).toBe("mock");
    expect(ok.proposedToolCalls).toEqual([{ toolId: "knowledge.search", input: { query: "leave policy" } }]);
    expect(completeSpy).toHaveBeenCalledTimes(1);
  });
});
