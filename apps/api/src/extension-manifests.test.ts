import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { describe, it, expect, vi } from "vitest";
import type { ModuleManifest, TenantContext } from "@niop/core-contracts";
import {
  ExtensionCatalogRegistry,
  ExtensionLifecycleService,
  TenantEntitlementManager,
  validateExtensionManifest,
  validateManifestStructure,
} from "@niop/module-sdk";
import {
  ContextualPolicyEvaluator,
  InMemoryAuditSink,
  InMemoryRbacDirectory,
  RbacAuthorizationService,
} from "@niop/authorization";
import { PlatformOrchestrator } from "@niop/platform-orchestrator";

const THIS_DIR = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(THIS_DIR, "../../..");

function readJson<T>(relativePath: string): T {
  const fullPath = path.join(REPO_ROOT, relativePath);
  return JSON.parse(fs.readFileSync(fullPath, "utf8")) as T;
}

describe("M1-04 NIOP module manifest validation & end-to-end readiness (ENT-001/002, MOD-001/002)", () => {
  const repoAgents = new Set(
    fs
      .readdirSync(path.join(REPO_ROOT, "agents"), { withFileTypes: true })
      .filter((d) => d.isDirectory() && fs.existsSync(path.join(REPO_ROOT, "agents", d.name, "agent.json")))
      .map((d) => d.name)
  );
  const repoWorkflows = new Set(
    fs
      .readdirSync(path.join(REPO_ROOT, "workflows"), { withFileTypes: true })
      .filter(
        (d) => d.isDirectory() && fs.existsSync(path.join(REPO_ROOT, "workflows", d.name, "workflow.json"))
      )
      .map((d) => d.name)
  );
  const repoModules = fs
    .readdirSync(path.join(REPO_ROOT, "modules"), { withFileTypes: true })
    .filter((d) => d.isDirectory())
    .map((d) => d.name);

  const registeredCapabilities = new Set([
    "knowledge.query",
    "knowledge.source.manage",
    "documents.upload",
    "documents.extract",
    "documents.review",
    "helpdesk.ticket.triage",
    "helpdesk.ticket.create",
    "helpdesk.ticket.read",
    "helpdesk.ticket.assign",
  ]);

  const registeredPermissions = new Set([
    "knowledge.read",
    "knowledge.source.manage",
    "documents.upload",
    "documents.extract",
    "documents.review",
    "helpdesk.ticket.triage",
    "helpdesk.ticket.create",
    "helpdesk.ticket.read",
    "helpdesk.ticket.assign",
  ]);

  const repoValidationPorts = {
    capabilityCatalog: {
      hasCapability: (id: string) => registeredCapabilities.has(id),
    },
    permissionCatalog: {
      hasPermission: (id: string) => registeredPermissions.has(id),
    },
    agentResolver: {
      hasApprovedAgent: (agentId: string) => repoAgents.has(agentId),
    },
    workflowResolver: {
      hasApprovedWorkflow: (wfId: string) => repoWorkflows.has(wfId),
    },
  };

  it("validates knowledge-assistant, document-intelligence, and it-helpdesk manifests as approved M1-10 definitions and fails closed on missing dependencies", async () => {
    // OD-04 / OD-05: Workflow/Approvals are shared platform workflows, not separate installable modules.
    expect(repoModules.sort()).toEqual(["document-intelligence", "it-helpdesk", "knowledge-assistant"]);

    const knowledgeManifest = readJson<ModuleManifest>("modules/knowledge-assistant/module.json");
    const docIntelManifest = readJson<ModuleManifest>("modules/document-intelligence/module.json");
    const helpdeskManifest = readJson<ModuleManifest>("modules/it-helpdesk/module.json");

    expect(knowledgeManifest.status).toBe("approved");
    expect(docIntelManifest.status).toBe("approved");
    expect(helpdeskManifest.status).toBe("approved");

    expect(validateManifestStructure(knowledgeManifest).valid).toBe(true);
    expect(validateManifestStructure(docIntelManifest).valid).toBe(true);
    expect(validateManifestStructure(helpdeskManifest).valid).toBe(true);

    // All three installable NIOP modules now pass capability, permission, agent, and workflow resolution.
    const knowledgeValidation = await validateExtensionManifest(knowledgeManifest, repoValidationPorts);
    expect(knowledgeValidation.valid).toBe(true);

    const docValidation = await validateExtensionManifest(docIntelManifest, repoValidationPorts);
    expect(docValidation.valid).toBe(true);

    const helpdeskValidation = await validateExtensionManifest(helpdeskManifest, repoValidationPorts);
    expect(helpdeskValidation.valid).toBe(true);

    // Negative check: missing required agent or self-grant field still fails closed.
    const brokenManifest: ModuleManifest = {
      ...helpdeskManifest,
      requiredAgents: ["nonexistent-agent"],
    };
    const brokenResult = await validateExtensionManifest(brokenManifest, repoValidationPorts);
    expect(brokenResult.valid).toBe(false);
    expect(brokenResult.errors).toContain("unknown_agent_reference:nonexistent-agent");

    const selfGrantResult = await validateExtensionManifest(
      { ...knowledgeManifest, autoApprove: true } as unknown as ModuleManifest,
      repoValidationPorts
    );
    expect(selfGrantResult.valid).toBe(false);
    expect(selfGrantResult.errors).toContain("forbidden_self_grant_field:autoApprove");
  });

  it("never treats manifest status as runtime readiness and enforces real M1-03 RBAC + M1-04 entitlement/lifecycle + orchestrator gating", async () => {
    const knowledgeManifest = readJson<ModuleManifest>("modules/knowledge-assistant/module.json");
    expect(knowledgeManifest.status).toBe("approved");

    const rbac = new InMemoryRbacDirectory({
      permissions: [
        { id: "module.catalog.register", resource: "module_catalog", action: "register", description: "Register" },
        { id: "module.catalog.submit", resource: "module_catalog", action: "submit", description: "Submit" },
        { id: "module.catalog.approve", resource: "module_catalog", action: "approve", description: "Approve" },
        { id: "module.catalog.suspend", resource: "module_catalog", action: "suspend", description: "Suspend" },
        { id: "module.entitlement.request", resource: "entitlement", action: "request", description: "Request" },
        { id: "module.entitlement.review", resource: "entitlement", action: "review", description: "Review" },
        { id: "module.entitlement.provision", resource: "entitlement", action: "provision", description: "Provision" },
        { id: "module.entitlement.enable", resource: "entitlement", action: "enable", description: "Enable" },
        { id: "module.install", resource: "module", action: "install", description: "Install" },
        { id: "module.enable", resource: "module", action: "enable", description: "Enable" },
        { id: "module.suspend", resource: "module", action: "suspend", description: "Suspend" },
        { id: "knowledge.read", resource: "knowledge", action: "read", description: "Use knowledge" },
      ],
      roles: [
        { id: "r_plat_reg", scope: "platform", name: "Catalog Registrar", description: "Reg", isSystem: true, status: "active" },
        { id: "r_plat_rev", scope: "platform", name: "Catalog Reviewer", description: "Rev", isSystem: true, status: "active" },
        { id: "r_ten_req", scope: "tenant", name: "Tenant Requester", description: "Req", isSystem: false, status: "active" },
        { id: "r_ten_own", scope: "tenant", name: "Tenant Owner", description: "Own", isSystem: true, status: "active" },
        { id: "r_ten_emp", scope: "tenant", name: "Employee", description: "Emp", isSystem: false, status: "active" },
      ],
      rolePermissions: [
        { roleId: "r_plat_reg", permissionId: "module.catalog.register" },
        { roleId: "r_plat_reg", permissionId: "module.catalog.submit" },
        { roleId: "r_plat_reg", permissionId: "module.catalog.suspend" },
        { roleId: "r_plat_rev", permissionId: "module.catalog.approve" },
        { roleId: "r_ten_req", permissionId: "module.entitlement.request" },
        { roleId: "r_ten_own", permissionId: "module.entitlement.review" },
        { roleId: "r_ten_own", permissionId: "module.entitlement.provision" },
        { roleId: "r_ten_own", permissionId: "module.entitlement.enable" },
        { roleId: "r_ten_own", permissionId: "module.install" },
        { roleId: "r_ten_own", permissionId: "module.enable" },
        { roleId: "r_ten_own", permissionId: "module.suspend" },
        { roleId: "r_ten_emp", permissionId: "knowledge.read" },
      ],
      assignments: [
        { id: "a1", userId: "u_plat_reg", roleId: "r_plat_reg", scopeType: "platform", assignedBy: "boot", assignedAt: "2026-12-01T00:00:00Z" },
        { id: "a2", userId: "u_plat_rev", roleId: "r_plat_rev", scopeType: "platform", assignedBy: "boot", assignedAt: "2026-12-01T00:00:00Z" },
        { id: "a3", tenantId: "tenant_a", userId: "u_req_a", roleId: "r_ten_req", scopeType: "tenant", assignedBy: "boot", assignedAt: "2026-12-01T00:00:00Z" },
        { id: "a4", tenantId: "tenant_a", userId: "u_owner_a", roleId: "r_ten_own", scopeType: "tenant", assignedBy: "boot", assignedAt: "2026-12-01T00:00:00Z" },
        { id: "a5", tenantId: "tenant_a", userId: "u_emp_a", roleId: "r_ten_emp", scopeType: "tenant", assignedBy: "boot", assignedAt: "2026-12-01T00:00:00Z" },
      ],
    });

    const authService = new RbacAuthorizationService({
      rbac,
      policyEvaluator: new ContextualPolicyEvaluator(),
    });
    const auditSink = new InMemoryAuditSink();

    const catalog = new ExtensionCatalogRegistry({
      authorizationService: authService,
      validationPorts: repoValidationPorts,
      auditSink,
    });
    const entitlements = new TenantEntitlementManager({
      catalog,
      authorizationService: authService,
      auditSink,
    });
    const lifecycle = new ExtensionLifecycleService({
      catalog,
      entitlementService: entitlements,
      authorizationService: authService,
      validationPorts: repoValidationPorts,
      auditSink,
    });
    entitlements.setInstalledVersionProvider((t, m) => lifecycle.getInstalledVersion(t, m));

    const platRegCtx: TenantContext = { tenantId: "org_platform", actorId: "u_plat_reg", roles: [], channel: "web", correlationId: "c1" };
    const platRevCtx: TenantContext = { tenantId: "org_platform", actorId: "u_plat_rev", roles: [], channel: "web", correlationId: "c2" };
    const reqACtx: TenantContext = { tenantId: "tenant_a", actorId: "u_req_a", roles: [], channel: "web", correlationId: "c3" };
    const ownerACtx: TenantContext = { tenantId: "tenant_a", actorId: "u_owner_a", roles: [], channel: "web", correlationId: "c4" };
    const empACtx: TenantContext = { tenantId: "tenant_a", actorId: "u_emp_a", roles: [], channel: "web", correlationId: "c5" };
    const ownerBCtx: TenantContext = { tenantId: "tenant_b", actorId: "u_owner_b", roles: [], channel: "web", correlationId: "c6" };

    const executeSpy = vi.fn().mockResolvedValue({ executionId: "exec-1" });
    const orchestrator = new PlatformOrchestrator({
      classify: async () => ({ moduleId: "knowledge-assistant", capability: "knowledge.query", confidence: 0.95 }),
      isEntitled: (t, m, c) => entitlements.isEntitled(t, m, c),
      isModuleEnabled: async (t, m) => (await lifecycle.checkReadiness({ ...empACtx, tenantId: t }, m)).ready,
      isIntegrationReady: async () => true,
      authorize: (ctx, perm) =>
        new RbacAuthorizationService({
          rbac,
          entitlementService: entitlements,
        }).authorize({
          tenantContext: ctx,
          action: perm,
          resourceTenantId: ctx.tenantId,
          attributes: { moduleId: "knowledge-assistant", capability: "knowledge.query" },
        }),
      execute: executeSpy,
      recordDenied: async () => {},
    });

    // Before catalog/entitlement/activation: employee HAS permission, yet module is denied with ZERO execution.
    expect((await lifecycle.checkReadiness(empACtx, "knowledge-assistant")).ready).toBe(false);
    const preEnable = await orchestrator.handle(empACtx, "Check policy", "knowledge.read");
    expect(preEnable).toEqual({ status: "denied", reason: "organization_entitlement_missing" });
    expect(executeSpy).toHaveBeenCalledTimes(0);

    // Tenant owner cannot register or approve platform catalog versions.
    await expect(
      catalog.registerVersion(ownerACtx, { ...knowledgeManifest, status: "draft" })
    ).rejects.toThrow("authorization_denied:missing_permission");

    // Publish knowledge-assistant -> request & enable entitlement -> install & enable for tenant_a.
    await catalog.registerVersion(platRegCtx, { ...knowledgeManifest, status: "draft" });
    await catalog.transitionLifecycle(platRegCtx, "knowledge-assistant", "0.1.0", "pending_review", "submit");
    await catalog.transitionLifecycle(platRevCtx, "knowledge-assistant", "0.1.0", "approved", "approve");

    const ent = await entitlements.requestEntitlement(reqACtx, {
      targetTenantId: "tenant_a",
      moduleId: "knowledge-assistant",
      moduleVersionConstraint: "^0.1.0",
      grantedCapabilities: ["knowledge.query"],
      reason: "Enable knowledge assistant for tenant_a",
    });
    await entitlements.transitionEntitlement(ownerACtx, "tenant_a", ent.id, "under_review", "review");
    await entitlements.transitionEntitlement(ownerACtx, "tenant_a", ent.id, "approved", "approve");
    await entitlements.transitionEntitlement(ownerACtx, "tenant_a", ent.id, "provisioning", "provision");
    await entitlements.transitionEntitlement(ownerACtx, "tenant_a", ent.id, "enabled", "enable");

    await lifecycle.installForTenant(ownerACtx, "tenant_a", "knowledge-assistant");
    await lifecycle.enableForTenant(ownerACtx, "tenant_a", "knowledge-assistant");

    // Tenant A ready & succeeds; Tenant B remains completely unentitled & denied!
    expect(await lifecycle.checkReadiness(empACtx, "knowledge-assistant", "knowledge.query")).toEqual({
      ready: true,
      reasonCode: "ready",
    });
    expect(await lifecycle.checkReadiness(ownerBCtx, "knowledge-assistant")).toEqual({
      ready: false,
      reasonCode: "organization_entitlement_missing",
    });

    const allowed = await orchestrator.handle(empACtx, "Check policy", "knowledge.read");
    expect(allowed).toEqual({ status: "accepted", executionId: "exec-1" });
    expect(executeSpy).toHaveBeenCalledTimes(1);

    // Unentitled capability in installed manifest is denied.
    expect(await lifecycle.checkReadiness(empACtx, "knowledge-assistant", "knowledge.source.manage")).toEqual({
      ready: false,
      reasonCode: "capability_not_entitled",
    });

    // Suspending extension immediately blocks orchestrator without invoking execute again.
    await lifecycle.suspendForTenant(ownerACtx, "tenant_a", "knowledge-assistant", "audit pause");
    const afterSuspend = await orchestrator.handle(empACtx, "Check policy", "knowledge.read");
    expect(afterSuspend).toEqual({ status: "denied", reason: "module_disabled" });
    expect(executeSpy).toHaveBeenCalledTimes(1);
    expect(auditSink.getEvents().length).toBeGreaterThanOrEqual(9);
  });
});
