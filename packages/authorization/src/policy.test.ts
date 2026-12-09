import { describe, it, expect } from "vitest";
import type { TenantContext } from "@niop/core-contracts";
import { InMemoryRbacDirectory } from "./rbac.js";
import { ContextualPolicyEvaluator, RbacAuthorizationService } from "./policy.js";

describe("M1-03 ContextualPolicyEvaluator & RbacAuthorizationService", () => {
  const approverCtx: TenantContext = {
    tenantId: "tenant_a",
    actorId: "u_manager",
    roles: [],
    channel: "web",
    correlationId: "corr-pol-1",
  };

  function makeService(options: {
    entitled?: boolean;
    denyChannel?: string;
    mfaRoles?: string[];
  } = {}) {
    const rbac = new InMemoryRbacDirectory({
      permissions: [
        { id: "workflow.approve", resource: "workflow", action: "approve", description: "Approve workflow" },
        { id: "documents.export", resource: "documents", action: "export", description: "Export doc" },
      ],
      roles: [
        {
          id: "role_approver",
          scope: "tenant",
          name: "Approver",
          description: "Approve requests",
          isSystem: true,
          status: "active",
        },
        {
          id: "role_org_admin",
          scope: "tenant",
          name: "Org Admin",
          description: "Privileged admin",
          isSystem: true,
          status: "active",
        },
      ],
      rolePermissions: [
        { roleId: "role_approver", permissionId: "workflow.approve" },
        { roleId: "role_org_admin", permissionId: "documents.export" },
      ],
      assignments: [
        {
          id: "ra_mgr_approver",
          tenantId: "tenant_a",
          userId: "u_manager",
          roleId: "role_approver",
          scopeType: "tenant",
          assignedBy: "u_admin",
          assignedAt: "2026-12-01T00:00:00Z",
        },
        {
          id: "ra_mgr_admin",
          tenantId: "tenant_a",
          userId: "u_manager",
          roleId: "role_org_admin",
          scopeType: "tenant",
          assignedBy: "u_admin",
          assignedAt: "2026-12-01T00:00:00Z",
        },
      ],
    });

    const rules = [
      ...(options.mfaRoles
        ? [{ id: "rule_priv_mfa", effect: "allow" as const, requireMfaForRoles: options.mfaRoles }]
        : []),
      ...(options.denyChannel
        ? [
            {
              id: "rule_deny_channel",
              effect: "deny" as const,
              channels: [options.denyChannel],
              reason: "channel_not_allowed",
            },
          ]
        : []),
    ];

    return new RbacAuthorizationService({
      rbac,
      policyEvaluator: new ContextualPolicyEvaluator(rules),
      entitlementService:
        options.entitled === undefined
          ? undefined
          : {
              async isEntitled() {
                return options.entitled ?? false;
              },
            },
    });
  }

  it("enforces separation of duties and denies self-approval even when actor holds approval permission", async () => {
    const service = makeService();

    const selfApproval = await service.authorize({
      tenantContext: approverCtx,
      action: "workflow.approve",
      resourceTenantId: "tenant_a",
      requestedBy: "u_manager",
      approverId: "u_manager",
      riskLevel: "high_impact",
    });
    expect(selfApproval.allowed).toBe(false);
    expect(selfApproval.reason).toBe("self_approval_forbidden");

    const distinctApprover = await service.authorize({
      tenantContext: approverCtx,
      action: "workflow.approve",
      resourceTenantId: "tenant_a",
      requestedBy: "u_employee",
      approverId: "u_manager",
      riskLevel: "high_impact",
    });
    expect(distinctApprover.allowed).toBe(true);
    expect(distinctApprover.requiresApproval).toBe(true);
    expect(distinctApprover.obligations).toContain("require_human_approval");
  });

  it("enforces MFA assurance on privileged roles and explicit deny policy overrides", async () => {
    const mfaService = makeService({ mfaRoles: ["role_org_admin"] });

    const withoutMfa = await mfaService.authorize({
      tenantContext: approverCtx,
      action: "documents.export",
      resourceTenantId: "tenant_a",
      mfaAssurance: "none",
    });
    expect(withoutMfa.allowed).toBe(false);
    expect(withoutMfa.reason).toBe("mfa_required");

    const withMfa = await mfaService.authorize({
      tenantContext: approverCtx,
      action: "documents.export",
      resourceTenantId: "tenant_a",
      mfaAssurance: "verified",
    });
    expect(withMfa.allowed).toBe(true);

    const channelDeniedService = makeService({ denyChannel: "untrusted_webhook" });
    const channelDenied = await channelDeniedService.authorize({
      tenantContext: { ...approverCtx, channel: "untrusted_webhook" },
      action: "documents.export",
      resourceTenantId: "tenant_a",
    });
    expect(channelDenied.allowed).toBe(false);
    expect(channelDenied.reason).toBe("channel_not_allowed");
  });

  it("keeps tenant entitlement strictly independent from user RBAC permissions", async () => {
    // User HAS permission, tenant LACKS entitlement -> denied.
    const unentitledService = makeService({ entitled: false });
    const unentitledRes = await unentitledService.authorize({
      tenantContext: approverCtx,
      action: "documents.export",
      resourceTenantId: "tenant_a",
      attributes: { moduleId: "doc-intel", capability: "documents.export" },
    });
    expect(unentitledRes.allowed).toBe(false);
    expect(unentitledRes.reason).toBe("organization_entitlement_missing");
    expect(unentitledRes.reasonCode).toBe("capability_not_enabled");

    // Tenant HAS entitlement, user LACKS permission -> denied.
    const entitledNoPermService = makeService({ entitled: true });
    const noPermRes = await entitledNoPermService.authorize({
      tenantContext: { ...approverCtx, actorId: "u_without_roles" },
      action: "documents.export",
      resourceTenantId: "tenant_a",
      attributes: { moduleId: "doc-intel", capability: "documents.export" },
    });
    expect(noPermRes.allowed).toBe(false);
    expect(noPermRes.reason).toBe("missing_permission");
    expect(noPermRes.reasonCode).toBe("permission_denied");

    // Both tenant entitlement AND user RBAC permission present -> allowed.
    const allowedRes = await entitledNoPermService.authorize({
      tenantContext: approverCtx,
      action: "documents.export",
      resourceTenantId: "tenant_a",
      attributes: { moduleId: "doc-intel", capability: "documents.export" },
    });
    expect(allowedRes.allowed).toBe(true);
  });
});
