import { describe, it, expect } from "vitest";
import type { PolicyEvaluationContext, TenantContext } from "@niop/core-contracts";
import { InMemoryRbacDirectory } from "./rbac.js";
import {
  ContextualPolicyEvaluator,
  RbacAuthorizationService,
  type ContextualPolicyEvaluatorOptions,
} from "./policy.js";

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
    exceptionalSelfApprovalPolicies?: ContextualPolicyEvaluatorOptions["exceptionalSelfApprovalPolicies"];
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
      policyEvaluator: new ContextualPolicyEvaluator({
        rules,
        exceptionalSelfApprovalPolicies: options.exceptionalSelfApprovalPolicies,
      }),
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

  it("derives approver from authenticated actor context and blocks forged approverId and caller self-approval bypass", async () => {
    const service = makeService();

    // Self-approval denied by default.
    const selfApproval = await service.authorize({
      tenantContext: approverCtx,
      action: "workflow.approve",
      resourceTenantId: "tenant_a",
      requestedBy: "u_manager",
      riskLevel: "high_impact",
    });
    expect(selfApproval.allowed).toBe(false);
    expect(selfApproval.reason).toBe("self_approval_forbidden");

    // Untrusted caller forging approverId to impersonate another user is denied.
    const forgedApprover = await service.authorize({
      tenantContext: approverCtx,
      action: "workflow.approve",
      resourceTenantId: "tenant_a",
      requestedBy: "u_manager",
      riskLevel: "high_impact",
      ...({ approverId: "u_other_person" } as Record<string, unknown>),
    } as PolicyEvaluationContext);
    expect(forgedApprover.allowed).toBe(false);
    expect(forgedApprover.reason).toBe("forged_approver_identity_forbidden");

    // Caller attempting to enable allowSelfApproval directly on input or attributes is denied.
    const callerSelfBypass = await service.authorize({
      tenantContext: approverCtx,
      action: "workflow.approve",
      resourceTenantId: "tenant_a",
      requestedBy: "u_manager",
      riskLevel: "high_impact",
      ...({ allowSelfApproval: true } as Record<string, unknown>),
    } as PolicyEvaluationContext);
    expect(callerSelfBypass.allowed).toBe(false);
    expect(callerSelfBypass.reason).toBe("caller_self_approval_bypass_forbidden");

    const attrSelfBypass = await service.authorize({
      tenantContext: approverCtx,
      action: "workflow.approve",
      resourceTenantId: "tenant_a",
      requestedBy: "u_manager",
      riskLevel: "high_impact",
      attributes: { allowSelfApproval: true },
    });
    expect(attrSelfBypass.allowed).toBe(false);
    expect(attrSelfBypass.reason).toBe("caller_self_approval_bypass_forbidden");

    // Distinct authenticated approver succeeds with human-approval obligation.
    const distinctApprover = await service.authorize({
      tenantContext: approverCtx,
      action: "workflow.approve",
      resourceTenantId: "tenant_a",
      requestedBy: "u_employee",
      riskLevel: "high_impact",
    });
    expect(distinctApprover.allowed).toBe(true);
    expect(distinctApprover.requiresApproval).toBe(true);
    expect(distinctApprover.obligations).toContain("require_human_approval");
  });

  it("supports separately configured, scoped, immutable exceptional self-approval policy only", async () => {
    const actorList = ["u_manager"];
    const policyInput = {
      id: "exc_breakglass_manager",
      tenantId: "tenant_a",
      action: "workflow.approve",
      authorizedActorIds: actorList,
      resourceTypes: ["workflow"],
      reason: "Owner-approved breakglass exception",
    };
    const evaluator = new ContextualPolicyEvaluator({
      exceptionalSelfApprovalPolicies: [policyInput],
    });

    // Post-initialization mutation of caller arrays/objects cannot alter evaluator config.
    actorList.push("u_attacker");
    policyInput.tenantId = "tenant_b";

    // Internal frozen configuration also resists direct runtime mutation attempts.
    const internalPolicies = (
      evaluator as unknown as {
        exceptionalSelfApprovalPolicies: readonly { authorizedActorIds: string[]; tenantId: string }[];
      }
    ).exceptionalSelfApprovalPolicies;
    expect(Object.isFrozen(internalPolicies)).toBe(true);
    expect(Object.isFrozen(internalPolicies[0])).toBe(true);
    expect(Object.isFrozen(internalPolicies[0]!.authorizedActorIds)).toBe(true);
    expect(() => {
      internalPolicies[0]!.authorizedActorIds.push("u_attacker");
    }).toThrow(TypeError);
    expect(() => {
      internalPolicies[0]!.tenantId = "tenant_b";
    }).toThrow(TypeError);

    const service = makeService({
      exceptionalSelfApprovalPolicies: [
        {
          id: "exc_breakglass_manager",
          tenantId: "tenant_a",
          action: "workflow.approve",
          authorizedActorIds: ["u_manager"],
          resourceTypes: ["workflow"],
          reason: "Owner-approved breakglass exception",
        },
      ],
    });

    const authorizedException = await service.authorize({
      tenantContext: approverCtx,
      action: "workflow.approve",
      resourceType: "workflow",
      resourceTenantId: "tenant_a",
      requestedBy: "u_manager",
      riskLevel: "high_impact",
    });
    expect(authorizedException.allowed).toBe(true);
    expect(authorizedException.policyIds).toContain("exc_breakglass_manager");
    expect(authorizedException.obligations).toContain("exceptional_self_approval_audited");

    // Wrong action is still denied even for the listed actor.
    const wrongAction = await service.authorize({
      tenantContext: approverCtx,
      action: "documents.export",
      resourceType: "workflow",
      resourceTenantId: "tenant_a",
      requestedBy: "u_manager",
    });
    expect(wrongAction.allowed).toBe(false);
    expect(wrongAction.reason).toBe("self_approval_forbidden");

    // Out-of-scope resourceType is denied.
    const wrongResourceType = await service.authorize({
      tenantContext: approverCtx,
      action: "workflow.approve",
      resourceType: "document",
      resourceTenantId: "tenant_a",
      requestedBy: "u_manager",
    });
    expect(wrongResourceType.allowed).toBe(false);
    expect(wrongResourceType.reason).toBe("self_approval_forbidden");

    // Out-of-scope tenant (policy scoped to tenant_a cannot authorize self-approval in tenant_b) is denied.
    const wrongTenantDecision = await evaluator.evaluate({
      tenantContext: { ...approverCtx, tenantId: "tenant_b" },
      action: "workflow.approve",
      resourceType: "workflow",
      resourceTenantId: "tenant_b",
      requestedBy: "u_manager",
    });
    expect(wrongTenantDecision.allowed).toBe(false);
    expect(wrongTenantDecision.reason).toBe("self_approval_forbidden");

    // Mutated caller actorList cannot bypass policy.
    const attackerDecision = await evaluator.evaluate({
      tenantContext: { ...approverCtx, actorId: "u_attacker" },
      action: "workflow.approve",
      resourceType: "workflow",
      resourceTenantId: "tenant_a",
      requestedBy: "u_attacker",
    });
    expect(attackerDecision.allowed).toBe(false);
    expect(attackerDecision.reason).toBe("self_approval_forbidden");

    // Invalid empty tenantId on exceptional policy rejected at initialization.
    expect(
      () =>
        new ContextualPolicyEvaluator({
          exceptionalSelfApprovalPolicies: [
            {
              id: "exc_invalid",
              tenantId: "   ",
              action: "workflow.approve",
              authorizedActorIds: ["u_manager"],
              reason: "Invalid",
            },
          ],
        })
    ).toThrow("invalid_exceptional_self_approval_policy");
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
