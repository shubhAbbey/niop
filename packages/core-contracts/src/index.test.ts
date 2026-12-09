import { describe, it, expect } from "vitest";
import {
  createApiErrorEnvelope,
  findForbiddenSecurityFields,
  normalizeCursorLimit,
  type TenantContext,
  type ModuleManifest,
  type RequestEnvelope,
  type Principal,
  type IdentityProviderPort,
  type TenantContextResolverPort,
  type ApprovalRequest,
  type AuditEvent,
  type NotificationProviderPort,
  type ToolRegistryPort,
  type ToolExecutionBrokerPort,
  type ToolExecutionRequest,
  type ToolExecutionResult,
  type RoleDefinition,
  type PermissionDefinition,
  type RolePermission,
  type RoleAssignment,
  type PolicyRule,
} from "./index.js";

describe("core contracts", () => {
  it("allows typed tenant context and module manifests", () => {
    const tenant: TenantContext = {
      tenantId: "t1",
      actorId: "u1",
      roles: [],
      channel: "web",
      correlationId: "r1",
    };
    const module: ModuleManifest = {
      id: "m1",
      version: "1.0.0",
      name: "M",
      description: "D",
      capabilities: ["m.read"],
      requiredPermissions: ["m.read"],
      requiredIntegrations: [],
      requiredAgents: ["a1"],
      requiredWorkflows: ["w1"],
      status: "approved",
    };
    expect(tenant.tenantId).toBe("t1");
    expect(module.capabilities[0]).toBe("m.read");
    expect(module.requiredAgents).toEqual(["a1"]);
  });

  it("detects forbidden caller-supplied security fields on untrusted request payloads", () => {
    expect(findForbiddenSecurityFields({ channel: "web", text: "hello" })).toEqual([]);
    expect(
      findForbiddenSecurityFields({
        channel: "web",
        text: "hello",
        tenantId: "forged",
        actorId: "admin",
        isApproved: true,
      })
    ).toEqual(["tenantId", "actorId", "isApproved"]);
    expect(findForbiddenSecurityFields(null)).toEqual([]);
  });

  it("builds standard API error envelopes and normalizes cursor limits", () => {
    const err = createApiErrorEnvelope("permission_denied", "Denied", "corr-1", [
      { field: "capability", issue: "missing_grant" },
    ]);
    expect(err.error.code).toBe("permission_denied");
    expect(err.error.correlationId).toBe("corr-1");
    expect(err.error.details).toHaveLength(1);

    expect(normalizeCursorLimit()).toBe(25);
    expect(normalizeCursorLimit(0)).toBe(1);
    expect(normalizeCursorLimit(500)).toBe(100);
    expect(normalizeCursorLimit(42.9)).toBe(42);
  });

  it("supports provider-neutral identity, approval, envelope, audit, and notification ports", () => {
    const envelope: RequestEnvelope = {
      requestId: "req-1",
      channel: "web",
      externalActorRef: "ext-1",
      installationRef: "inst-1",
      text: "Check status",
      attachmentRefs: [],
      receivedAt: "2026-12-09T00:00:00Z",
      correlationId: "corr-1",
    };
    const principal: Principal = {
      actorId: "u1",
      subject: "sub-1",
      provider: "oidc",
      status: "active",
      mfaStatus: "verified",
    };
    const approval: ApprovalRequest = {
      id: "apr-1",
      tenantId: "t1",
      executionId: "exec-1",
      actionRef: "tool:export",
      actionDigest: "sha256:abc",
      requestedBy: "u1",
      assignedApproverIds: ["mgr-1"],
      status: "pending",
      expiresAt: "2026-12-10T00:00:00Z",
      version: 1,
    };
    const audit: AuditEvent = {
      id: "aud-1",
      tenantId: "t1",
      actorId: "u1",
      action: "request.submitted",
      resourceType: "request",
      outcome: "allowed",
      correlationId: "corr-1",
      occurredAt: "2026-12-09T00:00:00Z",
      metadataAllowlist: { channel: "web" },
    };

    const idpCheck: Pick<IdentityProviderPort, "providerId" | "isDevelopmentSimulator"> = {
      providerId: "oidc-neutral",
      isDevelopmentSimulator: false,
    };
    const resolverRef: TenantContextResolverPort | undefined = undefined;
    const notifierCheck: Pick<NotificationProviderPort, "providerId" | "mode"> = {
      providerId: "mock-notifier",
      mode: "mock",
    };
    const toolRegistryRef: ToolRegistryPort | undefined = undefined;
    const toolBrokerRef: ToolExecutionBrokerPort | undefined = undefined;
    const toolReq: ToolExecutionRequest = {
      tenantContext: { tenantId: "t1", actorId: "u1", roles: [], channel: "web", correlationId: "c1" },
      executionId: "exec-1",
      toolId: "tool.demo",
      input: {},
      idempotencyKey: "idem-1",
    };
    const toolRes: ToolExecutionResult = { status: "denied", reasonCode: "permission_denied" };
    const roleDef: RoleDefinition = {
      id: "role_emp",
      scope: "tenant",
      tenantId: "t1",
      name: "Employee",
      description: "Standard tenant member",
      isSystem: true,
      status: "active",
    };
    const permDef: PermissionDefinition = {
      id: "docs.read",
      resource: "docs",
      action: "read",
      description: "Read docs",
      scopeRules: ["tenant", "resource"],
    };
    const rolePerm: RolePermission = { roleId: "role_emp", permissionId: "docs.read" };
    const assignment: RoleAssignment = {
      id: "ra_1",
      tenantId: "t1",
      userId: "u1",
      roleId: "role_emp",
      scopeType: "tenant",
      assignedBy: "admin_1",
      assignedAt: "2026-12-09T00:00:00Z",
    };
    const policyRule: PolicyRule = {
      id: "rule_mfa",
      effect: "deny",
      requireMfaForRoles: ["role_admin"],
    };

    expect(envelope.attachmentRefs).toEqual([]);
    expect(principal.mfaStatus).toBe("verified");
    expect(approval.status).toBe("pending");
    expect(audit.outcome).toBe("allowed");
    expect(idpCheck.isDevelopmentSimulator).toBe(false);
    expect(resolverRef).toBeUndefined();
    expect(notifierCheck.mode).toBe("mock");
    expect(toolRegistryRef).toBeUndefined();
    expect(toolBrokerRef).toBeUndefined();
    expect(toolReq.idempotencyKey).toBe("idem-1");
    expect(toolRes.status).toBe("denied");
    expect(roleDef.scope).toBe("tenant");
    expect(permDef.id).toBe("docs.read");
    expect(rolePerm.roleId).toBe("role_emp");
    expect(assignment.scopeType).toBe("tenant");
    expect(policyRule.id).toBe("rule_mfa");
  });
});
