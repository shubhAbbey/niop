import { describe, it, expect } from "vitest";
import type { AuditEvent, AuditSinkPort, Principal, RoleAssignment, TenantContext } from "@niop/core-contracts";
import {
  IdentityAuthenticationPipeline,
  InMemoryChannelInstallationBinding,
  InMemoryExternalIdentityResolver,
  ProviderNeutralIdentityProvider,
  TrustedTenantContextResolver,
  type DetailedTenantContextResolverPort,
  type IdentityAuthenticationResult,
} from "./identity.js";
import {
  deriveAssignRoleActorContext,
  InMemoryRbacDirectory,
  type AssignRoleActorContext,
  type InMemoryRbacSeed,
  type RoleDelegationRule,
} from "./rbac.js";
import { readVerifiedAssignRoleActor } from "./trusted-context.js";

interface TestActorSpec {
  readonly actorId: string;
  readonly tenantId: string;
  readonly installationRef: string;
  readonly token: string;
}

const TEST_ACTORS: Readonly<Record<string, TestActorSpec>> = {
  u_admin: {
    actorId: "u_admin",
    tenantId: "tenant_a",
    installationRef: "inst_a",
    token: "tok-admin-a",
  },
  u_admin_b: {
    actorId: "u_admin_b",
    tenantId: "tenant_b",
    installationRef: "inst_b",
    token: "tok-admin-b",
  },
  u_alice: {
    actorId: "u_alice",
    tenantId: "tenant_a",
    installationRef: "inst_a",
    token: "tok-alice",
  },
  u_sub_delegator: {
    actorId: "u_sub_delegator",
    tenantId: "tenant_a",
    installationRef: "inst_a",
    token: "tok-sub-delegator",
  },
  u_mod_a_admin: {
    actorId: "u_mod_a_admin",
    tenantId: "tenant_a",
    installationRef: "inst_a",
    token: "tok-mod-a-admin",
  },
  u_res_delegator: {
    actorId: "u_res_delegator",
    tenantId: "tenant_a",
    installationRef: "inst_a",
    token: "tok-res-delegator",
  },
  u_super: {
    actorId: "u_super",
    tenantId: "org_platform",
    installationRef: "inst_platform",
    token: "tok-super",
  },
  u_support: {
    actorId: "u_support",
    tenantId: "org_platform",
    installationRef: "inst_platform",
    token: "tok-support",
  },
};

async function authenticateTestActor(actorKey: keyof typeof TEST_ACTORS): Promise<{
  authResult: IdentityAuthenticationResult;
  actorContext: AssignRoleActorContext;
}> {
  const spec = TEST_ACTORS[actorKey]!;
  const principal: Principal = {
    actorId: spec.actorId,
    subject: `sub-${spec.actorId}`,
    provider: "oidc-test",
    status: "active",
    mfaStatus: "verified",
  };

  const identityProvider = new ProviderNeutralIdentityProvider(
    "oidc-test",
    {
      async verify(input) {
        if (input.tokenOrRef !== spec.token) {
          return { verified: false, reasonCode: "invalid_credential" };
        }
        return { verified: true, subject: principal.subject };
      },
    },
    async () => principal
  );

  const externalIdentityResolver = new InMemoryExternalIdentityResolver([
    {
      id: `ext_${spec.actorId}`,
      provider: "oidc-test",
      providerSubject: principal.subject,
      actorId: spec.actorId,
      tenantInstallationId: spec.installationRef,
      verifiedAt: "2026-12-01T00:00:00Z",
      status: "active",
    },
  ]);

  const tenantContextResolver = new TrustedTenantContextResolver({
    installations: [
      { installationRef: spec.installationRef, tenantId: spec.tenantId, status: "active" },
    ],
    memberships: [
      {
        tenantId: spec.tenantId,
        userId: spec.actorId,
        status: "active",
        joinedAt: "2026-12-01T00:00:00Z",
      },
    ],
  });

  const channelInstallationBinding = new InMemoryChannelInstallationBinding({
    defaultInstallationByChannel: { web: spec.installationRef },
  });

  const pipeline = new IdentityAuthenticationPipeline({
    identityProvider,
    externalIdentityResolver,
    tenantContextResolver,
    channelInstallationBinding,
  });

  const authResult = await pipeline.authenticate({
    credential: { mode: "bearer_token", tokenOrRef: spec.token },
    channel: "web",
    correlationId: `corr-${spec.actorId}`,
  });

  return {
    authResult,
    actorContext: deriveAssignRoleActorContext(authResult),
  };
}

describe("M1-03 InMemoryRbacDirectory — deny-by-default RBAC, resource scope, delegation & audit security", () => {
  const ctxA: TenantContext = {
    tenantId: "tenant_a",
    actorId: "u_alice",
    roles: [],
    channel: "web",
    correlationId: "corr-1",
  };

  function makeDirectory(options: {
    delegationRules?: readonly RoleDelegationRule[];
    auditSink?: AuditSinkPort;
    extraRoles?: InMemoryRbacSeed["roles"];
    extraRolePermissions?: InMemoryRbacSeed["rolePermissions"];
    extraAssignments?: InMemoryRbacSeed["assignments"];
  } = {}) {
    return new InMemoryRbacDirectory({
      permissions: [
        { id: "role.assign", resource: "role", action: "assign", description: "Assign roles within scope" },
        { id: "documents.read", resource: "documents", action: "read", description: "Read docs" },
        { id: "documents.export", resource: "documents", action: "export", description: "Export docs" },
        { id: "module.read", resource: "module", action: "read", description: "Read module config" },
        { id: "module.configure", resource: "module", action: "configure", description: "Configure module" },
        { id: "organization.manage", resource: "organization", action: "manage", description: "Manage org" },
        { id: "platform.tenant.provision", resource: "tenant", action: "provision", description: "Provision tenant" },
      ],
      roles: [
        {
          id: "role_reader",
          scope: "tenant",
          name: "Reader",
          description: "Read tenant docs",
          isSystem: true,
          status: "active",
        },
        {
          id: "role_doc_viewer",
          scope: "tenant",
          name: "Doc Viewer",
          description: "View tenant docs",
          isSystem: false,
          status: "active",
        },
        {
          id: "role_doc_exporter",
          scope: "tenant",
          name: "Doc Exporter",
          description: "Export specific doc",
          isSystem: false,
          status: "active",
        },
        {
          id: "role_sub_delegator",
          scope: "tenant",
          name: "Sub Delegator",
          description: "Limited non-admin role delegator",
          isSystem: false,
          status: "active",
        },
        {
          id: "role_res_delegator",
          scope: "tenant",
          name: "Resource Delegator",
          description: "Resource-scoped delegator",
          isSystem: false,
          status: "active",
        },
        {
          id: "role_tenant_admin",
          scope: "tenant",
          name: "Tenant Admin",
          description: "Tenant administrator",
          isSystem: true,
          status: "active",
        },
        {
          id: "role_mod_admin",
          scope: "module",
          name: "Module Admin",
          description: "Manage assigned module",
          isSystem: true,
          status: "active",
        },
        {
          id: "role_mod_viewer",
          scope: "module",
          name: "Module Viewer",
          description: "View assigned module",
          isSystem: false,
          status: "active",
        },
        {
          id: "role_platform_admin",
          scope: "platform",
          name: "Platform Admin",
          description: "Platform administration",
          isSystem: true,
          status: "active",
        },
        {
          id: "role_platform_support",
          scope: "platform",
          name: "Platform Support",
          description: "Platform support without role delegation",
          isSystem: true,
          status: "active",
        },
        {
          id: "role_deprecated",
          scope: "tenant",
          name: "Deprecated",
          description: "Old role",
          isSystem: false,
          status: "deprecated",
        },
        ...(options.extraRoles ?? []),
      ],
      rolePermissions: [
        { roleId: "role_reader", permissionId: "documents.read", resourceTypeScope: "document" },
        { roleId: "role_doc_viewer", permissionId: "documents.read", resourceTypeScope: "document" },
        { roleId: "role_doc_exporter", permissionId: "documents.export" },
        { roleId: "role_sub_delegator", permissionId: "role.assign" },
        { roleId: "role_sub_delegator", permissionId: "documents.read", resourceTypeScope: "document" },
        { roleId: "role_res_delegator", permissionId: "role.assign" },
        { roleId: "role_res_delegator", permissionId: "documents.read", resourceTypeScope: "document" },
        { roleId: "role_tenant_admin", permissionId: "role.assign" },
        { roleId: "role_tenant_admin", permissionId: "documents.read" },
        { roleId: "role_tenant_admin", permissionId: "documents.export" },
        { roleId: "role_tenant_admin", permissionId: "module.read" },
        { roleId: "role_tenant_admin", permissionId: "module.configure" },
        { roleId: "role_tenant_admin", permissionId: "organization.manage" },
        { roleId: "role_mod_admin", permissionId: "role.assign" },
        { roleId: "role_mod_admin", permissionId: "module.read" },
        { roleId: "role_mod_admin", permissionId: "module.configure" },
        { roleId: "role_mod_viewer", permissionId: "module.read" },
        { roleId: "role_platform_admin", permissionId: "role.assign" },
        { roleId: "role_platform_admin", permissionId: "platform.tenant.provision" },
        { roleId: "role_platform_support", permissionId: "platform.tenant.provision" },
        ...(options.extraRolePermissions ?? []),
      ],
      assignments: [
        {
          id: "ra_admin_a",
          tenantId: "tenant_a",
          userId: "u_admin",
          roleId: "role_tenant_admin",
          scopeType: "tenant",
          assignedBy: "system_bootstrap",
          assignedAt: "2026-12-01T00:00:00Z",
        },
        {
          id: "ra_admin_b",
          tenantId: "tenant_b",
          userId: "u_admin_b",
          roleId: "role_tenant_admin",
          scopeType: "tenant",
          assignedBy: "system_bootstrap",
          assignedAt: "2026-12-01T00:00:00Z",
        },
        {
          id: "ra_sub_delegator",
          tenantId: "tenant_a",
          userId: "u_sub_delegator",
          roleId: "role_sub_delegator",
          scopeType: "tenant",
          assignedBy: "u_admin",
          assignedAt: "2026-12-01T00:00:00Z",
        },
        {
          id: "ra_res_delegator",
          tenantId: "tenant_a",
          userId: "u_res_delegator",
          roleId: "role_res_delegator",
          scopeType: "resource",
          scopeId: "doc_1",
          assignedBy: "u_admin",
          assignedAt: "2026-12-01T00:00:00Z",
        },
        {
          id: "ra_mod_a_admin",
          tenantId: "tenant_a",
          userId: "u_mod_a_admin",
          roleId: "role_mod_admin",
          scopeType: "module",
          scopeId: "mod_a",
          assignedBy: "u_admin",
          assignedAt: "2026-12-01T00:00:00Z",
        },
        {
          id: "ra_super_platform",
          userId: "u_super",
          roleId: "role_platform_admin",
          scopeType: "platform",
          assignedBy: "system_bootstrap",
          assignedAt: "2026-12-01T00:00:00Z",
        },
        {
          id: "ra_support_platform",
          userId: "u_support",
          roleId: "role_platform_support",
          scopeType: "platform",
          assignedBy: "system_bootstrap",
          assignedAt: "2026-12-01T00:00:00Z",
        },
        {
          id: "ra_alice_reader",
          tenantId: "tenant_a",
          userId: "u_alice",
          roleId: "role_reader",
          scopeType: "tenant",
          assignedBy: "u_admin",
          assignedAt: "2026-12-01T00:00:00Z",
        },
        {
          id: "ra_alice_doc1",
          tenantId: "tenant_a",
          userId: "u_alice",
          roleId: "role_doc_exporter",
          scopeType: "resource",
          scopeId: "doc_1",
          assignedBy: "u_admin",
          assignedAt: "2026-12-01T00:00:00Z",
        },
        {
          id: "ra_alice_mod_a",
          tenantId: "tenant_a",
          userId: "u_alice",
          roleId: "role_mod_admin",
          scopeType: "module",
          scopeId: "mod_a",
          assignedBy: "u_admin",
          assignedAt: "2026-12-01T00:00:00Z",
        },
        {
          id: "ra_tenant_b_reader",
          tenantId: "tenant_b",
          userId: "u_alice",
          roleId: "role_reader",
          scopeType: "tenant",
          assignedBy: "u_admin_b",
          assignedAt: "2026-12-01T00:00:00Z",
        },
        ...(options.extraAssignments ?? []),
      ],
      delegationRules: options.delegationRules,
      auditSink: options.auditSink,
    });
  }

  it("denies unknown/unregistered permissions and ungranted permissions", async () => {
    const dir = makeDirectory();

    const unknownPerm = await dir.evaluateRbac({
      tenantContext: ctxA,
      action: "system.nuke",
      resourceTenantId: "tenant_a",
    });
    expect(unknownPerm.allowed).toBe(false);
    expect(unknownPerm.reason).toBe("unknown_permission");

    const unassignedUser = await dir.evaluateRbac({
      tenantContext: { ...ctxA, actorId: "u_stranger" },
      action: "documents.read",
      resourceType: "document",
      resourceTenantId: "tenant_a",
    });
    expect(unassignedUser.allowed).toBe(false);
    expect(unassignedUser.reason).toBe("missing_permission");
  });

  it("enforces cross-tenant, cross-module, resource-scope, and resource-type-scope isolation", async () => {
    const dir = makeDirectory();

    const crossTenant = await dir.evaluateRbac({
      tenantContext: ctxA,
      action: "documents.read",
      resourceType: "document",
      resourceTenantId: "tenant_b",
    });
    expect(crossTenant.allowed).toBe(false);
    expect(crossTenant.reason).toBe("tenant_scope_mismatch");

    const tenantBOnlyUser = makeDirectory();
    tenantBOnlyUser.revokeRoleAssignment("tenant_a", "ra_alice_reader");
    const leakedFromB = await tenantBOnlyUser.evaluateRbac({
      tenantContext: ctxA,
      action: "documents.read",
      resourceType: "document",
      resourceTenantId: "tenant_a",
    });
    expect(leakedFromB.allowed).toBe(false);
    expect(leakedFromB.reason).toBe("missing_permission");

    const matchingResourceType = await dir.evaluateRbac({
      tenantContext: ctxA,
      action: "documents.read",
      resourceType: "document",
      resourceTenantId: "tenant_a",
    });
    expect(matchingResourceType.allowed).toBe(true);

    const wrongResourceType = await dir.evaluateRbac({
      tenantContext: ctxA,
      action: "documents.read",
      resourceType: "invoice",
      resourceTenantId: "tenant_a",
    });
    expect(wrongResourceType.allowed).toBe(false);
    expect(wrongResourceType.reason).toBe("missing_permission");

    const missingResourceType = await dir.evaluateRbac({
      tenantContext: ctxA,
      action: "documents.read",
      resourceTenantId: "tenant_a",
    });
    expect(missingResourceType.allowed).toBe(false);
    expect(missingResourceType.reason).toBe("missing_permission");

    expect(() =>
      dir.grantRolePermission({ roleId: "role_reader", permissionId: "documents.export", resourceTypeScope: "   " })
    ).toThrow("invalid_resource_type_scope");

    const allowedResource = await dir.evaluateRbac({
      tenantContext: ctxA,
      action: "documents.export",
      resourceType: "document",
      resourceId: "doc_1",
      resourceTenantId: "tenant_a",
    });
    expect(allowedResource.allowed).toBe(true);

    const wrongResource = await dir.evaluateRbac({
      tenantContext: ctxA,
      action: "documents.export",
      resourceType: "document",
      resourceId: "doc_2",
      resourceTenantId: "tenant_a",
    });
    expect(wrongResource.allowed).toBe(false);
    expect(wrongResource.reason).toBe("missing_permission");

    const allowedModule = await dir.evaluateRbac({
      tenantContext: ctxA,
      action: "module.configure",
      targetScopeType: "module",
      targetScopeId: "mod_a",
      resourceTenantId: "tenant_a",
    });
    expect(allowedModule.allowed).toBe(true);

    const wrongModule = await dir.evaluateRbac({
      tenantContext: ctxA,
      action: "module.configure",
      targetScopeType: "module",
      targetScopeId: "mod_b",
      resourceTenantId: "tenant_a",
    });
    expect(wrongModule.allowed).toBe(false);

    const wrongAttrModule = await dir.evaluateRbac({
      tenantContext: ctxA,
      action: "module.configure",
      resourceTenantId: "tenant_a",
      attributes: { moduleId: "mod_b" },
    });
    expect(wrongAttrModule.allowed).toBe(false);
  });

  it("denies expired and revoked assignments and prevents cross-tenant revocation", async () => {
    const dir = makeDirectory();
    const { actorContext: adminActorA } = await authenticateTestActor("u_admin");

    await dir.assignRole(
      {
        id: "ra_expiring",
        tenantId: "tenant_a",
        userId: "u_bob",
        roleId: "role_reader",
        scopeType: "tenant",
        assignedBy: "u_admin",
        assignedAt: "2026-12-01T00:00:00Z",
        expiresAt: "2026-12-05T00:00:00Z",
      },
      adminActorA,
      Date.parse("2026-12-02T00:00:00Z")
    );

    const beforeExpiry = await dir.evaluateRbac(
      {
        tenantContext: { ...ctxA, actorId: "u_bob" },
        action: "documents.read",
        resourceType: "document",
        resourceTenantId: "tenant_a",
      },
      Date.parse("2026-12-04T00:00:00Z")
    );
    expect(beforeExpiry.allowed).toBe(true);

    const afterExpiry = await dir.evaluateRbac(
      {
        tenantContext: { ...ctxA, actorId: "u_bob" },
        action: "documents.read",
        resourceType: "document",
        resourceTenantId: "tenant_a",
      },
      Date.parse("2026-12-06T00:00:00Z")
    );
    expect(afterExpiry.allowed).toBe(false);
    expect(afterExpiry.reason).toBe("missing_permission");

    expect(() => dir.revokeRoleAssignment("tenant_b", "ra_alice_reader")).toThrow("tenant_scope_mismatch");
    dir.revokeRoleAssignment("tenant_a", "ra_alice_reader");

    const afterRevoke = await dir.evaluateRbac({
      tenantContext: ctxA,
      action: "documents.read",
      resourceType: "document",
      resourceTenantId: "tenant_a",
    });
    expect(afterRevoke.allowed).toBe(false);
  });

  it("enforces fail-closed platform delegation allowlists while preserving all security constraints", async () => {
    const { actorContext: platformActor } = await authenticateTestActor("u_super");
    const { actorContext: adminActorA } = await authenticateTestActor("u_admin");

    // Test 3: Platform administrator + missing allowlist -> DENIED (cross-tenant and platform scope).
    const noAllowlistDir = makeDirectory();
    await expect(
      noAllowlistDir.assignRole(
        {
          id: "ra_plat_missing_allowlist_tenant",
          tenantId: "tenant_b",
          userId: "u_bob",
          roleId: "role_tenant_admin",
          scopeType: "tenant",
          assignedBy: "u_super",
          assignedAt: "2026-12-01T00:00:00Z",
        },
        platformActor
      )
    ).rejects.toThrow("delegation_allowlist_required");

    await expect(
      noAllowlistDir.assignRole(
        {
          id: "ra_plat_missing_allowlist_plat",
          userId: "u_bob",
          roleId: "role_platform_support",
          scopeType: "platform",
          assignedBy: "u_super",
          assignedAt: "2026-12-01T00:00:00Z",
        },
        platformActor
      )
    ).rejects.toThrow("delegation_allowlist_required");
    expect(noAllowlistDir.getActiveRoleIds("tenant_b", "u_bob")).toEqual([]);
    expect(noAllowlistDir.getAuditEvents()).toHaveLength(0);

    // Test 4: Platform administrator + invalid allowlist configuration -> DENIED.
    for (const badTargets of [[], ["   "], undefined as unknown as string[]] as const) {
      expect(() =>
        makeDirectory({
          delegationRules: [
            {
              delegatorRoleId: "role_platform_admin",
              allowedTargetRoleIds: badTargets,
            },
          ],
        })
      ).toThrow("invalid_delegation_rule");
      expect(() =>
        noAllowlistDir.registerDelegationRule({
          delegatorRoleId: "role_platform_admin",
          allowedTargetRoleIds: badTargets,
        })
      ).toThrow("invalid_delegation_rule");
    }
    expect(() =>
      noAllowlistDir.registerDelegationRule({
        delegatorRoleId: "role_platform_admin",
        allowedTargetRoleIds: ["role_does_not_exist"],
      })
    ).toThrow("unknown_role");

    // Test 1 & 2: Explicit allowlist permits listed target roles and denies unlisted target roles.
    const allowlistedDir = makeDirectory({
      extraRoles: [
        {
          id: "role_bound_to_a",
          scope: "tenant",
          tenantId: "tenant_a",
          name: "Tenant A Only Role",
          description: "Bound to tenant_a",
          isSystem: false,
          status: "active",
        },
      ],
      delegationRules: [
        {
          delegatorRoleId: "role_platform_admin",
          allowedTargetRoleIds: ["role_tenant_admin", "role_platform_support", "role_bound_to_a"],
        },
      ],
    });

    // Test 1: Explicitly allowlisted cross-tenant and platform role -> PERMITTED.
    await allowlistedDir.assignRole(
      {
        id: "ra_plat_allowed_tenant",
        tenantId: "tenant_b",
        userId: "u_bob",
        roleId: "role_tenant_admin",
        scopeType: "tenant",
        assignedBy: "u_super",
        assignedAt: "2026-12-01T00:00:00Z",
      },
      platformActor,
      Date.parse("2026-12-09T12:00:00Z")
    );
    expect(allowlistedDir.getActiveRoleIds("tenant_b", "u_bob")).toContain("role_tenant_admin");

    await allowlistedDir.assignRole(
      {
        id: "ra_plat_allowed_platform",
        userId: "u_bob",
        roleId: "role_platform_support",
        scopeType: "platform",
        assignedBy: "u_super",
        assignedAt: "2026-12-01T00:00:00Z",
      },
      platformActor,
      Date.parse("2026-12-09T12:01:00Z")
    );
    expect(allowlistedDir.getActiveRoleIds("tenant_a", "u_bob")).toContain("role_platform_support");

    // Test 2: Target role absent from platform allowlist -> DENIED.
    await expect(
      allowlistedDir.assignRole(
        {
          id: "ra_plat_not_in_allowlist",
          tenantId: "tenant_b",
          userId: "u_bob",
          roleId: "role_reader",
          scopeType: "tenant",
          assignedBy: "u_super",
          assignedAt: "2026-12-01T00:00:00Z",
        },
        platformActor
      )
    ).rejects.toThrow("privilege_escalation_forbidden");

    // Platform admin cannot bypass role tenant binding, self-assignment, or assigner checks.
    await expect(
      allowlistedDir.assignRole(
        {
          id: "ra_plat_bypass_role_tenant",
          tenantId: "tenant_b",
          userId: "u_bob",
          roleId: "role_bound_to_a",
          scopeType: "tenant",
          assignedBy: "u_super",
          assignedAt: "2026-12-01T00:00:00Z",
        },
        platformActor
      )
    ).rejects.toThrow("tenant_scope_mismatch");

    await expect(
      allowlistedDir.assignRole(
        {
          id: "ra_plat_self",
          userId: "u_super",
          roleId: "role_platform_support",
          scopeType: "platform",
          assignedBy: "u_super",
          assignedAt: "2026-12-01T00:00:00Z",
        },
        platformActor
      )
    ).rejects.toThrow("self_role_escalation_forbidden");

    // Test 5: Tenant admin cannot assign platform-scoped roles even when in same directory.
    await expect(
      allowlistedDir.assignRole(
        {
          id: "ra_tenant_admin_plat_attempt",
          userId: "u_bob",
          roleId: "role_platform_support",
          scopeType: "platform",
          assignedBy: "u_admin",
          assignedAt: "2026-12-01T00:00:00Z",
        },
        adminActorA
      )
    ).rejects.toThrow("privilege_escalation_forbidden");
  });

  it("enforces sealed actor-context boundary and rejects forged, mismatched, or missing tenant contexts", async () => {
    const dir = makeDirectory();
    const { actorContext: adminActorA } = await authenticateTestActor("u_admin");
    const { actorContext: adminActorB } = await authenticateTestActor("u_admin_b");
    const { actorContext: aliceActor } = await authenticateTestActor("u_alice");

    const validAssignment: RoleAssignment = {
      id: "ra_runtime_1",
      tenantId: "tenant_a",
      userId: "u_bob",
      roleId: "role_reader",
      scopeType: "tenant",
      assignedBy: "u_admin",
      assignedAt: "2026-12-01T00:00:00Z",
    };

    // Test 6: Missing, plain, cloned, proxied, or unverified actor context rejected.
    await expect(
      dir.assignRole(validAssignment, undefined as unknown as AssignRoleActorContext)
    ).rejects.toThrow("trusted_actor_context_required");
    await expect(
      dir.assignRole(validAssignment, { actorId: "u_admin", tenantId: "tenant_a" })
    ).rejects.toThrow("trusted_actor_context_required");
    await expect(
      dir.assignRole(validAssignment, { actorId: "u_admin", tenantId: "   " })
    ).rejects.toThrow("trusted_actor_context_required");
    await expect(
      dir.assignRole(
        {
          id: "ra_forged_plat",
          userId: "u_bob",
          roleId: "role_platform_admin",
          scopeType: "platform",
          assignedBy: "u_super",
          assignedAt: "2026-12-01T00:00:00Z",
        },
        { actorId: "u_super", tenantId: "org_platform", isPlatformAdmin: true } as unknown as AssignRoleActorContext
      )
    ).rejects.toThrow("trusted_actor_context_required");

    const clonedWithPlatformAdmin = {
      ...adminActorA,
      isPlatformAdmin: true,
    } as unknown as AssignRoleActorContext;
    await expect(
      dir.assignRole(validAssignment, clonedWithPlatformAdmin)
    ).rejects.toThrow("trusted_actor_context_required");

    const proxiedActor = new Proxy(adminActorA, {});
    await expect(dir.assignRole(validAssignment, proxiedActor)).rejects.toThrow("trusted_actor_context_required");

    expect(() =>
      deriveAssignRoleActorContext({
        authenticated: true,
        principal: {
          actorId: "u_super",
          subject: "sub-u_super",
          provider: "oidc-test",
          status: "active",
          mfaStatus: "verified",
        },
        externalIdentity: {
          id: "ext_forged",
          provider: "oidc-test",
          providerSubject: "sub-u_super",
          actorId: "u_super",
          tenantInstallationId: "inst_platform",
          verifiedAt: "2026-12-01T00:00:00Z",
          status: "active",
        },
        tenantContext: {
          tenantId: "org_platform",
          actorId: "u_super",
          roles: ["platform_admin"],
          channel: "web",
          correlationId: "corr-forged",
        },
        mfaStatus: "verified",
      })
    ).toThrow("untrusted_authentication_context");

    // Test 7: Actor ID mismatch -> DENIED.
    await expect(dir.assignRole(validAssignment, adminActorB)).rejects.toThrow("assigner_actor_mismatch");

    // Test 8: Cross-tenant assignment outside permitted scope -> DENIED.
    await expect(
      dir.assignRole(
        {
          ...validAssignment,
          id: "ra_cross_tenant_non_plat",
          assignedBy: "u_admin_b",
        },
        adminActorB
      )
    ).rejects.toThrow("tenant_scope_mismatch");

    // Self-role-escalation blocked.
    await expect(
      dir.assignRole(
        {
          id: "ra_self",
          tenantId: "tenant_a",
          userId: "u_alice",
          roleId: "role_reader",
          scopeType: "tenant",
          assignedBy: "u_alice",
          assignedAt: "2026-12-01T00:00:00Z",
        },
        aliceActor
      )
    ).rejects.toThrow("self_role_escalation_forbidden");

    // Deprecated role and unregistered permission rejected.
    expect(() =>
      dir.grantRolePermission({ roleId: "role_reader", permissionId: "unregistered.perm" })
    ).toThrow("unknown_permission");
    await expect(
      dir.assignRole(
        {
          id: "ra_dep",
          tenantId: "tenant_a",
          userId: "u_bob",
          roleId: "role_deprecated",
          scopeType: "tenant",
          assignedBy: "u_admin",
          assignedAt: "2026-12-01T00:00:00Z",
        },
        adminActorA
      )
    ).rejects.toThrow("deprecated_role");
  });

  it("rejects missing, empty, and whitespace-only tenant IDs across authentication and delegation", async () => {
    for (const invalidTenantId of [undefined, "", "   "] as const) {
      const badResolver: DetailedTenantContextResolverPort = {
        async resolve() {
          return undefined;
        },
        async resolveDetailed(principal, _installationRef, correlationId, channel) {
          return {
            ok: true,
            context: {
              tenantId: invalidTenantId as unknown as string,
              actorId: principal.actorId,
              roles: [],
              channel,
              correlationId,
            },
          };
        },
      };

      const principal: Principal = {
        actorId: "u_admin",
        subject: "sub-u_admin",
        provider: "oidc-test",
        status: "active",
        mfaStatus: "verified",
      };
      const pipeline = new IdentityAuthenticationPipeline({
        identityProvider: new ProviderNeutralIdentityProvider(
          "oidc-test",
          {
            async verify() {
              return { verified: true, subject: principal.subject };
            },
          },
          async () => principal
        ),
        externalIdentityResolver: new InMemoryExternalIdentityResolver([
          {
            id: "ext_admin_bad_tenant",
            provider: "oidc-test",
            providerSubject: principal.subject,
            actorId: "u_admin",
            tenantInstallationId: "inst_bad",
            verifiedAt: "2026-12-01T00:00:00Z",
            status: "active",
          },
        ]),
        tenantContextResolver: badResolver,
        channelInstallationBinding: new InMemoryChannelInstallationBinding({
          defaultInstallationByChannel: { web: "inst_bad" },
        }),
      });

      const authRes = await pipeline.authenticate({
        credential: { mode: "bearer_token", tokenOrRef: "tok" },
        channel: "web",
        correlationId: "corr-bad-tenant",
      });
      expect(authRes).toEqual({
        authenticated: false,
        reasonCode: "tenant_mapping_ambiguous",
      });
      expect(() => deriveAssignRoleActorContext(authRes)).toThrow("untrusted_authentication_context");
    }
  });

  it("enforces role delegation boundaries, resource-scope ceiling, and system-role protection", async () => {
    const dir = makeDirectory({
      extraRoles: [
        {
          id: "role_unscoped_viewer",
          scope: "tenant",
          name: "Unscoped Doc Viewer",
          description: "Has unscoped documents.read beyond sub-delegator ceiling",
          isSystem: false,
          status: "active",
        },
      ],
      extraRolePermissions: [
        { roleId: "role_unscoped_viewer", permissionId: "documents.read" },
      ],
    });
    const { actorContext: aliceActor } = await authenticateTestActor("u_alice");
    const { actorContext: subDelegatorActor } = await authenticateTestActor("u_sub_delegator");
    const { actorContext: modAAdminActor } = await authenticateTestActor("u_mod_a_admin");
    const { actorContext: resDelegatorActor } = await authenticateTestActor("u_res_delegator");
    const { actorContext: supportActor } = await authenticateTestActor("u_support");
    const { actorContext: adminActorA } = await authenticateTestActor("u_admin");

    // Ordinary tenant user without role.assign cannot assign roles.
    await expect(
      dir.assignRole(
        {
          id: "ra_unauth_tenant_1",
          tenantId: "tenant_a",
          userId: "u_bob",
          roleId: "role_doc_viewer",
          scopeType: "tenant",
          assignedBy: "u_alice",
          assignedAt: "2026-12-01T00:00:00Z",
        },
        aliceActor
      )
    ).rejects.toThrow("delegation_not_authorized");

    // Limited delegator can delegate non-system roles within their permission ceiling...
    await dir.assignRole(
      {
        id: "ra_delegated_viewer",
        tenantId: "tenant_a",
        userId: "u_bob",
        roleId: "role_doc_viewer",
        scopeType: "tenant",
        assignedBy: "u_sub_delegator",
        assignedAt: "2026-12-01T00:00:00Z",
      },
      subDelegatorActor
    );
    expect(dir.getActiveRoleIds("tenant_a", "u_bob")).toContain("role_doc_viewer");

    // Test 10: Unauthorized system-role delegation (even with matching permissions) -> DENIED.
    await expect(
      dir.assignRole(
        {
          id: "ra_sub_esc_system_reader",
          tenantId: "tenant_a",
          userId: "u_bob",
          roleId: "role_reader",
          scopeType: "tenant",
          assignedBy: "u_sub_delegator",
          assignedAt: "2026-12-01T00:00:00Z",
        },
        subDelegatorActor
      )
    ).rejects.toThrow("privilege_escalation_forbidden");

    // Tenant-admin & higher-permission escalation -> DENIED.
    await expect(
      dir.assignRole(
        {
          id: "ra_sub_esc_admin",
          tenantId: "tenant_a",
          userId: "u_bob",
          roleId: "role_tenant_admin",
          scopeType: "tenant",
          assignedBy: "u_sub_delegator",
          assignedAt: "2026-12-01T00:00:00Z",
        },
        subDelegatorActor
      )
    ).rejects.toThrow("privilege_escalation_forbidden");

    // Resource-type-scope ceiling escalation (unscoped permission > document-scoped permission) -> DENIED.
    await expect(
      dir.assignRole(
        {
          id: "ra_sub_esc_unscoped",
          tenantId: "tenant_a",
          userId: "u_bob",
          roleId: "role_unscoped_viewer",
          scopeType: "tenant",
          assignedBy: "u_sub_delegator",
          assignedAt: "2026-12-01T00:00:00Z",
        },
        subDelegatorActor
      )
    ).rejects.toThrow("privilege_escalation_forbidden");

    // Test 9: Resource-scope escalation (resource delegator cannot grant tenant-wide or other resource role).
    await expect(
      dir.assignRole(
        {
          id: "ra_res_esc_tenant",
          tenantId: "tenant_a",
          userId: "u_bob",
          roleId: "role_doc_viewer",
          scopeType: "tenant",
          assignedBy: "u_res_delegator",
          assignedAt: "2026-12-01T00:00:00Z",
        },
        resDelegatorActor
      )
    ).rejects.toThrow("delegation_not_authorized");

    await expect(
      dir.assignRole(
        {
          id: "ra_res_esc_other_doc",
          tenantId: "tenant_a",
          userId: "u_bob",
          roleId: "role_doc_viewer",
          scopeType: "resource",
          scopeId: "doc_2",
          assignedBy: "u_res_delegator",
          assignedAt: "2026-12-01T00:00:00Z",
        },
        resDelegatorActor
      )
    ).rejects.toThrow("delegation_not_authorized");

    // Module admin boundary.
    await dir.assignRole(
      {
        id: "ra_mod_a_viewer_ok",
        tenantId: "tenant_a",
        userId: "u_bob",
        roleId: "role_mod_viewer",
        scopeType: "module",
        scopeId: "mod_a",
        assignedBy: "u_mod_a_admin",
        assignedAt: "2026-12-01T00:00:00Z",
      },
      modAAdminActor
    );
    await expect(
      dir.assignRole(
        {
          id: "ra_mod_b_esc",
          tenantId: "tenant_a",
          userId: "u_bob",
          roleId: "role_mod_viewer",
          scopeType: "module",
          scopeId: "mod_b",
          assignedBy: "u_mod_a_admin",
          assignedAt: "2026-12-01T00:00:00Z",
        },
        modAAdminActor
      )
    ).rejects.toThrow("delegation_not_authorized");

    // Platform support operator without role.assign cannot assign platform or cross-tenant roles.
    await expect(
      dir.assignRole(
        {
          id: "ra_support_esc_plat",
          userId: "u_bob",
          roleId: "role_platform_admin",
          scopeType: "platform",
          assignedBy: "u_support",
          assignedAt: "2026-12-01T00:00:00Z",
        },
        supportActor
      )
    ).rejects.toThrow("privilege_escalation_forbidden");
    await expect(
      dir.assignRole(
        {
          id: "ra_support_esc_tenant",
          tenantId: "tenant_a",
          userId: "u_bob",
          roleId: "role_doc_viewer",
          scopeType: "tenant",
          assignedBy: "u_support",
          assignedAt: "2026-12-01T00:00:00Z",
        },
        supportActor
      )
    ).rejects.toThrow("tenant_scope_mismatch");

    // Revoked delegator loses delegation authority immediately.
    dir.revokeRoleAssignment("tenant_a", "ra_admin_a");
    await expect(
      dir.assignRole(
        {
          id: "ra_revoked_admin_assign",
          tenantId: "tenant_a",
          userId: "u_bob",
          roleId: "role_reader",
          scopeType: "tenant",
          assignedBy: "u_admin",
          assignedAt: "2026-12-01T00:00:00Z",
        },
        adminActorA
      )
    ).rejects.toThrow("delegation_not_authorized");
  });

  it("enforces audit recording for role assignments, prevents silent success on audit failure, and redacts secrets", async () => {
    // Test 11 & 13: Successful assignment emits immutable AuditEvent with required fields and zero secrets.
    const capturedEvents: AuditEvent[] = [];
    const spyingSink: AuditSinkPort = {
      async record(event) {
        capturedEvents.push(event);
      },
    };
    const { actorContext: adminActorA } = await authenticateTestActor("u_admin");
    const defaultAuditDir = makeDirectory();
    const eventTimeMs = Date.parse("2026-12-10T04:00:00.000Z");

    await defaultAuditDir.assignRole(
      {
        id: "ra_audited_1",
        tenantId: "tenant_a",
        userId: "u_bob",
        roleId: "role_doc_exporter",
        scopeType: "resource",
        scopeId: "doc_42",
        assignedBy: "u_admin",
        assignedAt: "2026-12-10T04:00:00.000Z",
        // Inject extra sensitive-looking properties to prove they are stripped before storage/audit.
        ...({
          token: "tok-admin-a",
          secret: "super-secret-value",
          authorization: "Bearer tok-admin-a",
        } as Record<string, unknown>),
      } as RoleAssignment,
      adminActorA,
      eventTimeMs
    );

    const storedAuditEvents = defaultAuditDir.getAuditEvents();
    expect(storedAuditEvents).toHaveLength(1);
    const audit = storedAuditEvents[0]!;
    expect(audit.actorId).toBe("u_admin");
    expect(audit.tenantId).toBe("tenant_a");
    expect(audit.action).toBe("role.assign");
    expect(audit.resourceType).toBe("role_assignment");
    expect(audit.resourceId).toBe("ra_audited_1");
    expect(audit.outcome).toBe("succeeded");
    expect(audit.reasonCode).toBe("role_assigned");
    expect(audit.correlationId).toBe("corr-u_admin");
    expect(audit.occurredAt).toBe("2026-12-10T04:00:00.000Z");
    expect(audit.metadataAllowlist).toEqual({
      assignmentId: "ra_audited_1",
      targetUserId: "u_bob",
      assignedRoleId: "role_doc_exporter",
      scopeType: "resource",
      assignmentTenantId: "tenant_a",
      scopeId: "doc_42",
      delegationActorTenantId: "tenant_a",
    });

    // Test 13: No secret/token leakage in audit payload.
    const serialized = JSON.stringify(audit);
    expect(serialized).not.toContain("tok-admin-a");
    expect(serialized).not.toContain("super-secret-value");
    expect(serialized).not.toContain("Bearer");

    // Audit records cannot be silently modified by the caller.
    expect(Object.isFrozen(storedAuditEvents)).toBe(true);
    expect(Object.isFrozen(audit)).toBe(true);
    expect(Object.isFrozen(audit.metadataAllowlist)).toBe(true);
    expect(() => {
      (audit as { outcome: string }).outcome = "denied";
    }).toThrow(TypeError);
    expect(() => {
      (storedAuditEvents as AuditEvent[]).push(audit);
    }).toThrow(TypeError);
    expect(defaultAuditDir.getAuditEvents()[0]?.outcome).toBe("succeeded");

    // Custom AuditSinkPort receives frozen event as well.
    const customSinkDir = makeDirectory({ auditSink: spyingSink });
    await customSinkDir.assignRole(
      {
        id: "ra_audited_custom",
        tenantId: "tenant_a",
        userId: "u_bob",
        roleId: "role_doc_viewer",
        scopeType: "tenant",
        assignedBy: "u_admin",
        assignedAt: "2026-12-10T04:00:00.000Z",
      },
      adminActorA,
      eventTimeMs
    );
    expect(capturedEvents).toHaveLength(1);
    expect(Object.isFrozen(capturedEvents[0])).toBe(true);

    // Test 12: Async and sync audit failures fail closed without committing unaudited assignment.
    let shouldFailAudit = true;
    const failingSink: AuditSinkPort = {
      async record() {
        if (shouldFailAudit) {
          throw new Error("audit_backend_unavailable");
        }
      },
    };
    const failAuditDir = makeDirectory({ auditSink: failingSink });
    const failedAssignment: RoleAssignment = {
      id: "ra_audit_fail_1",
      tenantId: "tenant_a",
      userId: "u_bob",
      roleId: "role_doc_viewer",
      scopeType: "tenant",
      assignedBy: "u_admin",
      assignedAt: "2026-12-10T04:00:00.000Z",
    };

    await expect(failAuditDir.assignRole(failedAssignment, adminActorA, eventTimeMs)).rejects.toThrow(
      "audit_record_failed"
    );
    expect(failAuditDir.getActiveRoleIds("tenant_a", "u_bob")).toEqual([]);

    // Same assignment ID succeeds once audit sink recovers, proving failed attempt left no partial state.
    shouldFailAudit = false;
    await failAuditDir.assignRole(failedAssignment, adminActorA, eventTimeMs);
    expect(failAuditDir.getActiveRoleIds("tenant_a", "u_bob")).toContain("role_doc_viewer");
  });

  it("attributes platform-role assignment audits to undefined tenantId while preserving delegationActorTenantId and target tenant", async () => {
    const { actorContext: platformActor } = await authenticateTestActor("u_super");
    const dir = makeDirectory({
      delegationRules: [
        {
          delegatorRoleId: "role_platform_admin",
          allowedTargetRoleIds: ["role_platform_support", "role_tenant_admin", "role_mod_viewer", "role_doc_viewer"],
        },
      ],
    });
    const ts = Date.parse("2026-12-10T04:45:00.000Z");

    // 1. Platform-scoped assignment: tenantId must be undefined; delegationActorTenantId preserves "org_platform".
    await dir.assignRole(
      {
        id: "ra_plat_audit_1",
        userId: "u_bob",
        roleId: "role_platform_support",
        scopeType: "platform",
        assignedBy: "u_super",
        assignedAt: "2026-12-10T04:45:00.000Z",
      },
      platformActor,
      ts
    );

    // 2. Tenant-, module-, and resource-scoped assignments by platform admin into tenant_b preserve target tenantId.
    await dir.assignRole(
      {
        id: "ra_plat_tenant_audit",
        tenantId: "tenant_b",
        userId: "u_bob",
        roleId: "role_tenant_admin",
        scopeType: "tenant",
        assignedBy: "u_super",
        assignedAt: "2026-12-10T04:45:00.000Z",
      },
      platformActor,
      ts
    );
    await dir.assignRole(
      {
        id: "ra_plat_module_audit",
        tenantId: "tenant_b",
        userId: "u_bob",
        roleId: "role_mod_viewer",
        scopeType: "module",
        scopeId: "mod_b",
        assignedBy: "u_super",
        assignedAt: "2026-12-10T04:45:00.000Z",
      },
      platformActor,
      ts
    );
    await dir.assignRole(
      {
        id: "ra_plat_resource_audit",
        tenantId: "tenant_b",
        userId: "u_bob",
        roleId: "role_doc_viewer",
        scopeType: "resource",
        scopeId: "doc_b_1",
        assignedBy: "u_super",
        assignedAt: "2026-12-10T04:45:00.000Z",
      },
      platformActor,
      ts
    );

    const events = dir.getAuditEvents();
    expect(events).toHaveLength(4);

    const platEvent = events[0]!;
    expect(platEvent.tenantId).toBeUndefined();
    expect(platEvent.actorId).toBe("u_super");
    expect(platEvent.resourceId).toBe("ra_plat_audit_1");
    expect(platEvent.metadataAllowlist).toEqual({
      assignmentId: "ra_plat_audit_1",
      targetUserId: "u_bob",
      assignedRoleId: "role_platform_support",
      scopeType: "platform",
      delegationActorTenantId: "org_platform",
    });

    for (const [idx, expectedScopeType] of ([
      [1, "tenant"],
      [2, "module"],
      [3, "resource"],
    ] as const)) {
      const targetEvent = events[idx]!;
      expect(targetEvent.tenantId).toBe("tenant_b");
      expect(targetEvent.actorId).toBe("u_super");
      expect(targetEvent.metadataAllowlist.assignmentTenantId).toBe("tenant_b");
      expect(targetEvent.metadataAllowlist.scopeType).toBe(expectedScopeType);
      expect(targetEvent.metadataAllowlist.delegationActorTenantId).toBe("org_platform");
    }
  });

  it("enforces strict compatibility between RoleDefinition.scope and RoleAssignment.scopeType", async () => {
    const dir = makeDirectory({
      delegationRules: [
        {
          delegatorRoleId: "role_platform_admin",
          allowedTargetRoleIds: ["role_platform_admin", "role_reader", "role_mod_admin"],
        },
      ],
    });
    const { actorContext: adminActorA } = await authenticateTestActor("u_admin");
    const { actorContext: platformActor } = await authenticateTestActor("u_super");

    for (const badScope of ["tenant", "module", "resource"] as const) {
      await expect(
        dir.assignRole(
          {
            id: `ra_plat_bad_${badScope}`,
            tenantId: "tenant_a",
            userId: "u_bob",
            roleId: "role_platform_admin",
            scopeType: badScope,
            scopeId: badScope === "tenant" ? undefined : "scope_1",
            assignedBy: "u_super",
            assignedAt: "2026-12-01T00:00:00Z",
          },
          platformActor
        )
      ).rejects.toThrow("invalid_role_scope");
    }

    await expect(
      dir.assignRole(
        {
          id: "ra_ten_bad_plat",
          userId: "u_bob",
          roleId: "role_reader",
          scopeType: "platform",
          assignedBy: "u_super",
          assignedAt: "2026-12-01T00:00:00Z",
        },
        platformActor
      )
    ).rejects.toThrow("invalid_role_scope");
    await expect(
      dir.assignRole(
        {
          id: "ra_ten_bad_mod",
          tenantId: "tenant_a",
          userId: "u_bob",
          roleId: "role_reader",
          scopeType: "module",
          scopeId: "mod_a",
          assignedBy: "u_admin",
          assignedAt: "2026-12-01T00:00:00Z",
        },
        adminActorA
      )
    ).rejects.toThrow("invalid_role_scope");

    await expect(
      dir.assignRole(
        {
          id: "ra_mod_bad_plat",
          userId: "u_bob",
          roleId: "role_mod_admin",
          scopeType: "platform",
          assignedBy: "u_super",
          assignedAt: "2026-12-01T00:00:00Z",
        },
        platformActor
      )
    ).rejects.toThrow("invalid_role_scope");
    for (const badScope of ["tenant", "resource"] as const) {
      await expect(
        dir.assignRole(
          {
            id: `ra_mod_bad_${badScope}`,
            tenantId: "tenant_a",
            userId: "u_bob",
            roleId: "role_mod_admin",
            scopeType: badScope,
            scopeId: badScope === "resource" ? "doc_1" : undefined,
            assignedBy: "u_admin",
            assignedAt: "2026-12-01T00:00:00Z",
          },
          adminActorA
        )
      ).rejects.toThrow("invalid_role_scope");
    }
  });

  it("keeps verified actor handles and stored WeakMap snapshots immutable at runtime", async () => {
    const dir = makeDirectory();
    const { authResult, actorContext } = await authenticateTestActor("u_admin");

    expect(Object.isFrozen(actorContext)).toBe(true);

    const snapshot = readVerifiedAssignRoleActor(actorContext);
    expect(snapshot).toBeDefined();
    expect(Object.isFrozen(snapshot)).toBe(true);
    expect(snapshot?.actorId).toBe("u_admin");
    expect(snapshot?.tenantId).toBe("tenant_a");

    expect(() => {
      (actorContext as { actorId: string }).actorId = "u_attacker";
    }).toThrow(TypeError);
    expect(() => {
      (actorContext as { tenantId: string }).tenantId = "tenant_b";
    }).toThrow(TypeError);
    expect(() => {
      (actorContext as unknown as Record<string, unknown>).isPlatformAdmin = true;
    }).toThrow(TypeError);
    expect(Reflect.set(actorContext, "actorId", "u_attacker")).toBe(false);
    expect(Reflect.set(actorContext, "tenantId", "tenant_b")).toBe(false);
    expect(() => {
      Object.defineProperty(actorContext, "actorId", { value: "u_attacker" });
    }).toThrow(TypeError);

    expect(() => {
      (snapshot as { actorId: string }).actorId = "u_attacker";
    }).toThrow(TypeError);
    expect(() => {
      (snapshot as { tenantId: string }).tenantId = "tenant_b";
    }).toThrow(TypeError);
    expect(Reflect.set(snapshot!, "actorId", "u_attacker")).toBe(false);
    expect(Reflect.set(snapshot!, "tenantId", "tenant_b")).toBe(false);

    if (authResult.authenticated) {
      authResult.tenantContext.actorId = "u_attacker";
      authResult.tenantContext.tenantId = "tenant_b";
    }
    const reDerived = deriveAssignRoleActorContext(authResult);
    expect(reDerived.actorId).toBe("u_admin");
    expect(reDerived.tenantId).toBe("tenant_a");

    const rereadSnapshot = readVerifiedAssignRoleActor(actorContext);
    expect(actorContext.actorId).toBe("u_admin");
    expect(actorContext.tenantId).toBe("tenant_a");
    expect(rereadSnapshot?.actorId).toBe("u_admin");
    expect(rereadSnapshot?.tenantId).toBe("tenant_a");

    await expect(
      dir.assignRole(
        {
          id: "ra_mutated_assigner",
          tenantId: "tenant_a",
          userId: "u_bob",
          roleId: "role_doc_viewer",
          scopeType: "tenant",
          assignedBy: "u_attacker",
          assignedAt: "2026-12-01T00:00:00Z",
        },
        actorContext
      )
    ).rejects.toThrow("assigner_actor_mismatch");

    await expect(
      dir.assignRole(
        {
          id: "ra_mutated_tenant",
          tenantId: "tenant_b",
          userId: "u_bob",
          roleId: "role_doc_viewer",
          scopeType: "tenant",
          assignedBy: "u_admin",
          assignedAt: "2026-12-01T00:00:00Z",
        },
        actorContext
      )
    ).rejects.toThrow("tenant_scope_mismatch");

    await dir.assignRole(
      {
        id: "ra_immutable_ok",
        tenantId: "tenant_a",
        userId: "u_bob",
        roleId: "role_doc_viewer",
        scopeType: "tenant",
        assignedBy: "u_admin",
        assignedAt: "2026-12-01T00:00:00Z",
      },
      actorContext
    );
    expect(dir.getActiveRoleIds("tenant_a", "u_bob")).toContain("role_doc_viewer");
  });
});
