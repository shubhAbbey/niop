import { describe, it, expect } from "vitest";
import type { Principal, RoleAssignment, TenantContext } from "@niop/core-contracts";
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

describe("M1-03 InMemoryRbacDirectory — deny-by-default RBAC, resource scope & delegation security", () => {
  const ctxA: TenantContext = {
    tenantId: "tenant_a",
    actorId: "u_alice",
    roles: [],
    channel: "web",
    correlationId: "corr-1",
  };

  function makeDirectory() {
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
      ],
      rolePermissions: [
        { roleId: "role_reader", permissionId: "documents.read", resourceTypeScope: "document" },
        { roleId: "role_doc_viewer", permissionId: "documents.read", resourceTypeScope: "document" },
        { roleId: "role_doc_exporter", permissionId: "documents.export" },
        { roleId: "role_sub_delegator", permissionId: "role.assign" },
        { roleId: "role_sub_delegator", permissionId: "documents.read" },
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
      ],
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

    // Cross-tenant resource access denied.
    const crossTenant = await dir.evaluateRbac({
      tenantContext: ctxA,
      action: "documents.read",
      resourceType: "document",
      resourceTenantId: "tenant_b",
    });
    expect(crossTenant.allowed).toBe(false);
    expect(crossTenant.reason).toBe("tenant_scope_mismatch");

    // Tenant B role assignment does not leak when acting in Tenant A.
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

    // Invalid / mismatched / missing resourceType against resourceTypeScope denied.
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

    // Resource scope isolation.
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

    // Cross-module access denied.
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

    dir.assignRole(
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

  it("enforces sealed actor-context boundary and rejects forged platform-admin or missing tenant contexts", async () => {
    const dir = makeDirectory();
    const { actorContext: adminActorA } = await authenticateTestActor("u_admin");
    const { actorContext: adminActorB } = await authenticateTestActor("u_admin_b");
    const { actorContext: platformActor } = await authenticateTestActor("u_super");

    const validAssignment: RoleAssignment = {
      id: "ra_runtime_1",
      tenantId: "tenant_a",
      userId: "u_bob",
      roleId: "role_reader",
      scopeType: "tenant",
      assignedBy: "u_admin",
      assignedAt: "2026-12-01T00:00:00Z",
    };

    // Missing or plain caller-supplied objects are rejected at runtime.
    expect(() =>
      dir.assignRole(validAssignment, undefined as unknown as AssignRoleActorContext)
    ).toThrow("trusted_actor_context_required");
    expect(() =>
      dir.assignRole(validAssignment, { actorId: "u_admin", tenantId: "tenant_a" })
    ).toThrow("trusted_actor_context_required");
    expect(() =>
      dir.assignRole(validAssignment, { actorId: "u_admin", tenantId: "   " })
    ).toThrow("trusted_actor_context_required");

    // Plain caller object claiming isPlatformAdmin: true is never trusted.
    expect(() =>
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
    ).toThrow("trusted_actor_context_required");

    // Cloned/proxied verified actor context claiming isPlatformAdmin: true is rejected.
    const clonedWithPlatformAdmin = {
      ...adminActorA,
      isPlatformAdmin: true,
    } as unknown as AssignRoleActorContext;
    expect(() =>
      dir.assignRole(
        {
          id: "ra_cloned_plat",
          userId: "u_bob",
          roleId: "role_platform_admin",
          scopeType: "platform",
          assignedBy: "u_admin",
          assignedAt: "2026-12-01T00:00:00Z",
        },
        clonedWithPlatformAdmin
      )
    ).toThrow("trusted_actor_context_required");

    // Forged unverified IdentityAuthenticationResult passed to deriveAssignRoleActorContext is rejected.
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

    // Assigner mismatch and cross-tenant non-platform assignment rejected.
    expect(() =>
      dir.assignRole(validAssignment, adminActorB)
    ).toThrow("assigner_actor_mismatch");
    expect(() =>
      dir.assignRole(
        {
          ...validAssignment,
          id: "ra_cross_tenant_non_plat",
          assignedBy: "u_admin_b",
        },
        adminActorB
      )
    ).toThrow("tenant_scope_mismatch");

    // Self-role-escalation blocked.
    const { actorContext: aliceActor } = await authenticateTestActor("u_alice");
    expect(() =>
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
    ).toThrow("self_role_escalation_forbidden");

    // Authenticated tenant admin cannot assign platform roles.
    expect(() =>
      dir.assignRole(
        {
          id: "ra_plat_esc",
          userId: "u_bob",
          roleId: "role_platform_admin",
          scopeType: "platform",
          assignedBy: "u_admin",
          assignedAt: "2026-12-01T00:00:00Z",
        },
        adminActorA
      )
    ).toThrow("privilege_escalation_forbidden");

    // Genuinely verified platform admin CAN perform cross-tenant and platform role assignments.
    dir.assignRole(
      {
        id: "ra_plat_cross_tenant_ok",
        tenantId: "tenant_b",
        userId: "u_bob",
        roleId: "role_tenant_admin",
        scopeType: "tenant",
        assignedBy: "u_super",
        assignedAt: "2026-12-01T00:00:00Z",
      },
      platformActor
    );
    expect(dir.getActiveRoleIds("tenant_b", "u_bob")).toContain("role_tenant_admin");

    // Deprecated role and unregistered permission rejected.
    expect(() =>
      dir.grantRolePermission({ roleId: "role_reader", permissionId: "unregistered.perm" })
    ).toThrow("unknown_permission");
    expect(() =>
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
    ).toThrow("deprecated_role");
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

  it("enforces role delegation authorization and prevents tenant-admin and scope escalation", async () => {
    const dir = makeDirectory();
    const { actorContext: aliceActor } = await authenticateTestActor("u_alice");
    const { actorContext: subDelegatorActor } = await authenticateTestActor("u_sub_delegator");
    const { actorContext: modAAdminActor } = await authenticateTestActor("u_mod_a_admin");
    const { actorContext: supportActor } = await authenticateTestActor("u_support");
    const { actorContext: adminActorA } = await authenticateTestActor("u_admin");

    // 1. Ordinary tenant user without role.assign cannot assign even basic tenant roles to another user.
    expect(() =>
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
    ).toThrow("delegation_not_authorized");

    // 2. Ordinary tenant user cannot assign privileged tenant-admin role.
    expect(() =>
      dir.assignRole(
        {
          id: "ra_unauth_tenant_admin",
          tenantId: "tenant_a",
          userId: "u_bob",
          roleId: "role_tenant_admin",
          scopeType: "tenant",
          assignedBy: "u_alice",
          assignedAt: "2026-12-01T00:00:00Z",
        },
        aliceActor
      )
    ).toThrow("delegation_not_authorized");

    // 3. Limited delegator can delegate non-system roles within their own permissions...
    dir.assignRole(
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

    // ...but cannot escalate to Tenant Admin or grant roles with permissions they do not hold.
    expect(() =>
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
    ).toThrow("privilege_escalation_forbidden");

    expect(() =>
      dir.assignRole(
        {
          id: "ra_sub_esc_exporter",
          tenantId: "tenant_a",
          userId: "u_bob",
          roleId: "role_doc_exporter",
          scopeType: "resource",
          scopeId: "doc_1",
          assignedBy: "u_sub_delegator",
          assignedAt: "2026-12-01T00:00:00Z",
        },
        subDelegatorActor
      )
    ).toThrow("privilege_escalation_forbidden");

    // 4. Module admin can delegate module viewer on their assigned module (mod_a), not on mod_b or tenant scope.
    dir.assignRole(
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
    expect(() =>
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
    ).toThrow("delegation_not_authorized");

    // 5. Platform support operator without role.assign cannot assign platform or cross-tenant roles.
    expect(() =>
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
    ).toThrow("privilege_escalation_forbidden");
    expect(() =>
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
    ).toThrow("tenant_scope_mismatch");

    // 6. Explicit delegationRules boundary prevents delegating non-listed roles even within same permissions.
    dir.registerRole({
      id: "role_other_viewer",
      scope: "tenant",
      name: "Other Viewer",
      description: "Another viewer role",
      isSystem: false,
      status: "active",
    });
    dir.grantRolePermission({ roleId: "role_other_viewer", permissionId: "documents.read", resourceTypeScope: "document" });
    dir.registerDelegationRule({
      delegatorRoleId: "role_sub_delegator",
      allowedTargetRoleIds: ["role_doc_viewer"],
    });
    expect(() =>
      dir.assignRole(
        {
          id: "ra_outside_delegation_rule",
          tenantId: "tenant_a",
          userId: "u_bob",
          roleId: "role_other_viewer",
          scopeType: "tenant",
          assignedBy: "u_sub_delegator",
          assignedAt: "2026-12-01T00:00:00Z",
        },
        subDelegatorActor
      )
    ).toThrow("privilege_escalation_forbidden");

    // 7. Revoked delegator assignment loses delegation authority immediately.
    dir.revokeRoleAssignment("tenant_a", "ra_admin_a");
    expect(() =>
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
    ).toThrow("delegation_not_authorized");
  });

  it("enforces strict compatibility between RoleDefinition.scope and RoleAssignment.scopeType", async () => {
    const dir = makeDirectory();
    const { actorContext: adminActorA } = await authenticateTestActor("u_admin");
    const { actorContext: platformActor } = await authenticateTestActor("u_super");

    // platform role rejects tenant, module, resource assignment scopes.
    for (const badScope of ["tenant", "module", "resource"] as const) {
      expect(() =>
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
      ).toThrow("invalid_role_scope");
    }

    // tenant role rejects platform and module assignment scopes.
    expect(() =>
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
    ).toThrow("invalid_role_scope");
    expect(() =>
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
    ).toThrow("invalid_role_scope");

    // module role rejects platform, tenant, and resource assignment scopes.
    expect(() =>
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
    ).toThrow("invalid_role_scope");
    for (const badScope of ["tenant", "resource"] as const) {
      expect(() =>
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
      ).toThrow("invalid_role_scope");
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

    // Attempt runtime mutations on returned verified actor handle.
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

    // Attempt runtime mutations on stored snapshot in verifiedAssignRoleActors.
    expect(() => {
      (snapshot as { actorId: string }).actorId = "u_attacker";
    }).toThrow(TypeError);
    expect(() => {
      (snapshot as { tenantId: string }).tenantId = "tenant_b";
    }).toThrow(TypeError);
    expect(Reflect.set(snapshot!, "actorId", "u_attacker")).toBe(false);
    expect(Reflect.set(snapshot!, "tenantId", "tenant_b")).toBe(false);

    // Attempt mutating authResult.tenantContext after authentication.
    if (authResult.authenticated) {
      authResult.tenantContext.actorId = "u_attacker";
      authResult.tenantContext.tenantId = "tenant_b";
    }
    const reDerived = deriveAssignRoleActorContext(authResult);
    expect(reDerived.actorId).toBe("u_admin");
    expect(reDerived.tenantId).toBe("tenant_a");

    // Subsequent reads and role assignments retain original verified identity and tenant.
    const rereadSnapshot = readVerifiedAssignRoleActor(actorContext);
    expect(actorContext.actorId).toBe("u_admin");
    expect(actorContext.tenantId).toBe("tenant_a");
    expect(rereadSnapshot?.actorId).toBe("u_admin");
    expect(rereadSnapshot?.tenantId).toBe("tenant_a");

    expect(() =>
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
    ).toThrow("assigner_actor_mismatch");

    expect(() =>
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
    ).toThrow("tenant_scope_mismatch");

    dir.assignRole(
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
