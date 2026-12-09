import { describe, it, expect } from "vitest";
import type { TenantContext } from "@niop/core-contracts";
import { InMemoryRbacDirectory } from "./rbac.js";

describe("M1-03 InMemoryRbacDirectory — deny-by-default RBAC & resource scope", () => {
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
        { id: "documents.read", resource: "documents", action: "read", description: "Read docs" },
        { id: "documents.export", resource: "documents", action: "export", description: "Export docs" },
        { id: "module.configure", resource: "module", action: "configure", description: "Configure module" },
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
          id: "role_doc_exporter",
          scope: "tenant",
          name: "Doc Exporter",
          description: "Export specific doc",
          isSystem: false,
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
          id: "role_platform_admin",
          scope: "platform",
          name: "Platform Admin",
          description: "Platform administration",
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
        { roleId: "role_doc_exporter", permissionId: "documents.export" },
        { roleId: "role_mod_admin", permissionId: "module.configure" },
        { roleId: "role_platform_admin", permissionId: "platform.tenant.provision" },
      ],
      assignments: [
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

  it("enforces tenant isolation and resource/module/type scopes", async () => {
    const dir = makeDirectory();

    const crossTenant = await dir.evaluateRbac({
      tenantContext: ctxA,
      action: "documents.read",
      resourceType: "document",
      resourceTenantId: "tenant_b",
    });
    expect(crossTenant.allowed).toBe(false);
    expect(crossTenant.reason).toBe("tenant_scope_mismatch");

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

    const missingResourceId = await dir.evaluateRbac({
      tenantContext: ctxA,
      action: "documents.export",
      resourceType: "document",
      resourceTenantId: "tenant_a",
    });
    expect(missingResourceId.allowed).toBe(false);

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
  });

  it("denies expired and revoked assignments and prevents cross-tenant revocation", async () => {
    const dir = makeDirectory();

    dir.assignRole({
      id: "ra_expiring",
      tenantId: "tenant_a",
      userId: "u_bob",
      roleId: "role_reader",
      scopeType: "tenant",
      assignedBy: "u_admin",
      assignedAt: "2026-12-01T00:00:00Z",
      expiresAt: "2026-12-05T00:00:00Z",
    });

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

  it("blocks privilege escalation, self-assignment, deprecated roles, and unregistered role permissions", () => {
    const dir = makeDirectory();

    expect(() =>
      dir.grantRolePermission({ roleId: "role_reader", permissionId: "unregistered.perm" })
    ).toThrow("unknown_permission");

    expect(() =>
      dir.assignRole({
        id: "ra_dep",
        tenantId: "tenant_a",
        userId: "u_bob",
        roleId: "role_deprecated",
        scopeType: "tenant",
        assignedBy: "u_admin",
        assignedAt: "2026-12-01T00:00:00Z",
      })
    ).toThrow("deprecated_role");

    // Self-role-escalation blocked.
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
        { actorId: "u_alice", isPlatformAdmin: false }
      )
    ).toThrow("self_role_escalation_forbidden");

    // Non-platform admin cannot assign platform-scoped role.
    expect(() =>
      dir.assignRole(
        {
          id: "ra_plat_esc",
          userId: "u_bob",
          roleId: "role_platform_admin",
          scopeType: "platform",
          assignedBy: "u_tenant_admin",
          assignedAt: "2026-12-01T00:00:00Z",
        },
        { actorId: "u_tenant_admin", isPlatformAdmin: false }
      )
    ).toThrow("privilege_escalation_forbidden");

    // Tenant role cannot be elevated to platform scope even by a platform admin.
    expect(() =>
      dir.assignRole(
        {
          id: "ra_bad_scope",
          userId: "u_bob",
          roleId: "role_reader",
          scopeType: "platform",
          assignedBy: "u_super",
          assignedAt: "2026-12-01T00:00:00Z",
        },
        { actorId: "u_super", isPlatformAdmin: true }
      )
    ).toThrow("invalid_role_scope");
  });
});
