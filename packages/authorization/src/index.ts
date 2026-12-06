import type { AuthorizationDecision, TenantContext } from "@niop/core-contracts";

export interface AuthorizationPort {
  can(context: TenantContext, permission: string, resourceTenantId: string): Promise<AuthorizationDecision>;
}

export class DenyByDefaultAuthorization implements AuthorizationPort {
  constructor(private readonly grants: Map<string, Set<string>>) {}

  async can(context: TenantContext, permission: string, resourceTenantId: string): Promise<AuthorizationDecision> {
    if (context.tenantId !== resourceTenantId) {
      return { allowed: false, reason: "tenant_scope_mismatch", policyIds: [] };
    }
    const allowed = this.grants.get(`${context.tenantId}:${context.actorId}`)?.has(permission) ?? false;
    return { allowed, reason: allowed ? "explicit_grant" : "missing_permission", policyIds: [] };
  }
}
