import type {
  AuthorizationDecision,
  AuthorizationServicePort,
  PolicyEvaluationContext,
  PolicyEvaluatorPort,
  TenantContext,
} from "@niop/core-contracts";

export type {
  AuthorizationDecision,
  AuthorizationServicePort,
  PolicyEvaluationContext,
  PolicyEvaluatorPort,
};

export * from "./identity.js";
export * from "./rbac.js";
export * from "./policy.js";

export interface AuthorizationPort {
  can(context: TenantContext, permission: string, resourceTenantId: string): Promise<AuthorizationDecision>;
}

/**
 * In-memory deny-by-default authorization primitive for foundation tests and local demos.
 * Production RBAC, membership status, and contextual policy evaluation belong in M1-03.
 */
export class DenyByDefaultAuthorization implements AuthorizationPort {
  constructor(private readonly grants: Map<string, Set<string>>) {}

  async can(context: TenantContext, permission: string, resourceTenantId: string): Promise<AuthorizationDecision> {
    if (!context.tenantId.trim() || !context.actorId.trim() || !resourceTenantId.trim()) {
      return { allowed: false, reason: "invalid_security_context", policyIds: [] };
    }
    if (!permission.trim()) {
      return { allowed: false, reason: "missing_permission", policyIds: [] };
    }
    if (context.tenantId !== resourceTenantId) {
      return { allowed: false, reason: "tenant_scope_mismatch", policyIds: [] };
    }
    const allowed = this.grants.get(`${context.tenantId}:${context.actorId}`)?.has(permission) ?? false;
    return { allowed, reason: allowed ? "explicit_grant" : "missing_permission", policyIds: [] };
  }
}
