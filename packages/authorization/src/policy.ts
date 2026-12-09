import type {
  AuthorizationDecision,
  AuthorizationServicePort,
  EntitlementServicePort,
  PolicyEvaluationContext,
  PolicyEvaluatorPort,
  PolicyRule,
} from "@niop/core-contracts";
import type { RbacDirectoryPort } from "./rbac.js";

function matchesRule(rule: PolicyRule, input: PolicyEvaluationContext): boolean {
  if (rule.actions && rule.actions.length > 0 && !rule.actions.includes(input.action)) {
    return false;
  }
  if (
    rule.resourceTypes &&
    rule.resourceTypes.length > 0 &&
    (!input.resourceType || !rule.resourceTypes.includes(input.resourceType))
  ) {
    return false;
  }
  if (
    rule.riskLevels &&
    rule.riskLevels.length > 0 &&
    (!input.riskLevel || !rule.riskLevels.includes(input.riskLevel))
  ) {
    return false;
  }
  if (
    rule.channels &&
    rule.channels.length > 0 &&
    !rule.channels.includes(input.tenantContext.channel)
  ) {
    return false;
  }
  return true;
}

/**
 * Contextual policy evaluator enforcing tenant isolation, separation of duties
 * (no self-approval by default), privileged MFA assurance, risk-level approval
 * defaults, and explicit deny-overrides-allow rules.
 */
export class ContextualPolicyEvaluator implements PolicyEvaluatorPort {
  private readonly rules: readonly PolicyRule[];

  constructor(rules: readonly PolicyRule[] = []) {
    this.rules = rules.map((r) => structuredClone(r));
  }

  async evaluate(input: PolicyEvaluationContext): Promise<AuthorizationDecision> {
    const { tenantContext, resourceTenantId } = input;
    if (!tenantContext.tenantId.trim() || !tenantContext.actorId.trim() || !resourceTenantId.trim()) {
      return {
        allowed: false,
        reason: "invalid_security_context",
        reasonCode: "permission_denied",
        policyIds: ["builtin:tenant_isolation"],
      };
    }

    if (tenantContext.tenantId !== resourceTenantId) {
      return {
        allowed: false,
        reason: "tenant_scope_mismatch",
        reasonCode: "permission_denied",
        policyIds: ["builtin:tenant_isolation"],
      };
    }

    // Separation of duties: requester cannot approve/review their own action unless explicitly allowed.
    if (input.requestedBy !== undefined) {
      const decider = input.approverId ?? tenantContext.actorId;
      if (!decider.trim() || (decider === input.requestedBy && input.allowSelfApproval !== true)) {
        return {
          allowed: false,
          reason: "self_approval_forbidden",
          reasonCode: "permission_denied",
          policyIds: ["builtin:separation_of_duties"],
        };
      }
    }

    const activeRoles = Array.isArray(input.attributes?.activeRoleIds)
      ? (input.attributes.activeRoleIds.filter((r): r is string => typeof r === "string"))
      : tenantContext.roles;

    const matchedPolicyIds: string[] = [];
    const obligations = new Set<string>();
    let requiresApproval = input.riskLevel === "high_impact";
    if (requiresApproval) {
      matchedPolicyIds.push("builtin:high_impact_approval");
      obligations.add("require_human_approval");
    }

    for (const rule of this.rules) {
      if (!matchesRule(rule, input)) {
        continue;
      }

      if (rule.requireMfaForRoles && rule.requireMfaForRoles.length > 0) {
        const holdsPrivilegedRole = activeRoles.some((roleId) =>
          rule.requireMfaForRoles?.includes(roleId)
        );
        if (holdsPrivilegedRole && input.mfaAssurance !== "verified") {
          return {
            allowed: false,
            reason: rule.reason ?? "mfa_required",
            reasonCode: "permission_denied",
            policyIds: [rule.id],
          };
        }
      }

      matchedPolicyIds.push(rule.id);
      for (const obligation of rule.obligations ?? []) {
        obligations.add(obligation);
      }

      if (rule.effect === "deny") {
        return {
          allowed: false,
          reason: rule.reason ?? "policy_denied",
          reasonCode: "permission_denied",
          policyIds: [rule.id],
        };
      }

      if (rule.effect === "require_approval") {
        requiresApproval = true;
        obligations.add("require_human_approval");
      }
    }

    return {
      allowed: true,
      reason: "policy_allowed",
      policyIds: [...new Set(matchedPolicyIds)],
      obligations: [...obligations],
      requiresApproval,
    };
  }
}

export interface RbacAuthorizationServiceOptions {
  readonly rbac: RbacDirectoryPort;
  readonly policyEvaluator?: PolicyEvaluatorPort;
  readonly entitlementService?: Pick<EntitlementServicePort, "isEntitled">;
  readonly nowProvider?: () => number;
}

/**
 * Combined M1-03 authorization service keeping tenant isolation, independent
 * entitlement checks, deny-by-default RBAC/resource scope, and contextual policy
 * / separation-of-duties evaluation strictly separate and fail-closed.
 */
export class RbacAuthorizationService implements AuthorizationServicePort {
  private readonly rbac: RbacDirectoryPort;
  private readonly policyEvaluator: PolicyEvaluatorPort;
  private readonly entitlementService?: Pick<EntitlementServicePort, "isEntitled">;
  private readonly nowProvider: () => number;

  constructor(options: RbacAuthorizationServiceOptions) {
    this.rbac = options.rbac;
    this.policyEvaluator = options.policyEvaluator ?? new ContextualPolicyEvaluator();
    this.entitlementService = options.entitlementService;
    this.nowProvider = options.nowProvider ?? (() => Date.now());
  }

  async authorize(input: PolicyEvaluationContext): Promise<AuthorizationDecision> {
    if (
      !input.tenantContext.tenantId.trim() ||
      !input.tenantContext.actorId.trim() ||
      !input.resourceTenantId.trim()
    ) {
      return {
        allowed: false,
        reason: "invalid_security_context",
        reasonCode: "permission_denied",
        policyIds: [],
      };
    }

    if (input.tenantContext.tenantId !== input.resourceTenantId) {
      return {
        allowed: false,
        reason: "tenant_scope_mismatch",
        reasonCode: "permission_denied",
        policyIds: [],
      };
    }

    // Independent tenant entitlement verification (entitlement != user permission).
    const moduleId = typeof input.attributes?.moduleId === "string" ? input.attributes.moduleId : undefined;
    const capability = typeof input.attributes?.capability === "string" ? input.attributes.capability : input.action;
    if (this.entitlementService && moduleId) {
      const entitled = await this.entitlementService.isEntitled(
        input.tenantContext.tenantId,
        moduleId,
        capability
      );
      if (!entitled) {
        return {
          allowed: false,
          reason: "organization_entitlement_missing",
          reasonCode: "capability_not_enabled",
          policyIds: ["builtin:entitlement"],
        };
      }
    }

    const nowMs = this.nowProvider();
    const rbacDecision = await this.rbac.evaluateRbac(input, nowMs);
    if (!rbacDecision.allowed) {
      return rbacDecision;
    }

    const activeRoleIds = this.rbac.getActiveRoleIds(
      input.tenantContext.tenantId,
      input.tenantContext.actorId,
      nowMs
    );
    const policyDecision = await this.policyEvaluator.evaluate({
      ...input,
      attributes: {
        ...(input.attributes ?? {}),
        activeRoleIds,
      },
    });
    if (!policyDecision.allowed) {
      return policyDecision;
    }

    return {
      allowed: true,
      reason: "authorized",
      policyIds: [...new Set([...rbacDecision.policyIds, ...policyDecision.policyIds])],
      obligations: policyDecision.obligations,
      requiresApproval: policyDecision.requiresApproval,
    };
  }
}
