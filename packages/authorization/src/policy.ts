import type {
  AuthorizationDecision,
  EntitlementServicePort,
  FencedAuthorizationServicePort,
  Identifier,
  PolicyEvaluationContext,
  PolicyEvaluatorPort,
  PolicyRule,
  RevisionFencedAuthorizationDecision,
  SyncAuthorizationFencingOracle,
} from "@niop/core-contracts";
import type { RbacDirectoryPort } from "./rbac.js";

export interface ExceptionalSelfApprovalPolicy {
  readonly id: string;
  readonly tenantId: Identifier;
  readonly action: string;
  readonly authorizedActorIds: readonly Identifier[];
  readonly resourceTypes?: readonly string[];
  readonly reason: string;
}

export interface ContextualPolicyEvaluatorOptions {
  readonly rules?: readonly PolicyRule[];
  readonly exceptionalSelfApprovalPolicies?: readonly ExceptionalSelfApprovalPolicy[];
}

function freezePolicyRule(rule: PolicyRule): PolicyRule {
  return Object.freeze({
    id: rule.id,
    effect: rule.effect,
    ...(rule.actions !== undefined ? { actions: Object.freeze([...rule.actions]) } : {}),
    ...(rule.resourceTypes !== undefined ? { resourceTypes: Object.freeze([...rule.resourceTypes]) } : {}),
    ...(rule.riskLevels !== undefined ? { riskLevels: Object.freeze([...rule.riskLevels]) } : {}),
    ...(rule.channels !== undefined ? { channels: Object.freeze([...rule.channels]) } : {}),
    ...(rule.requireMfaForRoles !== undefined
      ? { requireMfaForRoles: Object.freeze([...rule.requireMfaForRoles]) }
      : {}),
    ...(rule.obligations !== undefined ? { obligations: Object.freeze([...rule.obligations]) } : {}),
    ...(rule.reason !== undefined ? { reason: rule.reason } : {}),
  });
}

function validateAndFreezeExceptionalPolicy(
  policy: ExceptionalSelfApprovalPolicy
): ExceptionalSelfApprovalPolicy {
  if (
    typeof policy.id !== "string" ||
    !policy.id.trim() ||
    typeof policy.tenantId !== "string" ||
    !policy.tenantId.trim() ||
    typeof policy.action !== "string" ||
    !policy.action.trim() ||
    typeof policy.reason !== "string" ||
    !policy.reason.trim()
  ) {
    throw new Error("invalid_exceptional_self_approval_policy");
  }
  if (!Array.isArray(policy.authorizedActorIds) || policy.authorizedActorIds.length === 0) {
    throw new Error("invalid_exceptional_self_approval_policy");
  }
  for (const actorId of policy.authorizedActorIds) {
    if (typeof actorId !== "string" || !actorId.trim()) {
      throw new Error("invalid_exceptional_self_approval_policy");
    }
  }
  let frozenResourceTypes: readonly string[] | undefined;
  if (policy.resourceTypes !== undefined) {
    if (!Array.isArray(policy.resourceTypes) || policy.resourceTypes.length === 0) {
      throw new Error("invalid_exceptional_self_approval_policy");
    }
    for (const rt of policy.resourceTypes) {
      if (typeof rt !== "string" || !rt.trim()) {
        throw new Error("invalid_exceptional_self_approval_policy");
      }
    }
    frozenResourceTypes = Object.freeze([...policy.resourceTypes]);
  }

  return Object.freeze({
    id: policy.id,
    tenantId: policy.tenantId,
    action: policy.action,
    authorizedActorIds: Object.freeze([...policy.authorizedActorIds]),
    ...(frozenResourceTypes !== undefined ? { resourceTypes: frozenResourceTypes } : {}),
    reason: policy.reason,
  });
}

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
 * Contextual policy evaluator enforcing tenant isolation, server-derived
 * approver identity, separation of duties (no caller-controlled self-approval
 * bypass), deeply frozen immutable policy configuration, scoped exceptional
 * self-approval, privileged MFA assurance, and risk-level approval defaults.
 */
export class ContextualPolicyEvaluator implements PolicyEvaluatorPort {
  private rules: readonly PolicyRule[];
  private readonly exceptionalSelfApprovalPolicies: readonly ExceptionalSelfApprovalPolicy[];
  private revisionCounter = 0;

  constructor(rulesOrOptions: readonly PolicyRule[] | ContextualPolicyEvaluatorOptions = []) {
    if (Array.isArray(rulesOrOptions)) {
      this.rules = Object.freeze(rulesOrOptions.map((r) => freezePolicyRule(r)));
      this.exceptionalSelfApprovalPolicies = Object.freeze([]);
    } else {
      const opts = rulesOrOptions as ContextualPolicyEvaluatorOptions;
      this.rules = Object.freeze((opts.rules ?? []).map((r) => freezePolicyRule(r)));
      this.exceptionalSelfApprovalPolicies = Object.freeze(
        (opts.exceptionalSelfApprovalPolicies ?? []).map((p) => validateAndFreezeExceptionalPolicy(p))
      );
    }
  }

  get revision(): number {
    return this.revisionCounter;
  }

  setRules(rules: readonly PolicyRule[]): number {
    this.rules = Object.freeze(rules.map((r) => freezePolicyRule(r)));
    this.revisionCounter += 1;
    return this.revisionCounter;
  }

  addRule(rule: PolicyRule): number {
    const filtered = this.rules.filter((r) => r.id !== rule.id);
    this.rules = Object.freeze([...filtered, freezePolicyRule(rule)]);
    this.revisionCounter += 1;
    return this.revisionCounter;
  }

  removeRule(ruleId: string): number {
    this.rules = Object.freeze(this.rules.filter((r) => r.id !== ruleId));
    this.revisionCounter += 1;
    return this.revisionCounter;
  }

  evaluateSync(input: PolicyEvaluationContext): AuthorizationDecision {
    return this.evaluateCore(input);
  }

  async evaluate(input: PolicyEvaluationContext): Promise<AuthorizationDecision> {
    return this.evaluateCore(input);
  }

  private evaluateCore(input: PolicyEvaluationContext): AuthorizationDecision {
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

    // Reject untrusted/forged approverId or caller-supplied self-approval flags even from untyped callers.
    const rawInput = input as unknown as Record<string, unknown>;
    if ("approverId" in rawInput && rawInput.approverId !== undefined) {
      return {
        allowed: false,
        reason: "forged_approver_identity_forbidden",
        reasonCode: "permission_denied",
        policyIds: ["builtin:separation_of_duties"],
      };
    }
    if ("allowSelfApproval" in rawInput || "allowSelfApproval" in (input.attributes ?? {})) {
      return {
        allowed: false,
        reason: "caller_self_approval_bypass_forbidden",
        reasonCode: "permission_denied",
        policyIds: ["builtin:separation_of_duties"],
      };
    }

    // Separation of duties: approver identity is strictly derived from authenticated tenantContext.actorId.
    const exceptionalMatch =
      input.requestedBy !== undefined && tenantContext.actorId === input.requestedBy
        ? this.exceptionalSelfApprovalPolicies.find(
            (policy) =>
              policy.tenantId === tenantContext.tenantId &&
              policy.tenantId === resourceTenantId &&
              policy.action === input.action &&
              policy.authorizedActorIds.includes(tenantContext.actorId) &&
              (policy.resourceTypes === undefined ||
                (input.resourceType !== undefined && policy.resourceTypes.includes(input.resourceType)))
          )
        : undefined;

    if (input.requestedBy !== undefined && tenantContext.actorId === input.requestedBy && !exceptionalMatch) {
      return {
        allowed: false,
        reason: "self_approval_forbidden",
        reasonCode: "permission_denied",
        policyIds: ["builtin:separation_of_duties"],
      };
    }

    const activeRoles = Array.isArray(input.attributes?.activeRoleIds)
      ? input.attributes.activeRoleIds.filter((r): r is string => typeof r === "string")
      : tenantContext.roles;

    const matchedPolicyIds: string[] = [];
    const obligations = new Set<string>();
    if (exceptionalMatch) {
      matchedPolicyIds.push(exceptionalMatch.id);
      obligations.add("exceptional_self_approval_audited");
    }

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
interface SyncRbacDirectory extends RbacDirectoryPort {
  readonly revision: number;
  hasPendingMutationsSync(): boolean;
  evaluateRbacSync(input: PolicyEvaluationContext, nowMs?: number): AuthorizationDecision;
}

interface SyncPolicyEvaluator extends PolicyEvaluatorPort {
  readonly revision: number;
  evaluateSync(input: PolicyEvaluationContext): AuthorizationDecision;
}

function isSyncRbacDirectory(candidate: unknown): candidate is SyncRbacDirectory {
  if (typeof candidate !== "object" || candidate === null) return false;
  const r = candidate as Partial<SyncRbacDirectory>;
  return (
    typeof r.revision === "number" &&
    typeof r.hasPendingMutationsSync === "function" &&
    typeof r.evaluateRbacSync === "function"
  );
}

function isSyncPolicyEvaluator(candidate: unknown): candidate is SyncPolicyEvaluator {
  if (typeof candidate !== "object" || candidate === null) return false;
  const p = candidate as Partial<SyncPolicyEvaluator>;
  return typeof p.revision === "number" && typeof p.evaluateSync === "function";
}

export class RbacAuthorizationService implements FencedAuthorizationServicePort {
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

  getSyncFencingOracle(): SyncAuthorizationFencingOracle {
    if (!isSyncRbacDirectory(this.rbac) || !isSyncPolicyEvaluator(this.policyEvaluator)) {
      throw new Error("authoritative_authorization_fencing_required");
    }
    const rbacDir = this.rbac;
    const policyEval = this.policyEvaluator;
    const nowFn = this.nowProvider;

    const getRev = (): number => rbacDir.revision + policyEval.revision;

    return {
      getAuthRevisionSync: getRev,
      hasPendingAuthMutationsSync: () => rbacDir.hasPendingMutationsSync(),
      isDecisionCurrentSync: ({ context, decisionRevision }) => {
        if (rbacDir.hasPendingMutationsSync()) {
          return { valid: false, reasonCode: "stale_worker_authorization_revoked" };
        }
        if (getRev() !== decisionRevision) {
          return { valid: false, reasonCode: "stale_worker_authorization_revoked" };
        }
        const nowMs = nowFn();
        const rbacDec = rbacDir.evaluateRbacSync(context, nowMs);
        if (!rbacDec.allowed) {
          return { valid: false, reasonCode: rbacDec.reasonCode ?? rbacDec.reason ?? "permission_denied" };
        }
        const activeRoleIds = rbacDir.getActiveRoleIds(
          context.tenantContext.tenantId,
          context.tenantContext.actorId,
          nowMs
        );
        const polDec = policyEval.evaluateSync({
          ...context,
          attributes: {
            ...(context.attributes ?? {}),
            activeRoleIds,
          },
        });
        if (!polDec.allowed) {
          return { valid: false, reasonCode: polDec.reason ?? polDec.reasonCode ?? "policy_denied" };
        }
        return { valid: true };
      },
    };
  }

  async authorizeWithRevision(input: PolicyEvaluationContext): Promise<RevisionFencedAuthorizationDecision> {
    const oracle = this.getSyncFencingOracle();
    const startRev = oracle.getAuthRevisionSync();
    if (oracle.hasPendingAuthMutationsSync()) {
      return {
        allowed: false,
        reason: "stale_authorization_superseded",
        reasonCode: "permission_denied",
        policyIds: [],
        authRevision: oracle.getAuthRevisionSync(),
      };
    }
    const decision = await this.authorize(input);
    const endRev = oracle.getAuthRevisionSync();
    if (endRev !== startRev || oracle.hasPendingAuthMutationsSync()) {
      return {
        allowed: false,
        reason: "stale_authorization_superseded",
        reasonCode: "permission_denied",
        policyIds: [],
        authRevision: endRev,
      };
    }
    return {
      ...decision,
      authRevision: startRev,
    };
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
