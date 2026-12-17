import crypto from "node:crypto";
import {
  ContextualPolicyEvaluator,
  InMemoryRbacDirectory,
  RbacAuthorizationService,
  type AssignRoleActorContext,
  type ExceptionalSelfApprovalPolicy,
  type RbacDirectoryPort,
  type RoleDelegationRule,
} from "@niop/authorization";
import type {
  ApprovalDecisionRequest,
  ApprovalPolicyPort,
  ApprovalRequest,
  ApprovalServicePort,
  ApprovalStatus,
  AuditEvent,
  AuditSinkPort,
  AuthorizationDecision,
  AuthorizationServicePort,
  EntitlementServicePort,
  Identifier,
  IdentityStatus,
  MfaAssuranceStatus,
  PermissionDefinition,
  PolicyEvaluationContext,
  PolicyEvaluatorPort,
  PolicyRule,
  RiskLevel,
  RoleAssignment,
  RoleAssignmentScopeType,
  RoleDefinition,
  RolePermission,
  RoleStatus,
  TenantContext,
  TenantMembershipStatus,
  ToolDefinition,
  ToolSideEffectClass,
} from "@niop/core-contracts";
import {
  canonicalJsonStringify,
  clonePlainSafeToolValue,
  computeSha256Hex,
  deepFreezeToolValue,
  inspectPlainOwnRecord,
  isValidCanonicalToolId,
} from "./tool-registry.js";

export type ApprovalErrorCode =
  | "validation_failed"
  | "approval_not_found"
  | "approval_conflict"
  | "version_conflict"
  | "permission_denied"
  | "approval_expired"
  | "approval_rejected"
  | "approval_revoked"
  | "approval_pending"
  | "approval_already_consumed"
  | "approval_action_digest_mismatch"
  | "approval_tool_binding_missing"
  | "approval_tool_binding_mismatch"
  | "approval_execution_mismatch"
  | "self_approval_forbidden"
  | "approver_authority_unavailable"
  | "audit_failed";

export class ApprovalServiceError extends Error {
  readonly code: ApprovalErrorCode;
  readonly reason: string;

  constructor(code: ApprovalErrorCode, reason: string) {
    super(`${code}:${reason}`);
    this.name = "ApprovalServiceError";
    this.code = code;
    this.reason = reason;
  }
}

export interface CanonicalToolActionDigestInput {
  readonly tenantId: Identifier;
  readonly executionId: Identifier;
  readonly actionRef: string;
  readonly toolVersion?: string;
  readonly resourceType?: string;
  readonly resourceId?: Identifier;
  readonly riskLevel?: ToolDefinition["risk"];
  readonly sideEffectClass?: ToolDefinition["sideEffectClass"];
  readonly actionInput: unknown;
}

export interface CanonicalToolActionDigestResult {
  readonly actionDigest: string;
  readonly payloadDigest: string;
}

export interface ToolActionBindingSpec {
  readonly toolId: string;
  readonly toolVersion: string;
  readonly risk: RiskLevel;
  readonly sideEffectClass: ToolSideEffectClass;
  readonly resourceType: string;
  readonly resourceId?: Identifier;
  readonly payloadDigest: string;
  readonly toolActionDigest: string;
  readonly requiredApproverRoles?: readonly string[];
}

export type CreateApprovalRequestInput = Omit<
  ApprovalRequest,
  "status" | "version" | "decidedBy" | "decidedAt" | "decisionComment"
> & {
  readonly toolBinding?: ToolActionBindingSpec;
  readonly requiredApproverRoles?: readonly string[];
};

export interface TrustedApprovalCreatorHandle {
  readonly tenantId: Identifier;
  readonly actorId: Identifier;
}

interface TrustedCreatorSnapshot {
  readonly tenantId: Identifier;
  readonly actorId: Identifier;
  readonly correlationId: Identifier;
}

const verifiedApprovalCreators = new WeakMap<object, TrustedCreatorSnapshot>();

export interface ApproverActiveStatusResult {
  readonly active: boolean;
  readonly tenantId: Identifier;
  readonly reasonCode?: string;
}

/**
 * Read-only principal & tenant-membership active-status directory port required by
 * approval execution-claim revalidation so deactivated or suspended approvers fail closed.
 * `tenantId` is mandatory on every result and must match the exact target tenant being validated.
 */
export interface ApproverActiveStatusPort {
  readonly durability?: "ephemeral";
  isApproverActive(
    tenantId: Identifier,
    approverId: Identifier
  ): Promise<ApproverActiveStatusResult>;
}

/**
 * Authoritative validator for `ApproverActiveStatusPort` responses.
 * Fails closed when the status source throws, returns a non-plain/malformed value,
 * omits explicit `tenantId`, returns a cross-tenant `tenantId`, or reports inactive status.
 */
export async function validateApproverActiveStatusLookup(
  statusLookup: ApproverActiveStatusPort,
  tenantId: Identifier,
  approverId: Identifier
): Promise<
  | { readonly allowed: true; readonly result: ApproverActiveStatusResult }
  | {
      readonly allowed: false;
      readonly reasonCode: string;
      readonly auditAction?: string;
      readonly check: "approver_status_lookup";
    }
> {
  let activeRes: ApproverActiveStatusResult;
  try {
    activeRes = await statusLookup.isApproverActive(tenantId, approverId);
  } catch {
    return {
      allowed: false,
      reasonCode: "approver_authority_unavailable",
      auditAction: "approval.claim_authority_error",
      check: "approver_status_lookup",
    };
  }
  const inspectedActive = inspectPlainOwnRecord(activeRes);
  if (!inspectedActive.ok) {
    return {
      allowed: false,
      reasonCode: "approver_authority_unavailable",
      auditAction: "approval.claim_authority_error",
      check: "approver_status_lookup",
    };
  }
  if (typeof activeRes.tenantId !== "string" || !activeRes.tenantId.trim()) {
    return {
      allowed: false,
      reasonCode: "approver_tenant_binding_missing",
      auditAction: "approval.claim_authority_error",
      check: "approver_status_lookup",
    };
  }
  if (activeRes.tenantId !== tenantId) {
    return {
      allowed: false,
      reasonCode: "approver_inactive_or_revoked",
      auditAction: "approval.claim_reauthorization_denied",
      check: "approver_status_lookup",
    };
  }
  if (activeRes.active !== true) {
    return {
      allowed: false,
      reasonCode:
        (typeof activeRes.reasonCode === "string" &&
          activeRes.reasonCode.trim() &&
          activeRes.reasonCode) ||
        "approver_inactive_or_revoked",
      check: "approver_status_lookup",
    };
  }
  return { allowed: true, result: activeRes };
}

interface StoredMembershipStatusRecord {
  readonly tenantId: Identifier;
  readonly actorId: Identifier;
  readonly status: TenantMembershipStatus;
}

export interface ApprovalDetailedVerificationInput {
  readonly tenantId: Identifier;
  readonly approvalId: Identifier;
  readonly expectedActionDigest: string;
  readonly expectedExecutionId?: Identifier;
  readonly expectedToolBinding?: ToolActionBindingSpec;
  readonly toolAuthorization?: ToolExecutionAuthorizationContext;
  readonly requireToolBinding?: boolean;
  readonly requiredApproverRoles?: readonly string[];
  readonly maxApprovalAgeSeconds?: number;
}

export interface ApprovalExecutionClaimInput extends ApprovalDetailedVerificationInput {
  readonly claimId: string;
}

export type AuthorizationConsistencyModel =
  | "shared_atomic_boundary_with_revision_fencing";

export interface AuthorizationConsistencyCapabilities {
  readonly model: AuthorizationConsistencyModel;
  readonly sharedLockSerialization: true;
  readonly revisionFencing: true;
  readonly exclusiveMutationBoundary: true;
}

export interface ToolExecutionAuthorizationContextInput {
  readonly tenantContext: TenantContext;
  readonly action: string;
  readonly resourceType: string;
  readonly resourceId?: Identifier;
  readonly resourceTenantId: Identifier;
  readonly riskLevel: RiskLevel;
  readonly sideEffectClass: ToolSideEffectClass;
  readonly mfaAssurance?: MfaAssuranceStatus;
  readonly attributes?: Readonly<Record<string, unknown>>;
  readonly executionId: Identifier;
  readonly toolBinding: ToolActionBindingSpec;
}

export interface ToolExecutionAuthorizationContext {
  readonly tenantContext: TenantContext;
  readonly action: string;
  readonly resourceType: string;
  readonly resourceId?: Identifier;
  readonly resourceTenantId: Identifier;
  readonly riskLevel: RiskLevel;
  readonly sideEffectClass: ToolSideEffectClass;
  readonly mfaAssurance?: MfaAssuranceStatus;
  readonly attributes?: Readonly<Record<string, unknown>>;
  readonly executionId: Identifier;
  readonly toolId: string;
  readonly toolVersion: string;
  readonly payloadDigest: string;
  readonly toolActionDigest: string;
  readonly toolBinding: ToolActionBindingSpec;
  readonly toolAuthDigest: string;
}

export interface ToolDispatchAuthorizationRequest {
  readonly tenantId: Identifier;
  readonly toolAuthorization: ToolExecutionAuthorizationContext;
}

export type AtomicDispatchHandoffResult<T> =
  | {
      readonly committed: true;
      readonly value: T;
      readonly revision: number;
      readonly decision: AuthorizationDecision;
    }
  | {
      readonly committed: false;
      readonly reasonCode: string;
      readonly auditAction?: string;
      readonly check?: string;
    };

export interface ClaimAuthorizationEvaluationRequest {
  readonly tenantId: Identifier;
  readonly approverId: Identifier;
  readonly approvalId: Identifier;
  readonly requestedBy: Identifier;
  readonly correlationId: Identifier;
  readonly requiredApproverRoles: readonly string[];
  readonly nowMs: number;
  readonly toolAuthorization?: ToolExecutionAuthorizationContext;
}

export interface SealedAuthorizationConsistencyToken {
  readonly tokenId: string;
  readonly revision: number;
  readonly tenantId: Identifier;
  readonly approverId: Identifier;
  readonly approvalId: Identifier;
}

export type ClaimAuthorizationPreparationResult =
  | {
      readonly allowed: true;
      readonly revision: number;
      readonly token: SealedAuthorizationConsistencyToken;
      readonly decision: AuthorizationDecision;
    }
  | {
      readonly allowed: false;
      readonly reasonCode: string;
      readonly auditAction?: string;
      readonly check?: string;
    };

export interface ClaimAuthorizationAttestation {
  readonly tenantId: Identifier;
  readonly approvalId: Identifier;
  readonly approverId: Identifier;
  readonly authorizationRevision: number | string;
  readonly authorizationDecisionId: string;
  readonly consistencyModel: AuthorizationConsistencyModel;
  readonly toolActionDigest?: string;
  readonly toolAuthDigest?: string;
}

export type AtomicClaimCommitResult<T> =
  | {
      readonly committed: true;
      readonly value: T;
      readonly attestation: ClaimAuthorizationAttestation;
    }
  | {
      readonly committed: false;
      readonly reasonCode: string;
      readonly auditAction?: string;
      readonly check?: string;
    };

/**
 * Shared atomic authorization consistency port required at execution-claim and dispatch boundaries.
 * Implementations establish a single linearization point binding the approver's live
 * authorization decision, tenant-bound active status, tool roles, and final tool execution
 * permission/resource authorization atomically to the dispatch handoff or execution-claim state
 * transition while exposing strictly read-only views for consumer queries and rejecting stale
 * authorization revisions/tokens.
 */
export interface AuthorizationConsistencyPort {
  readonly consistencyCapabilities: AuthorizationConsistencyCapabilities;
  getRevision(): number;
  getAuthorizationService(): AuthorizationServicePort;
  getRbacDirectory(): RbacDirectoryPort;
  getApproverStatusLookup(): ApproverActiveStatusPort;
  getPolicyEvaluator(): PolicyEvaluatorPort;
  prepareApprovalClaimAuthorization(
    input: ClaimAuthorizationEvaluationRequest
  ): Promise<ClaimAuthorizationPreparationResult>;
  executeAtomicApprovalClaim<T>(
    input: ClaimAuthorizationEvaluationRequest & {
      readonly token: SealedAuthorizationConsistencyToken;
    },
    commitUnderLinearization: (context: {
      readonly attestation: ClaimAuthorizationAttestation;
    }) => Promise<
      | { readonly ok: true; readonly value: T }
      | { readonly ok: false; readonly reasonCode: string }
    >
  ): Promise<AtomicClaimCommitResult<T>>;
  executeAuthorizedDispatchHandoff?<T>(
    request: ToolDispatchAuthorizationRequest,
    handoffUnderLinearization: (context: {
      readonly revision: number;
      readonly decision: AuthorizationDecision;
      readonly toolAuthDigest: string;
    }) => Promise<
      | { readonly ok: true; readonly value: T }
      | { readonly ok: false; readonly reasonCode: string }
    >
  ): Promise<AtomicDispatchHandoffResult<T>>;
}

interface InternalSealedAuthToken {
  readonly tokenId: string;
  readonly revision: number;
  readonly tenantId: Identifier;
  readonly approverId: Identifier;
  readonly approvalId: Identifier;
  readonly toolAuthDigest?: string;
}

export type AuthorityLifecycleState = "bootstrapping" | "active";

export interface CoordinatedPolicyRule {
  readonly tenantId: Identifier;
  readonly resourceIds?: readonly Identifier[];
  readonly rule: PolicyRule;
}

const VALID_POLICY_EFFECTS = new Set<PolicyRule["effect"]>(["allow", "deny", "require_approval"]);
const VALID_POLICY_RISK_LEVELS = new Set<RiskLevel>(["read", "reversible_write", "high_impact"]);

function cloneAndFreezePolicyStringArray(
  val: unknown,
  errorCode: string,
  requireNonEmpty: boolean
): readonly string[] | undefined {
  if (val === undefined) {
    return undefined;
  }
  if (!Array.isArray(val) || (requireNonEmpty && val.length === 0)) {
    throw new ApprovalServiceError("validation_failed", errorCode);
  }
  const cloned: string[] = [];
  for (const item of val) {
    if (typeof item !== "string" || !item.trim()) {
      throw new ApprovalServiceError("validation_failed", errorCode);
    }
    cloned.push(item);
  }
  return Object.freeze(cloned);
}

function cloneAndFreezeCoordinatedPolicyRule(input: CoordinatedPolicyRule): CoordinatedPolicyRule {
  const outer = inspectPlainOwnRecord(input);
  if (!outer.ok) {
    throw new ApprovalServiceError("validation_failed", "invalid_coordinated_policy_rule");
  }
  if (typeof input.tenantId !== "string" || !input.tenantId.trim()) {
    throw new ApprovalServiceError("validation_failed", "invalid_policy_tenant_id");
  }
  const inner = inspectPlainOwnRecord(input.rule);
  if (!inner.ok) {
    throw new ApprovalServiceError("validation_failed", "invalid_policy_rule");
  }
  const rule = input.rule;
  if (typeof rule.id !== "string" || !rule.id.trim()) {
    throw new ApprovalServiceError("validation_failed", "invalid_policy_rule_id");
  }
  if (!VALID_POLICY_EFFECTS.has(rule.effect)) {
    throw new ApprovalServiceError("validation_failed", "invalid_policy_rule_effect");
  }
  let riskLevels: readonly RiskLevel[] | undefined;
  if (rule.riskLevels !== undefined) {
    if (!Array.isArray(rule.riskLevels)) {
      throw new ApprovalServiceError("validation_failed", "invalid_policy_rule_risk_levels");
    }
    const nextRisk: RiskLevel[] = [];
    for (const rl of rule.riskLevels) {
      if (typeof rl !== "string" || !VALID_POLICY_RISK_LEVELS.has(rl as RiskLevel)) {
        throw new ApprovalServiceError("validation_failed", "invalid_policy_rule_risk_levels");
      }
      nextRisk.push(rl as RiskLevel);
    }
    riskLevels = Object.freeze(nextRisk);
  }
  if (rule.reason !== undefined && (typeof rule.reason !== "string" || !rule.reason.trim())) {
    throw new ApprovalServiceError("validation_failed", "invalid_policy_rule_reason");
  }

  const actions = cloneAndFreezePolicyStringArray(rule.actions, "invalid_policy_rule_actions", false);
  const resourceTypes = cloneAndFreezePolicyStringArray(
    rule.resourceTypes,
    "invalid_policy_rule_resource_types",
    false
  );
  const channels = cloneAndFreezePolicyStringArray(rule.channels, "invalid_policy_rule_channels", false);
  const requireMfaForRoles = cloneAndFreezePolicyStringArray(
    rule.requireMfaForRoles,
    "invalid_policy_rule_mfa_roles",
    false
  );
  const obligations = cloneAndFreezePolicyStringArray(
    rule.obligations,
    "invalid_policy_rule_obligations",
    false
  );
  const resourceIds = cloneAndFreezePolicyStringArray(
    input.resourceIds,
    "invalid_policy_rule_resource_ids",
    true
  );

  return deepFreezeToolValue({
    tenantId: input.tenantId,
    ...(resourceIds !== undefined ? { resourceIds } : {}),
    rule: {
      id: rule.id,
      effect: rule.effect,
      ...(actions !== undefined ? { actions } : {}),
      ...(resourceTypes !== undefined ? { resourceTypes } : {}),
      ...(riskLevels !== undefined ? { riskLevels } : {}),
      ...(channels !== undefined ? { channels } : {}),
      ...(requireMfaForRoles !== undefined ? { requireMfaForRoles } : {}),
      ...(obligations !== undefined ? { obligations } : {}),
      ...(rule.reason !== undefined ? { reason: rule.reason } : {}),
    },
  });
}

function cloneAndFreezeExceptionalSelfApprovalPolicy(
  policy: ExceptionalSelfApprovalPolicy
): ExceptionalSelfApprovalPolicy {
  const inspected = inspectPlainOwnRecord(policy);
  if (!inspected.ok) {
    throw new ApprovalServiceError("validation_failed", "invalid_exceptional_self_approval_policy");
  }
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
    throw new ApprovalServiceError("validation_failed", "invalid_exceptional_self_approval_policy");
  }
  const authorizedActorIds = cloneAndFreezePolicyStringArray(
    policy.authorizedActorIds,
    "invalid_exceptional_self_approval_policy",
    true
  )!;
  const resourceTypes = cloneAndFreezePolicyStringArray(
    policy.resourceTypes,
    "invalid_exceptional_self_approval_policy",
    true
  );

  return deepFreezeToolValue({
    id: policy.id,
    tenantId: policy.tenantId,
    action: policy.action,
    authorizedActorIds,
    ...(resourceTypes !== undefined ? { resourceTypes } : {}),
    reason: policy.reason,
  });
}

export interface AuthorityBootstrapSeed {
  readonly permissions?: readonly PermissionDefinition[];
  readonly roles?: readonly RoleDefinition[];
  readonly rolePermissions?: readonly RolePermission[];
  readonly delegationRules?: readonly RoleDelegationRule[];
  readonly assignments?: readonly RoleAssignment[];
  readonly principals?: ReadonlyArray<{ readonly actorId: Identifier; readonly status: IdentityStatus }>;
  readonly memberships?: ReadonlyArray<{
    readonly tenantId: Identifier;
    readonly actorId: Identifier;
    readonly status: TenantMembershipStatus;
  }>;
  readonly policyRules?: readonly CoordinatedPolicyRule[];
  readonly exceptionalSelfApprovalPolicies?: readonly ExceptionalSelfApprovalPolicy[];
}

export interface AuthorityBootstrapHandle {
  registerPermission(permission: PermissionDefinition): void;
  registerRole(role: RoleDefinition): void;
  registerDelegationRule(rule: RoleDelegationRule): void;
  grantRolePermission(entry: RolePermission): void;
  assignBootstrapRole(assignment: RoleAssignment): void;
  registerPrincipal(actorId: Identifier, status?: IdentityStatus): void;
  registerMembership(tenantId: Identifier, actorId: Identifier, status?: TenantMembershipStatus): void;
  registerActiveApprover(tenantId: Identifier, actorId: Identifier): void;
  registerPolicyRule(entry: CoordinatedPolicyRule): void;
  registerExceptionalSelfApprovalPolicy(policy: ExceptionalSelfApprovalPolicy): void;
  activate(): number;
}

export interface CoordinatedAuthorizationAuthorityOptions {
  readonly entitlementService?: Pick<EntitlementServicePort, "isEntitled">;
  readonly auditSink?: AuditSinkPort;
  readonly nowMsProvider?: () => number;
}

const INTERNAL_AUTHORITY_KEY = Symbol("niop.integration_sdk.coordinated_authority_key");
const verifiedCoordinatedAuthorities = new WeakSet<object>();
const verifiedAuthoritySubViewOwner = new WeakMap<object, CoordinatedAuthorizationAuthority>();

export function getOwningAuthorizationConsistency(
  view: unknown
): AuthorizationConsistencyPort | undefined {
  if (typeof view !== "object" || view === null) {
    return undefined;
  }
  return verifiedAuthoritySubViewOwner.get(view);
}

/**
 * Ephemeral in-memory exclusive authorization mutation boundary under ADR-008 Option A.
 *
 * Security & Lifecycle Model (Cycle 4 Exclusive Boundary):
 * - Owns all mutable RBAC (`#permissions`, `#roles`, `#rolePermissions`, `#delegationRules`,
 *   `#assignments`, internal `#rbac`) and approver active-status (`#principals`, `#memberships`) state
 *   inside ECMAScript `#private` fields; zero raw mutable stores are ever exposed to callers.
 * - Rejects uncoordinated external RBAC/status store injection.
 * - **Bootstrap phase (`bootstrapping`):** `createBootstrap()` returns an `AuthorityBootstrapHandle`
 *   for seeding initial roles, permissions, assignments, principals, and memberships before runtime
 *   execution begins. Once `activate()` transitions the lifecycle to `"active"` and establishes
 *   revision `1`, every method on the bootstrap handle (even retained references) throws permanently.
 * - **Read-only consumer views:** `getAuthorizationService()`, `getRbacDirectory()`, and
 *   `getApproverStatusLookup()` return deeply frozen, WeakMap-tagged read-only facades returning
 *   cloned/frozen outputs and exposing zero mutation methods.
 * - **Exclusive coordinated mutations:** Runtime mutations (`assignRole`, `revokeRoleAssignment`,
 *   `grantRolePermission`, `revokeRolePermission`, `updatePermissionDefinition`, `setRoleStatus`,
 *   `updateDelegationRule`, `revokeDelegationRule`, `updatePrincipalStatus`, `updateMembershipStatus`)
 *   acquire `#consistencyLock` and advance `#revision` atomically only upon successful commit.
 *   Failed mutations leave both state and revision unchanged.
 * - **Lock ordering:** `InMemoryApprovalService` acquires `withApprovalLock(approvalId)` -> `#consistencyLock`
 *   (strict acyclic hierarchy; zero deadlock cycles).
 */
export class CoordinatedAuthorizationAuthority implements AuthorizationConsistencyPort {
  readonly durability = "ephemeral" as const;
  readonly consistencyCapabilities: AuthorizationConsistencyCapabilities = Object.freeze({
    model: "shared_atomic_boundary_with_revision_fencing",
    sharedLockSerialization: true,
    revisionFencing: true,
    exclusiveMutationBoundary: true,
  });

  #lifecycleState: AuthorityLifecycleState = "bootstrapping";
  #revision = 0;
  #consistencyLock: Promise<void> = Promise.resolve();
  #permissions = new Map<string, PermissionDefinition>();
  #roles = new Map<Identifier, RoleDefinition>();
  #rolePermissions: RolePermission[] = [];
  #delegationRules = new Map<Identifier, Set<Identifier>>();
  #assignments = new Map<Identifier, RoleAssignment>();
  #principals = new Map<Identifier, IdentityStatus>();
  #memberships = new Map<string, StoredMembershipStatusRecord>();
  #policyRules = new Map<string, CoordinatedPolicyRule>();
  #exceptionalSelfApprovalPolicies = new Map<string, ExceptionalSelfApprovalPolicy>();
  #policyEvaluatorsByTenant = new Map<Identifier, ContextualPolicyEvaluator>();
  #tenantHasResourceScopedRules = new Set<Identifier>();
  #baselinePolicyEvaluator = new ContextualPolicyEvaluator();
  #rbac!: InMemoryRbacDirectory;
  #authService!: RbacAuthorizationService;
  #entitlementService?: Pick<EntitlementServicePort, "isEntitled">;
  #auditSink?: AuditSinkPort;
  #nowMsProvider: () => number;
  #sealedTokens = new WeakMap<object, InternalSealedAuthToken>();
  #consumedTokenIds = new Set<string>();
  #rbacReadView: RbacDirectoryPort;
  #approverStatusReadView: ApproverActiveStatusPort;
  #authorizationReadView: AuthorizationServicePort;
  #policyReadView: PolicyEvaluatorPort;

  constructor(
    options: CoordinatedAuthorizationAuthorityOptions = {},
    internalKey?: symbol
  ) {
    if (internalKey !== INTERNAL_AUTHORITY_KEY) {
      throw new ApprovalServiceError(
        "validation_failed",
        "use_CoordinatedAuthorizationAuthority_createBootstrap"
      );
    }
    const raw = options as unknown as Record<string, unknown>;
    if ("policyEvaluator" in raw) {
      throw new ApprovalServiceError("validation_failed", "uncoordinated_policy_evaluator_rejected");
    }
    if (
      "rbacDirectory" in raw ||
      "rbac" in raw ||
      "approverStatusLookup" in raw ||
      "authorizationService" in raw
    ) {
      throw new ApprovalServiceError("validation_failed", "uncoordinated_authority_source_rejected");
    }
    this.#entitlementService = options.entitlementService;
    this.#auditSink = options.auditSink;
    this.#nowMsProvider = options.nowMsProvider ?? (() => Date.now());
    this.#rebuildInternalRbac();

    this.#rbacReadView = Object.freeze({
      getPermission: (permissionId: string) => {
        if (this.#lifecycleState !== "active") {
          return undefined;
        }
        const perm = this.#permissions.get(permissionId);
        return perm ? deepFreezeToolValue(structuredClone(perm)) : undefined;
      },
      getRole: (roleId: Identifier) => {
        if (this.#lifecycleState !== "active") {
          return undefined;
        }
        const role = this.#roles.get(roleId);
        return role ? deepFreezeToolValue(structuredClone(role)) : undefined;
      },
      getActiveRoleIds: (tenantId: Identifier, actorId: Identifier, nowMs?: number) => {
        if (this.#lifecycleState !== "active") {
          return Object.freeze([]) as unknown as string[];
        }
        return Object.freeze([
          ...this.#rbac.getActiveRoleIds(tenantId, actorId, nowMs ?? this.#nowMsProvider()),
        ]) as unknown as string[];
      },
      evaluateRbac: async (input: PolicyEvaluationContext, nowMs?: number) => {
        if (this.#lifecycleState !== "active") {
          return Object.freeze({
            allowed: false,
            reason: "authority_not_activated",
            reasonCode: "permission_denied",
            policyIds: Object.freeze([]) as unknown as string[],
          });
        }
        const res = await this.#rbac.evaluateRbac(input, nowMs ?? this.#nowMsProvider());
        return deepFreezeToolValue(structuredClone(res));
      },
    });

    this.#approverStatusReadView = Object.freeze({
      durability: "ephemeral" as const,
      isApproverActive: async (
        tenantId: Identifier,
        approverId: Identifier
      ): Promise<ApproverActiveStatusResult> => {
        if (this.#lifecycleState !== "active") {
          return Object.freeze({
            active: false,
            tenantId: tenantId.trim() ? tenantId : "",
            reasonCode: "authority_not_activated",
          });
        }
        return this.#withConsistencyLock(async () =>
          this.#isApproverActiveRaw(tenantId, approverId)
        );
      },
    });

    this.#authorizationReadView = Object.freeze({
      authorize: async (input: PolicyEvaluationContext) => {
        if (this.#lifecycleState !== "active") {
          return Object.freeze({
            allowed: false,
            reason: "authority_not_activated",
            reasonCode: "permission_denied",
            policyIds: Object.freeze([]) as unknown as string[],
          });
        }
        return this.#withConsistencyLock(async () => {
          const decision = await this.#authService.authorize(input);
          return deepFreezeToolValue(structuredClone(decision));
        });
      },
    });

    this.#policyReadView = Object.freeze({
      evaluate: async (input: PolicyEvaluationContext) => {
        if (this.#lifecycleState !== "active") {
          return deepFreezeToolValue({
            allowed: false,
            reason: "authority_not_activated",
            reasonCode: "permission_denied",
            policyIds: [],
          });
        }
        return this.#withConsistencyLock(async () => this.#evaluatePolicyRaw(input));
      },
    });

    verifiedCoordinatedAuthorities.add(this);
    verifiedAuthoritySubViewOwner.set(this.#rbacReadView, this);
    verifiedAuthoritySubViewOwner.set(this.#approverStatusReadView, this);
    verifiedAuthoritySubViewOwner.set(this.#authorizationReadView, this);
    verifiedAuthoritySubViewOwner.set(this.#policyReadView, this);
    Object.freeze(this);
  }

  /**
   * Creates an unactivated authority paired with a strictly bootstrap-only handle.
   * All bootstrap methods permanently fail once `bootstrap.activate()` transitions the lifecycle to `"active"`.
   */
  static createBootstrap(
    options: CoordinatedAuthorizationAuthorityOptions = {}
  ): {
    readonly authority: CoordinatedAuthorizationAuthority;
    readonly bootstrap: AuthorityBootstrapHandle;
  } {
    if (options !== undefined && options !== null && typeof options !== "object") {
      throw new ApprovalServiceError("validation_failed", "invalid_authority_options");
    }
    const raw = (options ?? {}) as unknown as Record<string, unknown>;
    if ("policyEvaluator" in raw) {
      throw new ApprovalServiceError("validation_failed", "uncoordinated_policy_evaluator_rejected");
    }
    if (
      "rbacDirectory" in raw ||
      "rbac" in raw ||
      "approverStatusLookup" in raw ||
      "authorizationService" in raw
    ) {
      throw new ApprovalServiceError("validation_failed", "uncoordinated_authority_source_rejected");
    }

    const authority = new CoordinatedAuthorizationAuthority(options, INTERNAL_AUTHORITY_KEY);

    const bootstrap: AuthorityBootstrapHandle = Object.freeze({
      registerPermission: (permission: PermissionDefinition) => {
        authority.#bootstrapRegisterPermission(permission);
      },
      registerRole: (role: RoleDefinition) => {
        authority.#bootstrapRegisterRole(role);
      },
      registerDelegationRule: (rule: RoleDelegationRule) => {
        authority.#bootstrapRegisterDelegationRule(rule);
      },
      grantRolePermission: (entry: RolePermission) => {
        authority.#bootstrapGrantRolePermission(entry);
      },
      assignBootstrapRole: (assignment: RoleAssignment) => {
        authority.#bootstrapAssignRole(assignment);
      },
      registerPrincipal: (actorId: Identifier, status: IdentityStatus = "active") => {
        authority.#bootstrapSetPrincipal(actorId, status);
      },
      registerMembership: (
        tenantId: Identifier,
        actorId: Identifier,
        status: TenantMembershipStatus = "active"
      ) => {
        authority.#bootstrapSetMembership(tenantId, actorId, status);
      },
      registerActiveApprover: (tenantId: Identifier, actorId: Identifier) => {
        authority.#bootstrapSetPrincipal(actorId, "active");
        authority.#bootstrapSetMembership(tenantId, actorId, "active");
      },
      registerPolicyRule: (entry: CoordinatedPolicyRule) => {
        authority.#bootstrapRegisterPolicyRule(entry);
      },
      registerExceptionalSelfApprovalPolicy: (policy: ExceptionalSelfApprovalPolicy) => {
        authority.#bootstrapRegisterExceptionalSelfApprovalPolicy(policy);
      },
      activate: () => authority.#activateBootstrap(),
    });

    return Object.freeze({ authority, bootstrap });
  }

  /**
   * Convenience initializer for tests/app fixtures: seeds all initial state inside bootstrap,
   * activates the authority, and returns ONLY the active `CoordinatedAuthorizationAuthority`
   * without exposing any bootstrap handle.
   */
  static fromBootstrapSeed(
    seed: AuthorityBootstrapSeed,
    options: CoordinatedAuthorizationAuthorityOptions = {}
  ): CoordinatedAuthorizationAuthority {
    const { authority, bootstrap } = CoordinatedAuthorizationAuthority.createBootstrap(options);
    for (const perm of seed.permissions ?? []) {
      bootstrap.registerPermission(perm);
    }
    for (const role of seed.roles ?? []) {
      bootstrap.registerRole(role);
    }
    for (const rule of seed.delegationRules ?? []) {
      bootstrap.registerDelegationRule(rule);
    }
    for (const rp of seed.rolePermissions ?? []) {
      bootstrap.grantRolePermission(rp);
    }
    for (const assignment of seed.assignments ?? []) {
      bootstrap.assignBootstrapRole(assignment);
    }
    for (const p of seed.principals ?? []) {
      bootstrap.registerPrincipal(p.actorId, p.status);
    }
    for (const m of seed.memberships ?? []) {
      bootstrap.registerMembership(m.tenantId, m.actorId, m.status);
    }
    for (const policyRule of seed.policyRules ?? []) {
      bootstrap.registerPolicyRule(policyRule);
    }
    for (const exPolicy of seed.exceptionalSelfApprovalPolicies ?? []) {
      bootstrap.registerExceptionalSelfApprovalPolicy(exPolicy);
    }
    bootstrap.activate();
    return authority;
  }

  getLifecycleState(): AuthorityLifecycleState {
    return this.#lifecycleState;
  }

  getRevision(): number {
    return this.#revision;
  }

  getRbacDirectory(): RbacDirectoryPort {
    return this.#rbacReadView;
  }

  getApproverStatusLookup(): ApproverActiveStatusPort {
    return this.#approverStatusReadView;
  }

  getAuthorizationService(): AuthorizationServicePort {
    return this.#authorizationReadView;
  }

  getPolicyEvaluator(): PolicyEvaluatorPort {
    return this.#policyReadView;
  }

  getPolicyRulesSnapshot(tenantId: Identifier): readonly PolicyRule[] {
    if (this.#lifecycleState !== "active" || typeof tenantId !== "string" || !tenantId.trim()) {
      return Object.freeze([]);
    }
    const rules: PolicyRule[] = [];
    for (const entry of this.#policyRules.values()) {
      if (entry.tenantId === tenantId) {
        rules.push(structuredClone(entry.rule));
      }
    }
    return deepFreezeToolValue(rules);
  }

  getExceptionalSelfApprovalPoliciesSnapshot(
    tenantId: Identifier
  ): readonly ExceptionalSelfApprovalPolicy[] {
    if (this.#lifecycleState !== "active" || typeof tenantId !== "string" || !tenantId.trim()) {
      return Object.freeze([]);
    }
    const list: ExceptionalSelfApprovalPolicy[] = [];
    for (const policy of this.#exceptionalSelfApprovalPolicies.values()) {
      if (policy.tenantId === tenantId) {
        list.push(structuredClone(policy));
      }
    }
    return deepFreezeToolValue(list);
  }

  #assertBootstrapping(): void {
    if (this.#lifecycleState !== "bootstrapping") {
      throw new ApprovalServiceError("validation_failed", "authority_already_activated");
    }
  }

  #assertActive(): void {
    if (this.#lifecycleState !== "active") {
      throw new ApprovalServiceError("validation_failed", "authority_not_activated");
    }
  }

  #evaluatePolicyRaw(input: PolicyEvaluationContext): Promise<AuthorizationDecision> {
    const inspected = inspectPlainOwnRecord(input);
    if (!inspected.ok) {
      return Promise.resolve(
        deepFreezeToolValue({
          allowed: false,
          reason: "invalid_security_context",
          reasonCode: "permission_denied",
          policyIds: ["builtin:tenant_isolation"],
        })
      );
    }
    const rawTenant = (input as { tenantContext?: { tenantId?: unknown } }).tenantContext?.tenantId;
    const tenantId = typeof rawTenant === "string" && rawTenant.trim() ? rawTenant : undefined;
    let evaluator: ContextualPolicyEvaluator;
    if (tenantId && this.#tenantHasResourceScopedRules.has(tenantId)) {
      const resourceId = typeof input.resourceId === "string" ? input.resourceId : undefined;
      const matchingRules: PolicyRule[] = [];
      for (const entry of this.#policyRules.values()) {
        if (entry.tenantId !== tenantId) {
          continue;
        }
        if (
          entry.resourceIds === undefined ||
          (resourceId !== undefined && entry.resourceIds.includes(resourceId))
        ) {
          matchingRules.push(structuredClone(entry.rule));
        }
      }
      const exceptionalForTenant: ExceptionalSelfApprovalPolicy[] = [];
      for (const exPolicy of this.#exceptionalSelfApprovalPolicies.values()) {
        if (exPolicy.tenantId === tenantId) {
          exceptionalForTenant.push(structuredClone(exPolicy));
        }
      }
      evaluator = new ContextualPolicyEvaluator({
        rules: matchingRules,
        exceptionalSelfApprovalPolicies: exceptionalForTenant,
      });
    } else {
      evaluator =
        (tenantId ? this.#policyEvaluatorsByTenant.get(tenantId) : undefined) ??
        this.#baselinePolicyEvaluator;
    }
    return evaluator.evaluate(input).then((decision) => {
      const checked = inspectPlainOwnRecord(decision);
      if (!checked.ok || typeof decision.allowed !== "boolean") {
        return deepFreezeToolValue({
          allowed: false,
          reason: "policy_authority_unavailable",
          reasonCode: "approver_authority_unavailable",
          policyIds: [],
        });
      }
      return deepFreezeToolValue(structuredClone(decision));
    });
  }

  #rebuildInternalRbac(): void {
    const delegationList: RoleDelegationRule[] = [];
    for (const [delegatorRoleId, targetSet] of this.#delegationRules.entries()) {
      if (targetSet.size > 0) {
        delegationList.push({
          delegatorRoleId,
          allowedTargetRoleIds: [...targetSet],
        });
      }
    }
    const activeAssignmentsForRbac: RoleAssignment[] = [];
    for (const assignment of this.#assignments.values()) {
      const role = this.#roles.get(assignment.roleId);
      if (role && role.status === "active") {
        activeAssignmentsForRbac.push(structuredClone(assignment));
      }
    }
    const tenantIdsWithPolicy = new Set<Identifier>();
    const nextTenantsWithResourceRules = new Set<Identifier>();
    for (const entry of this.#policyRules.values()) {
      tenantIdsWithPolicy.add(entry.tenantId);
      if (entry.resourceIds !== undefined) {
        nextTenantsWithResourceRules.add(entry.tenantId);
      }
    }
    for (const exPolicy of this.#exceptionalSelfApprovalPolicies.values()) {
      tenantIdsWithPolicy.add(exPolicy.tenantId);
    }
    const nextPolicyEvaluators = new Map<Identifier, ContextualPolicyEvaluator>();
    for (const tenantId of tenantIdsWithPolicy) {
      const rulesForTenant: PolicyRule[] = [];
      for (const entry of this.#policyRules.values()) {
        if (entry.tenantId === tenantId && entry.resourceIds === undefined) {
          rulesForTenant.push(structuredClone(entry.rule));
        }
      }
      const exceptionalForTenant: ExceptionalSelfApprovalPolicy[] = [];
      for (const exPolicy of this.#exceptionalSelfApprovalPolicies.values()) {
        if (exPolicy.tenantId === tenantId) {
          exceptionalForTenant.push(structuredClone(exPolicy));
        }
      }
      nextPolicyEvaluators.set(
        tenantId,
        new ContextualPolicyEvaluator({
          rules: rulesForTenant,
          exceptionalSelfApprovalPolicies: exceptionalForTenant,
        })
      );
    }
    const nextRbac = new InMemoryRbacDirectory({
      permissions: [...this.#permissions.values()].map((p) => structuredClone(p)),
      roles: [...this.#roles.values()].map((r) => structuredClone(r)),
      rolePermissions: this.#rolePermissions.map((rp) => structuredClone(rp)),
      delegationRules: delegationList,
      assignments: activeAssignmentsForRbac,
      ...(this.#auditSink ? { auditSink: this.#auditSink } : {}),
    });
    const internalView: RbacDirectoryPort = {
      getPermission: (id) => nextRbac.getPermission(id),
      getRole: (id) => {
        const r = this.#roles.get(id);
        return r ? structuredClone(r) : undefined;
      },
      getActiveRoleIds: (t, a, now) => nextRbac.getActiveRoleIds(t, a, now),
      evaluateRbac: (ctx, now) => nextRbac.evaluateRbac(ctx, now),
    };
    const coordinatedPolicyForRbac: PolicyEvaluatorPort = {
      evaluate: (ctx) => this.#evaluatePolicyRaw(ctx),
    };
    const nextAuth = new RbacAuthorizationService({
      rbac: internalView,
      policyEvaluator: coordinatedPolicyForRbac,
      entitlementService: this.#entitlementService,
      nowProvider: this.#nowMsProvider,
    });
    this.#tenantHasResourceScopedRules = nextTenantsWithResourceRules;
    this.#policyEvaluatorsByTenant = nextPolicyEvaluators;
    this.#rbac = nextRbac;
    this.#authService = nextAuth;
  }

  #bootstrapRegisterPermission(permission: PermissionDefinition): void {
    this.#assertBootstrapping();
    this.#rbac.registerPermission(permission);
    this.#permissions.set(permission.id, structuredClone(permission));
  }

  #bootstrapRegisterRole(role: RoleDefinition): void {
    this.#assertBootstrapping();
    this.#rbac.registerRole(role);
    this.#roles.set(role.id, structuredClone(role));
  }

  #bootstrapRegisterDelegationRule(rule: RoleDelegationRule): void {
    this.#assertBootstrapping();
    this.#rbac.registerDelegationRule(rule);
    const set = this.#delegationRules.get(rule.delegatorRoleId) ?? new Set<Identifier>();
    for (const targetRoleId of rule.allowedTargetRoleIds) {
      set.add(targetRoleId);
    }
    this.#delegationRules.set(rule.delegatorRoleId, set);
  }

  #bootstrapGrantRolePermission(entry: RolePermission): void {
    this.#assertBootstrapping();
    this.#rbac.grantRolePermission(entry);
    const exists = this.#rolePermissions.some(
      (item) =>
        item.roleId === entry.roleId &&
        item.permissionId === entry.permissionId &&
        item.resourceTypeScope === entry.resourceTypeScope
    );
    if (!exists) {
      this.#rolePermissions.push(structuredClone(entry));
    }
  }

  #bootstrapAssignRole(assignment: RoleAssignment): void {
    this.#assertBootstrapping();
    if (this.#assignments.has(assignment.id)) {
      throw new ApprovalServiceError("validation_failed", `duplicate_role_assignment:${assignment.id}`);
    }
    const clone = structuredClone(assignment);
    // Validate bootstrap assignment semantics directly via InMemoryRbacDirectory rebuild.
    this.#assignments.set(clone.id, clone);
    try {
      this.#rebuildInternalRbac();
    } catch (err) {
      this.#assignments.delete(clone.id);
      this.#rebuildInternalRbac();
      throw err;
    }
  }

  #bootstrapSetPrincipal(actorId: Identifier, status: IdentityStatus): void {
    this.#assertBootstrapping();
    if (typeof actorId !== "string" || !actorId.trim()) {
      throw new ApprovalServiceError("validation_failed", "invalid_actor_id");
    }
    this.#principals.set(actorId, status);
  }

  #bootstrapSetMembership(
    tenantId: Identifier,
    actorId: Identifier,
    status: TenantMembershipStatus
  ): void {
    this.#assertBootstrapping();
    if (typeof tenantId !== "string" || !tenantId.trim() || typeof actorId !== "string" || !actorId.trim()) {
      throw new ApprovalServiceError("validation_failed", "invalid_membership_scope");
    }
    this.#memberships.set(`${tenantId}\0${actorId}`, { tenantId, actorId, status });
  }

  #bootstrapRegisterPolicyRule(entry: CoordinatedPolicyRule): void {
    this.#assertBootstrapping();
    const safe = cloneAndFreezeCoordinatedPolicyRule(entry);
    const key = `${safe.tenantId}\0${safe.rule.id}`;
    if (this.#policyRules.has(key)) {
      throw new ApprovalServiceError(
        "validation_failed",
        `duplicate_policy_rule:${safe.tenantId}:${safe.rule.id}`
      );
    }
    this.#policyRules.set(key, safe);
  }

  #bootstrapRegisterExceptionalSelfApprovalPolicy(policy: ExceptionalSelfApprovalPolicy): void {
    this.#assertBootstrapping();
    const safe = cloneAndFreezeExceptionalSelfApprovalPolicy(policy);
    const key = `${safe.tenantId}\0${safe.id}`;
    if (this.#exceptionalSelfApprovalPolicies.has(key)) {
      throw new ApprovalServiceError(
        "validation_failed",
        `duplicate_exceptional_self_approval_policy:${safe.tenantId}:${safe.id}`
      );
    }
    this.#exceptionalSelfApprovalPolicies.set(key, safe);
  }

  #activateBootstrap(): number {
    this.#assertBootstrapping();
    this.#rebuildInternalRbac();
    this.#lifecycleState = "active";
    this.#revision = 1;
    return this.#revision;
  }

  async #withConsistencyLock<T>(fn: () => Promise<T>): Promise<T> {
    const previous = this.#consistencyLock;
    let release!: () => void;
    const gate = new Promise<void>((resolve) => {
      release = resolve;
    });
    const tail = previous.then(() => gate, () => gate);
    this.#consistencyLock = tail;
    await previous.catch(() => undefined);
    try {
      return await fn();
    } finally {
      release();
    }
  }

  /**
   * Authoritative runtime mutation: updates principal status inside `#consistencyLock`
   * and atomically increments `#revision` only on success.
   */
  async updatePrincipalStatus(actorId: Identifier, status: IdentityStatus): Promise<number> {
    return this.#withConsistencyLock(async () => {
      this.#assertActive();
      if (typeof actorId !== "string" || !actorId.trim()) {
        throw new ApprovalServiceError("validation_failed", "invalid_actor_id");
      }
      if (status !== "active" && status !== "suspended" && status !== "deactivated") {
        throw new ApprovalServiceError("validation_failed", "invalid_identity_status");
      }
      this.#principals.set(actorId, status);
      this.#revision += 1;
      return this.#revision;
    });
  }

  /**
   * Authoritative runtime mutation: updates tenant-membership status inside `#consistencyLock`
   * and atomically increments `#revision` only on success.
   */
  async updateMembershipStatus(
    tenantId: Identifier,
    actorId: Identifier,
    status: TenantMembershipStatus
  ): Promise<number> {
    return this.#withConsistencyLock(async () => {
      this.#assertActive();
      if (typeof tenantId !== "string" || !tenantId.trim() || typeof actorId !== "string" || !actorId.trim()) {
        throw new ApprovalServiceError("validation_failed", "invalid_membership_scope");
      }
      if (
        status !== "active" &&
        status !== "invited" &&
        status !== "suspended" &&
        status !== "removed"
      ) {
        throw new ApprovalServiceError("validation_failed", "invalid_membership_status");
      }
      this.#memberships.set(`${tenantId}\0${actorId}`, { tenantId, actorId, status });
      this.#revision += 1;
      return this.#revision;
    });
  }

  /**
   * Authoritative runtime mutation: delegates role assignment cleanly to internal M1-03
   * `InMemoryRbacDirectory.assignRole` inside `#consistencyLock` and increments `#revision` on success.
   */
  async assignRole(
    assignment: RoleAssignment,
    actorContext: AssignRoleActorContext,
    nowMs: number = this.#nowMsProvider()
  ): Promise<number> {
    return this.#withConsistencyLock(async () => {
      this.#assertActive();
      await this.#rbac.assignRole(assignment, actorContext, nowMs);
      this.#assignments.set(assignment.id, structuredClone(assignment));
      this.#revision += 1;
      return this.#revision;
    });
  }

  /**
   * Authoritative runtime mutation: revokes a role assignment inside `#consistencyLock`
   * and atomically increments `#revision` when revocation commits.
   */
  async revokeRoleAssignment(
    tenantId: Identifier | undefined,
    assignmentId: Identifier,
    revokedAt: string = new Date(this.#nowMsProvider()).toISOString()
  ): Promise<number> {
    return this.#withConsistencyLock(async () => {
      this.#assertActive();
      if (typeof assignmentId !== "string" || !assignmentId.trim()) {
        throw new ApprovalServiceError("validation_failed", "invalid_assignment_id");
      }
      const existing = this.#assignments.get(assignmentId);
      if (!existing) {
        throw new Error("role_assignment_not_found");
      }
      if (existing.tenantId !== tenantId) {
        throw new Error("tenant_scope_mismatch");
      }
      if (existing.revokedAt) {
        return this.#revision;
      }
      this.#rbac.revokeRoleAssignment(tenantId, assignmentId, revokedAt);
      this.#assignments.set(assignmentId, {
        ...existing,
        revokedAt,
      });
      this.#revision += 1;
      return this.#revision;
    });
  }

  /**
   * Authoritative runtime mutation: grants a role permission inside `#consistencyLock`
   * and atomically advances `#revision` if newly added.
   */
  async grantRolePermission(entry: RolePermission): Promise<number> {
    return this.#withConsistencyLock(async () => {
      this.#assertActive();
      if (!this.#roles.has(entry.roleId)) {
        throw new Error("unknown_role");
      }
      if (!this.#permissions.has(entry.permissionId)) {
        throw new Error("unknown_permission");
      }
      if (entry.resourceTypeScope !== undefined && !entry.resourceTypeScope.trim()) {
        throw new Error("invalid_resource_type_scope");
      }
      const exists = this.#rolePermissions.some(
        (item) =>
          item.roleId === entry.roleId &&
          item.permissionId === entry.permissionId &&
          item.resourceTypeScope === entry.resourceTypeScope
      );
      if (exists) {
        return this.#revision;
      }
      this.#rolePermissions.push(structuredClone(entry));
      this.#rebuildInternalRbac();
      this.#revision += 1;
      return this.#revision;
    });
  }

  /**
   * Authoritative runtime mutation: removes a role permission grant inside `#consistencyLock`
   * and atomically advances `#revision`. Throws without advancing `#revision` if grant is absent.
   */
  async revokeRolePermission(entry: RolePermission): Promise<number> {
    return this.#withConsistencyLock(async () => {
      this.#assertActive();
      const idx = this.#rolePermissions.findIndex(
        (item) =>
          item.roleId === entry.roleId &&
          item.permissionId === entry.permissionId &&
          item.resourceTypeScope === entry.resourceTypeScope
      );
      if (idx === -1) {
        throw new ApprovalServiceError("validation_failed", "role_permission_not_found");
      }
      const backup = [...this.#rolePermissions];
      this.#rolePermissions.splice(idx, 1);
      try {
        this.#rebuildInternalRbac();
      } catch (err) {
        this.#rolePermissions = backup;
        this.#rebuildInternalRbac();
        throw err;
      }
      this.#revision += 1;
      return this.#revision;
    });
  }

  /**
   * Authoritative runtime mutation: updates a permission definition (e.g., tightening `scopeRules`)
   * inside `#consistencyLock` and atomically advances `#revision`.
   */
  async updatePermissionDefinition(
    permissionId: string,
    update: {
      readonly scopeRules?: readonly RoleAssignmentScopeType[];
      readonly description?: string;
    }
  ): Promise<number> {
    return this.#withConsistencyLock(async () => {
      this.#assertActive();
      const existing = this.#permissions.get(permissionId);
      if (!existing) {
        throw new Error("unknown_permission");
      }
      const next: PermissionDefinition = {
        id: existing.id,
        resource: existing.resource,
        action: existing.action,
        description: update.description ?? existing.description,
        ...(update.scopeRules !== undefined ? { scopeRules: [...update.scopeRules] } : {}),
      };
      const prev = structuredClone(existing);
      this.#permissions.set(permissionId, next);
      try {
        this.#rebuildInternalRbac();
      } catch (err) {
        this.#permissions.set(permissionId, prev);
        this.#rebuildInternalRbac();
        throw err;
      }
      this.#revision += 1;
      return this.#revision;
    });
  }

  /**
   * Authoritative runtime mutation: transitions role lifecycle status (`active` / `deprecated`)
   * inside `#consistencyLock` and atomically advances `#revision`.
   */
  async setRoleStatus(roleId: Identifier, status: RoleStatus): Promise<number> {
    return this.#withConsistencyLock(async () => {
      this.#assertActive();
      const existing = this.#roles.get(roleId);
      if (!existing) {
        throw new Error("unknown_role");
      }
      if (status !== "active" && status !== "deprecated") {
        throw new ApprovalServiceError("validation_failed", "invalid_role_status");
      }
      if (existing.status === status) {
        return this.#revision;
      }
      const prev = structuredClone(existing);
      this.#roles.set(roleId, { ...existing, status });
      try {
        this.#rebuildInternalRbac();
      } catch (err) {
        this.#roles.set(roleId, prev);
        this.#rebuildInternalRbac();
        throw err;
      }
      this.#revision += 1;
      return this.#revision;
    });
  }

  /**
   * Authoritative runtime mutation: registers/adds delegation targets under `#consistencyLock`
   * and atomically advances `#revision`.
   */
  async updateDelegationRule(rule: RoleDelegationRule): Promise<number> {
    return this.#withConsistencyLock(async () => {
      this.#assertActive();
      if (!rule || typeof rule.delegatorRoleId !== "string" || !this.#roles.has(rule.delegatorRoleId)) {
        throw new Error("unknown_role");
      }
      if (!Array.isArray(rule.allowedTargetRoleIds) || rule.allowedTargetRoleIds.length === 0) {
        throw new Error("invalid_delegation_rule");
      }
      for (const targetRoleId of rule.allowedTargetRoleIds) {
        if (typeof targetRoleId !== "string" || !targetRoleId.trim()) {
          throw new Error("invalid_delegation_rule");
        }
        if (!this.#roles.has(targetRoleId)) {
          throw new Error("unknown_role");
        }
      }
      const prev = new Set(this.#delegationRules.get(rule.delegatorRoleId) ?? []);
      const next = new Set(prev);
      for (const targetRoleId of rule.allowedTargetRoleIds) {
        next.add(targetRoleId);
      }
      this.#delegationRules.set(rule.delegatorRoleId, next);
      try {
        this.#rebuildInternalRbac();
      } catch (err) {
        this.#delegationRules.set(rule.delegatorRoleId, prev);
        this.#rebuildInternalRbac();
        throw err;
      }
      this.#revision += 1;
      return this.#revision;
    });
  }

  /**
   * Authoritative runtime mutation: removes a target role from a delegation rule under
   * `#consistencyLock` and atomically advances `#revision`.
   */
  async revokeDelegationRule(delegatorRoleId: Identifier, targetRoleId: Identifier): Promise<number> {
    return this.#withConsistencyLock(async () => {
      this.#assertActive();
      const set = this.#delegationRules.get(delegatorRoleId);
      if (!set || !set.has(targetRoleId)) {
        throw new ApprovalServiceError("validation_failed", "delegation_rule_not_found");
      }
      set.delete(targetRoleId);
      if (set.size === 0) {
        this.#delegationRules.delete(delegatorRoleId);
      }
      this.#rebuildInternalRbac();
      this.#revision += 1;
      return this.#revision;
    });
  }

  /**
   * Authoritative runtime mutation: registers a tenant-scoped contextual policy rule inside
   * `#consistencyLock` and atomically advances `#revision` on success. Fails closed on duplicates.
   */
  async addPolicyRule(entry: CoordinatedPolicyRule): Promise<number> {
    return this.#withConsistencyLock(async () => {
      this.#assertActive();
      const safe = cloneAndFreezeCoordinatedPolicyRule(entry);
      const key = `${safe.tenantId}\0${safe.rule.id}`;
      if (this.#policyRules.has(key)) {
        throw new ApprovalServiceError(
          "validation_failed",
          `duplicate_policy_rule:${safe.tenantId}:${safe.rule.id}`
        );
      }
      this.#policyRules.set(key, safe);
      try {
        this.#rebuildInternalRbac();
      } catch (err) {
        this.#policyRules.delete(key);
        this.#rebuildInternalRbac();
        throw err;
      }
      this.#revision += 1;
      return this.#revision;
    });
  }

  /**
   * Authoritative runtime mutation: creates or replaces a tenant-scoped contextual policy rule
   * inside `#consistencyLock` and atomically advances `#revision` on success.
   */
  async setPolicyRule(entry: CoordinatedPolicyRule): Promise<number> {
    return this.#withConsistencyLock(async () => {
      this.#assertActive();
      const safe = cloneAndFreezeCoordinatedPolicyRule(entry);
      const key = `${safe.tenantId}\0${safe.rule.id}`;
      const prev = this.#policyRules.get(key);
      this.#policyRules.set(key, safe);
      try {
        this.#rebuildInternalRbac();
      } catch (err) {
        if (prev) {
          this.#policyRules.set(key, prev);
        } else {
          this.#policyRules.delete(key);
        }
        this.#rebuildInternalRbac();
        throw err;
      }
      this.#revision += 1;
      return this.#revision;
    });
  }

  /**
   * Authoritative runtime mutation: removes a tenant-scoped contextual policy rule inside
   * `#consistencyLock` and atomically advances `#revision`.
   */
  async removePolicyRule(tenantId: Identifier, ruleId: string): Promise<number> {
    return this.#withConsistencyLock(async () => {
      this.#assertActive();
      if (typeof tenantId !== "string" || !tenantId.trim() || typeof ruleId !== "string" || !ruleId.trim()) {
        throw new ApprovalServiceError("validation_failed", "invalid_policy_rule_scope");
      }
      const key = `${tenantId}\0${ruleId}`;
      const prev = this.#policyRules.get(key);
      if (!prev) {
        throw new ApprovalServiceError("validation_failed", "policy_rule_not_found");
      }
      this.#policyRules.delete(key);
      try {
        this.#rebuildInternalRbac();
      } catch (err) {
        this.#policyRules.set(key, prev);
        this.#rebuildInternalRbac();
        throw err;
      }
      this.#revision += 1;
      return this.#revision;
    });
  }

  /**
   * Authoritative runtime mutation: registers or updates a tenant-bound exceptional self-approval
   * policy inside `#consistencyLock` and atomically advances `#revision`.
   */
  async setExceptionalSelfApprovalPolicy(policy: ExceptionalSelfApprovalPolicy): Promise<number> {
    return this.#withConsistencyLock(async () => {
      this.#assertActive();
      const safe = cloneAndFreezeExceptionalSelfApprovalPolicy(policy);
      const key = `${safe.tenantId}\0${safe.id}`;
      const prev = this.#exceptionalSelfApprovalPolicies.get(key);
      this.#exceptionalSelfApprovalPolicies.set(key, safe);
      try {
        this.#rebuildInternalRbac();
      } catch (err) {
        if (prev) {
          this.#exceptionalSelfApprovalPolicies.set(key, prev);
        } else {
          this.#exceptionalSelfApprovalPolicies.delete(key);
        }
        this.#rebuildInternalRbac();
        throw err;
      }
      this.#revision += 1;
      return this.#revision;
    });
  }

  /**
   * Authoritative runtime mutation: revokes a tenant-bound exceptional self-approval policy inside
   * `#consistencyLock` and atomically advances `#revision`.
   */
  async revokeExceptionalSelfApprovalPolicy(tenantId: Identifier, policyId: string): Promise<number> {
    return this.#withConsistencyLock(async () => {
      this.#assertActive();
      if (
        typeof tenantId !== "string" ||
        !tenantId.trim() ||
        typeof policyId !== "string" ||
        !policyId.trim()
      ) {
        throw new ApprovalServiceError("validation_failed", "invalid_exceptional_self_approval_policy");
      }
      const key = `${tenantId}\0${policyId}`;
      const prev = this.#exceptionalSelfApprovalPolicies.get(key);
      if (!prev) {
        throw new ApprovalServiceError(
          "validation_failed",
          "exceptional_self_approval_policy_not_found"
        );
      }
      this.#exceptionalSelfApprovalPolicies.delete(key);
      try {
        this.#rebuildInternalRbac();
      } catch (err) {
        this.#exceptionalSelfApprovalPolicies.set(key, prev);
        this.#rebuildInternalRbac();
        throw err;
      }
      this.#revision += 1;
      return this.#revision;
    });
  }

  #isApproverActiveRaw(tenantId: Identifier, approverId: Identifier): ApproverActiveStatusResult {
    if (this.#lifecycleState !== "active") {
      return Object.freeze({
        active: false,
        tenantId: tenantId.trim() ? tenantId : "",
        reasonCode: "authority_not_activated",
      });
    }
    if (!tenantId.trim() || !approverId.trim()) {
      return Object.freeze({
        active: false,
        tenantId: "",
        reasonCode: "approver_inactive_or_revoked",
      });
    }
    const mRecord = this.#memberships.get(`${tenantId}\0${approverId}`);
    const pStatus = this.#principals.get(approverId);
    if (pStatus !== "active") {
      return Object.freeze({
        active: false,
        tenantId: mRecord?.tenantId ?? tenantId,
        reasonCode: "approver_inactive_or_revoked",
      });
    }
    if (!mRecord || mRecord.status !== "active") {
      return Object.freeze({
        active: false,
        tenantId: mRecord?.tenantId ?? tenantId,
        reasonCode: "approver_membership_inactive",
      });
    }
    return Object.freeze({ active: true, tenantId: mRecord.tenantId });
  }

  async #evaluateAuthorityInsideLock(
    request: ClaimAuthorizationEvaluationRequest
  ): Promise<
    | { readonly allowed: true; readonly decision: AuthorizationDecision }
    | {
        readonly allowed: false;
        readonly reasonCode: string;
        readonly auditAction?: string;
        readonly check?: string;
      }
  > {
    if (this.#lifecycleState !== "active") {
      return {
        allowed: false,
        reasonCode: "authority_not_activated",
        auditAction: "approval.claim_authority_error",
        check: "lifecycle_state",
      };
    }

    // 1. Mandatory live approver active-status revalidation (principal + membership + mandatory tenantId).
    const activeRes = this.#isApproverActiveRaw(request.tenantId, request.approverId);
    if (typeof activeRes.tenantId !== "string" || !activeRes.tenantId.trim()) {
      return {
        allowed: false,
        reasonCode: "approver_tenant_binding_missing",
        auditAction: "approval.claim_authority_error",
        check: "approver_status_lookup",
      };
    }
    if (activeRes.tenantId !== request.tenantId) {
      return {
        allowed: false,
        reasonCode: "approver_inactive_or_revoked",
        auditAction: "approval.claim_reauthorization_denied",
        check: "approver_status_lookup",
      };
    }
    if (activeRes.active !== true) {
      return {
        allowed: false,
        reasonCode:
          (typeof activeRes.reasonCode === "string" &&
            activeRes.reasonCode.trim() &&
            activeRes.reasonCode) ||
          "approver_inactive_or_revoked",
      };
    }

    // 2. Mandatory live tool-specific approverRoles validation.
    if (request.requiredApproverRoles.length > 0) {
      const currentRoles = this.#rbac.getActiveRoleIds(
        request.tenantId,
        request.approverId,
        request.nowMs
      );
      if (
        !Array.isArray(currentRoles) ||
        !request.requiredApproverRoles.some((r) => currentRoles.includes(r))
      ) {
        return { allowed: false, reasonCode: "missing_required_approver_role" };
      }
    }

    // 3. Mandatory live approval.decide authorization & Separation of Duties evaluation (calls #authService directly; never re-locks).
    const recheckContext: TenantContext = Object.freeze({
      tenantId: request.tenantId,
      actorId: request.approverId,
      roles: Object.freeze<string[]>([]) as string[],
      channel: "approval_claim_revalidation",
      correlationId: request.correlationId,
    });
    let authDecision: AuthorizationDecision;
    try {
      authDecision = await this.#authService.authorize({
        tenantContext: recheckContext,
        action: "approval.decide",
        resourceType: "approval_request",
        resourceId: request.approvalId,
        resourceTenantId: request.tenantId,
        requestedBy: request.requestedBy,
      });
    } catch {
      return {
        allowed: false,
        reasonCode: "approver_authority_unavailable",
        auditAction: "approval.claim_authority_error",
        check: "authorization_service",
      };
    }

    const inspectedAuth = inspectPlainOwnRecord(authDecision);
    if (!inspectedAuth.ok || authDecision.allowed !== true) {
      const denialReason =
        request.approverId === request.requestedBy &&
        authDecision?.reason === "self_approval_forbidden"
          ? "self_approval_forbidden"
          : (inspectedAuth.ok &&
              (typeof authDecision.reasonCode === "string"
                ? authDecision.reasonCode
                : typeof authDecision.reason === "string"
                  ? authDecision.reason
                  : undefined)) ||
            "approver_authorization_revoked";
      return {
        allowed: false,
        reasonCode: denialReason,
        auditAction: "approval.claim_reauthorization_denied",
        check: "authorization_service",
      };
    }

    if (
      request.approverId === request.requestedBy &&
      !(authDecision.obligations?.includes("exceptional_self_approval_audited") ?? false)
    ) {
      return { allowed: false, reasonCode: "self_approval_forbidden" };
    }

    // 4. Mandatory live tool permission & resource reauthorization inside the same consistency lock.
    if (request.toolAuthorization !== undefined) {
      const toolCheck = validateToolExecutionAuthorizationContext(request.toolAuthorization, {
        expectedTenantId: request.tenantId,
        expectedExecutionId: request.correlationId,
      });
      if (!toolCheck.valid) {
        return {
          allowed: false,
          reasonCode: toolCheck.reasonCode,
          auditAction: "approval.claim_reauthorization_denied",
          check: "tool_authorization_binding",
        };
      }
      const snap = toolCheck.snapshot;
      let toolAuthDecision: AuthorizationDecision;
      try {
        toolAuthDecision = await this.#authService.authorize({
          tenantContext: snap.tenantContext,
          action: snap.action,
          resourceType: snap.resourceType,
          ...(snap.resourceId !== undefined ? { resourceId: snap.resourceId } : {}),
          resourceTenantId: snap.resourceTenantId,
          riskLevel: snap.riskLevel,
          ...(snap.mfaAssurance !== undefined ? { mfaAssurance: snap.mfaAssurance } : {}),
          ...(snap.attributes !== undefined ? { attributes: snap.attributes } : {}),
        });
      } catch {
        return {
          allowed: false,
          reasonCode: "approver_authority_unavailable",
          auditAction: "approval.claim_authority_error",
          check: "tool_authorization_service",
        };
      }
      const inspectedToolAuth = inspectPlainOwnRecord(toolAuthDecision);
      if (!inspectedToolAuth.ok || toolAuthDecision.allowed !== true) {
        const denialReason =
          (inspectedToolAuth.ok &&
            (typeof toolAuthDecision.reasonCode === "string"
              ? toolAuthDecision.reasonCode
              : typeof toolAuthDecision.reason === "string"
                ? toolAuthDecision.reason
                : undefined)) ||
          "permission_denied";
        return {
          allowed: false,
          reasonCode: denialReason,
          auditAction: "approval.claim_reauthorization_denied",
          check: "tool_authorization_service",
        };
      }
    }

    return { allowed: true, decision: authDecision };
  }

  async prepareApprovalClaimAuthorization(
    request: ClaimAuthorizationEvaluationRequest
  ): Promise<ClaimAuthorizationPreparationResult> {
    return this.#withConsistencyLock(async () => {
      let validatedToolAuthDigest: string | undefined;
      if (request.toolAuthorization !== undefined) {
        const toolCheck = validateToolExecutionAuthorizationContext(request.toolAuthorization, {
          expectedTenantId: request.tenantId,
          expectedExecutionId: request.correlationId,
        });
        if (!toolCheck.valid) {
          return {
            allowed: false,
            reasonCode: toolCheck.reasonCode,
            auditAction: "approval.claim_reauthorization_denied",
            check: "tool_authorization_binding",
          };
        }
        validatedToolAuthDigest = toolCheck.snapshot.toolAuthDigest;
      }
      const evaluated = await this.#evaluateAuthorityInsideLock(request);
      if (!evaluated.allowed) {
        return evaluated;
      }
      const tokenId = `authtok_${crypto.randomUUID()}`;
      const capturedRevision = this.#revision;
      const token: SealedAuthorizationConsistencyToken = Object.freeze({
        tokenId,
        revision: capturedRevision,
        tenantId: request.tenantId,
        approverId: request.approverId,
        approvalId: request.approvalId,
      });
      this.#sealedTokens.set(token, {
        tokenId,
        revision: capturedRevision,
        tenantId: request.tenantId,
        approverId: request.approverId,
        approvalId: request.approvalId,
        ...(validatedToolAuthDigest !== undefined ? { toolAuthDigest: validatedToolAuthDigest } : {}),
      });
      return {
        allowed: true,
        revision: capturedRevision,
        token,
        decision: evaluated.decision,
      };
    });
  }

  async executeAtomicApprovalClaim<T>(
    request: ClaimAuthorizationEvaluationRequest & {
      readonly token: SealedAuthorizationConsistencyToken;
    },
    commitUnderLinearization: (context: {
      readonly attestation: ClaimAuthorizationAttestation;
    }) => Promise<
      | { readonly ok: true; readonly value: T }
      | { readonly ok: false; readonly reasonCode: string }
    >
  ): Promise<AtomicClaimCommitResult<T>> {
    return this.#withConsistencyLock(async () => {
      if (this.#lifecycleState !== "active") {
        return {
          committed: false,
          reasonCode: "authority_not_activated",
          auditAction: "approval.claim_authority_error",
          check: "lifecycle_state",
        };
      }
      const inspectedToken = inspectPlainOwnRecord(request.token);
      const sealed =
        inspectedToken.ok && typeof request.token === "object" && request.token !== null
          ? this.#sealedTokens.get(request.token)
          : undefined;
      if (!sealed) {
        return {
          committed: false,
          reasonCode: "invalid_authorization_token",
          auditAction: "approval.claim_authority_error",
          check: "consistency_token",
        };
      }
      if (
        sealed.tenantId !== request.tenantId ||
        sealed.approverId !== request.approverId ||
        sealed.approvalId !== request.approvalId
      ) {
        return {
          committed: false,
          reasonCode: "authorization_token_scope_mismatch",
          auditAction: "approval.claim_reauthorization_denied",
          check: "consistency_token",
        };
      }
      let validatedToolAuth: ToolExecutionAuthorizationContext | undefined;
      if (sealed.toolAuthDigest !== undefined || request.toolAuthorization !== undefined) {
        if (sealed.toolAuthDigest === undefined || request.toolAuthorization === undefined) {
          this.#consumedTokenIds.add(sealed.tokenId);
          return {
            committed: false,
            reasonCode: "authorization_context_substitution_rejected",
            auditAction: "approval.claim_reauthorization_denied",
            check: "tool_authorization_binding",
          };
        }
        const toolCheck = validateToolExecutionAuthorizationContext(request.toolAuthorization, {
          expectedTenantId: request.tenantId,
          expectedExecutionId: request.correlationId,
        });
        if (
          !toolCheck.valid ||
          !constantTimeDigestEquals(sealed.toolAuthDigest, toolCheck.snapshot.toolAuthDigest)
        ) {
          this.#consumedTokenIds.add(sealed.tokenId);
          return {
            committed: false,
            reasonCode: toolCheck.valid ? "authorization_context_substitution_rejected" : toolCheck.reasonCode,
            auditAction: "approval.claim_reauthorization_denied",
            check: "tool_authorization_binding",
          };
        }
        validatedToolAuth = toolCheck.snapshot;
      }
      if (this.#consumedTokenIds.has(sealed.tokenId)) {
        return {
          committed: false,
          reasonCode: "authorization_token_already_consumed",
          auditAction: "approval.claim_reauthorization_denied",
          check: "consistency_token",
        };
      }
      if (sealed.revision !== this.#revision) {
        this.#consumedTokenIds.add(sealed.tokenId);
        return {
          committed: false,
          reasonCode: "stale_authorization_revision",
          auditAction: "approval.claim_reauthorization_denied",
          check: "revision_fencing",
        };
      }

      this.#consumedTokenIds.add(sealed.tokenId);

      // Defense in depth inside the shared consistency lock: re-evaluate live approval AND tool authority at linearization.
      const liveCheck = await this.#evaluateAuthorityInsideLock(request);
      if (!liveCheck.allowed) {
        return {
          committed: false,
          reasonCode: liveCheck.reasonCode,
          ...(liveCheck.auditAction !== undefined ? { auditAction: liveCheck.auditAction } : {}),
          ...(liveCheck.check !== undefined ? { check: liveCheck.check } : {}),
        };
      }

      const attestation: ClaimAuthorizationAttestation = Object.freeze({
        tenantId: request.tenantId,
        approvalId: request.approvalId,
        approverId: request.approverId,
        authorizationRevision: this.#revision,
        authorizationDecisionId: `authdec_${crypto.randomUUID()}`,
        consistencyModel: this.consistencyCapabilities.model,
        ...(validatedToolAuth
          ? {
              toolActionDigest: validatedToolAuth.toolBinding.toolActionDigest,
              toolAuthDigest: validatedToolAuth.toolAuthDigest,
            }
          : {}),
      });

      const outcome = await commitUnderLinearization({ attestation });
      if (!outcome.ok) {
        return { committed: false, reasonCode: outcome.reasonCode };
      }
      return {
        committed: true,
        value: outcome.value,
        attestation,
      };
    });
  }

  /**
   * Final authorization-to-dispatch linearization boundary for tool executions not requiring approval.
   * Revalidates live RBAC, resource ownership/scope, and coordinated policy inside `#consistencyLock`
   * immediately prior to initiating the synchronous adapter handoff, then releases `#consistencyLock`
   * before awaiting adapter completion so slow external I/O never stalls concurrent mutations.
   */
  async executeAuthorizedDispatchHandoff<T>(
    request: ToolDispatchAuthorizationRequest,
    handoffUnderLinearization: (context: {
      readonly revision: number;
      readonly decision: AuthorizationDecision;
      readonly toolAuthDigest: string;
    }) => Promise<
      | { readonly ok: true; readonly value: T }
      | { readonly ok: false; readonly reasonCode: string }
    >
  ): Promise<AtomicDispatchHandoffResult<T>> {
    return this.#withConsistencyLock(async () => {
      if (this.#lifecycleState !== "active") {
        return {
          committed: false,
          reasonCode: "authority_not_activated",
          auditAction: "tool.dispatch_authority_error",
          check: "lifecycle_state",
        };
      }
      if (!request || typeof request.tenantId !== "string" || !request.tenantId.trim()) {
        return {
          committed: false,
          reasonCode: "invalid_security_context",
          auditAction: "tool.dispatch_reauthorization_denied",
          check: "tool_authorization_binding",
        };
      }
      const toolCheck = validateToolExecutionAuthorizationContext(request.toolAuthorization, {
        expectedTenantId: request.tenantId,
      });
      if (!toolCheck.valid) {
        return {
          committed: false,
          reasonCode: toolCheck.reasonCode,
          auditAction: "tool.dispatch_reauthorization_denied",
          check: "tool_authorization_binding",
        };
      }
      const snap = toolCheck.snapshot;
      let decision: AuthorizationDecision;
      try {
        decision = await this.#authService.authorize({
          tenantContext: snap.tenantContext,
          action: snap.action,
          resourceType: snap.resourceType,
          ...(snap.resourceId !== undefined ? { resourceId: snap.resourceId } : {}),
          resourceTenantId: snap.resourceTenantId,
          riskLevel: snap.riskLevel,
          ...(snap.mfaAssurance !== undefined ? { mfaAssurance: snap.mfaAssurance } : {}),
          ...(snap.attributes !== undefined ? { attributes: snap.attributes } : {}),
        });
      } catch {
        return {
          committed: false,
          reasonCode: "tool_authority_unavailable",
          auditAction: "tool.dispatch_authority_error",
          check: "tool_authorization_service",
        };
      }
      const inspected = inspectPlainOwnRecord(decision);
      if (!inspected.ok || typeof decision.allowed !== "boolean") {
        return {
          committed: false,
          reasonCode: "tool_authority_unavailable",
          auditAction: "tool.dispatch_authority_error",
          check: "tool_authorization_service",
        };
      }
      if (!decision.allowed) {
        const denialReason =
          (typeof decision.reasonCode === "string"
            ? decision.reasonCode
            : typeof decision.reason === "string"
              ? decision.reason
              : undefined) || "permission_denied";
        return {
          committed: false,
          reasonCode: denialReason,
          auditAction: "tool.dispatch_reauthorization_denied",
          check: "tool_authorization_service",
        };
      }
      if (
        decision.requiresApproval === true ||
        snap.riskLevel === "high_impact" ||
        snap.sideEffectClass === "irreversible"
      ) {
        return {
          committed: false,
          reasonCode: "approval_required",
          auditAction: "tool.dispatch_reauthorization_denied",
          check: "tool_authorization_service",
        };
      }
      const outcome = await handoffUnderLinearization({
        revision: this.#revision,
        decision: deepFreezeToolValue(structuredClone(decision)),
        toolAuthDigest: snap.toolAuthDigest,
      });
      if (!outcome.ok) {
        return { committed: false, reasonCode: outcome.reasonCode };
      }
      return {
        committed: true,
        value: outcome.value,
        revision: this.#revision,
        decision: deepFreezeToolValue(structuredClone(decision)),
      };
    });
  }
}

export type ApprovalVerificationPreflightDetail =
  | {
      readonly valid: true;
      readonly approval: ApprovalRequest;
    }
  | {
      readonly valid: false;
      readonly reasonCode: string;
    };

export type ApprovalVerificationDetail =
  | {
      readonly valid: true;
      readonly approval: ApprovalRequest;
      readonly claimAttestation: ClaimAuthorizationAttestation;
    }
  | {
      readonly valid: false;
      readonly reasonCode: string;
    };

export interface ExecutionClaimConsistencyCapabilities {
  readonly model: AuthorizationConsistencyModel;
  readonly atomicAuthorizationLinearization: true;
  readonly supportsRevisionFencing: boolean;
}

/**
 * Mandatory atomic execution-claiming approval service contract required by `SecureToolExecutionBroker`.
 *
 * Security Contract Semantics:
 * 1. **Authorization linearization point:** Successful execution claim commit occurs atomically inside
 *    the consistency authority's shared serialization boundary (`executeAtomicApprovalClaim`) where
 *    live approver active status, tenant binding, tool roles, `approval.decide` RBAC, SoD, and
 *    fencing revision are validated jointly with writing `executionClaimedAt` before releasing the lock.
 * 2. **Decision binding:** Pre-commit authorization yields a sealed tenant/approver/approval/revision token
 *    whose revision must match the authoritative revision at commit, producing a tenant-bound
 *    `ClaimAuthorizationAttestation` validated by `SecureToolExecutionBroker`.
 * 3. **Permission removal ordering:** Permission/role/status mutations participate in the same shared
 *    consistency boundary. If removal commits before linearization, the claim sees a stale revision or
 *    revoked permission and fails closed. If claim enters linearization first, permission removal serializes
 *    after claim commit and cannot retroactively invalidate the already-linearized claim.
 * 4. **Unavailable/stale/ambiguous authority:** Throws, non-plain returns, missing `tenantId`, stale tokens,
 *    or unsupported consistency capabilities fail closed (`approver_authority_unavailable`,
 *    `stale_authorization_revision`, `approver_tenant_binding_missing`, `atomic_approval_claim_unsupported`)
 *    leaving the approval unclaimed and emitting only secret-redacted audit events.
 */
export interface ExecutionClaimApprovalServicePort extends ApprovalServicePort {
  readonly claimConsistencyCapabilities: ExecutionClaimConsistencyCapabilities;
  claimForExecution(input: ApprovalExecutionClaimInput): Promise<ApprovalVerificationDetail>;
  verifyDetailedForExecution?(
    input: ApprovalDetailedVerificationInput
  ): Promise<ApprovalVerificationPreflightDetail>;
  getAuthorizationConsistency?(): AuthorizationConsistencyPort;
}

/**
 * Computes deterministic payload and immutable action digests for tool execution approvals.
 * Any material change in tenant, execution, tool, version, resource target, risk/side-effect
 * classification, or canonical JSON input invalidates prior approvals.
 */
export function computeCanonicalToolActionDigest(
  input: CanonicalToolActionDigestInput
): CanonicalToolActionDigestResult {
  if (
    !isValidCanonicalToolId(input.tenantId) ||
    !isValidCanonicalToolId(input.executionId) ||
    !isValidCanonicalToolId(input.actionRef)
  ) {
    throw new ApprovalServiceError("validation_failed", "invalid_action_digest_identifiers");
  }
  if (input.resourceId !== undefined && !isValidCanonicalToolId(input.resourceId, 256)) {
    throw new ApprovalServiceError("validation_failed", "invalid_resource_id");
  }

  const safePayload = clonePlainSafeToolValue(input.actionInput ?? {}, {
    rejectSecurityClaims: true,
    rejectSecrets: true,
  });
  const payloadDigest = computeSha256Hex(canonicalJsonStringify(safePayload));

  const actionDigest = computeSha256Hex(
    canonicalJsonStringify({
      tenantId: input.tenantId,
      executionId: input.executionId,
      actionRef: input.actionRef,
      toolVersion: input.toolVersion ?? null,
      resourceType: input.resourceType ?? null,
      resourceId: input.resourceId ?? null,
      riskLevel: input.riskLevel ?? null,
      sideEffectClass: input.sideEffectClass ?? null,
      payloadDigest,
    })
  );

  return { actionDigest, payloadDigest };
}

/**
 * Builds an immutable M1-08 `ToolActionBindingSpec` pinning the exact tool ID, version,
 * risk level, side-effect class, resource type/ID, payload digest, and approver roles.
 */
export function buildToolActionBindingPin(
  tool: Pick<ToolDefinition, "id" | "version" | "risk" | "sideEffectClass" | "approvalPolicy">,
  input: {
    readonly tenantId: Identifier;
    readonly executionId: Identifier;
    readonly resourceType: string;
    readonly resourceId?: Identifier;
    readonly actionInput: unknown;
  }
): ToolActionBindingSpec {
  const sideEffectClass: ToolSideEffectClass =
    tool.sideEffectClass ??
    (tool.risk === "read" ? "none" : tool.risk === "reversible_write" ? "reversible" : "irreversible");
  const { actionDigest, payloadDigest } = computeCanonicalToolActionDigest({
    tenantId: input.tenantId,
    executionId: input.executionId,
    actionRef: tool.id,
    toolVersion: tool.version,
    resourceType: input.resourceType,
    resourceId: input.resourceId,
    riskLevel: tool.risk,
    sideEffectClass,
    actionInput: input.actionInput,
  });
  return deepFreezeToolValue({
    toolId: tool.id,
    toolVersion: tool.version,
    risk: tool.risk,
    sideEffectClass,
    resourceType: input.resourceType,
    ...(input.resourceId !== undefined ? { resourceId: input.resourceId } : {}),
    payloadDigest,
    toolActionDigest: actionDigest,
    ...(tool.approvalPolicy?.approverRoles !== undefined
      ? { requiredApproverRoles: [...tool.approvalPolicy.approverRoles] }
      : {}),
  });
}

function constantTimeDigestEquals(expected: string, actual: string): boolean {
  const a = Buffer.from(expected, "utf8");
  const b = Buffer.from(actual, "utf8");
  if (a.length === 0 || a.length !== b.length) {
    return false;
  }
  return crypto.timingSafeEqual(a, b);
}

function validateToolBindingSpec(spec: ToolActionBindingSpec): ToolActionBindingSpec {
  const inspected = inspectPlainOwnRecord(spec);
  if (!inspected.ok) {
    throw new ApprovalServiceError("validation_failed", "invalid_tool_binding_payload");
  }
  if (
    !isValidCanonicalToolId(spec.toolId) ||
    !spec.toolVersion.trim() ||
    !spec.resourceType.trim() ||
    !/^[0-9a-f]{64}$/i.test(spec.payloadDigest) ||
    !/^[0-9a-f]{64}$/i.test(spec.toolActionDigest)
  ) {
    throw new ApprovalServiceError("validation_failed", "invalid_tool_binding_fields");
  }
  if (spec.resourceId !== undefined && !isValidCanonicalToolId(spec.resourceId, 256)) {
    throw new ApprovalServiceError("validation_failed", "invalid_tool_binding_resource_id");
  }
  return deepFreezeToolValue({
    toolId: spec.toolId,
    toolVersion: spec.toolVersion,
    risk: spec.risk,
    sideEffectClass: spec.sideEffectClass,
    resourceType: spec.resourceType,
    ...(spec.resourceId !== undefined ? { resourceId: spec.resourceId } : {}),
    payloadDigest: spec.payloadDigest.toLowerCase(),
    toolActionDigest: spec.toolActionDigest.toLowerCase(),
    ...(spec.requiredApproverRoles !== undefined
      ? { requiredApproverRoles: [...spec.requiredApproverRoles] }
      : {}),
  });
}

function verifyToolBindingMatch(
  stored: ToolActionBindingSpec,
  expected: ToolActionBindingSpec
): boolean {
  return (
    stored.toolId === expected.toolId &&
    stored.toolVersion === expected.toolVersion &&
    stored.risk === expected.risk &&
    stored.sideEffectClass === expected.sideEffectClass &&
    stored.resourceType === expected.resourceType &&
    stored.resourceId === expected.resourceId &&
    constantTimeDigestEquals(stored.payloadDigest, expected.payloadDigest.toLowerCase()) &&
    constantTimeDigestEquals(stored.toolActionDigest, expected.toolActionDigest.toLowerCase())
  );
}

interface ToolExecutionAuthorizationSnapshot {
  readonly tenantContext: TenantContext;
  readonly tenantId: Identifier;
  readonly actorId: Identifier;
  readonly channel: string;
  readonly correlationId: Identifier;
  readonly action: string;
  readonly resourceType: string;
  readonly resourceId?: Identifier;
  readonly resourceTenantId: Identifier;
  readonly riskLevel: RiskLevel;
  readonly sideEffectClass: ToolSideEffectClass;
  readonly mfaAssurance?: MfaAssuranceStatus;
  readonly attributes?: Readonly<Record<string, unknown>>;
  readonly attributesCanonicalJson: string;
  readonly executionId: Identifier;
  readonly toolId: string;
  readonly toolVersion: string;
  readonly payloadDigest: string;
  readonly toolActionDigest: string;
  readonly toolBinding: ToolActionBindingSpec;
  readonly toolAuthDigest: string;
}

const verifiedToolAuthSnapshots = new WeakMap<object, ToolExecutionAuthorizationSnapshot>();

/**
 * Constructs and seals a deep-frozen, WeakMap-bound `ToolExecutionAuthorizationContext` linking
 * trusted server-derived principal identity, tool permission/action, resource target, risk/side-effect
 * class, MFA assurance, trusted attributes, and the canonical M1-08 `ToolActionBindingSpec`.
 */
export function buildToolExecutionAuthorizationContext(
  input: ToolExecutionAuthorizationContextInput
): ToolExecutionAuthorizationContext {
  const outer = inspectPlainOwnRecord(input);
  if (!outer.ok) {
    throw new ApprovalServiceError("validation_failed", "invalid_tool_authorization_input");
  }
  const tcCheck = inspectPlainOwnRecord(input.tenantContext);
  if (
    !tcCheck.ok ||
    !isValidCanonicalToolId(input.tenantContext.tenantId) ||
    typeof input.tenantContext.actorId !== "string" ||
    !input.tenantContext.actorId.trim() ||
    typeof input.tenantContext.channel !== "string" ||
    !input.tenantContext.channel.trim() ||
    typeof input.tenantContext.correlationId !== "string" ||
    !input.tenantContext.correlationId.trim()
  ) {
    throw new ApprovalServiceError("validation_failed", "invalid_tool_authorization_tenant_context");
  }
  if (
    !isValidCanonicalToolId(input.resourceTenantId) ||
    input.resourceTenantId !== input.tenantContext.tenantId
  ) {
    throw new ApprovalServiceError("permission_denied", "tenant_scope_mismatch");
  }
  if (
    typeof input.action !== "string" ||
    !input.action.trim() ||
    typeof input.resourceType !== "string" ||
    !input.resourceType.trim() ||
    !isValidCanonicalToolId(input.executionId)
  ) {
    throw new ApprovalServiceError("validation_failed", "invalid_tool_authorization_action");
  }
  if (input.resourceId !== undefined && !isValidCanonicalToolId(input.resourceId, 256)) {
    throw new ApprovalServiceError("validation_failed", "invalid_resource_id");
  }

  const safeBinding = validateToolBindingSpec(input.toolBinding);
  if (
    safeBinding.risk !== input.riskLevel ||
    safeBinding.sideEffectClass !== input.sideEffectClass ||
    safeBinding.resourceType !== input.resourceType ||
    safeBinding.resourceId !== input.resourceId
  ) {
    throw new ApprovalServiceError("validation_failed", "tool_authorization_binding_mismatch");
  }

  let safeAttributes: Readonly<Record<string, unknown>> | undefined;
  if (input.attributes !== undefined) {
    const cloned = clonePlainSafeToolValue(input.attributes, {
      rejectSecurityClaims: true,
      rejectSecrets: true,
    });
    if (typeof cloned !== "object" || cloned === null || Array.isArray(cloned)) {
      throw new ApprovalServiceError("validation_failed", "invalid_tool_authorization_attributes");
    }
    const attrMap = cloned as Record<string, unknown>;
    if (attrMap.toolId !== undefined && attrMap.toolId !== safeBinding.toolId) {
      throw new ApprovalServiceError("validation_failed", "tool_authorization_binding_mismatch");
    }
    if (attrMap.toolVersion !== undefined && attrMap.toolVersion !== safeBinding.toolVersion) {
      throw new ApprovalServiceError("validation_failed", "tool_authorization_binding_mismatch");
    }
    safeAttributes = deepFreezeToolValue(attrMap);
  }
  const attributesCanonicalJson = canonicalJsonStringify(safeAttributes ?? {});

  const safeTenantContext: TenantContext = Object.freeze({
    tenantId: input.tenantContext.tenantId,
    actorId: input.tenantContext.actorId,
    roles: Object.freeze<string[]>([]) as string[],
    channel: input.tenantContext.channel,
    correlationId: input.tenantContext.correlationId,
  });

  const toolAuthDigest = computeSha256Hex(
    canonicalJsonStringify({
      tenantId: safeTenantContext.tenantId,
      actorId: safeTenantContext.actorId,
      channel: safeTenantContext.channel,
      correlationId: safeTenantContext.correlationId,
      action: input.action,
      resourceType: input.resourceType,
      resourceId: input.resourceId ?? null,
      resourceTenantId: input.resourceTenantId,
      riskLevel: input.riskLevel,
      sideEffectClass: input.sideEffectClass,
      mfaAssurance: input.mfaAssurance ?? null,
      attributes: safeAttributes ?? null,
      executionId: input.executionId,
      toolId: safeBinding.toolId,
      toolVersion: safeBinding.toolVersion,
      payloadDigest: safeBinding.payloadDigest,
      toolActionDigest: safeBinding.toolActionDigest,
    })
  );

  const sealedObject: ToolExecutionAuthorizationContext = deepFreezeToolValue({
    tenantContext: safeTenantContext,
    action: input.action,
    resourceType: input.resourceType,
    ...(input.resourceId !== undefined ? { resourceId: input.resourceId } : {}),
    resourceTenantId: input.resourceTenantId,
    riskLevel: input.riskLevel,
    sideEffectClass: input.sideEffectClass,
    ...(input.mfaAssurance !== undefined ? { mfaAssurance: input.mfaAssurance } : {}),
    ...(safeAttributes !== undefined ? { attributes: safeAttributes } : {}),
    executionId: input.executionId,
    toolId: safeBinding.toolId,
    toolVersion: safeBinding.toolVersion,
    payloadDigest: safeBinding.payloadDigest,
    toolActionDigest: safeBinding.toolActionDigest,
    toolBinding: safeBinding,
    toolAuthDigest,
  });

  verifiedToolAuthSnapshots.set(sealedObject, {
    tenantContext: safeTenantContext,
    tenantId: safeTenantContext.tenantId,
    actorId: safeTenantContext.actorId,
    channel: safeTenantContext.channel,
    correlationId: safeTenantContext.correlationId,
    action: input.action,
    resourceType: input.resourceType,
    ...(input.resourceId !== undefined ? { resourceId: input.resourceId } : {}),
    resourceTenantId: input.resourceTenantId,
    riskLevel: input.riskLevel,
    sideEffectClass: input.sideEffectClass,
    ...(input.mfaAssurance !== undefined ? { mfaAssurance: input.mfaAssurance } : {}),
    ...(safeAttributes !== undefined ? { attributes: safeAttributes } : {}),
    attributesCanonicalJson,
    executionId: input.executionId,
    toolId: safeBinding.toolId,
    toolVersion: safeBinding.toolVersion,
    payloadDigest: safeBinding.payloadDigest,
    toolActionDigest: safeBinding.toolActionDigest,
    toolBinding: safeBinding,
    toolAuthDigest,
  });

  return sealedObject;
}

/**
 * Validates that a `ToolExecutionAuthorizationContext` was issued by `buildToolExecutionAuthorizationContext`,
 * has not been mutated or substituted on any bound security/tool/resource field, and matches expected scope.
 */
export function validateToolExecutionAuthorizationContext(
  candidate: unknown,
  constraints: {
    readonly expectedTenantId?: Identifier;
    readonly expectedExecutionId?: Identifier;
    readonly expectedToolBinding?: ToolActionBindingSpec;
    readonly expectedActionRef?: string;
  } = {}
):
  | { readonly valid: true; readonly snapshot: ToolExecutionAuthorizationContext }
  | { readonly valid: false; readonly reasonCode: string } {
  const inspected = inspectPlainOwnRecord(candidate);
  if (!inspected.ok || typeof candidate !== "object" || candidate === null) {
    return { valid: false, reasonCode: "invalid_tool_authorization_context" };
  }
  const snapshot = verifiedToolAuthSnapshots.get(candidate);
  if (!snapshot) {
    return { valid: false, reasonCode: "untrusted_tool_authorization_context" };
  }
  const obj = candidate as ToolExecutionAuthorizationContext;
  const tcInspected = inspectPlainOwnRecord(obj.tenantContext);
  const tbInspected = inspectPlainOwnRecord(obj.toolBinding);
  if (
    !tcInspected.ok ||
    !tbInspected.ok ||
    obj.tenantContext.tenantId !== snapshot.tenantId ||
    obj.tenantContext.actorId !== snapshot.actorId ||
    obj.tenantContext.channel !== snapshot.channel ||
    obj.tenantContext.correlationId !== snapshot.correlationId ||
    obj.action !== snapshot.action ||
    obj.resourceType !== snapshot.resourceType ||
    obj.resourceId !== snapshot.resourceId ||
    obj.resourceTenantId !== snapshot.resourceTenantId ||
    obj.riskLevel !== snapshot.riskLevel ||
    obj.sideEffectClass !== snapshot.sideEffectClass ||
    obj.mfaAssurance !== snapshot.mfaAssurance ||
    obj.executionId !== snapshot.executionId ||
    obj.toolId !== snapshot.toolId ||
    obj.toolVersion !== snapshot.toolVersion ||
    !constantTimeDigestEquals(obj.payloadDigest, snapshot.payloadDigest) ||
    !constantTimeDigestEquals(obj.toolActionDigest, snapshot.toolActionDigest) ||
    !constantTimeDigestEquals(obj.toolAuthDigest, snapshot.toolAuthDigest) ||
    !verifyToolBindingMatch(obj.toolBinding, snapshot.toolBinding)
  ) {
    return { valid: false, reasonCode: "authorization_context_substitution_rejected" };
  }
  if (obj.attributes !== undefined) {
    const attrCheck = inspectPlainOwnRecord(obj.attributes);
    if (!attrCheck.ok) {
      return { valid: false, reasonCode: "authorization_context_substitution_rejected" };
    }
    try {
      if (canonicalJsonStringify(obj.attributes) !== snapshot.attributesCanonicalJson) {
        return { valid: false, reasonCode: "authorization_context_substitution_rejected" };
      }
    } catch {
      return { valid: false, reasonCode: "authorization_context_substitution_rejected" };
    }
  } else if (snapshot.attributes !== undefined) {
    return { valid: false, reasonCode: "authorization_context_substitution_rejected" };
  }

  if (
    constraints.expectedTenantId !== undefined &&
    (snapshot.tenantId !== constraints.expectedTenantId ||
      snapshot.resourceTenantId !== constraints.expectedTenantId)
  ) {
    return { valid: false, reasonCode: "tool_authorization_tenant_mismatch" };
  }
  if (
    constraints.expectedExecutionId !== undefined &&
    snapshot.executionId !== constraints.expectedExecutionId
  ) {
    return { valid: false, reasonCode: "tool_authorization_execution_mismatch" };
  }
  if (
    constraints.expectedActionRef !== undefined &&
    snapshot.toolId !== constraints.expectedActionRef
  ) {
    return { valid: false, reasonCode: "tool_authorization_binding_mismatch" };
  }
  if (
    constraints.expectedToolBinding !== undefined &&
    !verifyToolBindingMatch(snapshot.toolBinding, constraints.expectedToolBinding)
  ) {
    return { valid: false, reasonCode: "tool_authorization_binding_mismatch" };
  }
  return { valid: true, snapshot: obj };
}

export interface DefaultApprovalPolicyEvaluatorOptions {
  readonly authorizationConsistency?: AuthorizationConsistencyPort;
  readonly policyEvaluator?: PolicyEvaluatorPort;
}

/**
 * Approval policy evaluator enforcing OD-10: high-impact and irreversible tools ALWAYS
 * require explicit human approval by default, combined with coordinated contextual policy evaluation.
 */
export class DefaultApprovalPolicyEvaluator implements ApprovalPolicyPort {
  private readonly policyEvaluator?: PolicyEvaluatorPort;

  constructor(options: DefaultApprovalPolicyEvaluatorOptions = {}) {
    const raw = (options ?? {}) as unknown as Record<string, unknown>;
    if (options.authorizationConsistency !== undefined) {
      if (
        !options.authorizationConsistency ||
        typeof options.authorizationConsistency.getPolicyEvaluator !== "function"
      ) {
        throw new ApprovalServiceError("validation_failed", "policy_evaluator_required");
      }
      const coordPolicy = options.authorizationConsistency.getPolicyEvaluator();
      if (!coordPolicy || typeof coordPolicy.evaluate !== "function") {
        throw new ApprovalServiceError("validation_failed", "policy_evaluator_required");
      }
      if ("policyEvaluator" in raw && raw.policyEvaluator !== undefined && raw.policyEvaluator !== coordPolicy) {
        throw new ApprovalServiceError("validation_failed", "uncoordinated_policy_evaluator_rejected");
      }
      if (verifiedCoordinatedAuthorities.has(options.authorizationConsistency)) {
        const expectedOwner = options.authorizationConsistency as CoordinatedAuthorizationAuthority;
        if (verifiedAuthoritySubViewOwner.get(coordPolicy) !== expectedOwner) {
          throw new ApprovalServiceError("validation_failed", "uncoordinated_policy_evaluator_rejected");
        }
      }
      this.policyEvaluator = coordPolicy;
    } else if ("policyEvaluator" in raw && raw.policyEvaluator !== undefined) {
      if (!verifiedAuthoritySubViewOwner.has(raw.policyEvaluator as object)) {
        throw new ApprovalServiceError("validation_failed", "uncoordinated_policy_evaluator_rejected");
      }
      this.policyEvaluator = options.policyEvaluator;
    }
  }

  async requiresHumanApproval(tool: ToolDefinition, context: TenantContext): Promise<boolean> {
    const detailed = await this.evaluateRequirement(tool, context, context.tenantId);
    return detailed.allowed && detailed.requiresApproval;
  }

  async evaluateRequirement(
    tool: ToolDefinition,
    context: TenantContext,
    resourceTenantId: Identifier,
    resourceId?: Identifier,
    resolvedResourceType?: string
  ): Promise<{
    readonly allowed: boolean;
    readonly requiresApproval: boolean;
    readonly reason: string;
    readonly policyIds: readonly string[];
  }> {
    if (context.tenantId !== resourceTenantId) {
      return {
        allowed: false,
        requiresApproval: false,
        reason: "tenant_scope_mismatch",
        policyIds: ["builtin:tenant_isolation"],
      };
    }

    const mandatoryByTool =
      tool.risk === "high_impact" ||
      tool.sideEffectClass === "irreversible" ||
      tool.requiresApproval === true ||
      tool.approvalPolicy?.required === true;

    if (!this.policyEvaluator) {
      return {
        allowed: true,
        requiresApproval: mandatoryByTool,
        reason: mandatoryByTool ? "tool_approval_required" : "tool_approval_not_required",
        policyIds: mandatoryByTool ? ["builtin:high_impact_or_tool_policy"] : [],
      };
    }

    let decision: AuthorizationDecision;
    try {
      decision = await this.policyEvaluator.evaluate({
        tenantContext: context,
        action: tool.permission,
        resourceType: resolvedResourceType ?? `tool:${tool.id}`,
        resourceId,
        resourceTenantId,
        riskLevel: tool.risk,
      });
    } catch {
      return {
        allowed: false,
        requiresApproval: false,
        reason: "policy_authority_unavailable",
        policyIds: [],
      };
    }

    const inspected = inspectPlainOwnRecord(decision);
    if (!inspected.ok || typeof decision.allowed !== "boolean") {
      return {
        allowed: false,
        requiresApproval: false,
        reason: "policy_authority_unavailable",
        policyIds: [],
      };
    }

    if (!decision.allowed) {
      return {
        allowed: false,
        requiresApproval: false,
        reason: decision.reasonCode ?? decision.reason ?? "permission_denied",
        policyIds: decision.policyIds,
      };
    }

    return {
      allowed: true,
      requiresApproval: mandatoryByTool || decision.requiresApproval === true,
      reason:
        mandatoryByTool || decision.requiresApproval === true
          ? "approval_required_by_policy"
          : "policy_allowed",
      policyIds: decision.policyIds,
    };
  }
}

export interface InMemoryApprovalServiceOptions {
  readonly auditSink?: AuditSinkPort;
  readonly authorizationConsistency: AuthorizationConsistencyPort;
  readonly authorizationService?: AuthorizationServicePort;
  readonly rbacDirectory?: Pick<RbacDirectoryPort, "getActiveRoleIds">;
  readonly approverStatusLookup?: ApproverActiveStatusPort;
  readonly policyEvaluator?: PolicyEvaluatorPort;
  readonly tenantContextVerifier: (context: unknown) => TenantContext | undefined;
  readonly approvalAdminRoles?: readonly string[];
  readonly nowMsProvider?: () => number;
}

interface StoredApproval extends ApprovalRequest {
  readonly toolBinding?: ToolActionBindingSpec;
  readonly requiredApproverRoles?: readonly string[];
  readonly revokedAt?: string;
  readonly revocationReason?: string;
  readonly executionClaimedAt?: string;
  readonly executionClaimId?: string;
  readonly claimAttestation?: ClaimAuthorizationAttestation;
}

/**
 * Ephemeral in-memory `ExecutionClaimApprovalServicePort` under ADR-008 Option A.
 * Fail-closed requirements:
 * - Mandatory server-derived `tenantContextVerifier`, `authorizationService`, `rbacDirectory`,
 *   authoritative `approverStatusLookup`, and shared `authorizationConsistency` coordinator.
 * - Trusted request creation (`issueCreatorHandle`) preventing forged requester/tenant claims.
 * - Mandatory RBAC checks on `decide` (`approval.decide`), `revokeOrCancel` (`approval.revoke`),
 *   and tool-specific `approverRoles` verified against authoritative `rbacDirectory`.
 * - Single-claim atomic `claimForExecution` synchronizing per-approval state transitions with the
 *   shared authorization consistency linearization point and revision fencing so concurrent permission
 *   removals, revocation, expiry, duplicate claims, or missing tenant bindings always fail closed.
 */
export class InMemoryApprovalService implements ExecutionClaimApprovalServicePort {
  readonly durability = "ephemeral" as const;
  readonly claimConsistencyCapabilities: ExecutionClaimConsistencyCapabilities = Object.freeze({
    model: "shared_atomic_boundary_with_revision_fencing",
    atomicAuthorizationLinearization: true,
    supportsRevisionFencing: true,
  });

  private readonly records = new Map<Identifier, StoredApproval>();
  private readonly locks = new Map<Identifier, Promise<void>>();
  private readonly auditSink?: AuditSinkPort;
  private readonly authorizationService: AuthorizationServicePort;
  private readonly rbacDirectory: Pick<RbacDirectoryPort, "getActiveRoleIds">;
  private readonly approverStatusLookup: ApproverActiveStatusPort;
  private readonly authorizationConsistency: AuthorizationConsistencyPort;
  private readonly policyEvaluator?: PolicyEvaluatorPort;
  private readonly tenantContextVerifier: (context: unknown) => TenantContext | undefined;
  private readonly approvalAdminRoles: ReadonlySet<string>;
  private readonly nowMsProvider: () => number;

  constructor(options: InMemoryApprovalServiceOptions) {
    if (!options || typeof options.tenantContextVerifier !== "function") {
      throw new ApprovalServiceError("validation_failed", "tenant_context_verifier_required");
    }
    if (
      !options.authorizationConsistency ||
      typeof options.authorizationConsistency.prepareApprovalClaimAuthorization !== "function" ||
      typeof options.authorizationConsistency.executeAtomicApprovalClaim !== "function" ||
      typeof options.authorizationConsistency.getAuthorizationService !== "function" ||
      typeof options.authorizationConsistency.getRbacDirectory !== "function" ||
      typeof options.authorizationConsistency.getApproverStatusLookup !== "function" ||
      typeof options.authorizationConsistency.getPolicyEvaluator !== "function" ||
      options.authorizationConsistency.consistencyCapabilities?.sharedLockSerialization !== true
    ) {
      throw new ApprovalServiceError("validation_failed", "authorization_consistency_required");
    }

    const coordAuthService = options.authorizationConsistency.getAuthorizationService();
    const coordRbacDir = options.authorizationConsistency.getRbacDirectory();
    const coordStatusLookup = options.authorizationConsistency.getApproverStatusLookup();
    const coordPolicyEvaluator = options.authorizationConsistency.getPolicyEvaluator();

    if (!coordAuthService || typeof coordAuthService.authorize !== "function") {
      throw new ApprovalServiceError("validation_failed", "authorization_service_required");
    }
    if (!coordRbacDir || typeof coordRbacDir.getActiveRoleIds !== "function") {
      throw new ApprovalServiceError("validation_failed", "rbac_directory_required");
    }
    if (!coordStatusLookup || typeof coordStatusLookup.isApproverActive !== "function") {
      throw new ApprovalServiceError("validation_failed", "approver_status_lookup_required");
    }
    if (!coordPolicyEvaluator || typeof coordPolicyEvaluator.evaluate !== "function") {
      throw new ApprovalServiceError("validation_failed", "policy_evaluator_required");
    }

    // Reject any attempt to pair InMemoryApprovalService with a separate uncoordinated store, policy evaluator, or auth source.
    if (options.authorizationService !== undefined && options.authorizationService !== coordAuthService) {
      throw new ApprovalServiceError("validation_failed", "uncoordinated_authority_source_rejected");
    }
    if (options.rbacDirectory !== undefined && options.rbacDirectory !== coordRbacDir) {
      throw new ApprovalServiceError("validation_failed", "uncoordinated_authority_source_rejected");
    }
    if (options.approverStatusLookup !== undefined && options.approverStatusLookup !== coordStatusLookup) {
      throw new ApprovalServiceError("validation_failed", "uncoordinated_authority_source_rejected");
    }
    const rawOptions = options as unknown as Record<string, unknown>;
    if (
      "policyEvaluator" in rawOptions &&
      options.policyEvaluator !== undefined &&
      options.policyEvaluator !== coordPolicyEvaluator
    ) {
      throw new ApprovalServiceError("validation_failed", "uncoordinated_policy_evaluator_rejected");
    }

    if (verifiedCoordinatedAuthorities.has(options.authorizationConsistency)) {
      const expectedOwner = options.authorizationConsistency as CoordinatedAuthorizationAuthority;
      if (verifiedAuthoritySubViewOwner.get(coordPolicyEvaluator) !== expectedOwner) {
        throw new ApprovalServiceError("validation_failed", "uncoordinated_policy_evaluator_rejected");
      }
      if (
        verifiedAuthoritySubViewOwner.get(coordAuthService) !== expectedOwner ||
        verifiedAuthoritySubViewOwner.get(coordRbacDir) !== expectedOwner ||
        verifiedAuthoritySubViewOwner.get(coordStatusLookup) !== expectedOwner
      ) {
        throw new ApprovalServiceError("validation_failed", "uncoordinated_authority_source_rejected");
      }
    }

    this.auditSink = options.auditSink;
    this.authorizationService = coordAuthService;
    this.rbacDirectory = coordRbacDir;
    this.approverStatusLookup = coordStatusLookup;
    this.authorizationConsistency = options.authorizationConsistency;
    this.policyEvaluator = coordPolicyEvaluator;
    this.tenantContextVerifier = options.tenantContextVerifier;
    this.approvalAdminRoles = new Set(options.approvalAdminRoles ?? ["role_approval_admin", "role_tenant_admin"]);
    this.nowMsProvider = options.nowMsProvider ?? (() => Date.now());
  }

  getAuthorizationConsistency(): AuthorizationConsistencyPort {
    return this.authorizationConsistency;
  }

  /**
   * Mints a sealed WeakMap creator handle from a verified `TenantContext` so `createRequest`
   * never trusts forged caller `requestedBy` or cross-tenant identifiers.
   */
  issueCreatorHandle(actorContext: unknown): TrustedApprovalCreatorHandle {
    const context = this.resolveTrustedContext(actorContext);
    const handle: TrustedApprovalCreatorHandle = Object.freeze({
      tenantId: context.tenantId,
      actorId: context.actorId,
    });
    verifiedApprovalCreators.set(handle, {
      tenantId: context.tenantId,
      actorId: context.actorId,
      correlationId: context.correlationId,
    });
    return handle;
  }

  private async withApprovalLock<T>(approvalId: Identifier, fn: () => Promise<T>): Promise<T> {
    const previous = this.locks.get(approvalId) ?? Promise.resolve();
    let release!: () => void;
    const gate = new Promise<void>((resolve) => {
      release = resolve;
    });
    const tail = previous.then(() => gate, () => gate);
    this.locks.set(approvalId, tail);
    await previous.catch(() => undefined);
    try {
      return await fn();
    } finally {
      release();
      if (this.locks.get(approvalId) === tail) {
        this.locks.delete(approvalId);
      }
    }
  }

  private async recordAuditOrFail(event: Omit<AuditEvent, "id" | "occurredAt">): Promise<void> {
    if (!this.auditSink) {
      return;
    }
    try {
      await this.auditSink.record({
        id: `aud_apr_${crypto.randomUUID()}`,
        occurredAt: new Date(this.nowMsProvider()).toISOString(),
        ...event,
      });
    } catch {
      throw new ApprovalServiceError("audit_failed", "approval_audit_write_failed");
    }
  }

  private async recordAuditBestEffort(event: Omit<AuditEvent, "id" | "occurredAt">): Promise<void> {
    if (!this.auditSink) {
      return;
    }
    try {
      await this.auditSink.record({
        id: `aud_apr_${crypto.randomUUID()}`,
        occurredAt: new Date(this.nowMsProvider()).toISOString(),
        ...event,
      });
    } catch {
      // Never swallow denial returns or expose sensitive error internals when recording claim denial audits.
    }
  }

  private resolveTrustedContext(rawContext: unknown): TenantContext {
    const inspected = inspectPlainOwnRecord(rawContext);
    if (!inspected.ok) {
      throw new ApprovalServiceError("permission_denied", "untrusted_actor_context");
    }
    const verified = this.tenantContextVerifier(rawContext);
    if (!verified) {
      throw new ApprovalServiceError("permission_denied", "unverified_actor_context");
    }
    if (
      typeof verified.tenantId !== "string" ||
      !verified.tenantId.trim() ||
      typeof verified.actorId !== "string" ||
      !verified.actorId.trim() ||
      typeof verified.correlationId !== "string" ||
      !verified.correlationId.trim()
    ) {
      throw new ApprovalServiceError("permission_denied", "invalid_tenant_context");
    }
    return Object.freeze({
      tenantId: verified.tenantId,
      actorId: verified.actorId,
      roles: Object.freeze<string[]>([]) as string[],
      channel: verified.channel,
      correlationId: verified.correlationId,
    });
  }

  async createRequest(
    input: CreateApprovalRequestInput,
    creatorHandle?: TrustedApprovalCreatorHandle
  ): Promise<ApprovalRequest> {
    if (!creatorHandle || typeof creatorHandle !== "object") {
      throw new ApprovalServiceError("permission_denied", "untrusted_approval_request_creator");
    }
    const verifiedCreator = verifiedApprovalCreators.get(creatorHandle);
    if (!verifiedCreator) {
      throw new ApprovalServiceError("permission_denied", "untrusted_approval_request_creator");
    }

    const inspected = inspectPlainOwnRecord(input);
    if (!inspected.ok) {
      throw new ApprovalServiceError("validation_failed", "invalid_approval_request_payload");
    }
    if (
      !isValidCanonicalToolId(input.id) ||
      !isValidCanonicalToolId(input.tenantId) ||
      !isValidCanonicalToolId(input.executionId) ||
      !isValidCanonicalToolId(input.actionRef) ||
      !isValidCanonicalToolId(input.requestedBy)
    ) {
      throw new ApprovalServiceError("validation_failed", "invalid_approval_identifiers");
    }
    if (input.tenantId !== verifiedCreator.tenantId) {
      throw new ApprovalServiceError("permission_denied", "forged_approval_tenant");
    }
    if (input.requestedBy !== verifiedCreator.actorId) {
      throw new ApprovalServiceError("permission_denied", "forged_requester_identity");
    }
    if (typeof input.actionDigest !== "string" || !/^[0-9a-f]{64}$/i.test(input.actionDigest)) {
      throw new ApprovalServiceError("validation_failed", "invalid_action_digest");
    }
    if (!Array.isArray(input.assignedApproverIds) || input.assignedApproverIds.length === 0) {
      throw new ApprovalServiceError("validation_failed", "assigned_approvers_required");
    }
    for (const id of input.assignedApproverIds) {
      if (!isValidCanonicalToolId(id)) {
        throw new ApprovalServiceError("validation_failed", "invalid_assigned_approver_id");
      }
    }
    const expMs = Date.parse(input.expiresAt);
    const nowMs = this.nowMsProvider();
    if (!Number.isFinite(expMs) || expMs <= nowMs) {
      throw new ApprovalServiceError("validation_failed", "invalid_or_expired_expires_at");
    }

    const validatedToolBinding =
      input.toolBinding !== undefined ? validateToolBindingSpec(input.toolBinding) : undefined;
    const requiredApproverRoles =
      input.requiredApproverRoles ?? validatedToolBinding?.requiredApproverRoles;
    if (requiredApproverRoles !== undefined) {
      for (const r of requiredApproverRoles) {
        if (typeof r !== "string" || !r.trim()) {
          throw new ApprovalServiceError("validation_failed", "invalid_required_approver_role");
        }
      }
    }

    return this.withApprovalLock(input.id, async () => {
      if (this.records.has(input.id)) {
        throw new ApprovalServiceError("approval_conflict", `duplicate_approval_id:${input.id}`);
      }

      await this.recordAuditOrFail({
        tenantId: verifiedCreator.tenantId,
        actorId: verifiedCreator.actorId,
        action: "approval.request_created",
        resourceType: "approval_request",
        resourceId: input.id,
        outcome: "succeeded",
        correlationId: verifiedCreator.correlationId,
        metadataAllowlist: {
          executionId: input.executionId,
          actionRef: input.actionRef,
          actionDigest: input.actionDigest,
          ...(validatedToolBinding
            ? {
                toolId: validatedToolBinding.toolId,
                toolVersion: validatedToolBinding.toolVersion,
                toolActionDigest: validatedToolBinding.toolActionDigest,
              }
            : {}),
        },
      });

      const record: StoredApproval = deepFreezeToolValue({
        id: input.id,
        tenantId: verifiedCreator.tenantId,
        executionId: input.executionId,
        actionRef: input.actionRef,
        actionDigest: input.actionDigest.toLowerCase(),
        requestedBy: verifiedCreator.actorId,
        assignedApproverIds: [...input.assignedApproverIds],
        status: "pending" as ApprovalStatus,
        expiresAt: input.expiresAt,
        version: 1,
        ...(input.reason !== undefined ? { reason: input.reason } : {}),
        ...(validatedToolBinding !== undefined ? { toolBinding: validatedToolBinding } : {}),
        ...(requiredApproverRoles !== undefined
          ? { requiredApproverRoles: [...requiredApproverRoles] }
          : {}),
      });
      this.records.set(record.id, record);
      return record;
    });
  }

  async decide(
    tenantContext: TenantContext,
    decision: ApprovalDecisionRequest
  ): Promise<ApprovalRequest> {
    const context = this.resolveTrustedContext(tenantContext);
    const inspected = inspectPlainOwnRecord(decision);
    if (!inspected.ok) {
      throw new ApprovalServiceError("validation_failed", "invalid_approval_decision_payload");
    }
    const rawDecision = decision as unknown as Record<string, unknown>;
    if ("allowSelfApproval" in rawDecision || "approverId" in rawDecision || "decidedBy" in rawDecision) {
      throw new ApprovalServiceError("permission_denied", "caller_decision_override_forbidden");
    }
    if (decision.decision !== "approve" && decision.decision !== "reject") {
      throw new ApprovalServiceError("validation_failed", "invalid_approval_decision_action");
    }

    return this.withApprovalLock(decision.approvalId, async () => {
      const current = this.records.get(decision.approvalId);
      if (!current || current.tenantId !== context.tenantId) {
        throw new ApprovalServiceError("approval_not_found", `approval_not_found:${decision.approvalId}`);
      }
      if (current.version !== decision.expectedVersion) {
        throw new ApprovalServiceError("version_conflict", `version_conflict:${decision.approvalId}`);
      }
      if (current.status !== "pending") {
        throw new ApprovalServiceError(
          "approval_conflict",
          `approval_already_${current.status}:${decision.approvalId}`
        );
      }

      const nowMs = this.nowMsProvider();
      const nowIso = new Date(nowMs).toISOString();
      if (nowMs >= Date.parse(current.expiresAt)) {
        const expiredRecord: StoredApproval = deepFreezeToolValue({
          ...current,
          status: "expired",
          version: current.version + 1,
        });
        this.records.set(current.id, expiredRecord);
        await this.recordAuditOrFail({
          tenantId: current.tenantId,
          actorId: context.actorId,
          action: "approval.expired",
          resourceType: "approval_request",
          resourceId: current.id,
          outcome: "denied",
          reasonCode: "approval_expired",
          correlationId: context.correlationId,
          metadataAllowlist: { executionId: current.executionId },
        });
        throw new ApprovalServiceError("approval_expired", `approval_expired:${current.id}`);
      }

      // Mandatory active principal/membership status validation for the deciding actor with mandatory tenant binding
      const statusCheck = await validateApproverActiveStatusLookup(
        this.approverStatusLookup,
        current.tenantId,
        context.actorId
      );
      if (!statusCheck.allowed) {
        if (statusCheck.reasonCode === "approver_authority_unavailable") {
          throw new ApprovalServiceError(
            "approver_authority_unavailable",
            "approver_authority_unavailable"
          );
        }
        throw new ApprovalServiceError("permission_denied", statusCheck.reasonCode);
      }

      if (!current.assignedApproverIds.includes(context.actorId)) {
        await this.recordAuditOrFail({
          tenantId: current.tenantId,
          actorId: context.actorId,
          action: "approval.decide",
          resourceType: "approval_request",
          resourceId: current.id,
          outcome: "denied",
          reasonCode: "approver_not_assigned",
          correlationId: context.correlationId,
          metadataAllowlist: { executionId: current.executionId },
        });
        throw new ApprovalServiceError("permission_denied", "approver_not_assigned");
      }

      const requiredRoles = current.requiredApproverRoles ?? current.toolBinding?.requiredApproverRoles ?? [];
      if (requiredRoles.length > 0) {
        const activeRoles = this.rbacDirectory.getActiveRoleIds(
          current.tenantId,
          context.actorId,
          nowMs
        );
        if (!requiredRoles.some((r) => activeRoles.includes(r))) {
          await this.recordAuditOrFail({
            tenantId: current.tenantId,
            actorId: context.actorId,
            action: "approval.decide",
            resourceType: "approval_request",
            resourceId: current.id,
            outcome: "denied",
            reasonCode: "missing_required_approver_role",
            correlationId: context.correlationId,
            metadataAllowlist: { executionId: current.executionId },
          });
          throw new ApprovalServiceError("permission_denied", "missing_required_approver_role");
        }
      }

      if (context.actorId === current.requestedBy && decision.decision === "approve") {
        let exceptionalSelfApprovalAuthorized = false;
        if (this.policyEvaluator) {
          let policyDecision: AuthorizationDecision;
          try {
            policyDecision = await this.policyEvaluator.evaluate({
              tenantContext: context,
              action: "approval.decide",
              resourceType: "approval_request",
              resourceId: current.id,
              resourceTenantId: current.tenantId,
              requestedBy: current.requestedBy,
            });
          } catch {
            await this.recordAuditBestEffort({
              tenantId: current.tenantId,
              actorId: context.actorId,
              action: "approval.decide_authority_error",
              resourceType: "approval_request",
              resourceId: current.id,
              outcome: "denied",
              reasonCode: "approver_authority_unavailable",
              correlationId: context.correlationId,
              metadataAllowlist: { check: "policy_evaluator" },
            });
            throw new ApprovalServiceError(
              "approver_authority_unavailable",
              "approver_authority_unavailable"
            );
          }
          const inspectedPolicy = inspectPlainOwnRecord(policyDecision);
          if (!inspectedPolicy.ok || typeof policyDecision.allowed !== "boolean") {
            await this.recordAuditBestEffort({
              tenantId: current.tenantId,
              actorId: context.actorId,
              action: "approval.decide_authority_error",
              resourceType: "approval_request",
              resourceId: current.id,
              outcome: "denied",
              reasonCode: "approver_authority_unavailable",
              correlationId: context.correlationId,
              metadataAllowlist: { check: "policy_evaluator" },
            });
            throw new ApprovalServiceError(
              "approver_authority_unavailable",
              "approver_authority_unavailable"
            );
          }
          exceptionalSelfApprovalAuthorized =
            policyDecision.allowed &&
            (policyDecision.obligations?.includes("exceptional_self_approval_audited") ?? false);
        }
        if (!exceptionalSelfApprovalAuthorized) {
          await this.recordAuditOrFail({
            tenantId: current.tenantId,
            actorId: context.actorId,
            action: "approval.decide",
            resourceType: "approval_request",
            resourceId: current.id,
            outcome: "denied",
            reasonCode: "self_approval_forbidden",
            correlationId: context.correlationId,
            metadataAllowlist: { executionId: current.executionId },
          });
          throw new ApprovalServiceError("self_approval_forbidden", "self_approval_forbidden");
        }
      }

      let authDecision: AuthorizationDecision;
      try {
        authDecision = await this.authorizationService.authorize({
          tenantContext: context,
          action: "approval.decide",
          resourceType: "approval_request",
          resourceId: current.id,
          resourceTenantId: current.tenantId,
          requestedBy: current.requestedBy,
        });
      } catch {
        await this.recordAuditBestEffort({
          tenantId: current.tenantId,
          actorId: context.actorId,
          action: "approval.decide_authority_error",
          resourceType: "approval_request",
          resourceId: current.id,
          outcome: "denied",
          reasonCode: "approver_authority_unavailable",
          correlationId: context.correlationId,
          metadataAllowlist: { check: "authorization_service" },
        });
        throw new ApprovalServiceError(
          "approver_authority_unavailable",
          "approver_authority_unavailable"
        );
      }
      const inspectedAuth = inspectPlainOwnRecord(authDecision);
      if (!inspectedAuth.ok || typeof authDecision.allowed !== "boolean") {
        await this.recordAuditBestEffort({
          tenantId: current.tenantId,
          actorId: context.actorId,
          action: "approval.decide_authority_error",
          resourceType: "approval_request",
          resourceId: current.id,
          outcome: "denied",
          reasonCode: "approver_authority_unavailable",
          correlationId: context.correlationId,
          metadataAllowlist: { check: "authorization_service" },
        });
        throw new ApprovalServiceError(
          "approver_authority_unavailable",
          "approver_authority_unavailable"
        );
      }
      if (!authDecision.allowed) {
        await this.recordAuditOrFail({
          tenantId: current.tenantId,
          actorId: context.actorId,
          action: "approval.decide",
          resourceType: "approval_request",
          resourceId: current.id,
          outcome: "denied",
          reasonCode: authDecision.reasonCode ?? authDecision.reason,
          correlationId: context.correlationId,
          metadataAllowlist: { executionId: current.executionId },
        });
        throw new ApprovalServiceError("permission_denied", authDecision.reason);
      }

      const nextStatus: ApprovalStatus = decision.decision === "approve" ? "approved" : "rejected";
      await this.recordAuditOrFail({
        tenantId: current.tenantId,
        actorId: context.actorId,
        action: `approval.${decision.decision}`,
        resourceType: "approval_request",
        resourceId: current.id,
        outcome: "succeeded",
        correlationId: context.correlationId,
        metadataAllowlist: {
          executionId: current.executionId,
          actionDigest: current.actionDigest,
          nextStatus,
        },
      });

      const updated: StoredApproval = deepFreezeToolValue({
        ...current,
        status: nextStatus,
        decidedBy: context.actorId,
        decidedAt: nowIso,
        ...(decision.comment !== undefined ? { decisionComment: decision.comment } : {}),
        version: current.version + 1,
      });
      this.records.set(current.id, updated);
      return updated;
    });
  }

  /**
   * Cancels a pending approval or revokes a previously approved approval prior to execution claim.
   * Policy: Caller must carry verified `TenantContext`, hold active RBAC permission `approval.revoke`,
   * AND be an assigned approver, an authorized approval admin, or (when pending) the requester.
   * Once an execution claim has committed, revocation fails closed (`approval_already_claimed_for_execution`).
   */
  async revokeOrCancel(
    tenantContext: TenantContext,
    approvalId: Identifier,
    reason: string
  ): Promise<ApprovalRequest> {
    const context = this.resolveTrustedContext(tenantContext);
    if (!reason.trim()) {
      throw new ApprovalServiceError("validation_failed", "revocation_reason_required");
    }

    return this.withApprovalLock(approvalId, async () => {
      const current = this.records.get(approvalId);
      if (!current || current.tenantId !== context.tenantId) {
        throw new ApprovalServiceError("approval_not_found", `approval_not_found:${approvalId}`);
      }

      const nowMs = this.nowMsProvider();
      const nowIso = new Date(nowMs).toISOString();

      let authDecision: AuthorizationDecision;
      try {
        authDecision = await this.authorizationService.authorize({
          tenantContext: context,
          action: "approval.revoke",
          resourceType: "approval_request",
          resourceId: current.id,
          resourceTenantId: current.tenantId,
        });
      } catch {
        await this.recordAuditBestEffort({
          tenantId: current.tenantId,
          actorId: context.actorId,
          action: "approval.revoke_authority_error",
          resourceType: "approval_request",
          resourceId: current.id,
          outcome: "denied",
          reasonCode: "approver_authority_unavailable",
          correlationId: context.correlationId,
          metadataAllowlist: { check: "authorization_service" },
        });
        throw new ApprovalServiceError(
          "approver_authority_unavailable",
          "approver_authority_unavailable"
        );
      }
      const inspectedAuth = inspectPlainOwnRecord(authDecision);
      if (!inspectedAuth.ok || typeof authDecision.allowed !== "boolean") {
        await this.recordAuditBestEffort({
          tenantId: current.tenantId,
          actorId: context.actorId,
          action: "approval.revoke_authority_error",
          resourceType: "approval_request",
          resourceId: current.id,
          outcome: "denied",
          reasonCode: "approver_authority_unavailable",
          correlationId: context.correlationId,
          metadataAllowlist: { check: "authorization_service" },
        });
        throw new ApprovalServiceError(
          "approver_authority_unavailable",
          "approver_authority_unavailable"
        );
      }
      if (!authDecision.allowed) {
        await this.recordAuditOrFail({
          tenantId: current.tenantId,
          actorId: context.actorId,
          action: "approval.revoke",
          resourceType: "approval_request",
          resourceId: current.id,
          outcome: "denied",
          reasonCode: authDecision.reasonCode ?? authDecision.reason,
          correlationId: context.correlationId,
          metadataAllowlist: { executionId: current.executionId },
        });
        throw new ApprovalServiceError("permission_denied", authDecision.reason);
      }

      const activeRoles = this.rbacDirectory.getActiveRoleIds(
        current.tenantId,
        context.actorId,
        nowMs
      );
      const isApprovalAdmin = activeRoles.some((r) => this.approvalAdminRoles.has(r));
      const isAssignedApprover = current.assignedApproverIds.includes(context.actorId);
      const isPendingRequester =
        current.status === "pending" && context.actorId === current.requestedBy;

      if (!isApprovalAdmin && !isAssignedApprover && !isPendingRequester) {
        await this.recordAuditOrFail({
          tenantId: current.tenantId,
          actorId: context.actorId,
          action: "approval.revoke",
          resourceType: "approval_request",
          resourceId: current.id,
          outcome: "denied",
          reasonCode: "revocation_actor_not_authorized",
          correlationId: context.correlationId,
          metadataAllowlist: { executionId: current.executionId },
        });
        throw new ApprovalServiceError("permission_denied", "revocation_actor_not_authorized");
      }

      if (current.executionClaimedAt !== undefined) {
        throw new ApprovalServiceError(
          "approval_conflict",
          "approval_already_claimed_for_execution"
        );
      }

      if (current.status !== "pending" && current.status !== "approved") {
        throw new ApprovalServiceError(
          "approval_conflict",
          `cannot_revoke_approval_in_status:${current.status}`
        );
      }

      await this.recordAuditOrFail({
        tenantId: current.tenantId,
        actorId: context.actorId,
        action: "approval.revoked",
        resourceType: "approval_request",
        resourceId: current.id,
        outcome: "succeeded",
        correlationId: context.correlationId,
        metadataAllowlist: {
          executionId: current.executionId,
          previousStatus: current.status,
          revocationReason: reason.trim(),
        },
      });

      const updated: StoredApproval = deepFreezeToolValue({
        ...current,
        status: "cancelled",
        revokedAt: nowIso,
        revocationReason: reason.trim(),
        version: current.version + 1,
      });
      this.records.set(current.id, updated);
      return updated;
    });
  }

  private evaluateLocalApprovalRecordInvariants(
    record: StoredApproval,
    input: ApprovalDetailedVerificationInput
  ):
    | {
        readonly valid: true;
        readonly approverId: Identifier;
        readonly requiredRoles: readonly string[];
        readonly nowMs: number;
      }
    | { readonly valid: false; readonly reasonCode: string } {
    if (record.tenantId !== input.tenantId) {
      return { valid: false, reasonCode: "approval_not_found" };
    }
    if (
      input.expectedExecutionId !== undefined &&
      record.executionId !== input.expectedExecutionId
    ) {
      return { valid: false, reasonCode: "approval_execution_mismatch" };
    }
    if (record.status === "cancelled" || record.revokedAt !== undefined) {
      return { valid: false, reasonCode: "approval_revoked" };
    }
    if (record.status === "rejected") {
      return { valid: false, reasonCode: "approval_rejected" };
    }
    if (record.status === "expired") {
      return { valid: false, reasonCode: "approval_expired" };
    }
    if (record.status !== "approved") {
      return { valid: false, reasonCode: "approval_pending" };
    }
    if (record.executionClaimedAt !== undefined) {
      return { valid: false, reasonCode: "approval_already_consumed" };
    }

    const nowMs = this.nowMsProvider();
    const expMs = Date.parse(record.expiresAt);
    if (!Number.isFinite(expMs) || nowMs >= expMs) {
      return { valid: false, reasonCode: "approval_expired" };
    }

    if (
      input.maxApprovalAgeSeconds !== undefined &&
      record.decidedAt !== undefined
    ) {
      const decidedMs = Date.parse(record.decidedAt);
      if (
        !Number.isFinite(decidedMs) ||
        nowMs - decidedMs > input.maxApprovalAgeSeconds * 1000
      ) {
        return { valid: false, reasonCode: "approval_expired" };
      }
    }

    if (!constantTimeDigestEquals(record.actionDigest, input.expectedActionDigest.toLowerCase())) {
      return { valid: false, reasonCode: "approval_action_digest_mismatch" };
    }

    if (input.requireToolBinding === true && !record.toolBinding) {
      return { valid: false, reasonCode: "approval_tool_binding_missing" };
    }
    if (input.expectedToolBinding) {
      if (!record.toolBinding) {
        if (input.requireToolBinding !== false) {
          return { valid: false, reasonCode: "approval_tool_binding_missing" };
        }
      } else if (!verifyToolBindingMatch(record.toolBinding, input.expectedToolBinding)) {
        return { valid: false, reasonCode: "approval_tool_binding_mismatch" };
      }
    }

    if (input.toolAuthorization !== undefined) {
      const toolCheck = validateToolExecutionAuthorizationContext(input.toolAuthorization, {
        expectedTenantId: input.tenantId,
        expectedExecutionId: input.expectedExecutionId,
        expectedToolBinding: input.expectedToolBinding,
        // Workflow approvals store workflow stepId in record.actionRef and pin toolId in record.toolBinding.
        ...(record.toolBinding ? {} : { expectedActionRef: record.actionRef }),
      });
      if (!toolCheck.valid) {
        return { valid: false, reasonCode: toolCheck.reasonCode };
      }
    }

    const approverId = record.decidedBy;
    if (!approverId || !approverId.trim()) {
      return { valid: false, reasonCode: "approver_identity_missing" };
    }

    const requiredRoles =
      input.requiredApproverRoles ??
      record.requiredApproverRoles ??
      record.toolBinding?.requiredApproverRoles ??
      [];

    return { valid: true, approverId, requiredRoles, nowMs };
  }

  private async emitAuthorityFailureAudit(
    record: StoredApproval,
    approverId: Identifier,
    failure: {
      readonly reasonCode: string;
      readonly auditAction?: string;
      readonly check?: string;
    }
  ): Promise<void> {
    if (!failure.auditAction) {
      return;
    }
    await this.recordAuditBestEffort({
      tenantId: record.tenantId,
      actorId: approverId,
      action: failure.auditAction,
      resourceType: "approval_request",
      resourceId: record.id,
      outcome: "denied",
      reasonCode: failure.reasonCode,
      correlationId: record.executionId,
      metadataAllowlist:
        failure.auditAction === "approval.claim_authority_error"
          ? { check: failure.check ?? "authorization_consistency" }
          : { approvalId: record.id, ...(failure.check ? { check: failure.check } : {}) },
    });
  }

  private isValidClaimAttestation(
    attestation: unknown,
    expectedTenantId: Identifier,
    expectedApprovalId: Identifier,
    expectedApproverId: Identifier,
    expectedToolAuth?: ToolExecutionAuthorizationContext
  ): attestation is ClaimAuthorizationAttestation {
    const inspected = inspectPlainOwnRecord(attestation);
    if (!inspected.ok) {
      return false;
    }
    const candidate = attestation as ClaimAuthorizationAttestation;
    if (
      candidate.tenantId !== expectedTenantId ||
      candidate.approvalId !== expectedApprovalId ||
      candidate.approverId !== expectedApproverId ||
      typeof candidate.authorizationDecisionId !== "string" ||
      !candidate.authorizationDecisionId.trim()
    ) {
      return false;
    }
    const rev = candidate.authorizationRevision;
    const validRev =
      (typeof rev === "number" && Number.isSafeInteger(rev) && rev >= 0) ||
      (typeof rev === "string" && rev.trim().length > 0);
    if (!validRev) {
      return false;
    }
    if (expectedToolAuth !== undefined) {
      if (
        typeof candidate.toolAuthDigest !== "string" ||
        typeof candidate.toolActionDigest !== "string" ||
        !constantTimeDigestEquals(candidate.toolAuthDigest, expectedToolAuth.toolAuthDigest) ||
        !constantTimeDigestEquals(candidate.toolActionDigest, expectedToolAuth.toolActionDigest)
      ) {
        return false;
      }
    }
    return candidate.consistencyModel === this.claimConsistencyCapabilities.model;
  }

  async verifyForExecution(
    tenantId: Identifier,
    approvalId: Identifier,
    expectedActionDigest: string
  ): Promise<{ valid: boolean; reasonCode?: string }> {
    const detailed = await this.verifyDetailedForExecution({
      tenantId,
      approvalId,
      expectedActionDigest,
    });
    return detailed.valid ? { valid: true } : { valid: false, reasonCode: detailed.reasonCode };
  }

  async verifyDetailedForExecution(
    input: ApprovalDetailedVerificationInput
  ): Promise<ApprovalVerificationPreflightDetail> {
    if (
      !input.tenantId.trim() ||
      !input.approvalId.trim() ||
      !input.expectedActionDigest.trim()
    ) {
      return { valid: false, reasonCode: "approval_invalidated" };
    }
    const record = this.records.get(input.approvalId);
    if (!record || record.tenantId !== input.tenantId) {
      return { valid: false, reasonCode: "approval_not_found" };
    }
    const localCheck = this.evaluateLocalApprovalRecordInvariants(record, input);
    if (!localCheck.valid) {
      return localCheck;
    }

    let prep: ClaimAuthorizationPreparationResult;
    try {
      prep = await this.authorizationConsistency.prepareApprovalClaimAuthorization({
        tenantId: record.tenantId,
        approverId: localCheck.approverId,
        approvalId: record.id,
        requestedBy: record.requestedBy,
        correlationId: record.executionId,
        requiredApproverRoles: localCheck.requiredRoles,
        nowMs: localCheck.nowMs,
        ...(input.toolAuthorization !== undefined ? { toolAuthorization: input.toolAuthorization } : {}),
      });
    } catch {
      await this.emitAuthorityFailureAudit(record, localCheck.approverId, {
        reasonCode: "approver_authority_unavailable",
        auditAction: "approval.claim_authority_error",
        check: "authorization_consistency",
      });
      return { valid: false, reasonCode: "approver_authority_unavailable" };
    }
    const inspectedPrep = inspectPlainOwnRecord(prep);
    if (!inspectedPrep.ok) {
      await this.emitAuthorityFailureAudit(record, localCheck.approverId, {
        reasonCode: "approver_authority_unavailable",
        auditAction: "approval.claim_authority_error",
        check: "authorization_consistency",
      });
      return { valid: false, reasonCode: "approver_authority_unavailable" };
    }
    if (!prep.allowed) {
      const reasonCode =
        typeof prep.reasonCode === "string" && prep.reasonCode.trim()
          ? prep.reasonCode
          : "approver_authorization_revoked";
      await this.emitAuthorityFailureAudit(record, localCheck.approverId, {
        reasonCode,
        auditAction: prep.auditAction,
        check: prep.check,
      });
      return { valid: false, reasonCode };
    }
    return { valid: true, approval: record };
  }

  /**
   * Atomically prepares a revision-fenced authorization decision and commits a single execution
   * claim inside `authorizationConsistency.executeAtomicApprovalClaim(...)` under per-approval
   * serialization and shared authority locking. Concurrent permission removals that land before
   * linearization reject the claim with zero consumption; claims reaching linearization commit
   * atomically ahead of conflicting permission removals.
   */
  async claimForExecution(input: ApprovalExecutionClaimInput): Promise<ApprovalVerificationDetail> {
    if (
      !input.tenantId.trim() ||
      !input.approvalId.trim() ||
      !input.expectedActionDigest.trim() ||
      !input.claimId.trim()
    ) {
      return { valid: false, reasonCode: "approval_invalidated" };
    }

    return this.withApprovalLock(input.approvalId, async () => {
      const record = this.records.get(input.approvalId);
      if (!record || record.tenantId !== input.tenantId) {
        return { valid: false, reasonCode: "approval_not_found" };
      }
      const localCheck = this.evaluateLocalApprovalRecordInvariants(record, input);
      if (!localCheck.valid) {
        return localCheck;
      }

      if (
        !this.authorizationConsistency ||
        typeof this.authorizationConsistency.prepareApprovalClaimAuthorization !== "function" ||
        typeof this.authorizationConsistency.executeAtomicApprovalClaim !== "function" ||
        this.authorizationConsistency.consistencyCapabilities?.sharedLockSerialization !== true
      ) {
        await this.emitAuthorityFailureAudit(record, localCheck.approverId, {
          reasonCode: "approver_authority_unavailable",
          auditAction: "approval.claim_authority_error",
          check: "authorization_consistency",
        });
        return { valid: false, reasonCode: "approver_authority_unavailable" };
      }

      // Phase 1: Obtain revision-fenced authorization decision and sealed consistency token.
      let prep: ClaimAuthorizationPreparationResult;
      try {
        prep = await this.authorizationConsistency.prepareApprovalClaimAuthorization({
          tenantId: record.tenantId,
          approverId: localCheck.approverId,
          approvalId: record.id,
          requestedBy: record.requestedBy,
          correlationId: record.executionId,
          requiredApproverRoles: localCheck.requiredRoles,
          nowMs: localCheck.nowMs,
          ...(input.toolAuthorization !== undefined ? { toolAuthorization: input.toolAuthorization } : {}),
        });
      } catch {
        await this.emitAuthorityFailureAudit(record, localCheck.approverId, {
          reasonCode: "approver_authority_unavailable",
          auditAction: "approval.claim_authority_error",
          check: "authorization_consistency",
        });
        return { valid: false, reasonCode: "approver_authority_unavailable" };
      }
      const inspectedPrep = inspectPlainOwnRecord(prep);
      if (!inspectedPrep.ok) {
        await this.emitAuthorityFailureAudit(record, localCheck.approverId, {
          reasonCode: "approver_authority_unavailable",
          auditAction: "approval.claim_authority_error",
          check: "authorization_consistency",
        });
        return { valid: false, reasonCode: "approver_authority_unavailable" };
      }
      if (!prep.allowed) {
        const reasonCode =
          typeof prep.reasonCode === "string" && prep.reasonCode.trim()
            ? prep.reasonCode
            : "approver_authorization_revoked";
        await this.emitAuthorityFailureAudit(record, localCheck.approverId, {
          reasonCode,
          auditAction: prep.auditAction,
          check: prep.check,
        });
        return { valid: false, reasonCode };
      }

      // Phase 2: Enter the shared atomic linearization boundary and commit claim iff authority remains live & unfenced.
      let commitRes: AtomicClaimCommitResult<StoredApproval>;
      try {
        commitRes = await this.authorizationConsistency.executeAtomicApprovalClaim(
          {
            tenantId: record.tenantId,
            approverId: localCheck.approverId,
            approvalId: record.id,
            requestedBy: record.requestedBy,
            correlationId: record.executionId,
            requiredApproverRoles: localCheck.requiredRoles,
            nowMs: this.nowMsProvider(),
            ...(input.toolAuthorization !== undefined ? { toolAuthorization: input.toolAuthorization } : {}),
            token: prep.token,
          },
          async ({ attestation }) => {
            const latest = this.records.get(input.approvalId);
            if (!latest || latest.tenantId !== input.tenantId) {
              return { ok: false, reasonCode: "approval_not_found" };
            }
            const latestInvariants = this.evaluateLocalApprovalRecordInvariants(latest, input);
            if (!latestInvariants.valid) {
              return { ok: false, reasonCode: latestInvariants.reasonCode };
            }
            if (
              !this.isValidClaimAttestation(
                attestation,
                latest.tenantId,
                latest.id,
                latestInvariants.approverId,
                input.toolAuthorization
              )
            ) {
              return { ok: false, reasonCode: "authorization_consistency_attestation_invalid" };
            }
            const nowIso = new Date(this.nowMsProvider()).toISOString();
            const updated: StoredApproval = deepFreezeToolValue({
              ...latest,
              executionClaimedAt: nowIso,
              executionClaimId: input.claimId,
              claimAttestation: attestation,
              version: latest.version + 1,
            });
            this.records.set(latest.id, updated);
            return { ok: true, value: updated };
          }
        );
      } catch {
        await this.emitAuthorityFailureAudit(record, localCheck.approverId, {
          reasonCode: "approver_authority_unavailable",
          auditAction: "approval.claim_authority_error",
          check: "authorization_consistency",
        });
        return { valid: false, reasonCode: "approver_authority_unavailable" };
      }

      const inspectedCommit = inspectPlainOwnRecord(commitRes);
      if (!inspectedCommit.ok) {
        await this.emitAuthorityFailureAudit(record, localCheck.approverId, {
          reasonCode: "approver_authority_unavailable",
          auditAction: "approval.claim_authority_error",
          check: "authorization_consistency",
        });
        return { valid: false, reasonCode: "approver_authority_unavailable" };
      }
      if (!commitRes.committed) {
        const reasonCode =
          typeof commitRes.reasonCode === "string" && commitRes.reasonCode.trim()
            ? commitRes.reasonCode
            : "approver_authorization_revoked";
        await this.emitAuthorityFailureAudit(record, localCheck.approverId, {
          reasonCode,
          auditAction: commitRes.auditAction,
          check: commitRes.check,
        });
        return { valid: false, reasonCode };
      }
      if (
        !this.isValidClaimAttestation(
          commitRes.attestation,
          commitRes.value.tenantId,
          commitRes.value.id,
          localCheck.approverId,
          input.toolAuthorization
        )
      ) {
        await this.emitAuthorityFailureAudit(record, localCheck.approverId, {
          reasonCode: "authorization_consistency_attestation_invalid",
          auditAction: "approval.claim_authority_error",
          check: "authorization_consistency",
        });
        return { valid: false, reasonCode: "authorization_consistency_attestation_invalid" };
      }

      return {
        valid: true,
        approval: commitRes.value,
        claimAttestation: commitRes.attestation,
      };
    });
  }

  getForTenant(tenantId: Identifier, approvalId: Identifier): ApprovalRequest | undefined {
    const rec = this.records.get(approvalId);
    if (!rec || rec.tenantId !== tenantId) {
      return undefined;
    }
    return rec;
  }

  /**
   * Adapts this `InMemoryApprovalService` cleanly to M1-07's `WorkflowApprovalVerifierPort`
   * contract so frozen `ManagedWorkflowEngine.resumeAfterApproval` verifies directly against
   * authoritative M1-08 approval records without modifying M1-07.
   */
  toWorkflowApprovalVerifier(options: { readonly stepIdResolver?: (approval: ApprovalRequest) => string } = {}) {
    return {
      verifyDecision: async (input: {
        readonly tenantId: string;
        readonly executionId: string;
        readonly approvalId: string;
        readonly approved: boolean;
        readonly expectedActionDigest: string;
      }) => {
        const raw = this.records.get(input.approvalId);
        const rec = raw && raw.tenantId === input.tenantId ? raw : undefined;
        if (!rec) {
          return { valid: false, reason: "approval_not_found" };
        }
        if (rec.executionId !== input.executionId) {
          return { valid: false, reason: "approval_execution_mismatch" };
        }
        const nowMs = this.nowMsProvider();
        const expMs = Date.parse(rec.expiresAt);
        if (rec.status === "expired" || !Number.isFinite(expMs) || nowMs >= expMs) {
          return {
            valid: false,
            reason: "approval_expired",
            approvalId: rec.id,
            tenantId: rec.tenantId,
            executionId: rec.executionId,
            status: "expired" as const,
            actionDigest: rec.actionDigest,
          };
        }
        if (rec.status === "cancelled" || rec.revokedAt !== undefined) {
          return {
            valid: false,
            reason: "approval_revoked",
            approvalId: rec.id,
            tenantId: rec.tenantId,
            executionId: rec.executionId,
            status: "cancelled" as const,
            actionDigest: rec.actionDigest,
          };
        }
        if (!constantTimeDigestEquals(rec.actionDigest, input.expectedActionDigest.toLowerCase())) {
          return {
            valid: false,
            reason: "approval_action_digest_mismatch",
            approvalId: rec.id,
            tenantId: rec.tenantId,
            executionId: rec.executionId,
            status: rec.status,
            actionDigest: rec.actionDigest,
          };
        }

        const expectedStatus = input.approved ? "approved" : "rejected";
        if (rec.status !== expectedStatus) {
          return {
            valid: false,
            reason: `approval_status_${rec.status}`,
            approvalId: rec.id,
            tenantId: rec.tenantId,
            executionId: rec.executionId,
            status: rec.status,
            actionDigest: rec.actionDigest,
          };
        }

        return {
          valid: true,
          approvalId: rec.id,
          tenantId: rec.tenantId,
          executionId: rec.executionId,
          stepId: options.stepIdResolver ? options.stepIdResolver(rec) : rec.actionRef,
          actionDigest: rec.actionDigest,
          status: rec.status,
          approved: rec.status === "approved",
          expiresAt: rec.expiresAt,
          ...(rec.decidedBy ? { approverId: rec.decidedBy } : {}),
        };
      },
    };
  }
}
