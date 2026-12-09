import type {
  AuthorizationDecision,
  Identifier,
  PermissionDefinition,
  PolicyEvaluationContext,
  RoleAssignment,
  RoleAssignmentScopeType,
  RoleDefinition,
  RolePermission,
  RoleScope,
} from "@niop/core-contracts";
import { deriveAssignRoleActorContext } from "./identity.js";
import {
  readVerifiedAssignRoleActor,
  type AssignRoleActorContext,
} from "./trusted-context.js";

export { deriveAssignRoleActorContext, type AssignRoleActorContext };

export const ROLE_ASSIGN_PERMISSION_ID = "role.assign";

export interface RoleDelegationRule {
  readonly delegatorRoleId: Identifier;
  readonly allowedTargetRoleIds: readonly Identifier[];
}

export interface RbacDirectoryPort {
  getPermission(permissionId: string): PermissionDefinition | undefined;
  getRole(roleId: Identifier): RoleDefinition | undefined;
  getActiveRoleIds(tenantId: Identifier, actorId: Identifier, nowMs?: number): string[];
  evaluateRbac(input: PolicyEvaluationContext, nowMs?: number): Promise<AuthorizationDecision>;
}

export interface InMemoryRbacSeed {
  readonly permissions?: readonly PermissionDefinition[];
  readonly roles?: readonly RoleDefinition[];
  readonly rolePermissions?: readonly RolePermission[];
  readonly assignments?: readonly RoleAssignment[];
  readonly delegationRules?: readonly RoleDelegationRule[];
}

const ALLOWED_ASSIGNMENT_SCOPES_BY_ROLE_SCOPE: Readonly<Record<RoleScope, readonly RoleAssignmentScopeType[]>> = {
  platform: ["platform"],
  tenant: ["tenant", "resource"],
  module: ["module"],
};

export function isCompatibleRoleAssignmentScope(
  roleScope: RoleScope,
  assignmentScopeType: RoleAssignmentScopeType
): boolean {
  return ALLOWED_ASSIGNMENT_SCOPES_BY_ROLE_SCOPE[roleScope].includes(assignmentScopeType);
}

function matchesAssignmentScope(assignment: RoleAssignment, input: PolicyEvaluationContext): boolean {
  switch (assignment.scopeType) {
    case "tenant":
      return input.targetScopeType === undefined || input.targetScopeType === "tenant";
    case "module": {
      if (!assignment.scopeId) {
        return false;
      }
      const attrModuleId = typeof input.attributes?.moduleId === "string" ? input.attributes.moduleId : undefined;
      if (input.targetScopeType === "module") {
        return input.targetScopeId === assignment.scopeId;
      }
      return attrModuleId !== undefined && attrModuleId === assignment.scopeId;
    }
    case "resource": {
      if (!assignment.scopeId || !input.resourceId) {
        return false;
      }
      return input.resourceId === assignment.scopeId;
    }
    case "platform":
      return input.targetScopeType === "platform";
  }
}

/**
 * In-memory deny-by-default RBAC directory supporting registered permission
 * catalogs, strict role/assignment scope compatibility, resource-level
 * assignments, expiration, revocation, verified actor-context runtime
 * assignment, mandatory tenant isolation, and role delegation boundaries.
 */
export class InMemoryRbacDirectory implements RbacDirectoryPort {
  private readonly permissions = new Map<string, PermissionDefinition>();
  private readonly roles = new Map<Identifier, RoleDefinition>();
  private readonly rolePermissions: RolePermission[] = [];
  private readonly assignments = new Map<Identifier, RoleAssignment>();
  private readonly delegationRules = new Map<Identifier, Set<Identifier>>();

  constructor(seed: InMemoryRbacSeed = {}) {
    for (const perm of seed.permissions ?? []) {
      this.registerPermission(perm);
    }
    for (const role of seed.roles ?? []) {
      this.registerRole(role);
    }
    for (const rp of seed.rolePermissions ?? []) {
      this.grantRolePermission(rp);
    }
    for (const rule of seed.delegationRules ?? []) {
      this.registerDelegationRule(rule);
    }
    for (const assignment of seed.assignments ?? []) {
      this.assignBootstrapRole(assignment);
    }
  }

  registerPermission(permission: PermissionDefinition): void {
    if (!permission.id.trim() || !permission.resource.trim() || !permission.action.trim()) {
      throw new Error("invalid_permission_definition");
    }
    if (this.permissions.has(permission.id)) {
      throw new Error("duplicate_permission_definition");
    }
    this.permissions.set(permission.id, structuredClone(permission));
  }

  getPermission(permissionId: string): PermissionDefinition | undefined {
    const found = this.permissions.get(permissionId);
    return found ? structuredClone(found) : undefined;
  }

  registerRole(role: RoleDefinition): void {
    if (!role.id.trim() || !role.name.trim()) {
      throw new Error("invalid_role_definition");
    }
    if (role.scope === "platform" && role.tenantId !== undefined) {
      throw new Error("invalid_role_scope");
    }
    if (this.roles.has(role.id)) {
      throw new Error("duplicate_role_definition");
    }
    this.roles.set(role.id, structuredClone(role));
  }

  getRole(roleId: Identifier): RoleDefinition | undefined {
    const found = this.roles.get(roleId);
    return found ? structuredClone(found) : undefined;
  }

  registerDelegationRule(rule: RoleDelegationRule): void {
    if (!this.roles.has(rule.delegatorRoleId)) {
      throw new Error("unknown_role");
    }
    for (const targetRoleId of rule.allowedTargetRoleIds) {
      if (!this.roles.has(targetRoleId)) {
        throw new Error("unknown_role");
      }
    }
    const allowed = this.delegationRules.get(rule.delegatorRoleId) ?? new Set<Identifier>();
    for (const targetRoleId of rule.allowedTargetRoleIds) {
      allowed.add(targetRoleId);
    }
    this.delegationRules.set(rule.delegatorRoleId, allowed);
  }

  grantRolePermission(entry: RolePermission): void {
    if (!this.roles.has(entry.roleId)) {
      throw new Error("unknown_role");
    }
    if (!this.permissions.has(entry.permissionId)) {
      throw new Error("unknown_permission");
    }
    if (entry.resourceTypeScope !== undefined && !entry.resourceTypeScope.trim()) {
      throw new Error("invalid_resource_type_scope");
    }
    const alreadyGranted = this.rolePermissions.some(
      (item) =>
        item.roleId === entry.roleId &&
        item.permissionId === entry.permissionId &&
        item.resourceTypeScope === entry.resourceTypeScope
    );
    if (!alreadyGranted) {
      this.rolePermissions.push(structuredClone(entry));
    }
  }

  private roleHasPermission(roleId: Identifier, permissionId: string, scopeType: RoleAssignmentScopeType): boolean {
    const permDef = this.permissions.get(permissionId);
    if (!permDef) {
      return false;
    }
    if (permDef.scopeRules && permDef.scopeRules.length > 0 && !permDef.scopeRules.includes(scopeType)) {
      return false;
    }
    return this.rolePermissions.some(
      (rp) => rp.roleId === roleId && rp.permissionId === permissionId && rp.resourceTypeScope === undefined
    );
  }

  private assignmentCoversTargetScope(actorAssignment: RoleAssignment, targetAssignment: RoleAssignment): boolean {
    if (actorAssignment.scopeType === "platform") {
      return true;
    }
    if (targetAssignment.scopeType === "platform" || actorAssignment.tenantId !== targetAssignment.tenantId) {
      return false;
    }
    if (actorAssignment.scopeType === "tenant") {
      return true;
    }
    if (actorAssignment.scopeType === "module" && targetAssignment.scopeType === "module") {
      return actorAssignment.scopeId !== undefined && actorAssignment.scopeId === targetAssignment.scopeId;
    }
    if (actorAssignment.scopeType === "resource" && targetAssignment.scopeType === "resource") {
      return actorAssignment.scopeId !== undefined && actorAssignment.scopeId === targetAssignment.scopeId;
    }
    return false;
  }

  private canDelegateTargetPermissions(
    actorAssignments: readonly RoleAssignment[],
    targetAssignment: RoleAssignment,
    targetRoleId: Identifier
  ): boolean {
    const targetPerms = this.rolePermissions.filter((rp) => rp.roleId === targetRoleId);
    const coveringAssignments = actorAssignments.filter((a) =>
      this.assignmentCoversTargetScope(a, targetAssignment)
    );
    const actorPermissions = coveringAssignments.flatMap((a) =>
      this.rolePermissions.filter((rp) => rp.roleId === a.roleId)
    );

    return targetPerms.every((tp) =>
      actorPermissions.some(
        (ap) =>
          ap.permissionId === tp.permissionId &&
          (ap.resourceTypeScope === undefined || ap.resourceTypeScope === tp.resourceTypeScope)
      )
    );
  }

  private assertActorDelegationAuthorized(
    actorId: Identifier,
    actorTenantId: Identifier,
    assignment: RoleAssignment,
    targetRole: RoleDefinition,
    nowMs: number
  ): void {
    const activeAssignments = this.getActiveAssignmentsForActor(actorTenantId, actorId, nowMs);

    const platformDelegators = activeAssignments.filter((a) => {
      if (a.scopeType !== "platform") return false;
      const role = this.roles.get(a.roleId);
      return role?.scope === "platform" && this.roleHasPermission(a.roleId, ROLE_ASSIGN_PERMISSION_ID, "platform");
    });
    const isVerifiedPlatformAdmin = platformDelegators.length > 0;

    if (assignment.scopeType === "platform") {
      if (!isVerifiedPlatformAdmin) {
        throw new Error("privilege_escalation_forbidden");
      }
      const allowedByPlatform = platformDelegators.some((d) => {
        const rule = this.delegationRules.get(d.roleId);
        return rule === undefined || rule.has(targetRole.id);
      });
      if (!allowedByPlatform) {
        throw new Error("privilege_escalation_forbidden");
      }
      return;
    }

    // Verified platform admin may perform cross-tenant assignments if delegation rules allow.
    if (isVerifiedPlatformAdmin) {
      const allowedByPlatform = platformDelegators.some((d) => {
        const rule = this.delegationRules.get(d.roleId);
        return rule === undefined || rule.has(targetRole.id);
      });
      if (allowedByPlatform) {
        return;
      }
    }

    // Non-platform actors must belong strictly to the assignment's tenant.
    if (actorTenantId !== assignment.tenantId) {
      throw new Error("tenant_scope_mismatch");
    }

    const eligibleTenantDelegators = activeAssignments.filter((a) => {
      if (a.scopeType === "platform" || a.tenantId !== assignment.tenantId) {
        return false;
      }
      if (!this.roleHasPermission(a.roleId, ROLE_ASSIGN_PERMISSION_ID, a.scopeType)) {
        return false;
      }
      if (assignment.scopeType === "tenant" || assignment.scopeType === "resource") {
        return a.scopeType === "tenant";
      }
      if (assignment.scopeType === "module") {
        return (
          a.scopeType === "tenant" ||
          (a.scopeType === "module" && a.scopeId !== undefined && a.scopeId === assignment.scopeId)
        );
      }
      return false;
    });

    if (eligibleTenantDelegators.length === 0) {
      throw new Error("delegation_not_authorized");
    }

    const hasCoveringPermissions = this.canDelegateTargetPermissions(
      activeAssignments,
      assignment,
      targetRole.id
    );

    const authorizedDelegator = eligibleTenantDelegators.some((d) => {
      const delegatorRole = this.roles.get(d.roleId);
      if (!delegatorRole) return false;
      const rule = this.delegationRules.get(d.roleId);
      if (rule !== undefined) {
        return rule.has(targetRole.id) && hasCoveringPermissions;
      }
      if (targetRole.isSystem && !delegatorRole.isSystem) {
        return false;
      }
      return hasCoveringPermissions;
    });

    if (!authorizedDelegator) {
      throw new Error("privilege_escalation_forbidden");
    }
  }

  private validateAndStoreAssignment(
    assignment: RoleAssignment,
    actorContext: AssignRoleActorContext | undefined,
    isBootstrap: boolean,
    nowMs: number
  ): void {
    if (
      !assignment.id.trim() ||
      !assignment.userId.trim() ||
      !assignment.roleId.trim() ||
      !assignment.assignedBy.trim()
    ) {
      throw new Error("invalid_role_assignment");
    }
    if (this.assignments.has(assignment.id)) {
      throw new Error("duplicate_role_assignment");
    }

    const role = this.roles.get(assignment.roleId);
    if (!role) {
      throw new Error("unknown_role");
    }
    if (role.status !== "active") {
      throw new Error("deprecated_role");
    }

    if (!isCompatibleRoleAssignmentScope(role.scope, assignment.scopeType)) {
      throw new Error("invalid_role_scope");
    }

    if (assignment.scopeType === "platform") {
      if (assignment.tenantId !== undefined || assignment.scopeId !== undefined) {
        throw new Error("invalid_role_scope");
      }
    } else {
      if (!assignment.tenantId || !assignment.tenantId.trim()) {
        throw new Error("tenant_scope_required");
      }
      if (role.tenantId && role.tenantId !== assignment.tenantId) {
        throw new Error("tenant_scope_mismatch");
      }
      if (assignment.scopeType === "tenant" && assignment.scopeId !== undefined) {
        throw new Error("invalid_role_scope");
      }
      if ((assignment.scopeType === "module" || assignment.scopeType === "resource") && !assignment.scopeId?.trim()) {
        throw new Error("scope_id_required");
      }
    }

    if (!isBootstrap) {
      const verifiedActor = readVerifiedAssignRoleActor(actorContext);
      if (!verifiedActor || typeof verifiedActor.actorId !== "string" || !verifiedActor.actorId.trim()) {
        throw new Error("trusted_actor_context_required");
      }
      if (typeof verifiedActor.tenantId !== "string" || !verifiedActor.tenantId.trim()) {
        throw new Error("tenant_scope_required");
      }
      if (verifiedActor.actorId !== assignment.assignedBy) {
        throw new Error("assigner_actor_mismatch");
      }
      if (assignment.userId === verifiedActor.actorId) {
        throw new Error("self_role_escalation_forbidden");
      }

      this.assertActorDelegationAuthorized(
        verifiedActor.actorId,
        verifiedActor.tenantId,
        assignment,
        role,
        nowMs
      );
    }

    this.assignments.set(assignment.id, structuredClone(assignment));
  }

  private assignBootstrapRole(assignment: RoleAssignment): void {
    this.validateAndStoreAssignment(assignment, undefined, true, Date.now());
  }

  /**
   * Runtime role assignment strictly requires a sealed AssignRoleActorContext
   * derived from a verified authentication result, mandatory tenant context,
   * and verified role delegation authorization in the directory.
   */
  assignRole(
    assignment: RoleAssignment,
    actorContext: AssignRoleActorContext,
    nowMs: number = Date.now()
  ): void {
    this.validateAndStoreAssignment(assignment, actorContext, false, nowMs);
  }

  revokeRoleAssignment(
    tenantId: Identifier | undefined,
    assignmentId: Identifier,
    revokedAt: string = new Date().toISOString()
  ): void {
    const existing = this.assignments.get(assignmentId);
    if (!existing) {
      throw new Error("role_assignment_not_found");
    }
    if (existing.tenantId !== tenantId) {
      throw new Error("tenant_scope_mismatch");
    }
    if (existing.revokedAt) {
      return;
    }
    this.assignments.set(assignmentId, {
      ...existing,
      revokedAt,
    });
  }

  private getActiveAssignmentsForActor(tenantId: Identifier, actorId: Identifier, nowMs: number): RoleAssignment[] {
    const matches: RoleAssignment[] = [];
    for (const assignment of this.assignments.values()) {
      if (assignment.userId !== actorId) continue;
      if (assignment.revokedAt) continue;
      if (assignment.expiresAt && Date.parse(assignment.expiresAt) <= nowMs) continue;

      const role = this.roles.get(assignment.roleId);
      if (!role || role.status !== "active") continue;
      if (!isCompatibleRoleAssignmentScope(role.scope, assignment.scopeType)) continue;

      if (assignment.scopeType === "platform") {
        matches.push(assignment);
      } else if (assignment.tenantId === tenantId) {
        matches.push(assignment);
      }
    }
    return matches;
  }

  getActiveRoleIds(tenantId: Identifier, actorId: Identifier, nowMs: number = Date.now()): string[] {
    if (!tenantId.trim() || !actorId.trim()) {
      return [];
    }
    const ids = new Set<string>();
    for (const assignment of this.getActiveAssignmentsForActor(tenantId, actorId, nowMs)) {
      ids.add(assignment.roleId);
    }
    return [...ids];
  }

  async evaluateRbac(input: PolicyEvaluationContext, nowMs: number = Date.now()): Promise<AuthorizationDecision> {
    const { tenantContext, action, resourceTenantId } = input;
    if (!tenantContext.tenantId.trim() || !tenantContext.actorId.trim() || !resourceTenantId.trim()) {
      return {
        allowed: false,
        reason: "invalid_security_context",
        reasonCode: "permission_denied",
        policyIds: [],
      };
    }

    if (tenantContext.tenantId !== resourceTenantId) {
      return {
        allowed: false,
        reason: "tenant_scope_mismatch",
        reasonCode: "permission_denied",
        policyIds: [],
      };
    }

    if (!action.trim()) {
      return {
        allowed: false,
        reason: "missing_permission",
        reasonCode: "permission_denied",
        policyIds: [],
      };
    }

    const permissionDef = this.permissions.get(action);
    if (!permissionDef) {
      return {
        allowed: false,
        reason: "unknown_permission",
        reasonCode: "permission_denied",
        policyIds: [],
      };
    }

    const activeAssignments = this.getActiveAssignmentsForActor(
      tenantContext.tenantId,
      tenantContext.actorId,
      nowMs
    );

    const grantingRoleIds: string[] = [];
    for (const assignment of activeAssignments) {
      if (
        permissionDef.scopeRules &&
        permissionDef.scopeRules.length > 0 &&
        !permissionDef.scopeRules.includes(assignment.scopeType)
      ) {
        continue;
      }
      if (!matchesAssignmentScope(assignment, input)) {
        continue;
      }

      const grantsAction = this.rolePermissions.some((rp) => {
        if (rp.roleId !== assignment.roleId || rp.permissionId !== action) {
          return false;
        }
        if (rp.resourceTypeScope !== undefined && input.resourceType !== rp.resourceTypeScope) {
          return false;
        }
        return true;
      });

      if (grantsAction) {
        grantingRoleIds.push(assignment.roleId);
      }
    }

    if (grantingRoleIds.length === 0) {
      return {
        allowed: false,
        reason: "missing_permission",
        reasonCode: "permission_denied",
        policyIds: [],
      };
    }

    return {
      allowed: true,
      reason: "rbac_explicit_grant",
      policyIds: [...new Set(grantingRoleIds)],
    };
  }
}
