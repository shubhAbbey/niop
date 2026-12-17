import crypto from "node:crypto";
import type {
  AuditEvent,
  AuditSinkPort,
  AuthorizationDecision,
  Identifier,
  PermissionDefinition,
  PolicyEvaluationContext,
  RoleAssignment,
  RoleAssignmentScopeType,
  RoleDefinition,
  RolePermission,
  RoleScope,
  RoleStatus,
} from "@niop/core-contracts";
import { deriveAssignRoleActorContext } from "./identity.js";
import {
  readVerifiedAssignRoleActor,
  type AssignRoleActorContext,
  type VerifiedAssignRoleActor,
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
  readonly auditSink?: AuditSinkPort;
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

function freezeAuditEvent(event: AuditEvent): AuditEvent {
  const frozenMetadata = Object.freeze({ ...event.metadataAllowlist });
  return Object.freeze({
    id: event.id,
    tenantId: event.tenantId,
    actorId: event.actorId,
    action: event.action,
    resourceType: event.resourceType,
    resourceId: event.resourceId,
    outcome: event.outcome,
    reasonCode: event.reasonCode,
    correlationId: event.correlationId,
    occurredAt: event.occurredAt,
    metadataAllowlist: frozenMetadata,
  });
}

/**
 * Ephemeral in-memory AuditSinkPort implementation under ADR-008 Option A.
 * Stores deep-frozen copies so callers cannot mutate captured audit history.
 */
export class InMemoryAuditSink implements AuditSinkPort {
  private readonly events: AuditEvent[] = [];

  async record(event: AuditEvent): Promise<void> {
    this.events.push(freezeAuditEvent(event));
  }

  getEvents(): readonly AuditEvent[] {
    return Object.freeze(this.events.map((event) => freezeAuditEvent(event)));
  }
}

function pickAssignmentFields(assignment: RoleAssignment): RoleAssignment {
  return {
    id: assignment.id,
    userId: assignment.userId,
    roleId: assignment.roleId,
    scopeType: assignment.scopeType,
    assignedBy: assignment.assignedBy,
    assignedAt: assignment.assignedAt,
    ...(assignment.tenantId !== undefined ? { tenantId: assignment.tenantId } : {}),
    ...(assignment.scopeId !== undefined ? { scopeId: assignment.scopeId } : {}),
    ...(assignment.expiresAt !== undefined ? { expiresAt: assignment.expiresAt } : {}),
    ...(assignment.revokedAt !== undefined ? { revokedAt: assignment.revokedAt } : {}),
  };
}

function createRoleAssignmentAuditEvent(
  assignment: RoleAssignment,
  verifiedActor: VerifiedAssignRoleActor,
  nowMs: number
): AuditEvent {
  return freezeAuditEvent({
    id: `aud_ra_${crypto.randomUUID()}`,
    tenantId: assignment.scopeType === "platform" ? undefined : assignment.tenantId,
    actorId: verifiedActor.actorId,
    action: ROLE_ASSIGN_PERMISSION_ID,
    resourceType: "role_assignment",
    resourceId: assignment.id,
    outcome: "succeeded",
    reasonCode: "role_assigned",
    correlationId: verifiedActor.correlationId,
    occurredAt: new Date(nowMs).toISOString(),
    metadataAllowlist: {
      assignmentId: assignment.id,
      targetUserId: assignment.userId,
      assignedRoleId: assignment.roleId,
      scopeType: assignment.scopeType,
      ...(assignment.tenantId !== undefined ? { assignmentTenantId: assignment.tenantId } : {}),
      ...(assignment.scopeId !== undefined ? { scopeId: assignment.scopeId } : {}),
      delegationActorTenantId: verifiedActor.tenantId,
    },
  });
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
 * assignment, mandatory tenant isolation, fail-closed platform delegation
 * allowlists, and fail-closed audit recording.
 */
export class InMemoryRbacDirectory implements RbacDirectoryPort {
  private readonly permissions = new Map<string, PermissionDefinition>();
  private readonly roles = new Map<Identifier, RoleDefinition>();
  private readonly rolePermissions: RolePermission[] = [];
  private readonly assignments = new Map<Identifier, RoleAssignment>();
  private readonly pendingAssignmentIds = new Set<Identifier>();
  private readonly delegationRules = new Map<Identifier, Set<Identifier>>();
  private readonly auditSink: AuditSinkPort;
  private readonly defaultAuditSink?: InMemoryAuditSink;
  private revisionCounter = 0;
  private pendingMutations = 0;

  constructor(seed: InMemoryRbacSeed = {}) {
    if (seed.auditSink !== undefined) {
      if (typeof seed.auditSink !== "object" || seed.auditSink === null || typeof seed.auditSink.record !== "function") {
        throw new Error("invalid_audit_sink");
      }
      this.auditSink = seed.auditSink;
    } else {
      this.defaultAuditSink = new InMemoryAuditSink();
      this.auditSink = this.defaultAuditSink;
    }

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

  get revision(): number {
    return this.revisionCounter;
  }

  hasPendingMutationsSync(): boolean {
    return this.pendingMutations > 0;
  }

  getAuditEvents(): readonly AuditEvent[] {
    if (!this.defaultAuditSink) {
      return Object.freeze([]);
    }
    return this.defaultAuditSink.getEvents();
  }

  registerPermission(permission: PermissionDefinition): void {
    if (!permission.id.trim() || !permission.resource.trim() || !permission.action.trim()) {
      throw new Error("invalid_permission_definition");
    }
    if (this.permissions.has(permission.id)) {
      throw new Error("duplicate_permission_definition");
    }
    this.permissions.set(permission.id, structuredClone(permission));
    this.revisionCounter += 1;
  }

  revokePermission(permissionId: string): number {
    if (!permissionId || !permissionId.trim()) {
      throw new Error("invalid_permission_definition");
    }
    this.permissions.delete(permissionId);
    for (let i = this.rolePermissions.length - 1; i >= 0; i -= 1) {
      if (this.rolePermissions[i]?.permissionId === permissionId) {
        this.rolePermissions.splice(i, 1);
      }
    }
    this.revisionCounter += 1;
    return this.revisionCounter;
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
    this.revisionCounter += 1;
  }

  setRoleStatus(roleId: Identifier, status: RoleStatus): number {
    const existing = this.roles.get(roleId);
    if (!existing) {
      throw new Error("unknown_role");
    }
    this.roles.set(roleId, { ...existing, status });
    this.revisionCounter += 1;
    return this.revisionCounter;
  }

  getRole(roleId: Identifier): RoleDefinition | undefined {
    const found = this.roles.get(roleId);
    return found ? structuredClone(found) : undefined;
  }

  registerDelegationRule(rule: RoleDelegationRule): void {
    if (!rule || typeof rule.delegatorRoleId !== "string" || !rule.delegatorRoleId.trim()) {
      throw new Error("invalid_delegation_rule");
    }
    if (!this.roles.has(rule.delegatorRoleId)) {
      throw new Error("unknown_role");
    }
    if (!Array.isArray(rule.allowedTargetRoleIds) || rule.allowedTargetRoleIds.length === 0) {
      throw new Error("invalid_delegation_rule");
    }
    const validatedTargets: Identifier[] = [];
    for (const targetRoleId of rule.allowedTargetRoleIds) {
      if (typeof targetRoleId !== "string" || !targetRoleId.trim()) {
        throw new Error("invalid_delegation_rule");
      }
      if (!this.roles.has(targetRoleId)) {
        throw new Error("unknown_role");
      }
      validatedTargets.push(targetRoleId);
    }
    const allowed = this.delegationRules.get(rule.delegatorRoleId) ?? new Set<Identifier>();
    for (const targetRoleId of validatedTargets) {
      allowed.add(targetRoleId);
    }
    this.delegationRules.set(rule.delegatorRoleId, allowed);
    this.revisionCounter += 1;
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
      this.revisionCounter += 1;
    }
  }

  revokeRolePermission(roleId: Identifier, permissionId: string, resourceTypeScope?: string): number {
    for (let i = this.rolePermissions.length - 1; i >= 0; i -= 1) {
      const rp = this.rolePermissions[i]!;
      if (
        rp.roleId === roleId &&
        rp.permissionId === permissionId &&
        (resourceTypeScope === undefined || rp.resourceTypeScope === resourceTypeScope)
      ) {
        this.rolePermissions.splice(i, 1);
      }
    }
    this.revisionCounter += 1;
    return this.revisionCounter;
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
      const hasAnyAllowlist = platformDelegators.some((d) => {
        const rule = this.delegationRules.get(d.roleId);
        return rule !== undefined && rule.size > 0;
      });
      if (!hasAnyAllowlist) {
        throw new Error("delegation_allowlist_required");
      }
      const allowedByPlatform = platformDelegators.some((d) => {
        const rule = this.delegationRules.get(d.roleId);
        return rule !== undefined && rule.size > 0 && rule.has(targetRole.id);
      });
      if (!allowedByPlatform) {
        throw new Error("privilege_escalation_forbidden");
      }
      return;
    }

    // Verified platform admin requires an explicit non-empty target-role allowlist; missing/empty allowlist denies.
    if (isVerifiedPlatformAdmin) {
      const hasAnyAllowlist = platformDelegators.some((d) => {
        const rule = this.delegationRules.get(d.roleId);
        return rule !== undefined && rule.size > 0;
      });
      const allowedByPlatform = platformDelegators.some((d) => {
        const rule = this.delegationRules.get(d.roleId);
        return rule !== undefined && rule.size > 0 && rule.has(targetRole.id);
      });
      if (allowedByPlatform) {
        return;
      }
      if (actorTenantId !== assignment.tenantId) {
        throw new Error(hasAnyAllowlist ? "privilege_escalation_forbidden" : "delegation_allowlist_required");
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
      if (isVerifiedPlatformAdmin) {
        throw new Error("delegation_allowlist_required");
      }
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
        return rule.size > 0 && rule.has(targetRole.id) && hasCoveringPermissions;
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

  private validateAssignmentInternal(
    assignment: RoleAssignment,
    actorContext: AssignRoleActorContext | undefined,
    isBootstrap: boolean,
    nowMs: number
  ): { normalizedAssignment: RoleAssignment; verifiedActor?: VerifiedAssignRoleActor } {
    const normalized = pickAssignmentFields(assignment);
    if (
      typeof normalized.id !== "string" ||
      !normalized.id.trim() ||
      typeof normalized.userId !== "string" ||
      !normalized.userId.trim() ||
      typeof normalized.roleId !== "string" ||
      !normalized.roleId.trim() ||
      typeof normalized.assignedBy !== "string" ||
      !normalized.assignedBy.trim()
    ) {
      throw new Error("invalid_role_assignment");
    }
    if (this.assignments.has(normalized.id) || this.pendingAssignmentIds.has(normalized.id)) {
      throw new Error("duplicate_role_assignment");
    }

    const role = this.roles.get(normalized.roleId);
    if (!role) {
      throw new Error("unknown_role");
    }
    if (role.status !== "active") {
      throw new Error("deprecated_role");
    }

    if (!isCompatibleRoleAssignmentScope(role.scope, normalized.scopeType)) {
      throw new Error("invalid_role_scope");
    }

    if (normalized.scopeType === "platform") {
      if (normalized.tenantId !== undefined || normalized.scopeId !== undefined) {
        throw new Error("invalid_role_scope");
      }
    } else {
      if (!normalized.tenantId || !normalized.tenantId.trim()) {
        throw new Error("tenant_scope_required");
      }
      if (role.tenantId && role.tenantId !== normalized.tenantId) {
        throw new Error("tenant_scope_mismatch");
      }
      if (normalized.scopeType === "tenant" && normalized.scopeId !== undefined) {
        throw new Error("invalid_role_scope");
      }
      if ((normalized.scopeType === "module" || normalized.scopeType === "resource") && !normalized.scopeId?.trim()) {
        throw new Error("scope_id_required");
      }
    }

    if (isBootstrap) {
      return { normalizedAssignment: normalized };
    }

    const verifiedActor = readVerifiedAssignRoleActor(actorContext);
    if (!verifiedActor || typeof verifiedActor.actorId !== "string" || !verifiedActor.actorId.trim()) {
      throw new Error("trusted_actor_context_required");
    }
    if (typeof verifiedActor.tenantId !== "string" || !verifiedActor.tenantId.trim()) {
      throw new Error("tenant_scope_required");
    }
    if (verifiedActor.actorId !== normalized.assignedBy) {
      throw new Error("assigner_actor_mismatch");
    }
    if (normalized.userId === verifiedActor.actorId) {
      throw new Error("self_role_escalation_forbidden");
    }

    this.assertActorDelegationAuthorized(
      verifiedActor.actorId,
      verifiedActor.tenantId,
      normalized,
      role,
      nowMs
    );

    return { normalizedAssignment: normalized, verifiedActor };
  }

  private assignBootstrapRole(assignment: RoleAssignment): void {
    const { normalizedAssignment } = this.validateAssignmentInternal(assignment, undefined, true, Date.now());
    this.assignments.set(normalizedAssignment.id, structuredClone(normalizedAssignment));
  }

  /**
   * Runtime role assignment strictly requires a sealed AssignRoleActorContext
   * derived from a verified authentication result, mandatory tenant context,
   * verified role delegation authorization (fail-closed allowlists for platform
   * delegation), and synchronous fail-closed AuditSinkPort recording before commit.
   */
  async assignRole(
    assignment: RoleAssignment,
    actorContext: AssignRoleActorContext,
    nowMs: number = Date.now()
  ): Promise<void> {
    const { normalizedAssignment, verifiedActor } = this.validateAssignmentInternal(
      assignment,
      actorContext,
      false,
      nowMs
    );
    if (!verifiedActor) {
      throw new Error("trusted_actor_context_required");
    }

    this.pendingAssignmentIds.add(normalizedAssignment.id);
    this.pendingMutations += 1;
    try {
      const auditEvent = createRoleAssignmentAuditEvent(normalizedAssignment, verifiedActor, nowMs);
      try {
        await this.auditSink.record(auditEvent);
      } catch (err) {
        throw new Error("audit_record_failed", { cause: err });
      }
      if (this.assignments.has(normalizedAssignment.id)) {
        throw new Error("duplicate_role_assignment");
      }
      this.assignments.set(normalizedAssignment.id, structuredClone(normalizedAssignment));
      this.revisionCounter += 1;
    } finally {
      this.pendingAssignmentIds.delete(normalizedAssignment.id);
      this.pendingMutations = Math.max(0, this.pendingMutations - 1);
    }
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
    this.revisionCounter += 1;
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

  evaluateRbacSync(input: PolicyEvaluationContext, nowMs: number = Date.now()): AuthorizationDecision {
    return this.evaluateRbacCore(input, nowMs);
  }

  async evaluateRbac(input: PolicyEvaluationContext, nowMs: number = Date.now()): Promise<AuthorizationDecision> {
    return this.evaluateRbacCore(input, nowMs);
  }

  private evaluateRbacCore(input: PolicyEvaluationContext, nowMs: number = Date.now()): AuthorizationDecision {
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
