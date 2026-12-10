import crypto from "node:crypto";
import type {
  AuditEvent,
  AuditSinkPort,
  AuthorizationServicePort,
  EntitlementServicePort,
  EntitlementStatus,
  Identifier,
  IsoTimestamp,
  TenantContext,
  TenantModuleEntitlement,
} from "@niop/core-contracts";
import type { ExtensionCatalogRegistry } from "./catalog.js";
import { isValidSemverRange, satisfiesSemverRange } from "./semver.js";

export interface EntitlementTransitionRecord {
  readonly priorStatus: EntitlementStatus | null;
  readonly newStatus: EntitlementStatus;
  readonly actorId: Identifier;
  readonly timestamp: IsoTimestamp;
  readonly reason: string;
}

export interface ManagedTenantEntitlement extends TenantModuleEntitlement {
  readonly requestedBy: Identifier;
  readonly requestedAt: IsoTimestamp;
  readonly reviewedBy?: Identifier;
  readonly approvedAt?: IsoTimestamp;
  readonly revokedBy?: Identifier;
  readonly revokedAt?: IsoTimestamp;
  readonly reason?: string;
  readonly history: readonly EntitlementTransitionRecord[];
}

export interface RequestEntitlementInput {
  readonly id?: Identifier;
  readonly targetTenantId: Identifier;
  readonly moduleId: string;
  readonly moduleVersionConstraint?: string;
  readonly grantedCapabilities: readonly string[];
  readonly validFrom?: IsoTimestamp;
  readonly validUntil?: IsoTimestamp;
  readonly reason: string;
}

export type InstalledVersionLookup = (tenantId: Identifier, moduleId: string) => string | undefined;

export interface TenantEntitlementManagerOptions {
  readonly catalog: ExtensionCatalogRegistry;
  readonly authorizationService: AuthorizationServicePort;
  readonly auditSink?: AuditSinkPort;
  readonly nowProvider?: () => number;
  readonly installedVersionProvider?: InstalledVersionLookup;
}

const ALLOWED_ENTITLEMENT_TRANSITIONS: Readonly<
  Record<EntitlementStatus, readonly EntitlementStatus[]>
> = {
  requested: ["under_review", "cancelled"],
  under_review: ["approved", "rejected", "cancelled"],
  approved: ["provisioning", "revoked", "expired", "cancelled"],
  provisioning: ["enabled", "suspended", "revoked", "cancelled"],
  enabled: ["suspended", "revoked", "expired"],
  suspended: ["enabled", "revoked", "expired"],
  rejected: [],
  revoked: [],
  expired: [],
  cancelled: [],
};

const TERMINAL_ENTITLEMENT_STATES = new Set<EntitlementStatus>([
  "rejected",
  "revoked",
  "expired",
  "cancelled",
]);

const ACTION_BY_ENTITLEMENT_TARGET: Readonly<Record<EntitlementStatus, string>> = {
  requested: "module.entitlement.request",
  under_review: "module.entitlement.review",
  approved: "module.entitlement.review",
  rejected: "module.entitlement.review",
  provisioning: "module.entitlement.provision",
  enabled: "module.entitlement.enable",
  suspended: "module.entitlement.suspend",
  revoked: "module.entitlement.revoke",
  expired: "module.entitlement.expire",
  cancelled: "module.entitlement.cancel",
};

function deepFreeze<T>(value: T): T {
  if (typeof value === "object" && value !== null) {
    if (Array.isArray(value)) {
      for (const item of value) {
        deepFreeze(item);
      }
    } else {
      for (const nested of Object.values(value as Record<string, unknown>)) {
        deepFreeze(nested);
      }
    }
    return Object.freeze(value);
  }
  return value;
}

function freezeAuditEvent(event: AuditEvent): AuditEvent {
  return Object.freeze({
    ...event,
    metadataAllowlist: Object.freeze({ ...event.metadataAllowlist }),
  });
}

class EphemeralEntitlementAuditSink implements AuditSinkPort {
  private readonly events: AuditEvent[] = [];

  async record(event: AuditEvent): Promise<void> {
    this.events.push(freezeAuditEvent(event));
  }

  getEvents(): readonly AuditEvent[] {
    return Object.freeze(this.events.map((e) => freezeAuditEvent(e)));
  }
}

function entitlementKey(tenantId: Identifier, moduleId: string): string {
  return `${tenantId}::${moduleId}`;
}

function assertActorNotModule(context: TenantContext, moduleId: string): void {
  if (
    !context ||
    typeof context.tenantId !== "string" ||
    !context.tenantId.trim() ||
    typeof context.actorId !== "string" ||
    !context.actorId.trim() ||
    typeof context.correlationId !== "string" ||
    !context.correlationId.trim()
  ) {
    throw new Error("invalid_security_context");
  }
  if (context.actorId === moduleId || context.actorId.startsWith("module:")) {
    throw new Error("module_self_grant_forbidden");
  }
}

/**
 * Product-agnostic tenant module entitlement lifecycle manager enforcing
 * serialized EntitlementStatus transitions, strict separation of duties across
 * under_review/approve/reject, tenant isolation, installed-version constraint
 * and capability evaluation, expiry/suspension/revocation, and fail-closed audit.
 */
export class TenantEntitlementManager implements EntitlementServicePort {
  private readonly recordsById = new Map<Identifier, ManagedTenantEntitlement>();
  private readonly latestIdByTenantModule = new Map<string, Identifier>();
  private readonly idLocks = new Map<Identifier, Promise<void>>();
  private readonly pairLocks = new Map<string, Promise<void>>();
  private readonly catalog: ExtensionCatalogRegistry;
  private readonly authorizationService: AuthorizationServicePort;
  private readonly auditSink: AuditSinkPort;
  private readonly defaultAuditSink?: EphemeralEntitlementAuditSink;
  private readonly nowProvider: () => number;
  private installedVersionProvider?: InstalledVersionLookup;

  constructor(options: TenantEntitlementManagerOptions) {
    this.catalog = options.catalog;
    this.authorizationService = options.authorizationService;
    this.nowProvider = options.nowProvider ?? (() => Date.now());
    this.installedVersionProvider = options.installedVersionProvider;
    if (options.auditSink !== undefined) {
      if (
        typeof options.auditSink !== "object" ||
        options.auditSink === null ||
        typeof options.auditSink.record !== "function"
      ) {
        throw new Error("invalid_audit_sink");
      }
      this.auditSink = options.auditSink;
    } else {
      this.defaultAuditSink = new EphemeralEntitlementAuditSink();
      this.auditSink = this.defaultAuditSink;
    }
  }

  getAuditEvents(): readonly AuditEvent[] {
    if (!this.defaultAuditSink) {
      return Object.freeze([]);
    }
    return this.defaultAuditSink.getEvents();
  }

  setInstalledVersionProvider(provider: InstalledVersionLookup): void {
    this.installedVersionProvider = provider;
  }

  private async acquireLock<T>(
    lockMap: Map<string, Promise<void>>,
    key: string,
    fn: () => Promise<T>
  ): Promise<T> {
    const previous = lockMap.get(key) ?? Promise.resolve();
    let releaseLock!: () => void;
    const current = new Promise<void>((resolve) => {
      releaseLock = resolve;
    });
    const chained = previous.then(
      () => current,
      () => current
    );
    lockMap.set(key, chained);
    await previous;
    try {
      return await fn();
    } finally {
      releaseLock();
      if (lockMap.get(key) === chained) {
        lockMap.delete(key);
      }
    }
  }

  private withIdLock<T>(entitlementId: Identifier, fn: () => Promise<T>): Promise<T> {
    return this.acquireLock(this.idLocks, entitlementId, fn);
  }

  private withPairLock<T>(pairKey: string, fn: () => Promise<T>): Promise<T> {
    return this.acquireLock(this.pairLocks, pairKey, fn);
  }

  private async authorizeEntitlementAction(
    context: TenantContext,
    action: string,
    targetTenantId: Identifier,
    moduleId: string,
    entitlementId: Identifier,
    requestedBy?: Identifier
  ): Promise<void> {
    assertActorNotModule(context, moduleId);
    const decision = await this.authorizationService.authorize({
      tenantContext: context,
      action,
      resourceType: "tenant_entitlement",
      resourceId: entitlementId,
      resourceTenantId: targetTenantId,
      ...(requestedBy !== undefined ? { requestedBy } : {}),
      attributes: {
        moduleId,
        capability: action,
      },
    });
    if (!decision.allowed) {
      throw new Error(`authorization_denied:${decision.reason}`);
    }
  }

  private async emitAudit(
    context: TenantContext,
    action: string,
    entitlement: ManagedTenantEntitlement,
    priorStatus: EntitlementStatus | null,
    newStatus: EntitlementStatus,
    nowIso: IsoTimestamp
  ): Promise<void> {
    const event = freezeAuditEvent({
      id: `aud_ent_${crypto.randomUUID()}`,
      tenantId: entitlement.tenantId,
      actorId: context.actorId,
      action,
      resourceType: "tenant_entitlement",
      resourceId: entitlement.id,
      outcome: "succeeded",
      reasonCode: `entitlement_${newStatus}`,
      correlationId: context.correlationId,
      occurredAt: nowIso,
      metadataAllowlist: {
        entitlementId: entitlement.id,
        targetTenantId: entitlement.tenantId,
        moduleId: entitlement.moduleId,
        priorStatus: priorStatus ?? "none",
        newStatus,
      },
    });
    try {
      await this.auditSink.record(event);
    } catch (err) {
      throw new Error("audit_record_failed", { cause: err });
    }
  }

  private resolveEffectiveRecord(
    record: ManagedTenantEntitlement,
    nowMs: number
  ): ManagedTenantEntitlement {
    if (
      !TERMINAL_ENTITLEMENT_STATES.has(record.status) &&
      record.validUntil !== undefined &&
      Date.parse(record.validUntil) <= nowMs
    ) {
      return deepFreeze({
        ...structuredClone(record),
        status: "expired",
      });
    }
    return deepFreeze(structuredClone(record));
  }

  async requestEntitlement(
    context: TenantContext,
    input: RequestEntitlementInput
  ): Promise<ManagedTenantEntitlement> {
    if (
      typeof input.targetTenantId !== "string" ||
      !input.targetTenantId.trim() ||
      typeof input.moduleId !== "string" ||
      !input.moduleId.trim() ||
      typeof input.reason !== "string" ||
      !input.reason.trim()
    ) {
      throw new Error("invalid_entitlement_request");
    }
    if (!Array.isArray(input.grantedCapabilities) || input.grantedCapabilities.length === 0) {
      throw new Error("invalid_entitlement_capabilities");
    }
    if (input.moduleVersionConstraint !== undefined && !isValidSemverRange(input.moduleVersionConstraint)) {
      throw new Error("invalid_version_constraint");
    }

    const pairKey = entitlementKey(input.targetTenantId, input.moduleId);
    const entitlementId = input.id?.trim() || `ent_${crypto.randomUUID()}`;
    // Strict lock ordering: global idLock (outer) -> pairLock (inner) prevents deadlocks
    // while keeping duplicate-ID validation, audit emission, and storage atomic across pairs.
    return this.withIdLock(entitlementId, () =>
      this.withPairLock(pairKey, async () => {
        const nowMs = this.nowProvider();
        if (input.validFrom !== undefined && !Number.isFinite(Date.parse(input.validFrom))) {
          throw new Error("invalid_entitlement_validity");
        }
        if (input.validUntil !== undefined) {
          const untilMs = Date.parse(input.validUntil);
          if (!Number.isFinite(untilMs)) {
            throw new Error("invalid_entitlement_validity");
          }
          if (input.validFrom !== undefined && untilMs <= Date.parse(input.validFrom)) {
            throw new Error("invalid_entitlement_validity");
          }
          if (untilMs <= nowMs) {
            throw new Error("entitlement_already_expired");
          }
        }

        if (this.recordsById.has(entitlementId)) {
          throw new Error("duplicate_entitlement_id");
        }

      if (context.tenantId !== input.targetTenantId) {
        throw new Error("tenant_scope_mismatch");
      }
      await this.authorizeEntitlementAction(
        context,
        "module.entitlement.request",
        input.targetTenantId,
        input.moduleId,
        entitlementId
      );

      const catalogVersion = this.catalog.resolveApprovedVersion(
        input.moduleId,
        input.moduleVersionConstraint
      );
      if (!catalogVersion) {
        throw new Error("module_not_approved_in_catalog");
      }
      for (const cap of input.grantedCapabilities) {
        if (!catalogVersion.manifest.capabilities.includes(cap)) {
          throw new Error(`undeclared_module_capability:${cap}`);
        }
      }

      const existingId = this.latestIdByTenantModule.get(pairKey);
      if (existingId) {
        const existing = this.recordsById.get(existingId);
        if (existing) {
          const effective = this.resolveEffectiveRecord(existing, nowMs);
          if (!TERMINAL_ENTITLEMENT_STATES.has(effective.status)) {
            throw new Error("active_entitlement_already_exists");
          }
        }
      }

      const nowIso = new Date(nowMs).toISOString();
      const record: ManagedTenantEntitlement = deepFreeze({
        id: entitlementId,
        tenantId: input.targetTenantId,
        moduleId: input.moduleId,
        ...(input.moduleVersionConstraint !== undefined
          ? { moduleVersionConstraint: input.moduleVersionConstraint }
          : {}),
        status: "requested",
        grantedCapabilities: [...new Set(input.grantedCapabilities)],
        ...(input.validFrom !== undefined ? { validFrom: input.validFrom } : {}),
        ...(input.validUntil !== undefined ? { validUntil: input.validUntil } : {}),
        requestedBy: context.actorId,
        requestedAt: nowIso,
        reason: input.reason,
        history: [
          {
            priorStatus: null,
            newStatus: "requested",
            actorId: context.actorId,
            timestamp: nowIso,
            reason: input.reason,
          },
        ],
      });

        await this.emitAudit(context, "module.entitlement.request", record, null, "requested", nowIso);
        this.recordsById.set(record.id, record);
        this.latestIdByTenantModule.set(pairKey, record.id);
        return deepFreeze(structuredClone(record));
      })
    );
  }

  async transitionEntitlement(
    context: TenantContext,
    targetTenantId: Identifier,
    entitlementId: Identifier,
    targetStatus: EntitlementStatus,
    reason: string
  ): Promise<ManagedTenantEntitlement> {
    if (!reason.trim()) {
      throw new Error("transition_reason_required");
    }
    if (context.tenantId !== targetTenantId) {
      throw new Error("tenant_scope_mismatch");
    }

    const initialStored = this.recordsById.get(entitlementId);
    if (!initialStored) {
      throw new Error("entitlement_not_found");
    }
    if (initialStored.tenantId !== targetTenantId) {
      throw new Error("tenant_scope_mismatch");
    }

    const pairKey = entitlementKey(initialStored.tenantId, initialStored.moduleId);
    return this.withPairLock(pairKey, async () => {
      const stored = this.recordsById.get(entitlementId);
      if (!stored) {
        throw new Error("entitlement_not_found");
      }
      if (stored.tenantId !== targetTenantId) {
        throw new Error("tenant_scope_mismatch");
      }

      const nowMs = this.nowProvider();
      const existing = this.resolveEffectiveRecord(stored, nowMs);
      const allowedTargets = ALLOWED_ENTITLEMENT_TRANSITIONS[existing.status];
      if (!allowedTargets.includes(targetStatus)) {
        throw new Error("invalid_entitlement_transition");
      }

      const action = ACTION_BY_ENTITLEMENT_TARGET[targetStatus];
      const requestedByForSod =
        targetStatus === "approved" || targetStatus === "rejected" || targetStatus === "under_review"
          ? existing.requestedBy
          : undefined;

      await this.authorizeEntitlementAction(
        context,
        action,
        targetTenantId,
        existing.moduleId,
        entitlementId,
        requestedByForSod
      );

      // Explicit defense-in-depth separation of duties across all review transitions.
      if (
        (targetStatus === "under_review" ||
          targetStatus === "approved" ||
          targetStatus === "rejected") &&
        existing.requestedBy === context.actorId
      ) {
        throw new Error(targetStatus === "under_review" ? "self_review_forbidden" : "self_approval_forbidden");
      }

      if (targetStatus === "approved" || targetStatus === "provisioning" || targetStatus === "enabled") {
        const catalogVersion = this.catalog.resolveApprovedVersion(
          existing.moduleId,
          existing.moduleVersionConstraint
        );
        if (!catalogVersion) {
          throw new Error("module_not_approved_in_catalog");
        }
        for (const cap of existing.grantedCapabilities) {
          if (!catalogVersion.manifest.capabilities.includes(cap)) {
            throw new Error(`undeclared_module_capability:${cap}`);
          }
        }
        if (existing.validUntil !== undefined && Date.parse(existing.validUntil) <= nowMs) {
          throw new Error("entitlement_expired");
        }
      }

      const nowIso = new Date(nowMs).toISOString();
      const updated: ManagedTenantEntitlement = deepFreeze({
        ...structuredClone(existing),
        status: targetStatus,
        reason,
        ...(targetStatus === "under_review" || targetStatus === "rejected"
          ? { reviewedBy: context.actorId }
          : {}),
        ...(targetStatus === "approved"
          ? { approvedBy: context.actorId, approvedAt: nowIso }
          : {}),
        ...(targetStatus === "revoked"
          ? { revokedBy: context.actorId, revokedAt: nowIso }
          : {}),
        history: [
          ...structuredClone(existing.history),
          {
            priorStatus: existing.status,
            newStatus: targetStatus,
            actorId: context.actorId,
            timestamp: nowIso,
            reason,
          },
        ],
      });

      await this.emitAudit(context, action, updated, existing.status, targetStatus, nowIso);
      this.recordsById.set(updated.id, updated);
      return deepFreeze(structuredClone(updated));
    });
  }

  /**
   * Tenant-scoped read guard for API/governance consumers.
   */
  async getEntitlementForActor(
    context: TenantContext,
    targetTenantId: Identifier,
    moduleId: string
  ): Promise<ManagedTenantEntitlement | undefined> {
    if (context.tenantId !== targetTenantId) {
      throw new Error("tenant_scope_mismatch");
    }
    const latest = await this.getEntitlement(targetTenantId, moduleId);
    await this.authorizeEntitlementAction(
      context,
      "module.entitlement.read",
      targetTenantId,
      moduleId,
      latest?.id ?? `${targetTenantId}::${moduleId}`
    );
    return latest;
  }

  async getEntitlement(tenantId: Identifier, moduleId: string): Promise<ManagedTenantEntitlement | undefined> {
    if (!tenantId.trim() || !moduleId.trim()) {
      return undefined;
    }
    const id = this.latestIdByTenantModule.get(entitlementKey(tenantId, moduleId));
    if (!id) {
      return undefined;
    }
    const stored = this.recordsById.get(id);
    if (!stored || stored.tenantId !== tenantId) {
      return undefined;
    }
    return this.resolveEffectiveRecord(stored, this.nowProvider());
  }

  private isEntitlementGrantActiveForCapability(
    entitlement: ManagedTenantEntitlement | undefined,
    capability: string,
    nowMs: number
  ): entitlement is ManagedTenantEntitlement {
    if (!entitlement || entitlement.status !== "enabled") {
      return false;
    }
    if (entitlement.validFrom !== undefined) {
      const fromMs = Date.parse(entitlement.validFrom);
      if (!Number.isFinite(fromMs) || fromMs > nowMs) {
        return false;
      }
    }
    if (entitlement.validUntil !== undefined) {
      const untilMs = Date.parse(entitlement.validUntil);
      if (!Number.isFinite(untilMs) || untilMs <= nowMs) {
        return false;
      }
    }
    return entitlement.grantedCapabilities.includes(capability);
  }

  /**
   * Checks ONLY whether a tenant currently holds an active enabled entitlement grant
   * for the specified capability, independent of installation status.
   *
   * Must NOT be used as a substitute for `isEntitled()` when authorizing execution
   * of an installed extension version.
   */
  async hasActiveCapabilityGrant(
    tenantId: Identifier,
    moduleId: string,
    capability: string
  ): Promise<boolean> {
    if (!tenantId.trim() || !moduleId.trim() || !capability.trim()) {
      return false;
    }
    const entitlement = await this.getEntitlement(tenantId, moduleId);
    return this.isEntitlementGrantActiveForCapability(entitlement, capability, this.nowProvider());
  }

  /**
   * Authoritative installed-extension capability eligibility check.
   * Uses one consistent entitlement snapshot for the full authorization decision.
   * Fails closed unless an exact installed version can be determined, satisfies
   * the tenant's entitlement version constraint, is approved/enabled in the catalog,
   * declares the capability in its exact manifest, and is granted by an active entitlement.
   */
  async isEntitled(
    tenantId: Identifier,
    moduleId: string,
    capability: string,
    installedVersion?: string
  ): Promise<boolean> {
    if (!tenantId.trim() || !moduleId.trim() || !capability.trim()) {
      return false;
    }
    const entitlement = await this.getEntitlement(tenantId, moduleId);
    if (!this.isEntitlementGrantActiveForCapability(entitlement, capability, this.nowProvider())) {
      return false;
    }

    const exactVersion =
      installedVersion ?? this.installedVersionProvider?.(tenantId, moduleId);
    if (typeof exactVersion !== "string" || !exactVersion.trim()) {
      return false;
    }

    if (
      entitlement.moduleVersionConstraint !== undefined &&
      !satisfiesSemverRange(exactVersion, entitlement.moduleVersionConstraint)
    ) {
      return false;
    }

    const exactCatalogVersion = this.catalog.getVersion(moduleId, exactVersion);
    if (
      !exactCatalogVersion ||
      (exactCatalogVersion.lifecycleStatus !== "approved" &&
        exactCatalogVersion.lifecycleStatus !== "enabled") ||
      !exactCatalogVersion.manifest.capabilities.includes(capability)
    ) {
      return false;
    }
    return true;
  }
}
