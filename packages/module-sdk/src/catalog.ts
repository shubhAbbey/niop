import crypto from "node:crypto";
import type {
  AuditEvent,
  AuditSinkPort,
  AuthorizationServicePort,
  Identifier,
  IsoTimestamp,
  ModuleLifecycleStatus,
  ModuleManifest,
  TenantContext,
} from "@niop/core-contracts";
import { compareSemver, parseSemver, satisfiesSemverRange } from "./semver.js";
import {
  validateExtensionManifest,
  validateManifestStructure,
  type ManifestValidationPorts,
} from "./manifest-validator.js";

export interface CatalogTransitionRecord {
  readonly priorStatus: ModuleLifecycleStatus | null;
  readonly newStatus: ModuleLifecycleStatus;
  readonly actorId: Identifier;
  readonly timestamp: IsoTimestamp;
  readonly reason: string;
}

export interface CatalogExtensionVersion {
  readonly manifest: ModuleManifest;
  readonly lifecycleStatus: ModuleLifecycleStatus;
  readonly manifestDigest: string;
  readonly registeredBy: Identifier;
  readonly registeredAt: IsoTimestamp;
  readonly submittedBy?: Identifier;
  readonly approvedBy?: Identifier;
  readonly approvedAt?: IsoTimestamp;
  readonly history: readonly CatalogTransitionRecord[];
}

export interface ExtensionCatalogOptions {
  readonly authorizationService: AuthorizationServicePort;
  readonly validationPorts: ManifestValidationPorts;
  readonly auditSink?: AuditSinkPort;
  readonly nowProvider?: () => number;
}

const ALLOWED_CATALOG_TRANSITIONS: Readonly<
  Record<ModuleLifecycleStatus, readonly ModuleLifecycleStatus[]>
> = {
  draft: ["pending_review"],
  pending_review: ["approved", "draft"],
  approved: ["enabled", "suspended", "deprecated"],
  enabled: ["suspended", "deprecated"],
  suspended: ["enabled", "deprecated"],
  deprecated: [],
};

const PERMISSION_BY_TARGET_STATUS: Readonly<Record<ModuleLifecycleStatus, string>> = {
  draft: "module.catalog.manage",
  pending_review: "module.catalog.submit",
  approved: "module.catalog.approve",
  enabled: "module.catalog.enable",
  suspended: "module.catalog.suspend",
  deprecated: "module.catalog.deprecate",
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

class EphemeralModuleAuditSink implements AuditSinkPort {
  private readonly events: AuditEvent[] = [];

  async record(event: AuditEvent): Promise<void> {
    this.events.push(freezeAuditEvent(event));
  }

  getEvents(): readonly AuditEvent[] {
    return Object.freeze(this.events.map((e) => freezeAuditEvent(e)));
  }
}

function versionKey(moduleId: string, version: string): string {
  return `${moduleId}@${version}`;
}

function assertValidGovernanceContext(context: TenantContext, moduleId: string): void {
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
    throw new Error("module_self_governance_forbidden");
  }
}

/**
 * Product-agnostic versioned extension catalogue enforcing SemVer, strict
 * schema validation, mandatory authoritative capability/permission registries,
 * immutable published versions, serialized lifecycle transitions, server-side
 * governance authorization, and fail-closed AuditSinkPort recording.
 */
export class ExtensionCatalogRegistry {
  private readonly versions = new Map<string, CatalogExtensionVersion>();
  private readonly operationLocks = new Map<string, Promise<void>>();
  private readonly authorizationService: AuthorizationServicePort;
  private readonly validationPorts: ManifestValidationPorts;
  private readonly auditSink: AuditSinkPort;
  private readonly defaultAuditSink?: EphemeralModuleAuditSink;
  private readonly nowProvider: () => number;

  constructor(options: ExtensionCatalogOptions) {
    this.authorizationService = options.authorizationService;
    this.validationPorts = options.validationPorts;
    this.nowProvider = options.nowProvider ?? (() => Date.now());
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
      this.defaultAuditSink = new EphemeralModuleAuditSink();
      this.auditSink = this.defaultAuditSink;
    }
  }

  getAuditEvents(): readonly AuditEvent[] {
    if (!this.defaultAuditSink) {
      return Object.freeze([]);
    }
    return this.defaultAuditSink.getEvents();
  }

  private async withVersionLock<T>(key: string, fn: () => Promise<T>): Promise<T> {
    const previous = this.operationLocks.get(key) ?? Promise.resolve();
    let releaseLock!: () => void;
    const current = new Promise<void>((resolve) => {
      releaseLock = resolve;
    });
    const chained = previous.then(
      () => current,
      () => current
    );
    this.operationLocks.set(key, chained);
    await previous;
    try {
      return await fn();
    } finally {
      releaseLock();
      if (this.operationLocks.get(key) === chained) {
        this.operationLocks.delete(key);
      }
    }
  }

  private async authorizeGovernance(
    context: TenantContext,
    action: string,
    moduleId: string,
    version: string,
    requestedBy?: Identifier
  ): Promise<void> {
    assertValidGovernanceContext(context, moduleId);
    const decision = await this.authorizationService.authorize({
      tenantContext: context,
      action,
      resourceType: "extension_version",
      resourceId: versionKey(moduleId, version),
      resourceTenantId: context.tenantId,
      targetScopeType: "platform",
      ...(requestedBy !== undefined ? { requestedBy } : {}),
    });
    if (!decision.allowed) {
      throw new Error(`authorization_denied:${decision.reason}`);
    }
  }

  private async emitAudit(
    context: TenantContext,
    action: string,
    moduleId: string,
    version: string,
    reasonCode: string,
    nowIso: IsoTimestamp,
    extra: Readonly<Record<string, string | number | boolean>> = {}
  ): Promise<void> {
    const event = freezeAuditEvent({
      id: `aud_mod_${crypto.randomUUID()}`,
      tenantId: context.tenantId,
      actorId: context.actorId,
      action,
      resourceType: "extension_version",
      resourceId: versionKey(moduleId, version),
      outcome: "succeeded",
      reasonCode,
      correlationId: context.correlationId,
      occurredAt: nowIso,
      metadataAllowlist: {
        moduleId,
        version,
        ...extra,
      },
    });
    try {
      await this.auditSink.record(event);
    } catch (err) {
      throw new Error("audit_record_failed", { cause: err });
    }
  }

  private async validateManifestFully(manifest: ModuleManifest): Promise<string> {
    const validation = await validateExtensionManifest(manifest, this.validationPorts);
    if (!validation.valid || !validation.digest) {
      throw new Error(`manifest_validation_failed:${validation.errors.join(",")}`);
    }
    return validation.digest;
  }

  /**
   * Registers a new extension version in draft state. Enforces full schema,
   * SemVer, mandatory capability/permission registry validation, dependency
   * validation, duplicate (id, version) rejection, and serialized mutation.
   */
  async registerVersion(
    context: TenantContext,
    manifest: ModuleManifest
  ): Promise<CatalogExtensionVersion> {
    if (typeof manifest !== "object" || manifest === null || Array.isArray(manifest)) {
      throw new Error("manifest_validation_failed:invalid_manifest_object");
    }
    // Capture an immutable defensive snapshot immediately so concurrent caller mutations cannot race with async validation.
    const snapshot = deepFreeze(structuredClone(manifest));
    const structural = validateManifestStructure(snapshot);
    if (!structural.valid || !structural.digest) {
      throw new Error(`manifest_validation_failed:${structural.errors.join(",")}`);
    }

    const key = versionKey(snapshot.id, snapshot.version);
    return this.withVersionLock(key, async () => {
      const existing = this.versions.get(key);
      if (existing) {
        if (existing.lifecycleStatus !== "draft") {
          throw new Error("immutable_published_version");
        }
        throw new Error("duplicate_module_version");
      }

      await this.authorizeGovernance(context, "module.catalog.register", snapshot.id, snapshot.version);
      const digest = await this.validateManifestFully(snapshot);

      const nowIso = new Date(this.nowProvider()).toISOString();
      const storedManifest = structuredClone(snapshot);
      storedManifest.status = "draft";
      storedManifest.lifecycleStatus = "draft";
      storedManifest.manifestDigest = digest;

      const record: CatalogExtensionVersion = deepFreeze({
        manifest: storedManifest,
        lifecycleStatus: "draft",
        manifestDigest: digest,
        registeredBy: context.actorId,
        registeredAt: nowIso,
        history: [
          {
            priorStatus: null,
            newStatus: "draft",
            actorId: context.actorId,
            timestamp: nowIso,
            reason: "registered_draft",
          },
        ],
      });

      await this.emitAudit(
        context,
        "module.catalog.register",
        snapshot.id,
        snapshot.version,
        "draft_registered",
        nowIso
      );
      this.versions.set(key, record);
      return deepFreeze(structuredClone(record));
    });
  }

  /**
   * Updates an existing draft version. Rejects any attempt to modify an
   * already submitted, approved, enabled, suspended, or deprecated version.
   */
  async updateDraftVersion(
    context: TenantContext,
    manifest: ModuleManifest
  ): Promise<CatalogExtensionVersion> {
    if (typeof manifest !== "object" || manifest === null || Array.isArray(manifest)) {
      throw new Error("manifest_validation_failed:invalid_manifest_object");
    }
    const snapshot = deepFreeze(structuredClone(manifest));
    const structural = validateManifestStructure(snapshot);
    if (!structural.valid || !structural.digest) {
      throw new Error(`manifest_validation_failed:${structural.errors.join(",")}`);
    }

    const key = versionKey(snapshot.id, snapshot.version);
    return this.withVersionLock(key, async () => {
      const existing = this.versions.get(key);
      if (!existing) {
        throw new Error("module_version_not_found");
      }
      if (existing.lifecycleStatus !== "draft") {
        throw new Error("immutable_published_version");
      }

      await this.authorizeGovernance(context, "module.catalog.manage", snapshot.id, snapshot.version);
      const digest = await this.validateManifestFully(snapshot);

      const nowIso = new Date(this.nowProvider()).toISOString();
      const storedManifest = structuredClone(snapshot);
      storedManifest.status = "draft";
      storedManifest.lifecycleStatus = "draft";
      storedManifest.manifestDigest = digest;

      const updated: CatalogExtensionVersion = deepFreeze({
        ...structuredClone(existing),
        manifest: storedManifest,
        manifestDigest: digest,
        history: [
          ...structuredClone(existing.history),
          {
            priorStatus: "draft",
            newStatus: "draft",
            actorId: context.actorId,
            timestamp: nowIso,
            reason: "updated_draft",
          },
        ],
      });

      await this.emitAudit(
        context,
        "module.catalog.manage",
        snapshot.id,
        snapshot.version,
        "draft_updated",
        nowIso
      );
      this.versions.set(key, updated);
      return deepFreeze(structuredClone(updated));
    });
  }

  /**
   * Transitions an extension version strictly along allowed catalog lifecycle states
   * under per-version serialization to prevent stale-read transition races.
   */
  async transitionLifecycle(
    context: TenantContext,
    moduleId: string,
    version: string,
    targetStatus: ModuleLifecycleStatus,
    reason: string
  ): Promise<CatalogExtensionVersion> {
    if (!reason.trim()) {
      throw new Error("transition_reason_required");
    }
    const key = versionKey(moduleId, version);
    return this.withVersionLock(key, async () => {
      const existing = this.versions.get(key);
      if (!existing) {
        throw new Error("module_version_not_found");
      }

      const allowedTargets = ALLOWED_CATALOG_TRANSITIONS[existing.lifecycleStatus];
      if (!allowedTargets.includes(targetStatus)) {
        throw new Error("invalid_lifecycle_transition");
      }

      const permission = PERMISSION_BY_TARGET_STATUS[targetStatus];
      const requestedBy = targetStatus === "approved" ? existing.submittedBy : undefined;
      await this.authorizeGovernance(context, permission, moduleId, version, requestedBy);

      if (targetStatus === "approved" && existing.submittedBy === context.actorId) {
        throw new Error("self_approval_forbidden");
      }

      if (targetStatus === "pending_review" || targetStatus === "approved" || targetStatus === "enabled") {
        await this.validateManifestFully(existing.manifest);
      }

      const nowIso = new Date(this.nowProvider()).toISOString();
      const updatedManifest = structuredClone(existing.manifest);
      updatedManifest.lifecycleStatus = targetStatus;
      updatedManifest.status =
        targetStatus === "approved" || targetStatus === "enabled"
          ? "approved"
          : targetStatus === "deprecated"
            ? "deprecated"
            : targetStatus === "suspended"
              ? existing.manifest.status
              : "draft";

      const updated: CatalogExtensionVersion = deepFreeze({
        ...structuredClone(existing),
        manifest: updatedManifest,
        lifecycleStatus: targetStatus,
        ...(targetStatus === "pending_review" ? { submittedBy: context.actorId } : {}),
        ...(targetStatus === "approved" ? { approvedBy: context.actorId, approvedAt: nowIso } : {}),
        history: [
          ...structuredClone(existing.history),
          {
            priorStatus: existing.lifecycleStatus,
            newStatus: targetStatus,
            actorId: context.actorId,
            timestamp: nowIso,
            reason,
          },
        ],
      });

      await this.emitAudit(
        context,
        permission,
        moduleId,
        version,
        `transition_${existing.lifecycleStatus}_to_${targetStatus}`,
        nowIso,
        {
          priorStatus: existing.lifecycleStatus,
          newStatus: targetStatus,
        }
      );
      this.versions.set(key, updated);
      return deepFreeze(structuredClone(updated));
    });
  }

  getVersion(moduleId: string, version: string): CatalogExtensionVersion | undefined {
    const found = this.versions.get(versionKey(moduleId, version));
    return found ? deepFreeze(structuredClone(found)) : undefined;
  }

  listVersions(moduleId: string): readonly CatalogExtensionVersion[] {
    const results: CatalogExtensionVersion[] = [];
    for (const entry of this.versions.values()) {
      if (entry.manifest.id === moduleId) {
        results.push(entry);
      }
    }
    results.sort((a, b) => {
      const pa = parseSemver(a.manifest.version);
      const pb = parseSemver(b.manifest.version);
      if (!pa || !pb) return 0;
      return compareSemver(pb, pa);
    });
    return deepFreeze(results.map((entry) => structuredClone(entry)));
  }

  /**
   * Resolves the highest approved/enabled version matching optional SemVer constraint.
   * Draft, pending_review, suspended, and deprecated versions are excluded.
   */
  resolveApprovedVersion(moduleId: string, versionConstraint?: string): CatalogExtensionVersion | undefined {
    for (const entry of this.listVersions(moduleId)) {
      if (entry.lifecycleStatus !== "approved" && entry.lifecycleStatus !== "enabled") {
        continue;
      }
      if (versionConstraint !== undefined && !satisfiesSemverRange(entry.manifest.version, versionConstraint)) {
        continue;
      }
      return entry;
    }
    return undefined;
  }
}
