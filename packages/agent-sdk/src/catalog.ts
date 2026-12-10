import crypto from "node:crypto";
import type {
  AuditEvent,
  AuditSinkPort,
  AuthorizationServicePort,
  Identifier,
  IsoTimestamp,
  TenantContext,
} from "@niop/core-contracts";
import {
  validateAgentManifest,
  validateAgentManifestStructure,
  type AgentManifestValidationPorts,
  type GovernedAgentManifestEnvelope,
} from "./manifest-validator.js";
import { compareSemver, parseSemver, satisfiesSemverRange } from "./semver.js";

export type AgentCatalogLifecycleStatus =
  | "draft"
  | "pending_review"
  | "approved"
  | "enabled"
  | "suspended"
  | "deprecated";

export interface AgentTransitionRecord {
  readonly priorStatus: AgentCatalogLifecycleStatus | null;
  readonly newStatus: AgentCatalogLifecycleStatus;
  readonly actorId: Identifier;
  readonly timestamp: IsoTimestamp;
  readonly reason: string;
}

export interface CatalogAgentVersion {
  readonly manifest: GovernedAgentManifestEnvelope;
  readonly lifecycleStatus: AgentCatalogLifecycleStatus;
  readonly manifestDigest: string;
  readonly registeredBy: Identifier;
  readonly registeredAt: IsoTimestamp;
  readonly submittedBy?: Identifier;
  readonly approvedBy?: Identifier;
  readonly approvedAt?: IsoTimestamp;
  readonly history: readonly AgentTransitionRecord[];
}

export interface AgentReadinessResult {
  readonly ready: boolean;
  readonly reasonCode: string;
  readonly agentVersion?: string;
}

export interface AgentCatalogOptions {
  readonly authorizationService: AuthorizationServicePort;
  readonly validationPorts: AgentManifestValidationPorts;
  readonly auditSink?: AuditSinkPort;
  readonly nowProvider?: () => number;
}

const ALLOWED_AGENT_TRANSITIONS: Readonly<
  Record<AgentCatalogLifecycleStatus, readonly AgentCatalogLifecycleStatus[]>
> = {
  draft: ["pending_review"],
  pending_review: ["approved", "draft"],
  approved: ["enabled", "suspended", "deprecated"],
  enabled: ["suspended", "deprecated"],
  suspended: ["enabled", "deprecated"],
  deprecated: [],
};

const PERMISSION_BY_TARGET_STATUS: Readonly<Record<AgentCatalogLifecycleStatus, string>> = {
  draft: "agent.catalog.manage",
  pending_review: "agent.catalog.submit",
  approved: "agent.catalog.approve",
  enabled: "agent.catalog.enable",
  suspended: "agent.catalog.suspend",
  deprecated: "agent.catalog.deprecate",
};

function deepFreeze<T>(value: T, seen = new WeakSet<object>()): T {
  if (typeof value === "object" && value !== null) {
    if (seen.has(value)) {
      return value;
    }
    seen.add(value);
    if (Array.isArray(value)) {
      for (const item of value) {
        deepFreeze(item, seen);
      }
    } else {
      for (const nested of Object.values(value as Record<string, unknown>)) {
        deepFreeze(nested, seen);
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

class EphemeralAgentCatalogAuditSink implements AuditSinkPort {
  private readonly events: AuditEvent[] = [];

  async record(event: AuditEvent): Promise<void> {
    this.events.push(freezeAuditEvent(event));
  }

  getEvents(): readonly AuditEvent[] {
    return Object.freeze([...this.events]);
  }
}

/**
 * Governed process-local versioned agent manifest registry under ADR-008 Option A.
 * Enforces strict validation, immutable published snapshots, separation of duties
 * for approval, serialized version transitions, and fail-closed audit recording.
 */
export class AgentCatalogRegistry {
  private readonly versionsByAgent = new Map<string, Map<string, CatalogAgentVersion>>();
  private readonly versionLocks = new Map<string, Promise<void>>();
  private readonly authorizationService: AuthorizationServicePort;
  private readonly validationPorts: AgentManifestValidationPorts;
  private readonly auditSink: AuditSinkPort;
  private readonly defaultAuditSink?: EphemeralAgentCatalogAuditSink;
  private readonly nowProvider: () => number;

  constructor(options: AgentCatalogOptions) {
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
      this.defaultAuditSink = new EphemeralAgentCatalogAuditSink();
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
    const previous = this.versionLocks.get(key) ?? Promise.resolve();
    let releaseLock!: () => void;
    const current = new Promise<void>((resolve) => {
      releaseLock = resolve;
    });
    const chained = previous.then(
      () => current,
      () => current
    );
    this.versionLocks.set(key, chained);
    await previous;
    try {
      return await fn();
    } finally {
      releaseLock();
      if (this.versionLocks.get(key) === chained) {
        this.versionLocks.delete(key);
      }
    }
  }

  private async authorizeGovernance(
    context: TenantContext,
    action: string,
    agentId: string,
    requestedBy?: Identifier
  ): Promise<void> {
    if (!context.tenantId.trim() || !context.actorId.trim() || !context.correlationId.trim()) {
      throw new Error("authorization_denied:invalid_security_context");
    }
    const decision = await this.authorizationService.authorize({
      tenantContext: context,
      action,
      resourceType: "agent_manifest",
      resourceId: agentId,
      resourceTenantId: context.tenantId,
      targetScopeType: "platform",
      ...(requestedBy !== undefined ? { requestedBy } : {}),
      attributes: {
        agentId,
      },
    });
    if (!decision.allowed) {
      throw new Error(`authorization_denied:${decision.reason}`);
    }
  }

  private async emitAudit(
    context: TenantContext,
    action: string,
    agentId: string,
    version: string,
    priorStatus: AgentCatalogLifecycleStatus | null,
    newStatus: AgentCatalogLifecycleStatus,
    manifestDigest: string,
    nowIso: IsoTimestamp
  ): Promise<void> {
    const event = freezeAuditEvent({
      id: `aud_agt_${crypto.randomUUID()}`,
      tenantId: context.tenantId,
      actorId: context.actorId,
      action,
      resourceType: "agent_manifest",
      resourceId: `${agentId}@${version}`,
      outcome: "succeeded",
      reasonCode: `agent_catalog_${newStatus}`,
      correlationId: context.correlationId,
      occurredAt: nowIso,
      metadataAllowlist: {
        agentId,
        version,
        priorStatus: priorStatus ?? "none",
        newStatus,
        manifestDigest,
      },
    });
    try {
      await this.auditSink.record(event);
    } catch (err) {
      throw new Error("audit_record_failed", { cause: err });
    }
  }

  async registerVersion(
    context: TenantContext,
    manifest: GovernedAgentManifestEnvelope
  ): Promise<CatalogAgentVersion> {
    const snapshot = deepFreeze(structuredClone(manifest));
    const structural = validateAgentManifestStructure(snapshot);
    if (!structural.valid || !structural.digest) {
      throw new Error(`agent_manifest_validation_failed:${structural.errors.join(",")}`);
    }

    const key = `${snapshot.id}@${snapshot.version}`;
    return this.withVersionLock(key, async () => {
      await this.authorizeGovernance(context, "agent.catalog.register", snapshot.id);

      const existingMap = this.versionsByAgent.get(snapshot.id);
      if (existingMap?.has(snapshot.version)) {
        throw new Error("duplicate_agent_version");
      }

      const fullValidation = await validateAgentManifest(snapshot, this.validationPorts);
      if (!fullValidation.valid || !fullValidation.digest) {
        throw new Error(`agent_manifest_validation_failed:${fullValidation.errors.join(",")}`);
      }

      const nowIso = new Date(this.nowProvider()).toISOString();
      const storedManifest: GovernedAgentManifestEnvelope = deepFreeze({
        ...snapshot,
        status: "draft",
        lifecycleStatus: "draft",
        manifestDigest: fullValidation.digest,
      });

      const entry: CatalogAgentVersion = deepFreeze({
        manifest: storedManifest,
        lifecycleStatus: "draft",
        manifestDigest: fullValidation.digest,
        registeredBy: context.actorId,
        registeredAt: nowIso,
        history: [
          {
            priorStatus: null,
            newStatus: "draft",
            actorId: context.actorId,
            timestamp: nowIso,
            reason: "Registered agent draft version",
          },
        ],
      });

      await this.emitAudit(
        context,
        "agent.catalog.register",
        snapshot.id,
        snapshot.version,
        null,
        "draft",
        fullValidation.digest,
        nowIso
      );

      const agentMap = existingMap ?? new Map<string, CatalogAgentVersion>();
      agentMap.set(snapshot.version, entry);
      this.versionsByAgent.set(snapshot.id, agentMap);
      return deepFreeze(structuredClone(entry));
    });
  }

  async updateDraftVersion(
    context: TenantContext,
    manifest: GovernedAgentManifestEnvelope
  ): Promise<CatalogAgentVersion> {
    const snapshot = deepFreeze(structuredClone(manifest));
    const structural = validateAgentManifestStructure(snapshot);
    if (!structural.valid || !structural.digest) {
      throw new Error(`agent_manifest_validation_failed:${structural.errors.join(",")}`);
    }

    const key = `${snapshot.id}@${snapshot.version}`;
    return this.withVersionLock(key, async () => {
      await this.authorizeGovernance(context, "agent.catalog.manage", snapshot.id);

      const agentMap = this.versionsByAgent.get(snapshot.id);
      const existing = agentMap?.get(snapshot.version);
      if (!existing) {
        throw new Error("agent_version_not_found");
      }
      if (existing.lifecycleStatus !== "draft") {
        throw new Error("published_agent_version_immutable");
      }

      const fullValidation = await validateAgentManifest(snapshot, this.validationPorts);
      if (!fullValidation.valid || !fullValidation.digest) {
        throw new Error(`agent_manifest_validation_failed:${fullValidation.errors.join(",")}`);
      }

      const nowIso = new Date(this.nowProvider()).toISOString();
      const storedManifest: GovernedAgentManifestEnvelope = deepFreeze({
        ...snapshot,
        status: "draft",
        lifecycleStatus: "draft",
        manifestDigest: fullValidation.digest,
      });

      const updated: CatalogAgentVersion = deepFreeze({
        ...existing,
        manifest: storedManifest,
        manifestDigest: fullValidation.digest,
        history: [
          ...existing.history,
          {
            priorStatus: "draft",
            newStatus: "draft",
            actorId: context.actorId,
            timestamp: nowIso,
            reason: "Updated draft agent manifest",
          },
        ],
      });

      await this.emitAudit(
        context,
        "agent.catalog.update_draft",
        snapshot.id,
        snapshot.version,
        "draft",
        "draft",
        fullValidation.digest,
        nowIso
      );

      agentMap!.set(snapshot.version, updated);
      return deepFreeze(structuredClone(updated));
    });
  }

  async transitionLifecycle(
    context: TenantContext,
    agentId: string,
    version: string,
    targetStatus: AgentCatalogLifecycleStatus,
    reason: string
  ): Promise<CatalogAgentVersion> {
    if (!reason.trim()) {
      throw new Error("transition_reason_required");
    }

    const key = `${agentId}@${version}`;
    return this.withVersionLock(key, async () => {
      const agentMap = this.versionsByAgent.get(agentId);
      const existing = agentMap?.get(version);
      if (!existing) {
        throw new Error("agent_version_not_found");
      }

      const allowedTargets = ALLOWED_AGENT_TRANSITIONS[existing.lifecycleStatus];
      if (!allowedTargets.includes(targetStatus)) {
        throw new Error("invalid_lifecycle_transition");
      }

      const requestedBy =
        targetStatus === "approved"
          ? existing.submittedBy ?? existing.registeredBy
          : undefined;
      await this.authorizeGovernance(
        context,
        PERMISSION_BY_TARGET_STATUS[targetStatus],
        agentId,
        requestedBy
      );

      if (
        targetStatus === "approved" &&
        (existing.registeredBy === context.actorId || existing.submittedBy === context.actorId)
      ) {
        throw new Error("self_approval_forbidden");
      }

      if (targetStatus === "pending_review" || targetStatus === "approved" || targetStatus === "enabled") {
        const validation = await validateAgentManifest(existing.manifest, this.validationPorts, {
          requireApprovedPrompt: targetStatus === "approved" || targetStatus === "enabled",
        });
        if (!validation.valid) {
          throw new Error(`agent_manifest_validation_failed:${validation.errors.join(",")}`);
        }
      }

      const nowIso = new Date(this.nowProvider()).toISOString();
      const mappedStatus =
        targetStatus === "approved" || targetStatus === "enabled"
          ? "approved"
          : targetStatus === "deprecated"
            ? "deprecated"
            : "draft";

      const updatedManifest: GovernedAgentManifestEnvelope = deepFreeze({
        ...existing.manifest,
        status: mappedStatus,
        lifecycleStatus: targetStatus,
      });

      const updated: CatalogAgentVersion = deepFreeze({
        ...existing,
        manifest: updatedManifest,
        lifecycleStatus: targetStatus,
        ...(targetStatus === "pending_review" ? { submittedBy: context.actorId } : {}),
        ...(targetStatus === "approved" ? { approvedBy: context.actorId, approvedAt: nowIso } : {}),
        history: [
          ...existing.history,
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
        PERMISSION_BY_TARGET_STATUS[targetStatus],
        agentId,
        version,
        existing.lifecycleStatus,
        targetStatus,
        existing.manifestDigest,
        nowIso
      );

      agentMap!.set(version, updated);
      return deepFreeze(structuredClone(updated));
    });
  }

  getVersion(agentId: string, version: string): CatalogAgentVersion | undefined {
    const entry = this.versionsByAgent.get(agentId)?.get(version);
    return entry ? deepFreeze(structuredClone(entry)) : undefined;
  }

  resolveEnabledVersion(agentId: string, versionConstraint?: string): CatalogAgentVersion | undefined {
    const versions = this.versionsByAgent.get(agentId);
    if (!versions) {
      return undefined;
    }
    const candidates = [...versions.values()].filter((entry) => {
      if (entry.lifecycleStatus !== "enabled") {
        return false;
      }
      if (versionConstraint !== undefined) {
        return satisfiesSemverRange(entry.manifest.version, versionConstraint);
      }
      return true;
    });
    candidates.sort((a, b) => compareSemver(parseSemver(b.manifest.version)!, parseSemver(a.manifest.version)!));
    return candidates[0] ? deepFreeze(structuredClone(candidates[0])) : undefined;
  }

  async evaluateReadiness(agentId: string, requestedVersion?: string): Promise<AgentReadinessResult> {
    if (!agentId.trim()) {
      return { ready: false, reasonCode: "invalid_agent_id" };
    }

    const entry =
      requestedVersion !== undefined
        ? this.getVersion(agentId, requestedVersion)
        : this.resolveEnabledVersion(agentId);

    if (!entry) {
      const anyVersions = this.versionsByAgent.get(agentId);
      if (requestedVersion === undefined && anyVersions && anyVersions.size > 0) {
        const sorted = [...anyVersions.values()].sort((a, b) =>
          compareSemver(parseSemver(b.manifest.version)!, parseSemver(a.manifest.version)!)
        );
        const latest = sorted[0]!;
        return {
          ready: false,
          reasonCode: `agent_not_enabled:${latest.lifecycleStatus}`,
          agentVersion: latest.manifest.version,
        };
      }
      return { ready: false, reasonCode: "agent_not_registered" };
    }

    if (entry.lifecycleStatus !== "enabled") {
      return {
        ready: false,
        reasonCode: `agent_not_enabled:${entry.lifecycleStatus}`,
        agentVersion: entry.manifest.version,
      };
    }

    const recheck = await validateAgentManifest(entry.manifest, this.validationPorts, {
      requireApprovedPrompt: true,
    });
    if (!recheck.valid) {
      return {
        ready: false,
        reasonCode: `agent_dependency_not_ready:${recheck.errors[0]}`,
        agentVersion: entry.manifest.version,
      };
    }

    return {
      ready: true,
      reasonCode: "ready",
      agentVersion: entry.manifest.version,
    };
  }
}
