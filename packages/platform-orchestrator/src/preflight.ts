import type {
  ApiErrorCode,
  AuthorizationServicePort,
  CapabilityRequirement,
  Identifier,
  MfaAssuranceStatus,
  RiskLevel,
  TenantContext,
} from "@niop/core-contracts";
import { inspectPlainOwnRecord, readOwnDataProperty } from "./channel.js";

export const DEFAULT_CONFIDENCE_THRESHOLD = 0.65;
export const MAX_INTENT_CAPABILITIES = 32;

const RISK_RANK: Readonly<Record<RiskLevel, number>> = Object.freeze({
  read: 0,
  reversible_write: 1,
  high_impact: 2,
});

function isValidRiskLevel(value: unknown): value is RiskLevel {
  return value === "read" || value === "reversible_write" || value === "high_impact";
}

function isValidCanonicalEntityId(value: unknown): value is string {
  return (
    typeof value === "string" &&
    value.length > 0 &&
    value.length <= 256 &&
    /^[A-Za-z0-9][A-Za-z0-9._:-]*$/.test(value)
  );
}

/**
 * Restricted classification input exposed to `IntentClassifierPort`.
 * Contains no business-action tools, credentials, or privileged security controls.
 */
export interface IntentClassificationInput {
  readonly requestId: Identifier;
  readonly channel: string;
  readonly text: string;
  readonly locale?: string;
  readonly attachmentRefs?: readonly Identifier[];
  readonly correlationId: Identifier;
}

export interface IntentCapabilityRequirement extends CapabilityRequirement {
  readonly requiredPermissions?: readonly string[];
  readonly requiredIntegrations?: readonly string[];
  readonly resourceType?: string;
  readonly resourceId?: Identifier;
  readonly riskLevel?: RiskLevel;
  readonly requiresApproval?: boolean;
  readonly workflowId?: string;
  readonly agentId?: string;
  readonly readOnly?: boolean;
}

export interface MultiCapabilityClassifiedIntent {
  readonly intentId: string;
  readonly summary?: string;
  readonly confidence: number;
  readonly capabilities: readonly IntentCapabilityRequirement[];
  readonly requiredPermissions?: readonly string[];
  readonly workflowId?: string;
  readonly agentId?: string;
  readonly readOnly?: boolean;
}

/**
 * Tool-free intent classifier port. Implementations must only propose intents;
 * authoritative permissions, integrations, resource constraints, risk level,
 * approval requirements, and routing targets are derived from server-owned
 * `CapabilityDefinitionRegistryPort` and `TenantResourceResolverPort`.
 */
export interface IntentClassifierPort {
  classify(input: IntentClassificationInput): Promise<MultiCapabilityClassifiedIntent | undefined>;
}

/**
 * Authoritative, server-owned definition for a registered platform/module capability.
 */
function isNonBlank(value: unknown): value is string {
  return typeof value === "string" && value.trim().length > 0;
}

export interface TrustedCapabilityDefinition {
  readonly capability: string;
  readonly moduleId: string;
  readonly requiredPermissions: readonly string[];
  readonly requiredIntegrations: readonly string[];
  readonly resourceType: string;
  readonly resourceId?: Identifier;
  readonly resourceTenantId?: Identifier;
  readonly riskLevel: RiskLevel;
  readonly requiresApproval?: boolean;
  readonly workflowId?: string;
  readonly agentId?: string;
}

export type CapabilityDefinitionLookupResult =
  | {
      readonly found: true;
      readonly definition: TrustedCapabilityDefinition;
    }
  | {
      readonly found: false;
      readonly reasonCode:
        | "unknown_capability"
        | "ambiguous_capability_mapping"
        | "incomplete_capability_definition";
    };

export interface CapabilityDefinitionRegistryPort {
  resolveCapability(capabilityId: string): CapabilityDefinitionLookupResult;
}

export interface TenantResourceResolutionResult {
  readonly allowed: boolean;
  readonly resourceId?: Identifier;
  readonly resourceTenantId?: Identifier;
  readonly reasonCode?: string;
}

/**
 * Trusted server-owned resolver validating whether an actor/tenant may target
 * a proposed resource identifier within `tenantContext.tenantId`.
 */
export interface TenantResourceResolverPort {
  resolveResource(input: {
    readonly tenantContext: TenantContext;
    readonly capability: string;
    readonly resourceType: string;
    readonly proposedResourceId: Identifier;
  }): Promise<TenantResourceResolutionResult>;
}

export interface TrustedRoutingSnapshot {
  readonly workflowId: string;
  readonly agentId?: string;
  readonly readOnly: boolean;
}

function cloneAndFreezeTrustedDefinition(def: TrustedCapabilityDefinition): TrustedCapabilityDefinition {
  return Object.freeze({
    capability: def.capability.trim(),
    moduleId: def.moduleId.trim(),
    requiredPermissions: Object.freeze(def.requiredPermissions.map((p) => p.trim())),
    requiredIntegrations: Object.freeze(def.requiredIntegrations.map((i) => i.trim())),
    resourceType: def.resourceType.trim(),
    ...(def.resourceId !== undefined ? { resourceId: def.resourceId.trim() } : {}),
    ...(def.resourceTenantId !== undefined ? { resourceTenantId: def.resourceTenantId } : {}),
    riskLevel: def.riskLevel,
    requiresApproval: def.requiresApproval === true || def.riskLevel === "high_impact",
    ...(def.workflowId !== undefined ? { workflowId: def.workflowId.trim() } : {}),
    ...(def.agentId !== undefined ? { agentId: def.agentId.trim() } : {}),
  });
}

function isValidTrustedDefinition(candidate: unknown): candidate is TrustedCapabilityDefinition {
  const inspected = inspectPlainOwnRecord(candidate);
  if (!inspected.ok) {
    return false;
  }
  const def = inspected.values;
  if (
    !isNonBlank(def.capability) ||
    !isNonBlank(def.moduleId) ||
    !isNonBlank(def.resourceType) ||
    !isValidRiskLevel(def.riskLevel)
  ) {
    return false;
  }
  if (def.resourceId !== undefined && !isValidCanonicalEntityId(def.resourceId)) {
    return false;
  }
  if (def.resourceTenantId !== undefined && !isValidCanonicalEntityId(def.resourceTenantId)) {
    return false;
  }
  if (def.workflowId !== undefined && !isNonBlank(def.workflowId)) {
    return false;
  }
  if (def.agentId !== undefined && !isNonBlank(def.agentId)) {
    return false;
  }
  if (!Array.isArray(def.requiredPermissions) || def.requiredPermissions.length === 0) {
    return false;
  }
  for (let i = 0; i < def.requiredPermissions.length; i++) {
    const p = readOwnDataProperty(def.requiredPermissions, String(i));
    if (p.kind !== "data" || !isNonBlank(p.value)) {
      return false;
    }
  }
  if (!Array.isArray(def.requiredIntegrations)) {
    return false;
  }
  for (let i = 0; i < def.requiredIntegrations.length; i++) {
    const item = readOwnDataProperty(def.requiredIntegrations, String(i));
    if (item.kind !== "data" || !isNonBlank(item.value)) {
      return false;
    }
  }
  return true;
}

/**
 * In-memory authoritative capability registry for M1-06.
 * Fails closed on duplicate/ambiguous or incomplete definitions.
 */
export class InMemoryCapabilityDefinitionRegistry implements CapabilityDefinitionRegistryPort {
  private readonly definitions = new Map<string, TrustedCapabilityDefinition>();
  private readonly ambiguousIds = new Set<string>();

  constructor(initialDefinitions: readonly TrustedCapabilityDefinition[] = []) {
    for (const def of initialDefinitions) {
      this.register(def);
    }
  }

  register(definition: TrustedCapabilityDefinition): void {
    if (!isValidTrustedDefinition(definition)) {
      throw new Error("incomplete_capability_definition");
    }
    const key = definition.capability.trim();
    if (this.definitions.has(key) || this.ambiguousIds.has(key)) {
      this.ambiguousIds.add(key);
      this.definitions.delete(key);
      throw new Error("duplicate_capability_definition");
    }
    this.definitions.set(key, cloneAndFreezeTrustedDefinition(definition));
  }

  markAmbiguous(capabilityId: string): void {
    if (isNonBlank(capabilityId)) {
      const key = capabilityId.trim();
      this.definitions.delete(key);
      this.ambiguousIds.add(key);
    }
  }

  resolveCapability(capabilityId: string): CapabilityDefinitionLookupResult {
    if (!isNonBlank(capabilityId)) {
      return { found: false, reasonCode: "unknown_capability" };
    }
    const key = capabilityId.trim();
    if (this.ambiguousIds.has(key)) {
      return { found: false, reasonCode: "ambiguous_capability_mapping" };
    }
    const def = this.definitions.get(key);
    if (!def) {
      return { found: false, reasonCode: "unknown_capability" };
    }
    if (!isValidTrustedDefinition(def)) {
      return { found: false, reasonCode: "incomplete_capability_definition" };
    }
    return {
      found: true,
      definition: cloneAndFreezeTrustedDefinition(def),
    };
  }
}

/**
 * Checks tenant-scoped module lifecycle readiness, capability entitlement,
 * and integration readiness prior to any downstream workflow or agent execution.
 */
export interface CapabilityReadinessPort {
  isModuleEnabled(tenantId: Identifier, moduleId: string, capability?: string): Promise<boolean>;
  isEntitled(tenantId: Identifier, moduleId: string, capability: string): Promise<boolean>;
  isIntegrationReady(tenantId: Identifier, integrationOrCapability: string): Promise<boolean>;
}

export type MultiCapabilityPreflightResult =
  | {
      readonly allowed: true;
      readonly checkedCapabilities: readonly IntentCapabilityRequirement[];
      readonly checkedPermissions: readonly string[];
      readonly checkedIntegrations: readonly string[];
      readonly policyIds: readonly string[];
      readonly requiresApproval: boolean;
      readonly obligations: readonly string[];
      readonly routing: TrustedRoutingSnapshot;
    }
  | {
      readonly allowed: false;
      readonly reasonCode: ApiErrorCode;
      readonly reason: string;
      readonly failedCapability?: CapabilityRequirement;
      readonly failedPermission?: string;
      readonly failedIntegration?: string;
      readonly policyIds: readonly string[];
    };

export interface PreflightEvaluationInput {
  readonly tenantContext: TenantContext;
  readonly intent: MultiCapabilityClassifiedIntent;
  readonly capabilityRegistry: CapabilityDefinitionRegistryPort;
  readonly readiness: CapabilityReadinessPort;
  readonly authorizationService: AuthorizationServicePort;
  readonly tenantResourceResolver?: TenantResourceResolverPort;
  readonly mfaAssurance?: MfaAssuranceStatus;
}

function validateTenantResourceOutcome(
  rawOutcome: unknown,
  tenantContext: TenantContext,
  expectedFixedResourceId?: Identifier
): { readonly ok: true; readonly resourceId: Identifier } | { readonly ok: false; readonly reasonCode: string } {
  const inspected = inspectPlainOwnRecord(rawOutcome);
  if (!inspected.ok) {
    return { ok: false, reasonCode: "invalid_resource_resolution" };
  }
  const outcome = inspected.values;
  if (
    outcome.ambiguous === true ||
    outcome.multipleMatches === true ||
    (Array.isArray(outcome.resourceIds) && outcome.resourceIds.length !== 1)
  ) {
    return { ok: false, reasonCode: "ambiguous_resource_resolution" };
  }
  if (outcome.allowed !== true) {
    return {
      ok: false,
      reasonCode: isNonBlank(outcome.reasonCode)
        ? outcome.reasonCode.trim()
        : "cross_tenant_resource_denied",
    };
  }
  if (!isValidCanonicalEntityId(outcome.resourceId)) {
    return { ok: false, reasonCode: "missing_or_invalid_resource_id" };
  }
  if (expectedFixedResourceId !== undefined && outcome.resourceId !== expectedFixedResourceId) {
    return { ok: false, reasonCode: "ambiguous_resource_resolution" };
  }
  if (!isValidCanonicalEntityId(tenantContext.tenantId)) {
    return { ok: false, reasonCode: "invalid_tenant_context" };
  }
  if (outcome.resourceTenantId === undefined || outcome.resourceTenantId === null) {
    return { ok: false, reasonCode: "missing_resource_tenant_ownership" };
  }
  if (!isValidCanonicalEntityId(outcome.resourceTenantId)) {
    return { ok: false, reasonCode: "invalid_resource_tenant_ownership" };
  }
  if (outcome.resourceTenantId !== tenantContext.tenantId) {
    return { ok: false, reasonCode: "cross_tenant_resource_denied" };
  }
  return { ok: true, resourceId: outcome.resourceId };
}

function freezeCapabilitySnapshot(cap: {
  readonly moduleId: string;
  readonly capability: string;
  readonly requiredPermissions: readonly string[];
  readonly requiredIntegrations: readonly string[];
  readonly resourceType: string;
  readonly resourceId?: Identifier;
  readonly riskLevel: RiskLevel;
  readonly requiresApproval: boolean;
  readonly workflowId: string;
  readonly agentId?: string;
}): IntentCapabilityRequirement {
  return Object.freeze({
    moduleId: cap.moduleId,
    capability: cap.capability,
    requiredPermissions: Object.freeze([...cap.requiredPermissions]),
    requiredIntegrations: Object.freeze([...cap.requiredIntegrations]),
    resourceType: cap.resourceType,
    ...(cap.resourceId !== undefined ? { resourceId: cap.resourceId } : {}),
    riskLevel: cap.riskLevel,
    requiresApproval: cap.requiresApproval,
    workflowId: cap.workflowId,
    ...(cap.agentId !== undefined ? { agentId: cap.agentId } : {}),
    readOnly: cap.riskLevel === "read",
  });
}

function denyPreflight(input: {
  readonly reasonCode: ApiErrorCode;
  readonly reason: string;
  readonly failedCapability?: CapabilityRequirement;
  readonly failedPermission?: string;
  readonly failedIntegration?: string;
  readonly policyIds: readonly string[];
}): MultiCapabilityPreflightResult {
  return Object.freeze({
    allowed: false as const,
    reasonCode: input.reasonCode,
    reason: input.reason,
    ...(input.failedCapability
      ? {
          failedCapability: Object.freeze({
            moduleId: input.failedCapability.moduleId,
            capability: input.failedCapability.capability,
          }),
        }
      : {}),
    ...(input.failedPermission !== undefined ? { failedPermission: input.failedPermission } : {}),
    ...(input.failedIntegration !== undefined ? { failedIntegration: input.failedIntegration } : {}),
    policyIds: Object.freeze([...input.policyIds]),
  });
}

/**
 * Evaluates EVERY classified intent proposal against the authoritative
 * `CapabilityDefinitionRegistryPort` (including server-owned routing targets
 * and tenant-scoped resource resolution), then verifies module activation,
 * tenant entitlement, integration readiness, RBAC permissions, contextual policy,
 * and approval requirements BEFORE any downstream execution starts.
 *
 * Returns a deeply immutable snapshot independent of caller/classifier references.
 */
export async function evaluateMultiCapabilityPreflight(
  input: PreflightEvaluationInput
): Promise<MultiCapabilityPreflightResult> {
  const {
    tenantContext,
    intent,
    capabilityRegistry,
    readiness,
    authorizationService,
    tenantResourceResolver,
    mfaAssurance,
  } = input;

  if (!isNonBlank(tenantContext.tenantId) || !isNonBlank(tenantContext.actorId)) {
    return denyPreflight({
      reasonCode: "tenant_context_missing",
      reason: "tenant_context_missing",
      policyIds: [],
    });
  }

  if (!capabilityRegistry || typeof capabilityRegistry.resolveCapability !== "function") {
    return denyPreflight({
      reasonCode: "validation_failed",
      reason: "capability_registry_missing",
      policyIds: [],
    });
  }

  const intentInspect = inspectPlainOwnRecord(intent);
  if (!intentInspect.ok) {
    return denyPreflight({
      reasonCode: "validation_failed",
      reason: intentInspect.reasonCode,
      policyIds: [],
    });
  }

  const rawCaps = intentInspect.values.capabilities;
  if (!Array.isArray(rawCaps) || rawCaps.length === 0 || rawCaps.length > MAX_INTENT_CAPABILITIES) {
    return denyPreflight({
      reasonCode: "validation_failed",
      reason: "no_capabilities_resolved",
      policyIds: [],
    });
  }

  const proposedCaps: Array<{
    readonly capability: string;
    readonly moduleIdHint?: string;
    readonly resourceTypeHint?: string;
    readonly resourceIdHint?: string;
    readonly riskLevelHint?: unknown;
  }> = [];

  for (let i = 0; i < rawCaps.length; i++) {
    const elemProp = readOwnDataProperty(rawCaps, String(i));
    if (elemProp.kind !== "data") {
      return denyPreflight({
        reasonCode: "validation_failed",
        reason: "invalid_capability_requirement",
        policyIds: [],
      });
    }
    const capInspect = inspectPlainOwnRecord(elemProp.value);
    if (!capInspect.ok) {
      return denyPreflight({
        reasonCode: "validation_failed",
        reason: capInspect.reasonCode,
        policyIds: [],
      });
    }
    const capRecord = capInspect.values;
    if (!isNonBlank(capRecord.capability)) {
      return denyPreflight({
        reasonCode: "validation_failed",
        reason: "invalid_capability_requirement",
        policyIds: [],
      });
    }
    if (capRecord.moduleId !== undefined && !isNonBlank(capRecord.moduleId)) {
      return denyPreflight({
        reasonCode: "validation_failed",
        reason: "invalid_capability_requirement",
        policyIds: [],
      });
    }
    if (capRecord.resourceType !== undefined && !isNonBlank(capRecord.resourceType)) {
      return denyPreflight({
        reasonCode: "validation_failed",
        reason: "invalid_resource_type",
        policyIds: [],
      });
    }
    if (capRecord.resourceId !== undefined && !isNonBlank(capRecord.resourceId)) {
      return denyPreflight({
        reasonCode: "validation_failed",
        reason: "invalid_resource_id",
        policyIds: [],
      });
    }

    proposedCaps.push({
      capability: capRecord.capability.trim(),
      ...(typeof capRecord.moduleId === "string" ? { moduleIdHint: capRecord.moduleId.trim() } : {}),
      ...(typeof capRecord.resourceType === "string"
        ? { resourceTypeHint: capRecord.resourceType.trim() }
        : {}),
      ...(typeof capRecord.resourceId === "string"
        ? { resourceIdHint: capRecord.resourceId.trim() }
        : {}),
      ...(capRecord.riskLevel !== undefined ? { riskLevelHint: capRecord.riskLevel } : {}),
    });
  }

  const normalizedCapabilities: IntentCapabilityRequirement[] = [];
  const checkedIntegrations: string[] = [];
  const permissionTargets: Array<{
    readonly permission: string;
    readonly moduleId: string;
    readonly capability: string;
    readonly resourceType: string;
    readonly resourceId?: Identifier;
    readonly riskLevel: RiskLevel;
  }> = [];

  let anyTrustedApprovalRequired = false;

  for (const proposed of proposedCaps) {
    let lookup: CapabilityDefinitionLookupResult;
    try {
      lookup = capabilityRegistry.resolveCapability(proposed.capability);
    } catch {
      return denyPreflight({
        reasonCode: "validation_failed",
        reason: "capability_lookup_failed",
        policyIds: [],
      });
    }

    if (!lookup || !lookup.found) {
      return denyPreflight({
        reasonCode: "validation_failed",
        reason: lookup?.reasonCode ?? "unknown_capability",
        failedCapability: {
          moduleId: proposed.moduleIdHint ?? "unknown",
          capability: proposed.capability,
        },
        policyIds: [],
      });
    }

    if (!isValidTrustedDefinition(lookup.definition)) {
      return denyPreflight({
        reasonCode: "validation_failed",
        reason: "incomplete_capability_definition",
        failedCapability: {
          moduleId: proposed.moduleIdHint ?? "unknown",
          capability: proposed.capability,
        },
        policyIds: [],
      });
    }

    const trustedDef = cloneAndFreezeTrustedDefinition(lookup.definition);

    // Authoritative routing target must come exclusively from trusted capability definition.
    if (!isNonBlank(trustedDef.workflowId)) {
      return denyPreflight({
        reasonCode: "dependency_unavailable",
        reason: "routing_unavailable",
        failedCapability: { moduleId: trustedDef.moduleId, capability: trustedDef.capability },
        policyIds: [],
      });
    }

    // Classifier cannot redirect capability to another module.
    if (proposed.moduleIdHint !== undefined && proposed.moduleIdHint !== trustedDef.moduleId) {
      return denyPreflight({
        reasonCode: "validation_failed",
        reason: "ambiguous_capability_mapping",
        failedCapability: { moduleId: trustedDef.moduleId, capability: trustedDef.capability },
        policyIds: [],
      });
    }

    // Classifier cannot alter resource type.
    if (
      proposed.resourceTypeHint !== undefined &&
      proposed.resourceTypeHint !== trustedDef.resourceType
    ) {
      return denyPreflight({
        reasonCode: "validation_failed",
        reason: "classifier_resource_mismatch",
        failedCapability: { moduleId: trustedDef.moduleId, capability: trustedDef.capability },
        policyIds: [],
      });
    }

    // Resolve resource ID exclusively from authoritative definition or trusted tenant-scoped resolver,
    // requiring explicit exact tenant ownership confirmation (`resourceTenantId === tenantContext.tenantId`).
    let effectiveResourceId: Identifier | undefined;
    if (trustedDef.resourceId !== undefined) {
      if (proposed.resourceIdHint !== undefined && proposed.resourceIdHint !== trustedDef.resourceId) {
        return denyPreflight({
          reasonCode: "validation_failed",
          reason: "classifier_resource_mismatch",
          failedCapability: { moduleId: trustedDef.moduleId, capability: trustedDef.capability },
          policyIds: [],
        });
      }
      if (!isValidCanonicalEntityId(trustedDef.resourceId)) {
        return denyPreflight({
          reasonCode: "permission_denied",
          reason: "invalid_resource_id",
          failedCapability: { moduleId: trustedDef.moduleId, capability: trustedDef.capability },
          policyIds: [],
        });
      }
      if (trustedDef.resourceTenantId !== undefined) {
        if (
          !isValidCanonicalEntityId(trustedDef.resourceTenantId) ||
          !isValidCanonicalEntityId(tenantContext.tenantId) ||
          trustedDef.resourceTenantId !== tenantContext.tenantId
        ) {
          return denyPreflight({
            reasonCode: "permission_denied",
            reason: "cross_tenant_resource_denied",
            failedCapability: { moduleId: trustedDef.moduleId, capability: trustedDef.capability },
            policyIds: [],
          });
        }
        effectiveResourceId = trustedDef.resourceId;
      }

      if (tenantResourceResolver && typeof tenantResourceResolver.resolveResource === "function") {
        let fixedOutcome: TenantResourceResolutionResult;
        try {
          fixedOutcome = await tenantResourceResolver.resolveResource({
            tenantContext,
            capability: trustedDef.capability,
            resourceType: trustedDef.resourceType,
            proposedResourceId: trustedDef.resourceId,
          });
        } catch {
          return denyPreflight({
            reasonCode: "permission_denied",
            reason: "resource_resolution_failed",
            failedCapability: { moduleId: trustedDef.moduleId, capability: trustedDef.capability },
            policyIds: [],
          });
        }
        const validatedFixed = validateTenantResourceOutcome(
          fixedOutcome,
          tenantContext,
          trustedDef.resourceId
        );
        if (!validatedFixed.ok) {
          return denyPreflight({
            reasonCode: "permission_denied",
            reason: validatedFixed.reasonCode,
            failedCapability: { moduleId: trustedDef.moduleId, capability: trustedDef.capability },
            policyIds: [],
          });
        }
        effectiveResourceId = validatedFixed.resourceId;
      } else if (trustedDef.resourceTenantId === undefined) {
        return denyPreflight({
          reasonCode: "permission_denied",
          reason: "missing_resource_tenant_ownership",
          failedCapability: { moduleId: trustedDef.moduleId, capability: trustedDef.capability },
          policyIds: [],
        });
      }
    } else if (proposed.resourceIdHint !== undefined) {
      if (!isValidCanonicalEntityId(proposed.resourceIdHint)) {
        return denyPreflight({
          reasonCode: "permission_denied",
          reason: "invalid_resource_id",
          failedCapability: { moduleId: trustedDef.moduleId, capability: trustedDef.capability },
          policyIds: [],
        });
      }
      if (!tenantResourceResolver || typeof tenantResourceResolver.resolveResource !== "function") {
        return denyPreflight({
          reasonCode: "permission_denied",
          reason: "untrusted_resource_reference",
          failedCapability: { moduleId: trustedDef.moduleId, capability: trustedDef.capability },
          policyIds: [],
        });
      }
      let resourceOutcome: TenantResourceResolutionResult;
      try {
        resourceOutcome = await tenantResourceResolver.resolveResource({
          tenantContext,
          capability: trustedDef.capability,
          resourceType: trustedDef.resourceType,
          proposedResourceId: proposed.resourceIdHint,
        });
      } catch {
        return denyPreflight({
          reasonCode: "permission_denied",
          reason: "resource_resolution_failed",
          failedCapability: { moduleId: trustedDef.moduleId, capability: trustedDef.capability },
          policyIds: [],
        });
      }
      const validatedDynamic = validateTenantResourceOutcome(resourceOutcome, tenantContext);
      if (!validatedDynamic.ok) {
        return denyPreflight({
          reasonCode: "permission_denied",
          reason: validatedDynamic.reasonCode,
          failedCapability: { moduleId: trustedDef.moduleId, capability: trustedDef.capability },
          policyIds: [],
        });
      }
      effectiveResourceId = validatedDynamic.resourceId;
    }

    // Classifier cannot downgrade trusted risk classification.
    if (proposed.riskLevelHint !== undefined) {
      if (
        !isValidRiskLevel(proposed.riskLevelHint) ||
        RISK_RANK[proposed.riskLevelHint] < RISK_RANK[trustedDef.riskLevel]
      ) {
        return denyPreflight({
          reasonCode: "validation_failed",
          reason: "classifier_risk_downgrade_rejected",
          failedCapability: { moduleId: trustedDef.moduleId, capability: trustedDef.capability },
          policyIds: [],
        });
      }
    }

    const capabilityRequiresApproval =
      trustedDef.requiresApproval === true || trustedDef.riskLevel === "high_impact";
    if (capabilityRequiresApproval) {
      anyTrustedApprovalRequired = true;
    }

    let moduleEnabled = false;
    try {
      moduleEnabled =
        (await readiness.isModuleEnabled(
          tenantContext.tenantId,
          trustedDef.moduleId,
          trustedDef.capability
        )) === true;
    } catch {
      moduleEnabled = false;
    }
    if (!moduleEnabled) {
      return denyPreflight({
        reasonCode: "module_suspended",
        reason: "module_disabled",
        failedCapability: { moduleId: trustedDef.moduleId, capability: trustedDef.capability },
        policyIds: [],
      });
    }

    let entitled = false;
    try {
      entitled =
        (await readiness.isEntitled(
          tenantContext.tenantId,
          trustedDef.moduleId,
          trustedDef.capability
        )) === true;
    } catch {
      entitled = false;
    }
    if (!entitled) {
      return denyPreflight({
        reasonCode: "capability_not_enabled",
        reason: "organization_entitlement_missing",
        failedCapability: { moduleId: trustedDef.moduleId, capability: trustedDef.capability },
        policyIds: [],
      });
    }

    // Enforce ALL authoritative integrations from the trusted definition (classifier cannot omit them).
    for (const integrationId of trustedDef.requiredIntegrations) {
      let integrationReady = false;
      try {
        integrationReady =
          (await readiness.isIntegrationReady(tenantContext.tenantId, integrationId)) === true;
      } catch {
        integrationReady = false;
      }
      if (!integrationReady) {
        return denyPreflight({
          reasonCode: "dependency_unavailable",
          reason: "integration_unavailable",
          failedCapability: { moduleId: trustedDef.moduleId, capability: trustedDef.capability },
          failedIntegration: integrationId,
          policyIds: [],
        });
      }
      if (!checkedIntegrations.includes(integrationId)) {
        checkedIntegrations.push(integrationId);
      }
    }

    // Enforce ALL authoritative permissions from the trusted definition (classifier cannot remove them).
    for (const permission of trustedDef.requiredPermissions) {
      permissionTargets.push({
        permission,
        moduleId: trustedDef.moduleId,
        capability: trustedDef.capability,
        resourceType: trustedDef.resourceType,
        resourceId: effectiveResourceId,
        riskLevel: trustedDef.riskLevel,
      });
    }

    normalizedCapabilities.push(
      freezeCapabilitySnapshot({
        moduleId: trustedDef.moduleId,
        capability: trustedDef.capability,
        requiredPermissions: trustedDef.requiredPermissions,
        requiredIntegrations: trustedDef.requiredIntegrations,
        resourceType: trustedDef.resourceType,
        resourceId: effectiveResourceId,
        riskLevel: trustedDef.riskLevel,
        requiresApproval: capabilityRequiresApproval,
        workflowId: trustedDef.workflowId.trim(),
        ...(trustedDef.agentId !== undefined ? { agentId: trustedDef.agentId.trim() } : {}),
      })
    );
  }

  if (permissionTargets.length === 0) {
    return denyPreflight({
      reasonCode: "permission_denied",
      reason: "missing_permission_requirement",
      policyIds: [],
    });
  }

  const checkedPermissions: string[] = [];
  const policyIds = new Set<string>();
  const obligations = new Set<string>();
  let requiresApproval = anyTrustedApprovalRequired;

  for (const target of permissionTargets) {
    let decision;
    try {
      decision = await authorizationService.authorize({
        tenantContext,
        action: target.permission,
        resourceType: target.resourceType,
        resourceId: target.resourceId,
        resourceTenantId: tenantContext.tenantId,
        mfaAssurance,
        riskLevel: target.riskLevel,
        attributes: {
          moduleId: target.moduleId,
          capability: target.capability,
        },
      });
    } catch {
      return denyPreflight({
        reasonCode: "permission_denied",
        reason: "authorization_evaluation_failed",
        failedCapability: { moduleId: target.moduleId, capability: target.capability },
        failedPermission: target.permission,
        policyIds: [...policyIds],
      });
    }

    for (const pid of decision?.policyIds ?? []) {
      policyIds.add(pid);
    }
    for (const ob of decision?.obligations ?? []) {
      obligations.add(ob);
    }
    if (decision?.requiresApproval === true) {
      requiresApproval = true;
    }

    if (!decision || decision.allowed !== true) {
      const mappedCode: ApiErrorCode =
        decision?.reasonCode === "capability_not_enabled"
          ? "capability_not_enabled"
          : decision?.reasonCode === "module_suspended"
            ? "module_suspended"
            : decision?.reasonCode === "dependency_unavailable"
              ? "dependency_unavailable"
              : "permission_denied";
      return denyPreflight({
        reasonCode: mappedCode,
        reason: decision?.reason || "permission_denied",
        failedCapability: { moduleId: target.moduleId, capability: target.capability },
        failedPermission: target.permission,
        policyIds: [...policyIds],
      });
    }

    if (!checkedPermissions.includes(target.permission)) {
      checkedPermissions.push(target.permission);
    }
  }

  if (requiresApproval) {
    obligations.add("human_approval");
  }

  const primaryCap = normalizedCapabilities[0]!;
  const routing: TrustedRoutingSnapshot = Object.freeze({
    workflowId: primaryCap.workflowId!,
    ...(primaryCap.agentId !== undefined ? { agentId: primaryCap.agentId } : {}),
    readOnly: normalizedCapabilities.every((cap) => cap.riskLevel === "read"),
  });

  return Object.freeze({
    allowed: true,
    checkedCapabilities: Object.freeze(normalizedCapabilities),
    checkedPermissions: Object.freeze(checkedPermissions),
    checkedIntegrations: Object.freeze(checkedIntegrations),
    policyIds: Object.freeze([...policyIds]),
    requiresApproval,
    obligations: Object.freeze([...obligations]),
    routing,
  });
}
