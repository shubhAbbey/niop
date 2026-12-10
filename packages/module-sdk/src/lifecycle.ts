import crypto from "node:crypto";
import type {
  AuditEvent,
  AuditSinkPort,
  AuthorizationServicePort,
  EntitlementServicePort,
  Identifier,
  IsoTimestamp,
  ModuleManifest,
  TenantContext,
} from "@niop/core-contracts";
import type { ModuleCompatibilityValidatorPort, ModuleReadinessResult } from "./index.js";
import type { ExtensionCatalogRegistry } from "./catalog.js";
import { isValidSemver, satisfiesSemverRange } from "./semver.js";
import {
  containsSensitiveKeyOrSecret,
  validateExtensionManifest,
  validateManifestStructure,
  type ManifestValidationPorts,
} from "./manifest-validator.js";

export type TenantInstallStatus =
  | "installed"
  | "configured"
  | "enabled"
  | "suspended"
  | "disabled";

export type ConfigFieldType = "string" | "number" | "boolean" | "string_array";

export interface ConfigFieldDefinition {
  readonly type: ConfigFieldType;
  readonly required?: boolean;
  readonly allowedValues?: readonly (string | number | boolean)[];
  readonly minLength?: number;
  readonly maxLength?: number;
}

export interface ExtensionConfigSchema {
  readonly schemaRef: string;
  readonly allowAdditionalFields?: boolean;
  readonly fields: Readonly<Record<string, ConfigFieldDefinition>>;
}

export interface ConfigSchemaRegistryPort {
  getSchema(schemaRef: string): ExtensionConfigSchema | undefined | Promise<ExtensionConfigSchema | undefined>;
}

export interface IntegrationReadinessPort {
  isIntegrationReady(tenantId: Identifier, integrationId: string): boolean | Promise<boolean>;
}

export interface TenantExtensionInstallation {
  readonly id: Identifier;
  readonly tenantId: Identifier;
  readonly moduleId: string;
  readonly moduleVersion: string;
  readonly status: TenantInstallStatus;
  readonly config?: Readonly<Record<string, unknown>>;
  readonly installedBy: Identifier;
  readonly installedAt: IsoTimestamp;
  readonly updatedBy: Identifier;
  readonly updatedAt: IsoTimestamp;
  readonly suspensionReason?: string;
}

export interface ExtensionLifecycleServiceOptions {
  readonly catalog: ExtensionCatalogRegistry;
  readonly entitlementService: EntitlementServicePort;
  readonly authorizationService: AuthorizationServicePort;
  readonly validationPorts: ManifestValidationPorts;
  readonly configSchemaRegistry?: ConfigSchemaRegistryPort;
  readonly integrationReadiness?: IntegrationReadinessPort;
  readonly auditSink?: AuditSinkPort;
  readonly nowProvider?: () => number;
}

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

class EphemeralLifecycleAuditSink implements AuditSinkPort {
  private readonly events: AuditEvent[] = [];

  async record(event: AuditEvent): Promise<void> {
    this.events.push(freezeAuditEvent(event));
  }

  getEvents(): readonly AuditEvent[] {
    return Object.freeze(this.events.map((e) => freezeAuditEvent(e)));
  }
}

function installKey(tenantId: Identifier, moduleId: string): string {
  return `${tenantId}::${moduleId}`;
}

export class InMemoryConfigSchemaRegistry implements ConfigSchemaRegistryPort {
  private readonly schemas = new Map<string, ExtensionConfigSchema>();

  constructor(initialSchemas: readonly ExtensionConfigSchema[] = []) {
    for (const schema of initialSchemas) {
      this.register(schema);
    }
  }

  register(schema: ExtensionConfigSchema): void {
    if (!schema.schemaRef.trim()) {
      throw new Error("invalid_config_schema_ref");
    }
    this.schemas.set(schema.schemaRef, deepFreeze(structuredClone(schema)));
  }

  getSchema(schemaRef: string): ExtensionConfigSchema | undefined {
    const found = this.schemas.get(schemaRef);
    return found ? deepFreeze(structuredClone(found)) : undefined;
  }
}

export function validateTenantConfigAgainstSchema(
  config: unknown,
  schema: ExtensionConfigSchema
): string[] {
  const errors: string[] = [];
  if (typeof config !== "object" || config === null || Array.isArray(config)) {
    return ["invalid_config_object"];
  }
  errors.push(...containsSensitiveKeyOrSecret(config, "config"));

  const record = config as Record<string, unknown>;
  for (const [fieldName, def] of Object.entries(schema.fields)) {
    const value = record[fieldName];
    if (value === undefined) {
      if (def.required) {
        errors.push(`missing_required_config_field:${fieldName}`);
      }
      continue;
    }

    if (def.type === "string") {
      if (typeof value !== "string") {
        errors.push(`invalid_config_field_type:${fieldName}`);
        continue;
      }
      if (def.minLength !== undefined && value.length < def.minLength) {
        errors.push(`config_field_too_short:${fieldName}`);
      }
      if (def.maxLength !== undefined && value.length > def.maxLength) {
        errors.push(`config_field_too_long:${fieldName}`);
      }
    } else if (def.type === "number") {
      if (typeof value !== "number" || !Number.isFinite(value)) {
        errors.push(`invalid_config_field_type:${fieldName}`);
        continue;
      }
    } else if (def.type === "boolean") {
      if (typeof value !== "boolean") {
        errors.push(`invalid_config_field_type:${fieldName}`);
        continue;
      }
    } else if (def.type === "string_array") {
      if (!Array.isArray(value) || value.some((item) => typeof item !== "string" || !item.trim())) {
        errors.push(`invalid_config_field_type:${fieldName}`);
        continue;
      }
    }

    if (def.allowedValues && !def.allowedValues.includes(value as string | number | boolean)) {
      errors.push(`disallowed_config_field_value:${fieldName}`);
    }
  }

  if (!schema.allowAdditionalFields) {
    for (const key of Object.keys(record)) {
      if (!(key in schema.fields)) {
        errors.push(`unknown_config_field:${key}`);
      }
    }
  }

  return errors;
}

/**
 * Product-agnostic tenant installation, schema-validated configuration,
 * activation/suspension governance, and fail-closed readiness evaluator.
 */
export class ExtensionLifecycleService implements ModuleCompatibilityValidatorPort {
  private readonly installations = new Map<string, TenantExtensionInstallation>();
  private readonly installLocks = new Map<string, Promise<void>>();
  private readonly catalog: ExtensionCatalogRegistry;
  private readonly entitlementService: EntitlementServicePort;
  private readonly authorizationService: AuthorizationServicePort;
  private readonly validationPorts: ManifestValidationPorts;
  private readonly configSchemaRegistry?: ConfigSchemaRegistryPort;
  private readonly integrationReadiness?: IntegrationReadinessPort;
  private readonly auditSink: AuditSinkPort;
  private readonly defaultAuditSink?: EphemeralLifecycleAuditSink;
  private readonly nowProvider: () => number;

  constructor(options: ExtensionLifecycleServiceOptions) {
    this.catalog = options.catalog;
    this.entitlementService = options.entitlementService;
    this.authorizationService = options.authorizationService;
    this.validationPorts = options.validationPorts;
    this.configSchemaRegistry = options.configSchemaRegistry;
    this.integrationReadiness = options.integrationReadiness;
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
      this.defaultAuditSink = new EphemeralLifecycleAuditSink();
      this.auditSink = this.defaultAuditSink;
    }
  }

  getAuditEvents(): readonly AuditEvent[] {
    if (!this.defaultAuditSink) {
      return Object.freeze([]);
    }
    return this.defaultAuditSink.getEvents();
  }

  getInstalledVersion(tenantId: Identifier, moduleId: string): string | undefined {
    if (!tenantId.trim() || !moduleId.trim()) {
      return undefined;
    }
    return this.installations.get(installKey(tenantId, moduleId))?.moduleVersion;
  }

  private async withInstallLock<T>(key: string, fn: () => Promise<T>): Promise<T> {
    const previous = this.installLocks.get(key) ?? Promise.resolve();
    let releaseLock!: () => void;
    const current = new Promise<void>((resolve) => {
      releaseLock = resolve;
    });
    const chained = previous.then(
      () => current,
      () => current
    );
    this.installLocks.set(key, chained);
    await previous;
    try {
      return await fn();
    } finally {
      releaseLock();
      if (this.installLocks.get(key) === chained) {
        this.installLocks.delete(key);
      }
    }
  }

  /**
   * Synchronous structural-only validation implementing `ModuleCompatibilityValidatorPort.validate`.
   * Checks manifest schema, SemVer syntax, secret/self-grant guards, and digest format only;
   * does NOT replace authoritative asynchronous registry or dependency validation
   * (`validateExtensionManifest`, catalog publication, or `checkReadiness`).
   */
  validate(manifest: ModuleManifest): { valid: boolean; errors: string[] } {
    const res = validateManifestStructure(manifest);
    return { valid: res.valid, errors: [...res.errors] };
  }

  private assertGovernanceActor(
    context: TenantContext,
    targetTenantId: Identifier,
    moduleId: string
  ): void {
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
    if (context.tenantId !== targetTenantId) {
      throw new Error("tenant_scope_mismatch");
    }
  }

  private async authorizeTenantModuleAction(
    context: TenantContext,
    targetTenantId: Identifier,
    moduleId: string,
    action: string
  ): Promise<void> {
    this.assertGovernanceActor(context, targetTenantId, moduleId);
    const decision = await this.authorizationService.authorize({
      tenantContext: context,
      action,
      resourceType: "tenant_extension_installation",
      resourceId: installKey(targetTenantId, moduleId),
      resourceTenantId: targetTenantId,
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
    installation: TenantExtensionInstallation,
    reasonCode: string,
    nowIso: IsoTimestamp
  ): Promise<void> {
    const event = freezeAuditEvent({
      id: `aud_inst_${crypto.randomUUID()}`,
      tenantId: installation.tenantId,
      actorId: context.actorId,
      action,
      resourceType: "tenant_extension_installation",
      resourceId: installation.id,
      outcome: "succeeded",
      reasonCode,
      correlationId: context.correlationId,
      occurredAt: nowIso,
      metadataAllowlist: {
        installationId: installation.id,
        tenantId: installation.tenantId,
        moduleId: installation.moduleId,
        moduleVersion: installation.moduleVersion,
        status: installation.status,
      },
    });
    try {
      await this.auditSink.record(event);
    } catch (err) {
      throw new Error("audit_record_failed", { cause: err });
    }
  }

  async installForTenant(
    context: TenantContext,
    targetTenantId: Identifier,
    moduleId: string,
    requestedVersion?: string
  ): Promise<TenantExtensionInstallation> {
    if (requestedVersion !== undefined && !isValidSemver(requestedVersion)) {
      throw new Error("invalid_semver_version");
    }

    const pair = installKey(targetTenantId, moduleId);
    return this.withInstallLock(pair, async () => {
      await this.authorizeTenantModuleAction(context, targetTenantId, moduleId, "module.install");

      const entitlement = await this.entitlementService.getEntitlement(targetTenantId, moduleId);
      if (
        !entitlement ||
        (entitlement.status !== "approved" &&
          entitlement.status !== "provisioning" &&
          entitlement.status !== "enabled")
      ) {
        throw new Error("organization_entitlement_missing");
      }

      const nowMs = this.nowProvider();
      if (entitlement.validUntil !== undefined && Date.parse(entitlement.validUntil) <= nowMs) {
        throw new Error("entitlement_expired");
      }

      if (
        requestedVersion !== undefined &&
        entitlement.moduleVersionConstraint !== undefined &&
        !satisfiesSemverRange(requestedVersion, entitlement.moduleVersionConstraint)
      ) {
        throw new Error("entitlement_version_constraint_mismatch");
      }

      const catalogVersion = requestedVersion
        ? this.catalog.getVersion(moduleId, requestedVersion)
        : this.catalog.resolveApprovedVersion(moduleId, entitlement.moduleVersionConstraint);

      if (!catalogVersion) {
        throw new Error("module_not_approved_in_catalog");
      }
      if (catalogVersion.lifecycleStatus !== "approved" && catalogVersion.lifecycleStatus !== "enabled") {
        throw new Error(`module_unavailable:${catalogVersion.lifecycleStatus}`);
      }
      if (
        entitlement.moduleVersionConstraint !== undefined &&
        !satisfiesSemverRange(catalogVersion.manifest.version, entitlement.moduleVersionConstraint)
      ) {
        throw new Error("entitlement_version_constraint_mismatch");
      }

      const depCheck = await validateExtensionManifest(catalogVersion.manifest, this.validationPorts);
      if (!depCheck.valid) {
        throw new Error(`module_dependencies_invalid:${depCheck.errors.join(",")}`);
      }

      if (this.installations.has(pair)) {
        throw new Error("module_already_installed");
      }

      const nowIso = new Date(nowMs).toISOString();
      const record: TenantExtensionInstallation = deepFreeze({
        id: `inst_${crypto.randomUUID()}`,
        tenantId: targetTenantId,
        moduleId,
        moduleVersion: catalogVersion.manifest.version,
        status: "installed",
        installedBy: context.actorId,
        installedAt: nowIso,
        updatedBy: context.actorId,
        updatedAt: nowIso,
      });

      await this.emitAudit(context, "module.install", record, "module_installed", nowIso);
      this.installations.set(pair, record);
      return deepFreeze(structuredClone(record));
    });
  }

  async configureForTenant(
    context: TenantContext,
    targetTenantId: Identifier,
    moduleId: string,
    config: Readonly<Record<string, unknown>>
  ): Promise<TenantExtensionInstallation> {
    const pair = installKey(targetTenantId, moduleId);
    return this.withInstallLock(pair, async () => {
      await this.authorizeTenantModuleAction(context, targetTenantId, moduleId, "module.configure");

      const existing = this.installations.get(pair);
      if (!existing) {
        throw new Error("module_not_installed");
      }
      if (existing.status === "suspended") {
        throw new Error("tenant_module_suspended");
      }

      const entitlement = await this.entitlementService.getEntitlement(targetTenantId, moduleId);
      if (
        !entitlement ||
        entitlement.status === "suspended" ||
        entitlement.status === "revoked" ||
        entitlement.status === "expired" ||
        entitlement.status === "rejected" ||
        entitlement.status === "cancelled"
      ) {
        throw new Error("organization_entitlement_missing");
      }
      if (
        entitlement.moduleVersionConstraint !== undefined &&
        !satisfiesSemverRange(existing.moduleVersion, entitlement.moduleVersionConstraint)
      ) {
        throw new Error("entitlement_version_constraint_mismatch");
      }

      const catalogVersion = this.catalog.getVersion(moduleId, existing.moduleVersion);
      if (
        !catalogVersion ||
        catalogVersion.lifecycleStatus === "suspended" ||
        catalogVersion.lifecycleStatus === "deprecated"
      ) {
        throw new Error("module_unavailable");
      }

      const secretErrors = containsSensitiveKeyOrSecret(config, "config");
      if (secretErrors.length > 0) {
        throw new Error(`config_validation_failed:${secretErrors.join(",")}`);
      }

      const schemaRef = catalogVersion.manifest.configSchemaRef;
      if (schemaRef) {
        if (!this.configSchemaRegistry) {
          throw new Error("dependency_resolver_unavailable:configSchemaRegistry");
        }
        const schema = await this.configSchemaRegistry.getSchema(schemaRef);
        if (!schema) {
          throw new Error(`unknown_config_schema:${schemaRef}`);
        }
        const schemaErrors = validateTenantConfigAgainstSchema(config, schema);
        if (schemaErrors.length > 0) {
          throw new Error(`config_validation_failed:${schemaErrors.join(",")}`);
        }
      } else if (typeof config !== "object" || config === null || Array.isArray(config)) {
        throw new Error("config_validation_failed:invalid_config_object");
      }

      const nowIso = new Date(this.nowProvider()).toISOString();
      const nextStatus: TenantInstallStatus =
        existing.status === "enabled" ? "enabled" : "configured";

      const updated: TenantExtensionInstallation = deepFreeze({
        ...structuredClone(existing),
        status: nextStatus,
        config: structuredClone(config),
        updatedBy: context.actorId,
        updatedAt: nowIso,
      });

      await this.emitAudit(context, "module.configure", updated, "module_configured", nowIso);
      this.installations.set(pair, updated);
      return deepFreeze(structuredClone(updated));
    });
  }

  async enableForTenant(
    context: TenantContext,
    targetTenantId: Identifier,
    moduleId: string
  ): Promise<TenantExtensionInstallation> {
    const pair = installKey(targetTenantId, moduleId);
    return this.withInstallLock(pair, async () => {
      await this.authorizeTenantModuleAction(context, targetTenantId, moduleId, "module.enable");

      const existing = this.installations.get(pair);
      if (!existing) {
        throw new Error("module_not_installed");
      }

      const readiness = await this.evaluateReadinessInternal(context, moduleId, {
        requireEnabledInstall: false,
        allowReactivationFromSuspended: true,
      });
      if (!readiness.ready) {
        throw new Error(`activation_denied:${readiness.reasonCode ?? "not_ready"}`);
      }

      const nowIso = new Date(this.nowProvider()).toISOString();
      const updated: TenantExtensionInstallation = deepFreeze({
        ...structuredClone(existing),
        status: "enabled",
        updatedBy: context.actorId,
        updatedAt: nowIso,
        suspensionReason: undefined,
      });

      await this.emitAudit(context, "module.enable", updated, "module_enabled", nowIso);
      this.installations.set(pair, updated);
      return deepFreeze(structuredClone(updated));
    });
  }

  async suspendForTenant(
    context: TenantContext,
    targetTenantId: Identifier,
    moduleId: string,
    reason: string
  ): Promise<TenantExtensionInstallation> {
    if (!reason.trim()) {
      throw new Error("suspension_reason_required");
    }
    const pair = installKey(targetTenantId, moduleId);
    return this.withInstallLock(pair, async () => {
      await this.authorizeTenantModuleAction(context, targetTenantId, moduleId, "module.suspend");

      const existing = this.installations.get(pair);
      if (!existing) {
        throw new Error("module_not_installed");
      }

      const nowIso = new Date(this.nowProvider()).toISOString();
      const updated: TenantExtensionInstallation = deepFreeze({
        ...structuredClone(existing),
        status: "suspended",
        suspensionReason: reason,
        updatedBy: context.actorId,
        updatedAt: nowIso,
      });

      await this.emitAudit(context, "module.suspend", updated, "module_suspended", nowIso);
      this.installations.set(pair, updated);
      return deepFreeze(structuredClone(updated));
    });
  }

  async getInstallationForActor(
    context: TenantContext,
    targetTenantId: Identifier,
    moduleId: string
  ): Promise<TenantExtensionInstallation | undefined> {
    await this.authorizeTenantModuleAction(context, targetTenantId, moduleId, "module.read");
    const found = this.installations.get(installKey(targetTenantId, moduleId));
    return found ? deepFreeze(structuredClone(found)) : undefined;
  }

  private async evaluateReadinessInternal(
    tenantContext: TenantContext,
    moduleId: string,
    options: {
      requireEnabledInstall: boolean;
      allowReactivationFromSuspended?: boolean;
      requiredCapability?: string;
    }
  ): Promise<ModuleReadinessResult> {
    if (
      !tenantContext ||
      typeof tenantContext.tenantId !== "string" ||
      !tenantContext.tenantId.trim() ||
      typeof tenantContext.actorId !== "string" ||
      !tenantContext.actorId.trim()
    ) {
      return { ready: false, reasonCode: "invalid_security_context" };
    }
    if (!moduleId.trim()) {
      return { ready: false, reasonCode: "module_not_found" };
    }

    const installation = this.installations.get(installKey(tenantContext.tenantId, moduleId));
    const catalogVersion = installation
      ? this.catalog.getVersion(moduleId, installation.moduleVersion)
      : this.catalog.resolveApprovedVersion(moduleId);

    if (!catalogVersion) {
      const anyVersions = this.catalog.listVersions(moduleId);
      if (anyVersions.length === 0) {
        return { ready: false, reasonCode: "module_not_found" };
      }
      const latest = anyVersions[0]!;
      if (latest.lifecycleStatus === "suspended") {
        return { ready: false, reasonCode: "module_suspended" };
      }
      if (latest.lifecycleStatus === "deprecated") {
        return { ready: false, reasonCode: "module_deprecated" };
      }
      return { ready: false, reasonCode: "module_not_approved" };
    }

    if (catalogVersion.lifecycleStatus === "suspended") {
      return { ready: false, reasonCode: "module_suspended" };
    }
    if (catalogVersion.lifecycleStatus === "deprecated") {
      return { ready: false, reasonCode: "module_deprecated" };
    }
    if (catalogVersion.lifecycleStatus !== "approved" && catalogVersion.lifecycleStatus !== "enabled") {
      return { ready: false, reasonCode: "module_not_approved" };
    }

    let entitlement;
    try {
      entitlement = await this.entitlementService.getEntitlement(tenantContext.tenantId, moduleId);
    } catch {
      return { ready: false, reasonCode: "dependency_resolver_unavailable" };
    }

    if (!entitlement) {
      return { ready: false, reasonCode: "organization_entitlement_missing" };
    }
    if (entitlement.status === "suspended") {
      return { ready: false, reasonCode: "entitlement_suspended" };
    }
    if (entitlement.status === "revoked") {
      return { ready: false, reasonCode: "entitlement_revoked" };
    }
    const nowMs = this.nowProvider();
    if (
      entitlement.status === "expired" ||
      (entitlement.validUntil !== undefined && Date.parse(entitlement.validUntil) <= nowMs)
    ) {
      return { ready: false, reasonCode: "entitlement_expired" };
    }
    if (entitlement.validFrom !== undefined && Date.parse(entitlement.validFrom) > nowMs) {
      return { ready: false, reasonCode: "entitlement_not_yet_valid" };
    }
    if (entitlement.status !== "enabled") {
      return { ready: false, reasonCode: "entitlement_not_enabled" };
    }

    if (!installation) {
      return { ready: false, reasonCode: "module_not_installed" };
    }
    if (
      entitlement.moduleVersionConstraint !== undefined &&
      !satisfiesSemverRange(installation.moduleVersion, entitlement.moduleVersionConstraint)
    ) {
      return { ready: false, reasonCode: "entitlement_version_constraint_mismatch" };
    }
    if (installation.status === "suspended" && !options.allowReactivationFromSuspended) {
      return { ready: false, reasonCode: "tenant_module_suspended" };
    }
    if (installation.status === "disabled") {
      return { ready: false, reasonCode: "module_disabled" };
    }
    if (options.requireEnabledInstall && installation.status !== "enabled") {
      return { ready: false, reasonCode: "module_not_enabled" };
    }

    const manifest = catalogVersion.manifest;

    if (options.requiredCapability) {
      if (!manifest.capabilities.includes(options.requiredCapability)) {
        return { ready: false, reasonCode: "capability_not_declared_in_installed_version" };
      }
      if (!entitlement.grantedCapabilities.includes(options.requiredCapability)) {
        return { ready: false, reasonCode: "capability_not_entitled" };
      }
      try {
        const isEntitledFn = this.entitlementService.isEntitled as (
          tenantId: Identifier,
          moduleId: string,
          capability: string,
          installedVersion?: string
        ) => Promise<boolean>;
        const capEntitled = await isEntitledFn.call(
          this.entitlementService,
          tenantContext.tenantId,
          moduleId,
          options.requiredCapability,
          installation.moduleVersion
        );
        if (!capEntitled) {
          return { ready: false, reasonCode: "capability_not_entitled" };
        }
      } catch {
        return { ready: false, reasonCode: "dependency_resolver_unavailable" };
      }
    }

    if (manifest.configSchemaRef) {
      if (installation.config === undefined) {
        return { ready: false, reasonCode: "configuration_missing" };
      }
      if (!this.configSchemaRegistry) {
        return { ready: false, reasonCode: "dependency_resolver_unavailable" };
      }
      try {
        const schema = await this.configSchemaRegistry.getSchema(manifest.configSchemaRef);
        if (!schema) {
          return { ready: false, reasonCode: "unknown_config_schema" };
        }
        const cfgErrors = validateTenantConfigAgainstSchema(installation.config, schema);
        if (cfgErrors.length > 0) {
          return { ready: false, reasonCode: "configuration_invalid" };
        }
      } catch {
        return { ready: false, reasonCode: "dependency_resolver_unavailable" };
      }
    }

    const depCheck = await validateExtensionManifest(manifest, this.validationPorts);
    if (!depCheck.valid) {
      const missingPackages = depCheck.errors
        .filter((e) => e.startsWith("missing_package_dependency:") || e.startsWith("incompatible_package_version:"))
        .map((e) => e.split(":")[1] ?? e);
      const resolverUnavailable = depCheck.errors.some((e) => e.startsWith("dependency_resolver_unavailable:"));
      if (resolverUnavailable) {
        return {
          ready: false,
          reasonCode: "dependency_resolver_unavailable",
          ...(missingPackages.length > 0 ? { missingPackages } : {}),
        };
      }
      if (missingPackages.length > 0) {
        return {
          ready: false,
          reasonCode: "incompatible_package_version",
          missingPackages,
        };
      }
      return {
        ready: false,
        reasonCode: depCheck.errors[0] ?? "dependency_check_failed",
      };
    }

    if (manifest.requiredIntegrations.length > 0) {
      if (!this.integrationReadiness) {
        return {
          ready: false,
          reasonCode: "dependency_resolver_unavailable",
          missingIntegrations: [...manifest.requiredIntegrations],
        };
      }
      const missingIntegrations: string[] = [];
      for (const integrationId of manifest.requiredIntegrations) {
        try {
          const ready = await this.integrationReadiness.isIntegrationReady(
            tenantContext.tenantId,
            integrationId
          );
          if (!ready) {
            missingIntegrations.push(integrationId);
          }
        } catch {
          return {
            ready: false,
            reasonCode: "dependency_resolver_unavailable",
            missingIntegrations: [integrationId],
          };
        }
      }
      if (missingIntegrations.length > 0) {
        return {
          ready: false,
          reasonCode: "missing_integration_dependency",
          missingIntegrations,
        };
      }
    }

    return { ready: true, reasonCode: "ready" };
  }

  async checkReadiness(
    tenantContext: TenantContext,
    moduleId: string,
    requiredCapability?: string
  ): Promise<ModuleReadinessResult> {
    return this.evaluateReadinessInternal(tenantContext, moduleId, {
      requireEnabledInstall: true,
      requiredCapability,
    });
  }
}
