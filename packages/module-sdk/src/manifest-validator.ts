import crypto from "node:crypto";
import type { ModuleLifecycleStatus, ModuleManifest } from "@niop/core-contracts";
import { isValidSemver, isValidSemverRange, satisfiesSemverRange } from "./semver.js";

const MODULE_ID_REGEX = /^[a-z][a-z0-9-]{1,63}$/;
const NAMESPACED_REF_REGEX = /^[a-z][a-z0-9-]*(?:\.[a-z0-9_-]+)+$/;
const SIMPLE_REF_REGEX = /^[a-z][a-z0-9-]{1,63}$/;

const FORBIDDEN_SECRET_KEY_FRAGMENTS = [
  "secret",
  "password",
  "apikey",
  "api_key",
  "token",
  "credential",
  "privatekey",
  "private_key",
  "authorization",
] as const;

const FORBIDDEN_MANIFEST_SELF_GRANT_FIELDS = [
  "selfGrantPermissions",
  "autoApprove",
  "autoGrantEntitlements",
  "bypassAuthorization",
  "grantedEntitlements",
] as const;

const ALLOWED_TOP_LEVEL_MANIFEST_FIELDS = new Set<string>([
  "id",
  "version",
  "name",
  "displayName",
  "description",
  "capabilities",
  "requiredPermissions",
  "requiredIntegrations",
  "requiredPackages",
  "requiredAgents",
  "requiredWorkflows",
  "configSchemaRef",
  "healthCheckRef",
  "status",
  "lifecycleStatus",
  "manifestDigest",
]);

/**
 * Mutable catalog/verification envelope properties explicitly excluded from the
 * immutable manifest integrity digest. Every other manifest field is hashed.
 */
const MUTABLE_OR_DIGEST_MANIFEST_FIELDS = new Set<string>([
  "status",
  "lifecycleStatus",
  "manifestDigest",
]);

const ALLOWED_PACKAGE_DEPENDENCY_FIELDS = new Set<string>(["id", "range"]);

export interface CapabilityCatalogPort {
  hasCapability(capabilityId: string): boolean | Promise<boolean>;
}

export interface PermissionCatalogPort {
  hasPermission(permissionId: string): boolean | Promise<boolean>;
}

export interface PackageVersionCatalogPort {
  getPackageVersion(packageId: string): string | undefined | Promise<string | undefined>;
}

export interface AgentReferenceResolverPort {
  hasApprovedAgent(agentId: string): boolean | Promise<boolean>;
}

export interface WorkflowReferenceResolverPort {
  hasApprovedWorkflow(workflowId: string): boolean | Promise<boolean>;
}

/**
 * Authoritative validation dependencies for extension manifests:
 * - capabilityCatalog & permissionCatalog are ALWAYS mandatory under Section 7.2.
 * - packageCatalog, agentResolver, workflowResolver are mandatory whenever the
 *   manifest declares corresponding dependencies.
 */
export interface ManifestValidationPorts {
  readonly capabilityCatalog: CapabilityCatalogPort;
  readonly permissionCatalog: PermissionCatalogPort;
  readonly packageCatalog?: PackageVersionCatalogPort;
  readonly agentResolver?: AgentReferenceResolverPort;
  readonly workflowResolver?: WorkflowReferenceResolverPort;
}

export interface ManifestValidationResult {
  readonly valid: boolean;
  readonly errors: readonly string[];
  readonly digest?: string;
}

export function containsSensitiveKeyOrSecret(value: unknown, currentPath = "root"): string[] {
  const findings: string[] = [];
  if (typeof value !== "object" || value === null) {
    return findings;
  }
  if (Array.isArray(value)) {
    value.forEach((item, index) => {
      findings.push(...containsSensitiveKeyOrSecret(item, `${currentPath}[${index}]`));
    });
    return findings;
  }
  for (const [key, nested] of Object.entries(value as Record<string, unknown>)) {
    const normalizedKey = key.toLowerCase();
    if (
      key !== "requiredPermissions" &&
      key !== "configSchemaRef" &&
      key !== "healthCheckRef" &&
      FORBIDDEN_SECRET_KEY_FRAGMENTS.some((fragment) => normalizedKey.includes(fragment))
    ) {
      findings.push(`forbidden_sensitive_field:${currentPath}.${key}`);
    }
    findings.push(...containsSensitiveKeyOrSecret(nested, `${currentPath}.${key}`));
  }
  return findings;
}

function canonicalizeForDigest(value: unknown): unknown {
  if (Array.isArray(value)) {
    return value.map((item) => canonicalizeForDigest(item));
  }
  if (typeof value === "object" && value !== null) {
    const sorted: Record<string, unknown> = {};
    for (const key of Object.keys(value as Record<string, unknown>).sort()) {
      const val = (value as Record<string, unknown>)[key];
      if (val !== undefined) {
        sorted[key] = canonicalizeForDigest(val);
      }
    }
    return sorted;
  }
  return value;
}

/**
 * Computes a deterministic SHA-256 digest over the complete canonical manifest
 * representation, excluding only documented mutable lifecycle/digest fields.
 */
export function computeManifestDigest(manifest: ModuleManifest): string {
  const securityRelevant: Record<string, unknown> = {};
  for (const key of Object.keys(manifest as unknown as Record<string, unknown>).sort()) {
    if (MUTABLE_OR_DIGEST_MANIFEST_FIELDS.has(key)) {
      continue;
    }
    const val = (manifest as unknown as Record<string, unknown>)[key];
    if (val !== undefined) {
      securityRelevant[key] = val;
    }
  }
  const canonical = canonicalizeForDigest(securityRelevant);
  return crypto.createHash("sha256").update(JSON.stringify(canonical)).digest("hex");
}

function validateUniqueStringList(
  value: unknown,
  field: string,
  itemRegex: RegExp,
  allowEmpty: boolean,
  errors: string[]
): readonly string[] {
  if (!Array.isArray(value)) {
    errors.push(`invalid_${field}`);
    return [];
  }
  if (!allowEmpty && value.length === 0) {
    errors.push(`empty_${field}`);
    return [];
  }
  const seen = new Set<string>();
  const validated: string[] = [];
  for (const item of value) {
    if (typeof item !== "string" || !itemRegex.test(item)) {
      errors.push(`invalid_${field}_entry:${String(item)}`);
      continue;
    }
    if (seen.has(item)) {
      errors.push(`duplicate_${field}_entry:${item}`);
      continue;
    }
    seen.add(item);
    validated.push(item);
  }
  return validated;
}

const VALID_MANIFEST_STATUSES = new Set(["draft", "approved", "deprecated"]);
const VALID_LIFECYCLE_STATUSES = new Set<ModuleLifecycleStatus>([
  "draft",
  "pending_review",
  "approved",
  "enabled",
  "suspended",
  "deprecated",
]);

/**
 * Validates complete module manifest structure strictly (supported top-level
 * and nested schema keys, SemVer, uniqueness, secret/self-grant guards, and
 * digest integrity).
 */
export function validateManifestStructure(manifest: ModuleManifest): ManifestValidationResult {
  const errors: string[] = [];
  if (typeof manifest !== "object" || manifest === null || Array.isArray(manifest)) {
    return { valid: false, errors: ["invalid_manifest_object"] };
  }

  const rawRecord = manifest as unknown as Record<string, unknown>;
  for (const forbidden of FORBIDDEN_MANIFEST_SELF_GRANT_FIELDS) {
    if (forbidden in rawRecord) {
      errors.push(`forbidden_self_grant_field:${forbidden}`);
    }
  }
  for (const key of Object.keys(rawRecord)) {
    if (
      !ALLOWED_TOP_LEVEL_MANIFEST_FIELDS.has(key) &&
      !(FORBIDDEN_MANIFEST_SELF_GRANT_FIELDS as readonly string[]).includes(key)
    ) {
      errors.push(`unknown_manifest_field:${key}`);
    }
  }
  errors.push(...containsSensitiveKeyOrSecret(manifest, "manifest"));

  if (typeof manifest.id !== "string" || !MODULE_ID_REGEX.test(manifest.id)) {
    errors.push("invalid_module_id");
  }
  if (typeof manifest.version !== "string" || !isValidSemver(manifest.version)) {
    errors.push("invalid_semver_version");
  }
  if (typeof manifest.name !== "string" || !manifest.name.trim()) {
    errors.push("invalid_module_name");
  }
  if (manifest.displayName !== undefined && (typeof manifest.displayName !== "string" || !manifest.displayName.trim())) {
    errors.push("invalid_display_name");
  }
  if (typeof manifest.description !== "string" || !manifest.description.trim()) {
    errors.push("invalid_module_description");
  }
  if (!VALID_MANIFEST_STATUSES.has(manifest.status)) {
    errors.push("invalid_manifest_status");
  }
  if (manifest.lifecycleStatus !== undefined && !VALID_LIFECYCLE_STATUSES.has(manifest.lifecycleStatus)) {
    errors.push("invalid_lifecycle_status");
  }
  if (manifest.configSchemaRef !== undefined && (typeof manifest.configSchemaRef !== "string" || !manifest.configSchemaRef.trim())) {
    errors.push("invalid_config_schema_ref");
  }
  if (manifest.healthCheckRef !== undefined && (typeof manifest.healthCheckRef !== "string" || !manifest.healthCheckRef.trim())) {
    errors.push("invalid_health_check_ref");
  }

  validateUniqueStringList(manifest.capabilities, "capabilities", NAMESPACED_REF_REGEX, false, errors);
  validateUniqueStringList(manifest.requiredPermissions, "requiredPermissions", NAMESPACED_REF_REGEX, true, errors);
  validateUniqueStringList(manifest.requiredIntegrations, "requiredIntegrations", SIMPLE_REF_REGEX, true, errors);

  if (manifest.requiredAgents !== undefined) {
    validateUniqueStringList(manifest.requiredAgents, "requiredAgents", SIMPLE_REF_REGEX, true, errors);
  }
  if (manifest.requiredWorkflows !== undefined) {
    validateUniqueStringList(manifest.requiredWorkflows, "requiredWorkflows", SIMPLE_REF_REGEX, true, errors);
  }

  if (manifest.requiredPackages !== undefined) {
    if (!Array.isArray(manifest.requiredPackages)) {
      errors.push("invalid_requiredPackages");
    } else {
      const seenPackages = new Set<string>();
      for (const pkg of manifest.requiredPackages) {
        if (typeof pkg !== "object" || pkg === null || Array.isArray(pkg)) {
          errors.push("invalid_package_dependency");
          continue;
        }
        for (const nestedKey of Object.keys(pkg as unknown as Record<string, unknown>)) {
          if (!ALLOWED_PACKAGE_DEPENDENCY_FIELDS.has(nestedKey)) {
            errors.push(`unknown_package_dependency_field:${nestedKey}`);
          }
        }
        if (typeof pkg.id !== "string" || !pkg.id.trim()) {
          errors.push("invalid_package_dependency");
          continue;
        }
        if (seenPackages.has(pkg.id)) {
          errors.push(`duplicate_package_dependency:${pkg.id}`);
          continue;
        }
        seenPackages.add(pkg.id);
        if (typeof pkg.range !== "string" || !isValidSemverRange(pkg.range)) {
          errors.push(`invalid_package_semver_range:${pkg.id}`);
        }
      }
    }
  }

  if (errors.length > 0) {
    return { valid: false, errors: Object.freeze(errors) };
  }

  const digest = computeManifestDigest(manifest);
  if (manifest.manifestDigest !== undefined && manifest.manifestDigest !== digest) {
    return { valid: false, errors: Object.freeze(["manifest_digest_mismatch"]) };
  }

  return {
    valid: true,
    errors: Object.freeze([]),
    digest,
  };
}

/**
 * Full async validation enforcing strict schema structure, mandatory
 * capabilityCatalog and permissionCatalog registries, and fail-closed
 * package/agent/workflow dependency verification.
 */
export async function validateExtensionManifest(
  manifest: ModuleManifest,
  ports: ManifestValidationPorts
): Promise<ManifestValidationResult> {
  const structural = validateManifestStructure(manifest);
  if (!structural.valid) {
    return structural;
  }

  const errors: string[] = [];

  if (!ports || typeof ports.capabilityCatalog?.hasCapability !== "function") {
    errors.push("dependency_resolver_unavailable:capabilityCatalog");
  } else {
    for (const cap of manifest.capabilities) {
      try {
        const exists = await ports.capabilityCatalog.hasCapability(cap);
        if (!exists) {
          errors.push(`unknown_capability:${cap}`);
        }
      } catch {
        errors.push(`dependency_resolver_unavailable:capability:${cap}`);
      }
    }
  }

  if (!ports || typeof ports.permissionCatalog?.hasPermission !== "function") {
    errors.push("dependency_resolver_unavailable:permissionCatalog");
  } else {
    for (const perm of manifest.requiredPermissions) {
      try {
        const exists = await ports.permissionCatalog.hasPermission(perm);
        if (!exists) {
          errors.push(`unknown_permission:${perm}`);
        }
      } catch {
        errors.push(`dependency_resolver_unavailable:permission:${perm}`);
      }
    }
  }

  if (manifest.requiredPackages && manifest.requiredPackages.length > 0) {
    if (!ports || typeof ports.packageCatalog?.getPackageVersion !== "function") {
      errors.push("dependency_resolver_unavailable:packageCatalog");
    } else {
      for (const pkg of manifest.requiredPackages) {
        try {
          const availableVersion = await ports.packageCatalog.getPackageVersion(pkg.id);
          if (!availableVersion) {
            errors.push(`missing_package_dependency:${pkg.id}`);
          } else if (!satisfiesSemverRange(availableVersion, pkg.range)) {
            errors.push(`incompatible_package_version:${pkg.id}@${availableVersion} (requires ${pkg.range})`);
          }
        } catch {
          errors.push(`dependency_resolver_unavailable:package:${pkg.id}`);
        }
      }
    }
  }

  if (manifest.requiredAgents && manifest.requiredAgents.length > 0) {
    if (!ports || typeof ports.agentResolver?.hasApprovedAgent !== "function") {
      errors.push("dependency_resolver_unavailable:agentResolver");
    } else {
      for (const agentId of manifest.requiredAgents) {
        try {
          const ok = await ports.agentResolver.hasApprovedAgent(agentId);
          if (!ok) {
            errors.push(`unknown_agent_reference:${agentId}`);
          }
        } catch {
          errors.push(`dependency_resolver_unavailable:agent:${agentId}`);
        }
      }
    }
  }

  if (manifest.requiredWorkflows && manifest.requiredWorkflows.length > 0) {
    if (!ports || typeof ports.workflowResolver?.hasApprovedWorkflow !== "function") {
      errors.push("dependency_resolver_unavailable:workflowResolver");
    } else {
      for (const workflowId of manifest.requiredWorkflows) {
        try {
          const ok = await ports.workflowResolver.hasApprovedWorkflow(workflowId);
          if (!ok) {
            errors.push(`unknown_workflow_reference:${workflowId}`);
          }
        } catch {
          errors.push(`dependency_resolver_unavailable:workflow:${workflowId}`);
        }
      }
    }
  }

  return {
    valid: errors.length === 0,
    errors: Object.freeze(errors),
    digest: errors.length === 0 ? structural.digest : undefined,
  };
}
