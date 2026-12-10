import crypto from "node:crypto";
import type { AgentManifest } from "@niop/core-contracts";
import {
  containsRawSecretPattern,
  type JsonSchemaRegistryPort,
  type ModelProfileRegistryPort,
  type PromptRegistryPort,
} from "./prompts.js";
import { isValidSemver } from "./semver.js";

const AGENT_ID_REGEX = /^[a-z][a-z0-9-]{1,63}$/;
const REF_REGEX = /^[a-zA-Z0-9][a-zA-Z0-9._-]{0,127}$/;

/**
 * Canonical validator for NIOP agent reference and tool identifiers
 * (`toolId`, `capabilityId`, `permissionId`, `schemaId`, `promptId`, `modelProfileRef`).
 */
export function isValidCanonicalReferenceId(value: unknown): value is string {
  return (
    typeof value === "string" &&
    value.length > 0 &&
    value === value.trim() &&
    REF_REGEX.test(value)
  );
}

const FORBIDDEN_SECRET_KEY_FRAGMENTS = [
  "secret",
  "password",
  "apikey",
  "api_key",
  "credential",
  "privatekey",
  "private_key",
  "authorization",
] as const;

const FORBIDDEN_SELF_GRANT_FIELDS = [
  "selfGrantPermissions",
  "autoApprove",
  "bypassAuthorization",
  "bypassBroker",
  "grantedPermissions",
  "grantRoles",
  "allowedToolIdsOverride",
  "isApproved",
  "authorized",
  "authorizationDecision",
] as const;

const ALLOWED_TOP_LEVEL_AGENT_FIELDS = new Set<string>([
  "id",
  "version",
  "name",
  "purpose",
  "description",
  "capabilities",
  "requiredPermissions",
  "allowedToolIds",
  "inputSchemaId",
  "outputSchemaId",
  "modelProfileRef",
  "promptId",
  "promptVersion",
  "maxExecutionMs",
  "maxInputBytes",
  "maxOutputBytes",
  "maxTokens",
  "concurrencyBudget",
  "evaluationSuiteRef",
  "status",
  "lifecycleStatus",
  "manifestDigest",
]);

const MUTABLE_OR_DIGEST_AGENT_FIELDS = new Set<string>([
  "status",
  "lifecycleStatus",
  "manifestDigest",
]);

export interface AgentCapabilityCatalogPort {
  hasCapability(capabilityId: string): boolean | Promise<boolean>;
}

export interface AgentPermissionCatalogPort {
  hasPermission(permissionId: string): boolean | Promise<boolean>;
}

export interface ToolCatalogLookupPort {
  hasTool(toolId: string): boolean | Promise<boolean>;
}

export interface EvaluationSuiteLookupPort {
  hasSuite(
    suiteRef: string,
    agentId: string,
    agentVersion: string
  ): boolean | Promise<boolean>;
}

export interface AgentManifestValidationPorts {
  readonly schemaRegistry: JsonSchemaRegistryPort;
  readonly modelProfileRegistry: ModelProfileRegistryPort;
  readonly promptRegistry: PromptRegistryPort;
  readonly capabilityCatalog: AgentCapabilityCatalogPort;
  readonly permissionCatalog: AgentPermissionCatalogPort;
  readonly toolCatalog: ToolCatalogLookupPort;
  readonly evaluationSuiteRegistry?: EvaluationSuiteLookupPort;
}

export interface AgentManifestValidationResult {
  readonly valid: boolean;
  readonly errors: readonly string[];
  readonly digest?: string;
}

export interface GovernedAgentManifestEnvelope extends AgentManifest {
  readonly lifecycleStatus?: string;
  readonly manifestDigest?: string;
}

const MAX_MANIFEST_SCAN_DEPTH = 32;

function canonicalizeForDigest(
  value: unknown,
  ancestors = new WeakSet<object>(),
  depth = 0
): unknown {
  if (depth > MAX_MANIFEST_SCAN_DEPTH) {
    throw new Error("manifest_depth_limit_exceeded");
  }
  if (typeof value !== "object" || value === null) {
    return value;
  }
  if (ancestors.has(value)) {
    throw new Error("cyclic_manifest_structure");
  }
  ancestors.add(value);
  try {
    if (Array.isArray(value)) {
      return value.map((item) => canonicalizeForDigest(item, ancestors, depth + 1));
    }
    const out: Record<string, unknown> = {};
    for (const key of Object.keys(value as Record<string, unknown>).sort()) {
      const val = (value as Record<string, unknown>)[key];
      if (val !== undefined) {
        out[key] = canonicalizeForDigest(val, ancestors, depth + 1);
      }
    }
    return out;
  } finally {
    ancestors.delete(value);
  }
}

export function computeAgentManifestDigest(manifest: GovernedAgentManifestEnvelope): string {
  const digestable: Record<string, unknown> = {};
  const ancestors = new WeakSet<object>([manifest as unknown as object]);
  for (const key of Object.keys(manifest).sort()) {
    if (MUTABLE_OR_DIGEST_AGENT_FIELDS.has(key)) {
      continue;
    }
    const value = (manifest as unknown as Record<string, unknown>)[key];
    if (value !== undefined) {
      digestable[key] = canonicalizeForDigest(value, ancestors, 1);
    }
  }
  return crypto.createHash("sha256").update(JSON.stringify(digestable)).digest("hex");
}

function scanSensitiveKeysAndValues(
  value: unknown,
  currentPath = "root",
  ancestors = new WeakSet<object>(),
  depth = 0
): string[] {
  const findings: string[] = [];
  if (depth > MAX_MANIFEST_SCAN_DEPTH) {
    findings.push(`manifest_depth_limit_exceeded:${currentPath}`);
    return findings;
  }
  if (typeof value === "string") {
    if (containsRawSecretPattern(value)) {
      findings.push(`forbidden_raw_secret:${currentPath}`);
    }
    return findings;
  }
  if (typeof value !== "object" || value === null) {
    return findings;
  }
  if (ancestors.has(value)) {
    findings.push(`cyclic_manifest_structure:${currentPath}`);
    return findings;
  }
  ancestors.add(value);
  try {
    if (Array.isArray(value)) {
      value.forEach((item, index) => {
        findings.push(
          ...scanSensitiveKeysAndValues(item, `${currentPath}[${index}]`, ancestors, depth + 1)
        );
      });
      return findings;
    }
    for (const [key, nested] of Object.entries(value as Record<string, unknown>)) {
      const lower = key.toLowerCase();
      if (key !== "requiredPermissions" && key !== "maxTokens") {
        if (
          FORBIDDEN_SECRET_KEY_FRAGMENTS.some((frag) => lower.includes(frag)) ||
          lower.includes("token")
        ) {
          findings.push(`forbidden_sensitive_field:${currentPath}.${key}`);
        }
      }
      findings.push(
        ...scanSensitiveKeysAndValues(nested, `${currentPath}.${key}`, ancestors, depth + 1)
      );
    }
    return findings;
  } finally {
    ancestors.delete(value);
  }
}

function validateUniqueStringList(
  value: unknown,
  fieldName: string,
  requireNonEmpty: boolean,
  errors: string[]
): void {
  if (!Array.isArray(value)) {
    errors.push(`invalid_${fieldName}_array`);
    return;
  }
  if (requireNonEmpty && value.length === 0) {
    errors.push(`empty_${fieldName}`);
    return;
  }
  const seen = new Set<string>();
  for (const item of value) {
    if (!isValidCanonicalReferenceId(item)) {
      errors.push(`invalid_${fieldName}_entry`);
      return;
    }
    if (seen.has(item)) {
      errors.push(`duplicate_${fieldName}_entry:${item}`);
    }
    seen.add(item);
  }
}

function validatePositiveInt(value: unknown, fieldName: string, errors: string[]): void {
  if (typeof value !== "number" || !Number.isSafeInteger(value) || value <= 0) {
    errors.push(`invalid_${fieldName}`);
  }
}

/**
 * Synchronous structural and schema-boundary validation for governed agent manifests.
 * Does NOT verify runtime prompt, model-profile, schema, or tool existence; use
 * `validateAgentManifest()` or `AgentCatalogRegistry` for authoritative validation.
 */
export function validateAgentManifestStructure(
  manifest: GovernedAgentManifestEnvelope
): AgentManifestValidationResult {
  if (typeof manifest !== "object" || manifest === null || Array.isArray(manifest)) {
    return { valid: false, errors: Object.freeze(["invalid_manifest_object"]) };
  }

  const record = manifest as unknown as Record<string, unknown>;
  const errors: string[] = [];

  for (const selfGrantField of FORBIDDEN_SELF_GRANT_FIELDS) {
    if (selfGrantField in record) {
      errors.push(`forbidden_self_grant_field:${selfGrantField}`);
    }
  }
  for (const key of Object.keys(record)) {
    if (!ALLOWED_TOP_LEVEL_AGENT_FIELDS.has(key) && !(FORBIDDEN_SELF_GRANT_FIELDS as readonly string[]).includes(key)) {
      errors.push(`unknown_agent_manifest_field:${key}`);
    }
  }
  errors.push(...scanSensitiveKeysAndValues(manifest, "manifest"));

  if (typeof manifest.id !== "string" || !AGENT_ID_REGEX.test(manifest.id)) {
    errors.push("invalid_agent_id");
  }
  if (typeof manifest.version !== "string" || !isValidSemver(manifest.version)) {
    errors.push("invalid_agent_semver");
  }
  if (typeof manifest.name !== "string" || !manifest.name.trim()) {
    errors.push("invalid_agent_name");
  }
  if (typeof manifest.description !== "string" || !manifest.description.trim()) {
    errors.push("missing_agent_description");
  }
  if (manifest.purpose !== undefined && (typeof manifest.purpose !== "string" || !manifest.purpose.trim())) {
    errors.push("invalid_agent_purpose");
  }

  validateUniqueStringList(manifest.capabilities, "capabilities", true, errors);
  validateUniqueStringList(manifest.requiredPermissions, "required_permissions", false, errors);
  validateUniqueStringList(manifest.allowedToolIds, "allowed_tool_ids", false, errors);

  if (typeof manifest.inputSchemaId !== "string" || !REF_REGEX.test(manifest.inputSchemaId)) {
    errors.push("invalid_input_schema_ref");
  }
  if (typeof manifest.outputSchemaId !== "string" || !REF_REGEX.test(manifest.outputSchemaId)) {
    errors.push("invalid_output_schema_ref");
  }
  if (typeof manifest.modelProfileRef !== "string" || !REF_REGEX.test(manifest.modelProfileRef)) {
    errors.push("missing_model_profile_ref");
  }
  if (typeof manifest.promptId !== "string" || !REF_REGEX.test(manifest.promptId)) {
    errors.push("missing_prompt_id");
  }
  if (typeof manifest.promptVersion !== "string" || !isValidSemver(manifest.promptVersion)) {
    errors.push("invalid_prompt_version");
  }

  validatePositiveInt(manifest.maxExecutionMs, "max_execution_ms", errors);
  validatePositiveInt(manifest.maxInputBytes, "max_input_bytes", errors);
  validatePositiveInt(manifest.maxOutputBytes, "max_output_bytes", errors);
  validatePositiveInt(manifest.maxTokens, "max_tokens", errors);
  validatePositiveInt(manifest.concurrencyBudget, "concurrency_budget", errors);

  if (
    manifest.evaluationSuiteRef !== undefined &&
    (typeof manifest.evaluationSuiteRef !== "string" || !REF_REGEX.test(manifest.evaluationSuiteRef))
  ) {
    errors.push("invalid_evaluation_suite_ref");
  }

  if (errors.length > 0) {
    return { valid: false, errors: Object.freeze(errors) };
  }

  const digest = computeAgentManifestDigest(manifest);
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
 * Full semantic and reference validation enforcing mandatory schema, model profile,
 * prompt, capability, permission, tool, and declared evaluation suite registries.
 */
export async function validateAgentManifest(
  manifest: GovernedAgentManifestEnvelope,
  ports: AgentManifestValidationPorts,
  options: { readonly requireApprovedPrompt?: boolean } = {}
): Promise<AgentManifestValidationResult> {
  const structural = validateAgentManifestStructure(manifest);
  if (!structural.valid) {
    return structural;
  }

  const errors: string[] = [];

  if (!ports || typeof ports.schemaRegistry?.hasSchema !== "function") {
    errors.push("dependency_resolver_unavailable:schemaRegistry");
  } else {
    for (const schemaId of [manifest.inputSchemaId, manifest.outputSchemaId]) {
      try {
        const exists = await ports.schemaRegistry.hasSchema(schemaId);
        if (!exists) {
          errors.push(`unknown_schema_reference:${schemaId}`);
        }
      } catch {
        errors.push(`dependency_resolver_unavailable:schema:${schemaId}`);
      }
    }
  }

  if (!ports || typeof ports.modelProfileRegistry?.getProfile !== "function") {
    errors.push("dependency_resolver_unavailable:modelProfileRegistry");
  } else {
    try {
      const profile = await ports.modelProfileRegistry.getProfile(manifest.modelProfileRef!);
      if (!profile) {
        errors.push(`unknown_model_profile:${manifest.modelProfileRef}`);
      } else if (profile.status !== "active") {
        errors.push(`disabled_model_profile:${manifest.modelProfileRef}`);
      } else if (manifest.maxTokens! > profile.maxOutputTokens) {
        errors.push(`max_tokens_exceeds_profile:${manifest.maxTokens}>${profile.maxOutputTokens}`);
      }
    } catch {
      errors.push(`dependency_resolver_unavailable:modelProfile:${manifest.modelProfileRef}`);
    }
  }

  if (!ports || typeof ports.promptRegistry?.getPrompt !== "function") {
    errors.push("dependency_resolver_unavailable:promptRegistry");
  } else {
    try {
      const prompt = await ports.promptRegistry.getPrompt(manifest.promptId!, manifest.promptVersion!);
      if (!prompt) {
        errors.push(`unknown_prompt_reference:${manifest.promptId}@${manifest.promptVersion}`);
      } else if (prompt.status === "deprecated") {
        errors.push(`deprecated_prompt_reference:${manifest.promptId}@${manifest.promptVersion}`);
      } else if (options.requireApprovedPrompt && prompt.status !== "approved") {
        errors.push(`unapproved_prompt_reference:${manifest.promptId}@${manifest.promptVersion}`);
      }
    } catch {
      errors.push(`dependency_resolver_unavailable:prompt:${manifest.promptId}`);
    }
  }

  if (!ports || typeof ports.capabilityCatalog?.hasCapability !== "function") {
    errors.push("dependency_resolver_unavailable:capabilityCatalog");
  } else {
    for (const cap of manifest.capabilities) {
      try {
        if (!(await ports.capabilityCatalog.hasCapability(cap))) {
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
        if (!(await ports.permissionCatalog.hasPermission(perm))) {
          errors.push(`unknown_permission:${perm}`);
        }
      } catch {
        errors.push(`dependency_resolver_unavailable:permission:${perm}`);
      }
    }
  }

  if (!ports || typeof ports.toolCatalog?.hasTool !== "function") {
    errors.push("dependency_resolver_unavailable:toolCatalog");
  } else {
    for (const toolId of manifest.allowedToolIds) {
      try {
        if (!(await ports.toolCatalog.hasTool(toolId))) {
          errors.push(`undeclared_tool_in_catalog:${toolId}`);
        }
      } catch {
        errors.push(`dependency_resolver_unavailable:tool:${toolId}`);
      }
    }
  }

  if (manifest.evaluationSuiteRef !== undefined) {
    if (!ports || typeof ports.evaluationSuiteRegistry?.hasSuite !== "function") {
      errors.push("dependency_resolver_unavailable:evaluationSuiteRegistry");
    } else {
      try {
        const ok = await ports.evaluationSuiteRegistry.hasSuite(
          manifest.evaluationSuiteRef,
          manifest.id,
          manifest.version
        );
        if (!ok) {
          errors.push(`unknown_evaluation_suite:${manifest.evaluationSuiteRef}`);
        }
      } catch {
        errors.push(`dependency_resolver_unavailable:evaluationSuite:${manifest.evaluationSuiteRef}`);
      }
    }
  }

  return {
    valid: errors.length === 0,
    errors: Object.freeze(errors),
    digest: errors.length === 0 ? structural.digest : undefined,
  };
}
