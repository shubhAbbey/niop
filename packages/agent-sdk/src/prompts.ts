import crypto from "node:crypto";
import { isValidSemver } from "./semver.js";

export type PromptStatus = "draft" | "approved" | "deprecated";
export type ModelProfileStatus = "active" | "disabled";

export interface PromptTemplateDefinition {
  readonly promptId: string;
  readonly version: string;
  readonly systemInstruction: string;
  readonly status: PromptStatus;
  readonly contentDigest?: string;
}

export interface PromptRegistryPort {
  getPrompt(
    promptId: string,
    version: string
  ): PromptTemplateDefinition | undefined | Promise<PromptTemplateDefinition | undefined>;
}

export interface ModelProfileDefinition {
  readonly id: string;
  readonly providerId: string;
  readonly modelVersion: string;
  readonly mode: "live" | "mock";
  readonly maxOutputTokens: number;
  readonly status: ModelProfileStatus;
}

export interface ModelProfileRegistryPort {
  getProfile(
    profileRef: string
  ): ModelProfileDefinition | undefined | Promise<ModelProfileDefinition | undefined>;
}

export interface SchemaFieldRule {
  readonly type: "string" | "number" | "boolean" | "object" | "array";
  readonly required?: boolean;
  readonly minLength?: number;
  readonly maxLength?: number;
  readonly enumValues?: readonly (string | number | boolean)[];
  readonly properties?: Readonly<Record<string, SchemaFieldRule>>;
  readonly allowAdditionalProperties?: boolean;
  readonly itemRule?: SchemaFieldRule;
  readonly maxItems?: number;
}

export interface AgentPayloadSchemaDefinition {
  readonly schemaId: string;
  readonly root: SchemaFieldRule;
}

export interface AgentSchemaValidationResult {
  readonly valid: boolean;
  readonly errors: readonly string[];
}

export interface JsonSchemaRegistryPort {
  hasSchema(schemaId: string): boolean | Promise<boolean>;
  validate(
    schemaId: string,
    payload: unknown
  ): AgentSchemaValidationResult | Promise<AgentSchemaValidationResult>;
}

const RAW_SECRET_PREFIXES = ["sk-", "ghp_", "xoxb-", "bearer "];

export function containsRawSecretPattern(text: string): boolean {
  const lower = text.trim().toLowerCase();
  return RAW_SECRET_PREFIXES.some((prefix) => lower.includes(prefix));
}

export function computePromptDigest(
  definition: Pick<PromptTemplateDefinition, "promptId" | "version" | "systemInstruction">
): string {
  const canonical = JSON.stringify({
    promptId: definition.promptId,
    systemInstruction: definition.systemInstruction,
    version: definition.version,
  });
  return crypto.createHash("sha256").update(canonical).digest("hex");
}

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

/**
 * Process-local in-memory prompt registry enforcing immutable approved prompt versions
 * and canonical content digests under ADR-008 Option A.
 */
export class InMemoryPromptRegistry implements PromptRegistryPort {
  private readonly prompts = new Map<string, PromptTemplateDefinition>();

  private static key(promptId: string, version: string): string {
    return `${promptId}@${version}`;
  }

  registerPrompt(definition: PromptTemplateDefinition): PromptTemplateDefinition {
    if (
      typeof definition.promptId !== "string" ||
      !definition.promptId.trim() ||
      !isValidSemver(definition.version) ||
      typeof definition.systemInstruction !== "string" ||
      !definition.systemInstruction.trim()
    ) {
      throw new Error("invalid_prompt_definition");
    }
    if (containsRawSecretPattern(definition.systemInstruction)) {
      throw new Error("forbidden_secret_in_prompt");
    }
    const key = InMemoryPromptRegistry.key(definition.promptId, definition.version);
    if (this.prompts.has(key)) {
      throw new Error("duplicate_prompt_version");
    }

    const expectedDigest = computePromptDigest(definition);
    if (definition.contentDigest !== undefined && definition.contentDigest !== expectedDigest) {
      throw new Error("prompt_digest_mismatch");
    }

    const stored: PromptTemplateDefinition = deepFreeze({
      promptId: definition.promptId,
      version: definition.version,
      systemInstruction: definition.systemInstruction,
      status: definition.status,
      contentDigest: expectedDigest,
    });
    this.prompts.set(key, stored);
    return deepFreeze(structuredClone(stored));
  }

  approvePrompt(promptId: string, version: string): PromptTemplateDefinition {
    const key = InMemoryPromptRegistry.key(promptId, version);
    const existing = this.prompts.get(key);
    if (!existing) {
      throw new Error("prompt_not_found");
    }
    if (existing.status === "deprecated") {
      throw new Error("prompt_deprecated");
    }
    const updated: PromptTemplateDefinition = deepFreeze({
      ...existing,
      status: "approved",
    });
    this.prompts.set(key, updated);
    return deepFreeze(structuredClone(updated));
  }

  deprecatePrompt(promptId: string, version: string): PromptTemplateDefinition {
    const key = InMemoryPromptRegistry.key(promptId, version);
    const existing = this.prompts.get(key);
    if (!existing) {
      throw new Error("prompt_not_found");
    }
    const updated: PromptTemplateDefinition = deepFreeze({
      ...existing,
      status: "deprecated",
    });
    this.prompts.set(key, updated);
    return deepFreeze(structuredClone(updated));
  }

  getPrompt(promptId: string, version: string): PromptTemplateDefinition | undefined {
    const stored = this.prompts.get(InMemoryPromptRegistry.key(promptId, version));
    return stored ? deepFreeze(structuredClone(stored)) : undefined;
  }
}

/**
 * Provider-neutral model profile registry mapping profile IDs to provider capabilities,
 * token ceilings, active state, and explicit live/mock mode under ADR-008 Option A.
 */
export class InMemoryModelProfileRegistry implements ModelProfileRegistryPort {
  private readonly profiles = new Map<string, ModelProfileDefinition>();

  registerProfile(profile: ModelProfileDefinition): ModelProfileDefinition {
    if (
      typeof profile.id !== "string" ||
      !profile.id.trim() ||
      typeof profile.providerId !== "string" ||
      !profile.providerId.trim() ||
      typeof profile.modelVersion !== "string" ||
      !profile.modelVersion.trim() ||
      (profile.mode !== "live" && profile.mode !== "mock") ||
      !Number.isInteger(profile.maxOutputTokens) ||
      profile.maxOutputTokens <= 0
    ) {
      throw new Error("invalid_model_profile");
    }
    if (this.profiles.has(profile.id)) {
      throw new Error("duplicate_model_profile");
    }
    const stored = deepFreeze(structuredClone(profile));
    this.profiles.set(profile.id, stored);
    return deepFreeze(structuredClone(stored));
  }

  setProfileStatus(profileRef: string, status: ModelProfileStatus): ModelProfileDefinition {
    const existing = this.profiles.get(profileRef);
    if (!existing) {
      throw new Error("model_profile_not_found");
    }
    const updated = deepFreeze({ ...existing, status });
    this.profiles.set(profileRef, updated);
    return deepFreeze(structuredClone(updated));
  }

  getProfile(profileRef: string): ModelProfileDefinition | undefined {
    const stored = this.profiles.get(profileRef);
    return stored ? deepFreeze(structuredClone(stored)) : undefined;
  }
}

const MAX_SCHEMA_VALIDATION_DEPTH = 64;

function validateValueAgainstRule(
  value: unknown,
  rule: SchemaFieldRule,
  path: string,
  errors: string[],
  ancestors = new WeakSet<object>(),
  depth = 0
): void {
  if (depth > MAX_SCHEMA_VALIDATION_DEPTH) {
    errors.push(`${path}:max_depth_exceeded`);
    return;
  }
  if (rule.type === "string") {
    if (typeof value !== "string") {
      errors.push(`${path}:expected_string`);
      return;
    }
    if (rule.minLength !== undefined && value.length < rule.minLength) {
      errors.push(`${path}:min_length`);
    }
    if (rule.maxLength !== undefined && value.length > rule.maxLength) {
      errors.push(`${path}:max_length`);
    }
    if (rule.enumValues && !rule.enumValues.includes(value)) {
      errors.push(`${path}:enum_mismatch`);
    }
    return;
  }

  if (rule.type === "number") {
    if (typeof value !== "number" || !Number.isFinite(value)) {
      errors.push(`${path}:expected_finite_number`);
      return;
    }
    if (rule.enumValues && !rule.enumValues.includes(value)) {
      errors.push(`${path}:enum_mismatch`);
    }
    return;
  }

  if (rule.type === "boolean") {
    if (typeof value !== "boolean") {
      errors.push(`${path}:expected_boolean`);
      return;
    }
    if (rule.enumValues && !rule.enumValues.includes(value)) {
      errors.push(`${path}:enum_mismatch`);
    }
    return;
  }

  if (rule.type === "array") {
    if (!Array.isArray(value)) {
      errors.push(`${path}:expected_array`);
      return;
    }
    if (ancestors.has(value)) {
      errors.push(`${path}:cyclic_reference`);
      return;
    }
    if (rule.maxItems !== undefined && value.length > rule.maxItems) {
      errors.push(`${path}:max_items`);
    }
    if (rule.itemRule) {
      ancestors.add(value);
      try {
        value.forEach((item, index) => {
          validateValueAgainstRule(item, rule.itemRule!, `${path}[${index}]`, errors, ancestors, depth + 1);
        });
      } finally {
        ancestors.delete(value);
      }
    }
    return;
  }

  if (typeof value !== "object" || value === null || Array.isArray(value)) {
    errors.push(`${path}:expected_object`);
    return;
  }
  if (ancestors.has(value)) {
    errors.push(`${path}:cyclic_reference`);
    return;
  }

  ancestors.add(value);
  try {
    const record = value as Record<string, unknown>;
    const propRules = rule.properties ?? {};
    for (const [key, childRule] of Object.entries(propRules)) {
      const childValue = record[key];
      if (childValue === undefined) {
        if (childRule.required) {
          errors.push(`${path}.${key}:required`);
        }
        continue;
      }
      validateValueAgainstRule(childValue, childRule, `${path}.${key}`, errors, ancestors, depth + 1);
    }

    if (rule.allowAdditionalProperties === false) {
      for (const key of Object.keys(record)) {
        if (!(key in propRules)) {
          errors.push(`${path}.${key}:additional_property_forbidden`);
        }
      }
    }
  } finally {
    ancestors.delete(value);
  }
}

/**
 * Strict fail-closed in-memory schema validator for agent inputs and structured outputs.
 */
export class InMemoryJsonSchemaRegistry implements JsonSchemaRegistryPort {
  private readonly schemas = new Map<string, AgentPayloadSchemaDefinition>();

  constructor(initialSchemas: readonly AgentPayloadSchemaDefinition[] = []) {
    for (const schema of initialSchemas) {
      this.registerSchema(schema);
    }
  }

  registerSchema(definition: AgentPayloadSchemaDefinition): void {
    if (typeof definition.schemaId !== "string" || !definition.schemaId.trim()) {
      throw new Error("invalid_schema_definition");
    }
    if (this.schemas.has(definition.schemaId)) {
      throw new Error("duplicate_schema_definition");
    }
    this.schemas.set(definition.schemaId, deepFreeze(structuredClone(definition)));
  }

  hasSchema(schemaId: string): boolean {
    return this.schemas.has(schemaId);
  }

  validate(schemaId: string, payload: unknown): AgentSchemaValidationResult {
    const definition = this.schemas.get(schemaId);
    if (!definition) {
      return { valid: false, errors: Object.freeze([`unknown_schema:${schemaId}`]) };
    }
    const errors: string[] = [];
    validateValueAgainstRule(payload, definition.root, "$", errors);
    return {
      valid: errors.length === 0,
      errors: Object.freeze(errors),
    };
  }
}
