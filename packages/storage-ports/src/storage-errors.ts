import crypto from "node:crypto";

export type StorageErrorCode =
  | "tenant_scope_required"
  | "tenant_scope_mismatch"
  | "invalid_tenant_context"
  | "unauthorized_access"
  | "not_found"
  | "conflict"
  | "version_conflict"
  | "duplicate_id"
  | "validation_failed"
  | "invalid_query"
  | "adapter_not_initialized"
  | "adapter_disposed"
  | "unsupported_capability"
  | "transaction_aborted"
  | "idempotency_conflict"
  | "idempotency_in_progress"
  | "audit_failed"
  | "task_not_found"
  | "task_conflict"
  | "task_cancelled"
  | "task_handler_not_registered"
  | "secret_payload_forbidden";

export class StorageError extends Error {
  readonly code: StorageErrorCode;
  readonly reason: string;
  readonly entityId?: string;

  constructor(code: StorageErrorCode, reason: string, entityId?: string) {
    super(`${code}:${reason}`);
    this.name = "StorageError";
    this.code = code;
    this.reason = reason;
    if (entityId !== undefined) {
      this.entityId = entityId;
    }
  }
}

const MAX_STORAGE_DEPTH = 16;
const FORBIDDEN_SECRET_KEYS = new Set([
  "password",
  "secret",
  "token",
  "accesstoken",
  "access_token",
  "refreshtoken",
  "refresh_token",
  "apikey",
  "api_key",
  "credential",
  "credentials",
  "privatekey",
  "private_key",
  "authorization",
  "bearer",
]);

function isPlainPrototype(value: object): boolean {
  const proto = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

/**
 * Safely clones and validates plain JSON-compatible storage payloads while rejecting
 * Proxy traps, accessor properties, symbols, cycles, excessive nesting, and raw secrets
 * when configured.
 */
export function clonePlainStorageValue<T>(
  value: T,
  options: { readonly rejectSecrets?: boolean } = {}
): T {
  const seen = new WeakSet<object>();

  const walk = (node: unknown, depth: number): unknown => {
    if (depth > MAX_STORAGE_DEPTH) {
      throw new StorageError("validation_failed", "storage_payload_too_deep");
    }
    if (
      node === null ||
      node === undefined ||
      typeof node === "string" ||
      typeof node === "number" ||
      typeof node === "boolean"
    ) {
      if (typeof node === "number" && !Number.isFinite(node)) {
        throw new StorageError("validation_failed", "non_finite_number_forbidden");
      }
      if (
        options.rejectSecrets &&
        typeof node === "string" &&
        /(?:^|\s)(?:bearer|basic)\s+[a-z0-9._~+/-]{6,}|(?:^|\s)(?:sk-[a-z0-9]{10,}|ghp_[a-z0-9]{10,})/i.test(
          node.trim()
        )
      ) {
        throw new StorageError("secret_payload_forbidden", "raw_credential_token_forbidden");
      }
      return node;
    }
    if (typeof node !== "object") {
      throw new StorageError("validation_failed", `unsupported_storage_value_type:${typeof node}`);
    }
    if (node instanceof Uint8Array) {
      return new Uint8Array(node);
    }

    let ownKeys: Array<string | symbol>;
    try {
      ownKeys = Reflect.ownKeys(node);
    } catch {
      throw new StorageError("validation_failed", "invalid_storage_proxy_object");
    }
    if (seen.has(node)) {
      throw new StorageError("validation_failed", "cyclic_storage_payload_forbidden");
    }
    seen.add(node);

    let isArr = false;
    try {
      isArr = Array.isArray(node);
    } catch {
      throw new StorageError("validation_failed", "invalid_storage_proxy_object");
    }

    if (isArr) {
      const len = (node as unknown[]).length;
      const outArr: unknown[] = [];
      for (let i = 0; i < len; i += 1) {
        const desc = Object.getOwnPropertyDescriptor(node, i);
        if (desc && (desc.get || desc.set)) {
          throw new StorageError("validation_failed", "accessor_property_forbidden");
        }
        outArr.push(walk(desc ? desc.value : undefined, depth + 1));
      }
      seen.delete(node);
      return outArr;
    }

    if (!isPlainPrototype(node)) {
      throw new StorageError("validation_failed", "non_plain_storage_object_forbidden");
    }

    const outObj: Record<string, unknown> = {};
    for (const k of ownKeys) {
      if (typeof k === "symbol") {
        throw new StorageError("validation_failed", "symbol_property_forbidden");
      }
      if (k === "__proto__" || k === "constructor" || k === "prototype") {
        continue;
      }
      const desc = Object.getOwnPropertyDescriptor(node, k);
      if (!desc) {
        continue;
      }
      if (desc.get || desc.set || !desc.enumerable) {
        throw new StorageError("validation_failed", "accessor_or_non_enumerable_forbidden");
      }
      if (options.rejectSecrets && FORBIDDEN_SECRET_KEYS.has(k.trim().toLowerCase())) {
        throw new StorageError("secret_payload_forbidden", `secret_field_forbidden:${k}`);
      }
      outObj[k] = walk(desc.value, depth + 1);
    }
    seen.delete(node);
    return outObj;
  };

  return walk(value, 0) as T;
}

/**
 * Recursively freezes a cloned plain value so callers cannot mutate shared or returned snapshots.
 */
export function deepFreezeStorageValue<T>(value: T): T {
  if (typeof value !== "object" || value === null || value instanceof Uint8Array) {
    return value;
  }
  for (const key of Object.keys(value)) {
    const child = (value as Record<string, unknown>)[key];
    deepFreezeStorageValue(child);
  }
  return Object.freeze(value);
}

/**
 * Computes deterministic SHA-256 hex digest over sorted plain JSON structures.
 */
export function computeCanonicalStorageDigest(value: unknown): string {
  const canonicalize = (node: unknown): unknown => {
    if (node === null || typeof node !== "object") {
      return node;
    }
    if (node instanceof Uint8Array) {
      return Array.from(node);
    }
    if (Array.isArray(node)) {
      return node.map((item) => canonicalize(item));
    }
    const sorted: Record<string, unknown> = {};
    for (const k of Object.keys(node).sort()) {
      const v = (node as Record<string, unknown>)[k];
      if (v !== undefined) {
        sorted[k] = canonicalize(v);
      }
    }
    return sorted;
  };

  return crypto
    .createHash("sha256")
    .update(JSON.stringify(canonicalize(clonePlainStorageValue(value))))
    .digest("hex");
}

/**
 * Redacts potential bearer/basic/secret tokens from stored error or audit reason strings.
 */
export function sanitizeStorageFailureMessage(raw: string): string {
  const firstLine = (raw || "").split(/[\r\n]/)[0] ?? "";
  const redacted = firstLine
    .replace(/(bearer\s+)[A-Za-z0-9._-]+/gi, "$1[REDACTED]")
    .replace(/(basic\s+)[A-Za-z0-9+/=]+/gi, "$1[REDACTED]")
    .replace(/(token|secret|password|apikey|api_key|credential)\s*[:=]\s*\S+/gi, "$1=[REDACTED]");
  const trimmed = redacted.trim();
  if (!trimmed) {
    return "storage_operation_failed";
  }
  return trimmed.length <= 160 ? trimmed : `${trimmed.slice(0, 157)}...`;
}
