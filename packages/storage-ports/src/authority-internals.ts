import type { DetailedTenantContextResolverPort } from "@niop/authorization";
import type {
  FencedAuthorizationServicePort,
  Identifier,
  PolicyEvaluationContext,
  Principal,
  SyncAuthorizationFencingOracle,
  SyncIdentityFencingOracle,
  TenantContext,
} from "@niop/core-contracts";
import type {
  SystemWorkerAuthority,
  SystemWorkerAuthorityVerifier,
  SystemWorkerHandle,
  SystemWorkerIdentity,
  TenantContextAuthorityVerifier,
  TrustedTenantScope,
  TrustedTenantScopeAuthority,
} from "./storage-contracts.js";
import { StorageError, clonePlainStorageValue, deepFreezeStorageValue } from "./storage-errors.js";

/**
 * Package-internal trusted composition authority controls.
 * Never re-exported from `@niop/storage-ports` public barrel (`src/index.ts`),
 * excluded from public `.d.ts` files, and excluded from published npm tarballs.
 */
export interface ManagedTenantScopeAuthority extends TrustedTenantScopeAuthority {
  deactivate(): void;
}

export type AsyncScopeMembershipVerifier = (
  tenantContext: TenantContext,
  rawContextSnapshot: Readonly<Record<string, unknown>>
) => Promise<{ readonly valid: true; readonly tenantContext: TenantContext } | { readonly valid: false; readonly reasonCode: string }>;

interface SealedScopeSnapshot {
  readonly tenantId: Identifier;
  readonly actorId: Identifier;
  readonly channel: string;
  readonly correlationId: Identifier;
  readonly tenantContext: TenantContext;
  readonly rawContextSnapshot: Record<string, unknown>;
  readonly authority: TrustedTenantScopeAuthority;
}

interface SealedAuthorityRecord {
  readonly authorityName: string;
  readonly verify: TenantContextAuthorityVerifier;
  deactivated: boolean;
}

const sealedAuthorities = new WeakMap<object, SealedAuthorityRecord>();
const sealedStorageScopes = new WeakMap<object, SealedScopeSnapshot>();
const asyncMembershipRevalidators = new WeakMap<object, AsyncScopeMembershipVerifier>();

/**
 * Package-internal hook attaching an async live-membership revalidator to a sealed
 * tenant authority. Never exported from `@niop/storage-ports` public entry point.
 */
export function registerAsyncMembershipRevalidator(
  authority: TrustedTenantScopeAuthority,
  verifier: AsyncScopeMembershipVerifier
): void {
  if (!sealedAuthorities.has(authority) || typeof verifier !== "function") {
    throw new StorageError("invalid_tenant_context", "accepted_tenant_authority_required");
  }
  asyncMembershipRevalidators.set(authority, verifier);
}

function validateVerifiedTenantContext(
  rawContext: unknown,
  verified: unknown
): { readonly safeContext: TenantContext; readonly rawSnapshot: Record<string, unknown> } {
  if (typeof rawContext !== "object" || rawContext === null || Array.isArray(rawContext)) {
    throw new StorageError("invalid_tenant_context", "tenant_context_required");
  }
  const rawSnapshot = deepFreezeStorageValue(
    clonePlainStorageValue(rawContext as Record<string, unknown>)
  );
  if (typeof verified !== "object" || verified === null || Array.isArray(verified)) {
    throw new StorageError("invalid_tenant_context", "unverified_or_incomplete_tenant_context");
  }
  const safeVerified = clonePlainStorageValue(verified as Record<string, unknown>);
  if (
    typeof safeVerified.tenantId !== "string" ||
    !safeVerified.tenantId.trim() ||
    typeof safeVerified.actorId !== "string" ||
    !safeVerified.actorId.trim() ||
    typeof safeVerified.channel !== "string" ||
    !safeVerified.channel.trim() ||
    typeof safeVerified.correlationId !== "string" ||
    !safeVerified.correlationId.trim()
  ) {
    throw new StorageError("invalid_tenant_context", "unverified_or_incomplete_tenant_context");
  }
  if (typeof rawSnapshot.tenantId === "string" && rawSnapshot.tenantId !== safeVerified.tenantId) {
    throw new StorageError("tenant_scope_mismatch", "candidate_tenant_context_mismatch");
  }
  const rawRoles = Array.isArray(safeVerified.roles)
    ? safeVerified.roles.filter((r): r is string => typeof r === "string" && r.trim().length > 0)
    : [];

  return {
    rawSnapshot,
    safeContext: Object.freeze({
      tenantId: safeVerified.tenantId,
      actorId: safeVerified.actorId,
      roles: Object.freeze<string[]>(rawRoles) as string[],
      channel: safeVerified.channel,
      correlationId: safeVerified.correlationId,
    }),
  };
}

/**
 * Trusted composition-only factory creating an isolated `TrustedTenantScopeAuthority`.
 * Restricted to package-internal composition boundaries.
 */
export function createTenantScopeAuthority(options: {
  readonly authorityName: string;
  readonly verify: TenantContextAuthorityVerifier;
}): ManagedTenantScopeAuthority {
  if (
    !options ||
    typeof options.authorityName !== "string" ||
    !options.authorityName.trim() ||
    typeof options.verify !== "function"
  ) {
    throw new StorageError("invalid_tenant_context", "authoritative_verifier_required");
  }
  const authorityName = options.authorityName.trim();
  const verify = options.verify;
  const authRecord: SealedAuthorityRecord = {
    authorityName,
    verify,
    deactivated: false,
  };

  const authority: ManagedTenantScopeAuthority = Object.freeze({
    authorityName,
    deactivate(): void {
      authRecord.deactivated = true;
    },
    issueScope(rawContext: unknown): TrustedTenantScope {
      if (authRecord.deactivated) {
        throw new StorageError("invalid_tenant_context", "tenant_authority_deactivated");
      }
      const verified = verify(rawContext);
      const { safeContext, rawSnapshot } = validateVerifiedTenantContext(rawContext, verified);
      const handle: TrustedTenantScope = Object.freeze({
        tenantId: safeContext.tenantId,
        actorId: safeContext.actorId,
        correlationId: safeContext.correlationId,
      });
      sealedStorageScopes.set(
        handle,
        Object.freeze({
          tenantId: safeContext.tenantId,
          actorId: safeContext.actorId,
          channel: safeContext.channel,
          correlationId: safeContext.correlationId,
          tenantContext: safeContext,
          rawContextSnapshot: rawSnapshot,
          authority,
        })
      );
      return handle;
    },
  });

  sealedAuthorities.set(authority, authRecord);
  return authority;
}

export function isSealedTenantAuthority(candidate: unknown): candidate is TrustedTenantScopeAuthority {
  return typeof candidate === "object" && candidate !== null && sealedAuthorities.has(candidate);
}

function readTrustedStorageScope(scope: unknown): SealedScopeSnapshot | undefined {
  if (typeof scope !== "object" || scope === null) {
    return undefined;
  }
  return sealedStorageScopes.get(scope);
}

/**
 * Validates and unwraps a genuine `WeakMap`-sealed `TrustedTenantScope` against an
 * explicit mandatory `acceptedAuthority`. Fails closed if either scope or acceptedAuthority
 * is missing, deactivated, tampered, or minted by a different issuer.
 */
export function resolveAuthoritativeTenantScope(
  scope: unknown,
  options: { readonly acceptedAuthority: TrustedTenantScopeAuthority }
): { readonly tenantId: Identifier; readonly actorId: Identifier; readonly correlationId: Identifier } {
  if (
    !options ||
    typeof options.acceptedAuthority !== "object" ||
    options.acceptedAuthority === null ||
    !sealedAuthorities.has(options.acceptedAuthority)
  ) {
    throw new StorageError("invalid_tenant_context", "accepted_tenant_authority_required");
  }
  const authRecord = sealedAuthorities.get(options.acceptedAuthority)!;
  if (authRecord.deactivated) {
    throw new StorageError("invalid_tenant_context", "tenant_authority_deactivated");
  }
  if (typeof scope !== "object" || scope === null || Array.isArray(scope)) {
    throw new StorageError("invalid_tenant_context", "trusted_tenant_scope_required");
  }
  const sealed = readTrustedStorageScope(scope);
  if (!sealed) {
    throw new StorageError("invalid_tenant_context", "trusted_tenant_scope_required");
  }
  const tenantDesc = Reflect.getOwnPropertyDescriptor(scope, "tenantId");
  const candidateTenant = tenantDesc && "value" in tenantDesc ? tenantDesc.value : undefined;
  if (candidateTenant !== sealed.tenantId) {
    throw new StorageError("tenant_scope_mismatch", "tenant_scope_tampered");
  }
  if (sealed.authority !== options.acceptedAuthority) {
    throw new StorageError("invalid_tenant_context", "untrusted_scope_authority");
  }
  return {
    tenantId: sealed.tenantId,
    actorId: sealed.actorId,
    correlationId: sealed.correlationId,
  };
}

/**
 * Revalidates both authority liveness and live context validity prior to async worker dispatch.
 */
export function revalidateSealedScope(
  scope: unknown,
  acceptedAuthority: TrustedTenantScopeAuthority
): { readonly valid: true; readonly tenantContext: TenantContext } | { readonly valid: false; readonly reasonCode: string } {
  try {
    resolveAuthoritativeTenantScope(scope, { acceptedAuthority });
    const sealed = readTrustedStorageScope(scope)!;
    const authRecord = sealedAuthorities.get(acceptedAuthority)!;
    const reverified = authRecord.verify(sealed.rawContextSnapshot);
    const { safeContext } = validateVerifiedTenantContext(sealed.rawContextSnapshot, reverified);
    if (safeContext.tenantId !== sealed.tenantId || safeContext.actorId !== sealed.actorId) {
      return { valid: false, reasonCode: "tenant_authority_context_changed" };
    }
    return { valid: true, tenantContext: safeContext };
  } catch (err) {
    return {
      valid: false,
      reasonCode: err instanceof StorageError ? err.reason : "tenant_authority_invalidated",
    };
  }
}

/**
 * Revalidates both synchronous sealed authority liveness and any registered async
 * membership verifier (such as live `DetailedTenantContextResolverPort` checks).
 */
export async function revalidateSealedScopeAsync(
  scope: unknown,
  acceptedAuthority: TrustedTenantScopeAuthority
): Promise<
  | { readonly valid: true; readonly tenantContext: TenantContext }
  | { readonly valid: false; readonly reasonCode: string }
> {
  const syncResult = revalidateSealedScope(scope, acceptedAuthority);
  if (!syncResult.valid) {
    return syncResult;
  }
  const asyncVerifier = asyncMembershipRevalidators.get(acceptedAuthority);
  if (!asyncVerifier) {
    return syncResult;
  }
  try {
    const sealed = readTrustedStorageScope(scope)!;
    const asyncResult = await asyncVerifier(syncResult.tenantContext, sealed.rawContextSnapshot);
    if (!asyncResult || asyncResult.valid !== true) {
      return {
        valid: false,
        reasonCode:
          asyncResult && typeof asyncResult.reasonCode === "string" && asyncResult.reasonCode.trim()
            ? asyncResult.reasonCode
            : "membership_revoked",
      };
    }
    if (
      asyncResult.tenantContext.tenantId !== sealed.tenantId ||
      asyncResult.tenantContext.actorId !== sealed.actorId
    ) {
      return { valid: false, reasonCode: "tenant_authority_context_changed" };
    }
    return { valid: true, tenantContext: asyncResult.tenantContext };
  } catch (err) {
    return {
      valid: false,
      reasonCode: err instanceof StorageError ? err.reason : "membership_revalidation_failed",
    };
  }
}

interface SealedSystemWorker {
  readonly workerId: Identifier;
  readonly tenantId?: Identifier;
  readonly installationRef?: string;
  readonly provisionedSubject?: string;
  readonly provisionedProvider?: string;
  readonly provisionedEpoch: number;
  readonly roles: readonly string[];
  readonly correlationId: Identifier;
  readonly authority: SystemWorkerAuthority;
}

interface SealedWorkerAuthorityRecord {
  readonly verify: SystemWorkerAuthorityVerifier;
  deactivated: boolean;
  revocationEpoch: number;
  readonly workerRevocationEpochs: Map<string, number>;
}

export type SystemWorkerOperationName =
  | "outbox.claim"
  | "outbox.mark_dispatched"
  | "outbox.mark_failed"
  | "queue.claim"
  | "queue.ack"
  | "queue.nack";

export interface SystemWorkerLiveAuthRequest {
  readonly operation: SystemWorkerOperationName;
  readonly permission: string;
  readonly resourceType: "system_outbox_worker" | "system_queue_worker";
  readonly resourceId: Identifier;
  readonly requiredRole: "system_outbox_worker" | "system_queue_worker";
  readonly handle: SystemWorkerHandle;
  readonly sealed: SealedSystemWorker;
}

export type SystemWorkerLiveAuthorizer = (
  request: SystemWorkerLiveAuthRequest
) => Promise<
  | { readonly allowed: true; readonly workerId: Identifier; readonly correlationId: Identifier }
  | { readonly allowed: false; readonly reasonCode: string; readonly tenantId?: Identifier }
>;

export interface WorkerAuthorizationStageSnapshot {
  readonly sealed: SealedSystemWorker;
  readonly opEpoch: number;
  readonly opAuthRev?: number;
  readonly opIdentityRev?: number;
  readonly evalContext?: PolicyEvaluationContext;
  readonly tenantId?: Identifier;
}

const sealedSystemWorkerAuthorities = new WeakMap<object, SealedWorkerAuthorityRecord>();
const sealedSystemWorkers = new WeakMap<object, SealedSystemWorker>();
const systemWorkerLiveAuthorizers = new WeakMap<object, SystemWorkerLiveAuthorizer>();
const systemWorkerFencingCoordinators = new WeakMap<object, AuthoritativeWorkerSecurityAuthority>();

export function registerSystemWorkerLiveAuthorizer(
  authority: SystemWorkerAuthority,
  authorizer: SystemWorkerLiveAuthorizer
): void {
  if (!sealedSystemWorkerAuthorities.has(authority) || typeof authorizer !== "function") {
    throw new StorageError("unauthorized_access", "system_worker_authority_not_configured");
  }
  systemWorkerLiveAuthorizers.set(authority, authorizer);
}

export function bumpWorkerAuthorityRevocationEpoch(authority: SystemWorkerAuthority | undefined): void {
  if (!authority) {
    return;
  }
  const rec = sealedSystemWorkerAuthorities.get(authority);
  if (rec) {
    rec.revocationEpoch += 1;
  }
}

export interface ManagedSystemWorkerAuthority extends SystemWorkerAuthority {
  deactivate(): void;
}

function validateSystemWorker(rawWorker: unknown, verified: unknown): SystemWorkerIdentity {
  if (typeof rawWorker !== "object" || rawWorker === null || Array.isArray(rawWorker)) {
    throw new StorageError("unauthorized_access", "system_worker_context_required");
  }
  if (typeof verified !== "object" || verified === null || Array.isArray(verified)) {
    throw new StorageError("unauthorized_access", "unverified_system_worker");
  }
  const safe = clonePlainStorageValue(verified as Record<string, unknown>);
  if (
    typeof safe.workerId !== "string" ||
    !safe.workerId.trim() ||
    typeof safe.correlationId !== "string" ||
    !safe.correlationId.trim() ||
    !Array.isArray(safe.roles)
  ) {
    throw new StorageError("unauthorized_access", "incomplete_system_worker_identity");
  }
  const roles = safe.roles.filter((r): r is string => typeof r === "string" && r.trim().length > 0);
  if (!roles.includes("system_outbox_worker") && !roles.includes("system_queue_worker")) {
    throw new StorageError("unauthorized_access", "missing_system_worker_privilege");
  }
  return Object.freeze({
    workerId: safe.workerId,
    roles: Object.freeze(roles),
    correlationId: safe.correlationId,
  });
}

/**
 * Trusted composition-only factory for creating an isolated `SystemWorkerAuthority`.
 * Not exposed from `@niop/storage-ports` public entry point.
 */
export function createSystemWorkerAuthority(options: {
  readonly workerSystemName: string;
  readonly verifyWorker: SystemWorkerAuthorityVerifier;
}): ManagedSystemWorkerAuthority {
  if (
    !options ||
    typeof options.workerSystemName !== "string" ||
    !options.workerSystemName.trim() ||
    typeof options.verifyWorker !== "function"
  ) {
    throw new StorageError("unauthorized_access", "system_worker_verifier_required");
  }
  const verify = options.verifyWorker;
  const record: SealedWorkerAuthorityRecord = {
    verify,
    deactivated: false,
    revocationEpoch: 0,
    workerRevocationEpochs: new Map(),
  };
  const authority: ManagedSystemWorkerAuthority = Object.freeze({
    workerSystemName: options.workerSystemName.trim(),
    deactivate(): void {
      record.deactivated = true;
      record.revocationEpoch += 1;
    },
    issueHandle(rawWorker: unknown): SystemWorkerHandle {
      if (record.deactivated) {
        throw new StorageError("unauthorized_access", "system_worker_authority_deactivated");
      }
      const identity = validateSystemWorker(rawWorker, verify(rawWorker));
      const handle: SystemWorkerHandle = Object.freeze({
        workerId: identity.workerId,
        correlationId: identity.correlationId,
      });
      sealedSystemWorkers.set(handle, {
        ...identity,
        provisionedEpoch: 0,
        authority,
      });
      return handle;
    },
  });
  sealedSystemWorkerAuthorities.set(authority, record);
  return authority;
}

export function isSealedSystemWorkerAuthority(
  candidate: unknown
): candidate is SystemWorkerAuthority {
  return typeof candidate === "object" && candidate !== null && sealedSystemWorkerAuthorities.has(candidate);
}

/**
 * Resolves a privileged system-worker handle against a mandatory `acceptedAuthority`
 * and required worker role.
 */
export function resolveAuthoritativeSystemWorker(
  handle: unknown,
  options: {
    readonly acceptedAuthority: SystemWorkerAuthority | undefined;
    readonly requiredRole: string | readonly string[];
  }
): SealedSystemWorker {
  if (
    !options ||
    typeof options.acceptedAuthority !== "object" ||
    options.acceptedAuthority === null ||
    !sealedSystemWorkerAuthorities.has(options.acceptedAuthority)
  ) {
    throw new StorageError("unauthorized_access", "system_worker_authority_not_configured");
  }
  const authRecord = sealedSystemWorkerAuthorities.get(options.acceptedAuthority)!;
  if (authRecord.deactivated) {
    throw new StorageError("unauthorized_access", "system_worker_authority_deactivated");
  }
  if (typeof handle !== "object" || handle === null || Array.isArray(handle)) {
    throw new StorageError("unauthorized_access", "trusted_system_worker_required");
  }
  const sealed = sealedSystemWorkers.get(handle);
  if (!sealed) {
    throw new StorageError("unauthorized_access", "trusted_system_worker_required");
  }
  if (sealed.authority !== options.acceptedAuthority) {
    throw new StorageError("unauthorized_access", "untrusted_system_worker_authority");
  }
  const allowedRoles = Array.isArray(options.requiredRole)
    ? options.requiredRole
    : [options.requiredRole];
  if (!allowedRoles.some((r) => sealed.roles.includes(r))) {
    throw new StorageError("unauthorized_access", `missing_worker_role:${allowedRoles.join("|")}`);
  }
  return sealed;
}

export interface AuthoritativeIdentityDirectoryPort {
  resolveLivePrincipal(actorId: Identifier): Promise<Principal>;
  resolveDetailed?: DetailedTenantContextResolverPort["resolveDetailed"];
  getSyncFencingOracle(): SyncIdentityFencingOracle;
}

export interface AuthoritativeWorkerSecurityAuthorityOptions {
  readonly workerSystemName?: string;
  readonly authorizationService: FencedAuthorizationServicePort;
  readonly identityDirectory: AuthoritativeIdentityDirectoryPort;
  readonly preLockAuthHook?: (request: {
    readonly operation: SystemWorkerOperationName;
    readonly permission: string;
    readonly resourceId: Identifier;
    readonly workerId: Identifier;
  }) => Promise<void>;
}

const VALID_PRINCIPAL_STATUSES = new Set<string>(["invited", "active", "suspended", "deactivated"]);

function mapIdentityErrorReason(err: unknown): string {
  if (err instanceof StorageError) {
    return err.reason;
  }
  const msg = err instanceof Error ? err.message : String(err);
  if (
    msg === "principal_not_found" ||
    msg === "worker_identity_ambiguous" ||
    msg === "worker_identity_invalid" ||
    msg === "worker_identity_mismatch" ||
    msg === "principal_deactivated" ||
    msg === "principal_suspended" ||
    msg === "principal_inactive" ||
    msg === "membership_missing" ||
    msg === "membership_inactive" ||
    msg === "authoritative_identity_unavailable"
  ) {
    return msg;
  }
  return "authoritative_identity_unavailable";
}

/**
 * Stateless M1-02 / M1-03 commit-fencing adapter binding `SystemWorkerHandle` operations
 * directly to authoritative M1-03 (`FencedAuthorizationServicePort`) and M1-02
 * (`AuthoritativeIdentityDirectoryPort` / `SyncIdentityFencingOracle`).
 *
 * Cycle 7 Architecture Guarantees:
 * - Holds ZERO shadow principal, membership, permission, role, assignment, or policy copies.
 * - Fails closed if either authoritative M1-02 identity oracle or M1-03 authorization oracle
 *   is missing, un-fenced, throws, or becomes unavailable.
 * - Executes Stage 1 async identity + membership + revisioned RBAC checks outside storage locks,
 *   then verifies Stage 2 synchronously via `SyncIdentityFencingOracle` + `SyncAuthorizationFencingOracle`
 *   inside `OUTBOX_LOCK_KEY` / `QUEUE_LOCK_KEY` without holding storage locks across async I/O.
 */
export class AuthoritativeWorkerSecurityAuthority {
  #deactivated = false;
  readonly #authorizationService: FencedAuthorizationServicePort;
  readonly #identityDirectory: AuthoritativeIdentityDirectoryPort;
  readonly #authOracle: SyncAuthorizationFencingOracle;
  readonly #identityOracle: SyncIdentityFencingOracle;
  readonly #boundResolveLivePrincipal: AuthoritativeIdentityDirectoryPort["resolveLivePrincipal"];
  #preLockAuthHook?: AuthoritativeWorkerSecurityAuthorityOptions["preLockAuthHook"];
  readonly #authorityHandle: SystemWorkerAuthority;

  constructor(options: AuthoritativeWorkerSecurityAuthorityOptions) {
    if (
      !options ||
      typeof options !== "object" ||
      !options.authorizationService ||
      typeof options.authorizationService.authorize !== "function" ||
      typeof options.authorizationService.authorizeWithRevision !== "function" ||
      typeof options.authorizationService.getSyncFencingOracle !== "function"
    ) {
      throw new StorageError("unauthorized_access", "authoritative_authorization_fencing_required");
    }

    let authOracle: SyncAuthorizationFencingOracle;
    try {
      authOracle = options.authorizationService.getSyncFencingOracle();
    } catch {
      throw new StorageError("unauthorized_access", "authoritative_authorization_fencing_required");
    }
    if (
      !authOracle ||
      typeof authOracle.getAuthRevisionSync !== "function" ||
      typeof authOracle.hasPendingAuthMutationsSync !== "function" ||
      typeof authOracle.isDecisionCurrentSync !== "function"
    ) {
      throw new StorageError("unauthorized_access", "authoritative_authorization_fencing_required");
    }

    if (
      !options.identityDirectory ||
      typeof options.identityDirectory.resolveLivePrincipal !== "function" ||
      typeof options.identityDirectory.getSyncFencingOracle !== "function"
    ) {
      throw new StorageError("unauthorized_access", "authoritative_identity_fencing_required");
    }

    let identityOracle: SyncIdentityFencingOracle;
    try {
      identityOracle = options.identityDirectory.getSyncFencingOracle();
    } catch {
      throw new StorageError("unauthorized_access", "authoritative_identity_fencing_required");
    }
    if (
      !identityOracle ||
      typeof identityOracle.getIdentityRevisionSync !== "function" ||
      typeof identityOracle.getDeactivationGenerationSync !== "function" ||
      typeof identityOracle.hasPendingIdentityMutationsSync !== "function" ||
      typeof identityOracle.verifyLiveIdentitySync !== "function" ||
      typeof identityOracle.verifyAuthoritativeDirectoryBindingSync !== "function"
    ) {
      throw new StorageError("unauthorized_access", "authoritative_identity_fencing_required");
    }

    let resolverBound = false;
    try {
      resolverBound = identityOracle.verifyAuthoritativeDirectoryBindingSync(
        options.identityDirectory,
        options.identityDirectory.resolveLivePrincipal
      );
    } catch {
      resolverBound = false;
    }
    if (!resolverBound) {
      throw new StorageError("unauthorized_access", "authoritative_identity_fencing_required");
    }

    this.#authorizationService = options.authorizationService;
    this.#identityDirectory = options.identityDirectory;
    this.#authOracle = authOracle;
    this.#identityOracle = identityOracle;
    this.#boundResolveLivePrincipal = options.identityDirectory.resolveLivePrincipal;
    this.#preLockAuthHook = options.preLockAuthHook;

    const authorityRecord: SealedWorkerAuthorityRecord = {
      verify: () => undefined,
      deactivated: false,
      revocationEpoch: 0,
      workerRevocationEpochs: new Map(),
    };
    const workerSystemName = options.workerSystemName?.trim() || "niop-authoritative-worker-authority";
    const authorityHandle: SystemWorkerAuthority = Object.freeze({
      workerSystemName,
      issueHandle(): never {
        throw new StorageError("unauthorized_access", "use_coordinator_issue_worker_handle");
      },
    });
    sealedSystemWorkerAuthorities.set(authorityHandle, authorityRecord);
    systemWorkerFencingCoordinators.set(authorityHandle, this);
    this.#authorityHandle = authorityHandle;
  }

  get systemWorkerAuthority(): SystemWorkerAuthority {
    return this.#authorityHandle;
  }

  get authRevision(): number {
    return this.#authOracle.getAuthRevisionSync();
  }

  getIdentityRevision(workerId: Identifier): number {
    return this.#identityOracle.getIdentityRevisionSync(workerId);
  }

  getDeactivationGeneration(workerId: Identifier): number {
    return this.#identityOracle.getDeactivationGenerationSync(workerId);
  }

  setPreLockAuthHook(hook: AuthoritativeWorkerSecurityAuthorityOptions["preLockAuthHook"]): void {
    this.#preLockAuthHook = hook;
  }

  deactivateAuthority(): void {
    this.#deactivated = true;
    const authRecord = sealedSystemWorkerAuthorities.get(this.#authorityHandle);
    if (authRecord) {
      authRecord.deactivated = true;
      authRecord.revocationEpoch += 1;
    }
  }

  /**
   * Issues a sealed `SystemWorkerHandle` verified against live authoritative M1-02 state.
   * Captures identity provenance (`subject`, `provider`, `deactivationGeneration`)
   * without treating provisioning-time active status as permanent authority.
   */
  issueWorkerHandle(input: {
    readonly workerId: Identifier;
    readonly tenantId: Identifier;
    readonly roles: readonly ("system_outbox_worker" | "system_queue_worker")[];
    readonly correlationId: Identifier;
    readonly installationRef?: string;
  }): SystemWorkerHandle {
    if (this.#deactivated) {
      throw new StorageError("unauthorized_access", "system_worker_authority_deactivated");
    }
    if (
      !Array.isArray(input.roles) ||
      input.roles.length === 0 ||
      !input.roles.some((r) => r === "system_outbox_worker" || r === "system_queue_worker")
    ) {
      throw new StorageError("unauthorized_access", "missing_system_worker_privilege");
    }

    const currentRev = this.#identityOracle.getIdentityRevisionSync(input.workerId);
    const provisionedEpoch = this.#identityOracle.getDeactivationGenerationSync(input.workerId);
    const check = this.#identityOracle.verifyLiveIdentitySync({
      actorId: input.workerId,
      tenantId: input.tenantId,
      provisionedEpoch,
      expectedIdentityRevision: currentRev,
    });
    if (!check.valid) {
      throw new StorageError("unauthorized_access", check.reasonCode);
    }
    if (check.principal.actorId !== input.workerId) {
      throw new StorageError("unauthorized_access", "worker_identity_mismatch");
    }

    const handle: SystemWorkerHandle = Object.freeze({
      workerId: check.principal.actorId,
      correlationId: input.correlationId,
    });
    sealedSystemWorkers.set(handle, {
      workerId: check.principal.actorId,
      tenantId: input.tenantId,
      installationRef: input.installationRef,
      provisionedSubject: check.principal.subject,
      provisionedProvider: check.principal.provider,
      provisionedEpoch,
      roles: Object.freeze([...input.roles]),
      correlationId: input.correlationId,
      authority: this.#authorityHandle,
    });
    return handle;
  }

  #validateResolvedPrincipal(candidate: unknown, sealed: SealedSystemWorker): Principal {
    if (candidate === null || candidate === undefined) {
      throw new StorageError("unauthorized_access", "principal_not_found");
    }
    if (typeof candidate !== "object" || Array.isArray(candidate)) {
      throw new StorageError("unauthorized_access", "worker_identity_invalid");
    }
    const obj = candidate as Record<string, unknown>;
    if (
      typeof obj.actorId !== "string" ||
      !obj.actorId.trim() ||
      typeof obj.subject !== "string" ||
      !obj.subject.trim() ||
      typeof obj.provider !== "string" ||
      !obj.provider.trim() ||
      typeof obj.status !== "string" ||
      !VALID_PRINCIPAL_STATUSES.has(obj.status)
    ) {
      throw new StorageError("unauthorized_access", "worker_identity_invalid");
    }
    if (obj.actorId !== sealed.workerId) {
      throw new StorageError("unauthorized_access", "worker_identity_mismatch");
    }
    if (sealed.provisionedSubject !== undefined && obj.subject !== sealed.provisionedSubject) {
      throw new StorageError("unauthorized_access", "worker_identity_mismatch");
    }
    if (sealed.provisionedProvider !== undefined && obj.provider !== sealed.provisionedProvider) {
      throw new StorageError("unauthorized_access", "worker_identity_mismatch");
    }
    if (obj.status === "deactivated") {
      throw new StorageError("unauthorized_access", "principal_deactivated");
    }
    if (obj.status === "suspended") {
      throw new StorageError("unauthorized_access", "principal_suspended");
    }
    if (obj.status === "invited") {
      throw new StorageError("unauthorized_access", "principal_inactive");
    }
    return clonePlainStorageValue(candidate as Principal);
  }

  async beginWorkerOperation(
    sealed: SealedSystemWorker,
    request: {
      readonly operation: SystemWorkerOperationName;
      readonly permission: string;
      readonly resourceType: "system_outbox_worker" | "system_queue_worker";
      readonly resourceId: Identifier;
      readonly requiredRole: "system_outbox_worker" | "system_queue_worker";
      readonly handle: SystemWorkerHandle;
    }
  ): Promise<WorkerAuthorizationStageSnapshot> {
    if (!sealed.roles.includes(request.requiredRole)) {
      throw new StorageError("unauthorized_access", `missing_worker_role:${request.requiredRole}`);
    }
    if (this.#deactivated) {
      throw new StorageError("unauthorized_access", "system_worker_authority_deactivated");
    }

    const tenantId = sealed.tenantId;
    if (!tenantId) {
      throw new StorageError("unauthorized_access", "worker_tenant_context_missing");
    }

    let opIdentityRev: number;
    try {
      if (
        this.#identityDirectory.resolveLivePrincipal !== this.#boundResolveLivePrincipal ||
        !this.#identityOracle.verifyAuthoritativeDirectoryBindingSync?.(
          this.#identityDirectory,
          this.#identityDirectory.resolveLivePrincipal
        )
      ) {
        throw new StorageError("unauthorized_access", "authoritative_identity_fencing_required");
      }
      if (
        this.#identityOracle.hasPendingIdentityMutationsSync(sealed.workerId) ||
        this.#authOracle.hasPendingAuthMutationsSync()
      ) {
        throw new StorageError("unauthorized_access", "stale_worker_authorization_revoked");
      }
      opIdentityRev = this.#identityOracle.getIdentityRevisionSync(sealed.workerId);
    } catch (err) {
      if (err instanceof StorageError) throw err;
      throw new StorageError("unauthorized_access", "authoritative_verification_unavailable");
    }

    let resolvedRaw: Principal;
    try {
      resolvedRaw = await this.#identityDirectory.resolveLivePrincipal(sealed.workerId);
    } catch (err) {
      throw new StorageError("unauthorized_access", mapIdentityErrorReason(err));
    }

    const livePrincipal = this.#validateResolvedPrincipal(resolvedRaw, sealed);

    // Pre-authorization synchronous identity/membership check against authoritative M1-02 state
    const preIdCheck = this.#identityOracle.verifyLiveIdentitySync({
      actorId: sealed.workerId,
      tenantId,
      provisionedSubject: sealed.provisionedSubject,
      provisionedProvider: sealed.provisionedProvider,
      provisionedEpoch: sealed.provisionedEpoch,
      expectedIdentityRevision: opIdentityRev,
    });
    if (!preIdCheck.valid) {
      throw new StorageError("unauthorized_access", preIdCheck.reasonCode);
    }

    if (this.#identityDirectory.resolveDetailed && sealed.installationRef) {
      let memOutcome: Awaited<ReturnType<DetailedTenantContextResolverPort["resolveDetailed"]>>;
      try {
        memOutcome = await this.#identityDirectory.resolveDetailed(
          livePrincipal,
          sealed.installationRef,
          sealed.correlationId,
          "system_worker"
        );
      } catch {
        throw new StorageError("unauthorized_access", "authoritative_identity_unavailable");
      }
      if (!memOutcome || !memOutcome.ok) {
        throw new StorageError(
          "unauthorized_access",
          memOutcome && !memOutcome.ok ? memOutcome.reasonCode : "membership_inactive"
        );
      }
      if (memOutcome.context.tenantId !== tenantId || memOutcome.context.actorId !== sealed.workerId) {
        throw new StorageError("unauthorized_access", "worker_tenant_context_mismatch");
      }
    }

    const evalContext: PolicyEvaluationContext = Object.freeze({
      tenantContext: Object.freeze({
        tenantId,
        actorId: sealed.workerId,
        roles: Object.freeze([...sealed.roles]) as string[],
        channel: "system_worker",
        correlationId: sealed.correlationId,
      }),
      action: request.permission,
      resourceType: request.resourceType,
      resourceId: request.resourceId,
      resourceTenantId: tenantId,
      mfaAssurance: livePrincipal.mfaStatus,
    });

    let authDecision: Awaited<ReturnType<NonNullable<FencedAuthorizationServicePort["authorizeWithRevision"]>>>;
    try {
      authDecision = await this.#authorizationService.authorizeWithRevision!(evalContext);
    } catch {
      throw new StorageError("unauthorized_access", "authoritative_authorization_unavailable");
    }

    if (!authDecision || typeof authDecision !== "object") {
      throw new StorageError("unauthorized_access", "authoritative_authorization_unavailable");
    }
    if (!authDecision.allowed) {
      const reason =
        authDecision.reason && authDecision.reason !== "rbac_denied"
          ? authDecision.reason
          : authDecision.reasonCode ?? "permission_denied";
      throw new StorageError("unauthorized_access", reason);
    }
    if (typeof authDecision.authRevision !== "number") {
      throw new StorageError("unauthorized_access", "authoritative_authorization_fencing_required");
    }
    const opAuthRev = authDecision.authRevision;

    if (this.#preLockAuthHook) {
      await this.#preLockAuthHook({
        operation: request.operation,
        permission: request.permission,
        resourceId: request.resourceId,
        workerId: sealed.workerId,
      });
    }

    // Immediate post-await authoritative recheck BEFORE acquiring any storage lock
    let postPending = false;
    let postIdCheck: ReturnType<SyncIdentityFencingOracle["verifyLiveIdentitySync"]>;
    let postAuthCheck: ReturnType<SyncAuthorizationFencingOracle["isDecisionCurrentSync"]>;
    try {
      postPending =
        this.#identityOracle.hasPendingIdentityMutationsSync(sealed.workerId) ||
        this.#authOracle.hasPendingAuthMutationsSync();
      postIdCheck = this.#identityOracle.verifyLiveIdentitySync({
        actorId: sealed.workerId,
        tenantId,
        provisionedSubject: sealed.provisionedSubject,
        provisionedProvider: sealed.provisionedProvider,
        provisionedEpoch: sealed.provisionedEpoch,
        expectedIdentityRevision: opIdentityRev,
      });
      postAuthCheck = this.#authOracle.isDecisionCurrentSync({
        context: evalContext,
        decisionRevision: opAuthRev,
      });
    } catch {
      throw new StorageError("unauthorized_access", "authoritative_verification_unavailable");
    }

    if (postPending) {
      throw new StorageError("unauthorized_access", "stale_worker_authorization_revoked");
    }

    if (!postIdCheck.valid) {
      throw new StorageError(
        "unauthorized_access",
        postIdCheck.reasonCode === "stale_worker_authorization_revoked"
          ? "stale_worker_authorization_revoked"
          : postIdCheck.reasonCode
      );
    }
    if (!postAuthCheck.valid) {
      throw new StorageError("unauthorized_access", postAuthCheck.reasonCode);
    }

    return {
      sealed,
      opEpoch: opAuthRev + opIdentityRev,
      opAuthRev,
      opIdentityRev,
      evalContext,
      tenantId,
    };
  }

  /**
   * Synchronous Stage-2 commit-time check invoked inside `OUTBOX_LOCK_KEY` / `QUEUE_LOCK_KEY`.
   * Executes synchronously directly against M1-02 `SyncIdentityFencingOracle` and
   * M1-03 `SyncAuthorizationFencingOracle` with zero shadow copies and zero async awaits.
   */
  verifyWorkerDecisionInLockSync(
    sealed: SealedSystemWorker,
    options: {
      readonly requiredRole: "system_outbox_worker" | "system_queue_worker";
      readonly opAuthRev?: number;
      readonly opIdentityRev?: number;
      readonly evalContext?: PolicyEvaluationContext;
    }
  ): SealedSystemWorker {
    if (!sealed.roles.includes(options.requiredRole)) {
      throw new StorageError("unauthorized_access", `missing_worker_role:${options.requiredRole}`);
    }
    if (this.#deactivated) {
      throw new StorageError("unauthorized_access", "system_worker_authority_deactivated");
    }
    if (
      options.opAuthRev === undefined ||
      options.opIdentityRev === undefined ||
      !options.evalContext ||
      !sealed.tenantId
    ) {
      throw new StorageError("unauthorized_access", "authoritative_fencing_snapshot_required");
    }

    let resolverUnbound = false;
    let pendingMutationInLock = false;
    let idCheck: ReturnType<SyncIdentityFencingOracle["verifyLiveIdentitySync"]>;
    let authCheck: ReturnType<SyncAuthorizationFencingOracle["isDecisionCurrentSync"]>;
    try {
      resolverUnbound =
        this.#identityDirectory.resolveLivePrincipal !== this.#boundResolveLivePrincipal ||
        !this.#identityOracle.verifyAuthoritativeDirectoryBindingSync?.(
          this.#identityDirectory,
          this.#identityDirectory.resolveLivePrincipal
        );
      pendingMutationInLock =
        this.#identityOracle.hasPendingIdentityMutationsSync(sealed.workerId) ||
        this.#authOracle.hasPendingAuthMutationsSync();
      idCheck = this.#identityOracle.verifyLiveIdentitySync({
        actorId: sealed.workerId,
        tenantId: sealed.tenantId,
        provisionedSubject: sealed.provisionedSubject,
        provisionedProvider: sealed.provisionedProvider,
        provisionedEpoch: sealed.provisionedEpoch,
        expectedIdentityRevision: options.opIdentityRev,
      });
      authCheck = this.#authOracle.isDecisionCurrentSync({
        context: options.evalContext,
        decisionRevision: options.opAuthRev,
      });
    } catch {
      throw new StorageError("unauthorized_access", "authoritative_verification_unavailable");
    }

    if (resolverUnbound) {
      throw new StorageError("unauthorized_access", "authoritative_identity_fencing_required");
    }
    if (pendingMutationInLock) {
      throw new StorageError("unauthorized_access", "stale_worker_authorization_revoked");
    }

    if (!idCheck.valid) {
      throw new StorageError("unauthorized_access", idCheck.reasonCode);
    }
    if (!authCheck.valid) {
      throw new StorageError("unauthorized_access", authCheck.reasonCode);
    }
    return sealed;
  }
}

/**
 * Two-stage operation-time authorization (Stage 1: outside any storage lock).
 */
export async function beginSystemWorkerOperationAuth(
  handle: unknown,
  options: {
    readonly acceptedAuthority: SystemWorkerAuthority | undefined;
    readonly requiredRole: "system_outbox_worker" | "system_queue_worker";
    readonly operation: SystemWorkerOperationName;
    readonly permission: string;
    readonly resourceType: "system_outbox_worker" | "system_queue_worker";
    readonly resourceId: Identifier;
  }
): Promise<WorkerAuthorizationStageSnapshot> {
  const sealed = resolveAuthoritativeSystemWorker(handle, {
    acceptedAuthority: options.acceptedAuthority,
    requiredRole: options.requiredRole,
  });

  const coordinator = systemWorkerFencingCoordinators.get(options.acceptedAuthority!);
  if (coordinator) {
    return coordinator.beginWorkerOperation(sealed, {
      operation: options.operation,
      permission: options.permission,
      resourceType: options.resourceType,
      resourceId: options.resourceId,
      requiredRole: options.requiredRole,
      handle: handle as SystemWorkerHandle,
    });
  }

  const authRecord = sealedSystemWorkerAuthorities.get(options.acceptedAuthority!)!;
  const opGlobalEpoch = authRecord.revocationEpoch;
  const opWorkerEpoch = authRecord.workerRevocationEpochs.get(sealed.workerId) ?? 0;

  const liveAuthorizer = systemWorkerLiveAuthorizers.get(options.acceptedAuthority!);
  if (liveAuthorizer) {
    let decision: Awaited<ReturnType<SystemWorkerLiveAuthorizer>>;
    try {
      decision = await liveAuthorizer({
        operation: options.operation,
        permission: options.permission,
        resourceType: options.resourceType,
        resourceId: options.resourceId,
        requiredRole: options.requiredRole,
        handle: handle as SystemWorkerHandle,
        sealed,
      });
    } catch (err) {
      authRecord.workerRevocationEpochs.set(sealed.workerId, opWorkerEpoch + 1);
      throw err instanceof StorageError
        ? err
        : new StorageError("unauthorized_access", "system_worker_authorization_unavailable");
    }
    if (!decision || decision.allowed !== true) {
      authRecord.workerRevocationEpochs.set(
        sealed.workerId,
        (authRecord.workerRevocationEpochs.get(sealed.workerId) ?? 0) + 1
      );
      const reason =
        decision && !decision.allowed && typeof decision.reasonCode === "string" && decision.reasonCode.trim()
          ? decision.reasonCode
          : "worker_permission_denied";
      throw new StorageError("unauthorized_access", reason);
    }
    if (authRecord.deactivated) {
      throw new StorageError("unauthorized_access", "system_worker_authority_deactivated");
    }
    if (
      authRecord.revocationEpoch !== opGlobalEpoch ||
      (authRecord.workerRevocationEpochs.get(sealed.workerId) ?? 0) !== opWorkerEpoch
    ) {
      throw new StorageError("unauthorized_access", "stale_worker_authorization_revoked");
    }
  }

  return { sealed, opEpoch: opGlobalEpoch + opWorkerEpoch };
}

/**
 * Two-stage operation-time validation (Stage 2: synchronously inside state-transition lock).
 */
export function revalidateSystemWorkerInLock(
  handle: unknown,
  options: {
    readonly acceptedAuthority: SystemWorkerAuthority | undefined;
    readonly requiredRole: "system_outbox_worker" | "system_queue_worker";
    readonly opEpoch: number;
    readonly opAuthRev?: number;
    readonly opIdentityRev?: number;
    readonly evalContext?: PolicyEvaluationContext;
  }
): SealedSystemWorker {
  const sealed = resolveAuthoritativeSystemWorker(handle, {
    acceptedAuthority: options.acceptedAuthority,
    requiredRole: options.requiredRole,
  });

  const coordinator = systemWorkerFencingCoordinators.get(options.acceptedAuthority!);
  if (coordinator) {
    return coordinator.verifyWorkerDecisionInLockSync(sealed, {
      requiredRole: options.requiredRole,
      opAuthRev: options.opAuthRev,
      opIdentityRev: options.opIdentityRev,
      evalContext: options.evalContext,
    });
  }

  const authRecord = sealedSystemWorkerAuthorities.get(options.acceptedAuthority!)!;
  const currentCombinedEpoch =
    authRecord.revocationEpoch + (authRecord.workerRevocationEpochs.get(sealed.workerId) ?? 0);
  if (currentCombinedEpoch !== options.opEpoch) {
    throw new StorageError("unauthorized_access", "stale_worker_authorization_revoked");
  }
  return sealed;
}
