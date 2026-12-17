import crypto from "node:crypto";
import {
  deriveVerifiedTenantContext,
  type DetailedTenantContextResolverPort,
  type IdentityAuthenticationResult,
} from "@niop/authorization";
import type {
  AuditSinkPort,
  AuthorizationServicePort,
  FencedAuthorizationServicePort,
  Identifier,
  IsoTimestamp,
  Principal,
  TenantContext,
} from "@niop/core-contracts";
import type {
  BackgroundTaskExecutorPort,
  BoundTenantRepositoryView,
  ManagedStorageAdapter,
  SystemOutboxWorkerPort,
  SystemQueueWorkerPort,
  TaskExecutionAuthorizer,
  TenantBoundRecord,
  TrustedTenantScope,
} from "@niop/storage-ports";
import {
  AuthoritativeWorkerSecurityAuthority,
  createTenantScopeAuthority,
  registerAsyncMembershipRevalidator,
  type AuthoritativeIdentityDirectoryPort,
} from "../../../packages/storage-ports/src/authority-internals.js";
import {
  assertBackgroundExecutorForRuntimeMode,
  assertStorageAdapterForRuntimeMode,
} from "../../../packages/storage-ports/src/capabilities.js";
import { InMemoryBackgroundExecutor } from "../../../packages/storage-ports/src/background-execution.js";
import { InMemoryStorageAdapter } from "../../../packages/storage-ports/src/in-memory-storage.js";
import {
  StorageError,
  clonePlainStorageValue,
} from "../../../packages/storage-ports/src/storage-errors.js";

export interface SystemWorkerCompositionOptions {
  readonly workerSystemName?: string;
  readonly authorizationService: FencedAuthorizationServicePort;
  readonly identityDirectory?: AuthoritativeIdentityDirectoryPort;
}

export interface TrustedTenantScopeOptions {
  readonly expectedTenantId?: Identifier;
}

export interface ProvisionSystemWorkerOptions {
  readonly resourceId?: Identifier;
}

export interface TrustedServerStorageServices {
  readonly storage: ManagedStorageAdapter;
  readonly background: BackgroundTaskExecutorPort;
  issueTenantScope(
    authResult: IdentityAuthenticationResult,
    options?: TrustedTenantScopeOptions
  ): Promise<TrustedTenantScope>;
  openTenantRepository<T extends TenantBoundRecord>(
    authResult: IdentityAuthenticationResult,
    collection: string,
    options?: TrustedTenantScopeOptions
  ): Promise<BoundTenantRepositoryView<T>>;
}

export interface TrustedServerStorageComposition {
  readonly services: TrustedServerStorageServices;
  readonly workerSecurityAuthority?: AuthoritativeWorkerSecurityAuthority;
  provisionOutboxWorker(
    workerAuthResult: IdentityAuthenticationResult,
    options?: ProvisionSystemWorkerOptions
  ): Promise<SystemOutboxWorkerPort>;
  provisionQueueWorker(
    workerAuthResult: IdentityAuthenticationResult,
    options?: ProvisionSystemWorkerOptions
  ): Promise<SystemQueueWorkerPort>;
  revokeAuthorities(): void;
  shutdown(): Promise<void>;
}

export interface NiopApiStorageCompositionOptions {
  readonly nodeEnv?: string;
  readonly enforceProductionStorageGuard?: boolean;
  readonly authorityName?: string;
  readonly tenantContextResolver: DetailedTenantContextResolverPort;
  readonly authorizationService?: AuthorizationServicePort;
  readonly authorizeBackgroundExecution?: TaskExecutionAuthorizer;
  readonly systemWorkers?: SystemWorkerCompositionOptions;
  readonly claimLeaseTtlMs?: number;
  readonly nowProvider?: () => IsoTimestamp;
  readonly nowMsProvider?: () => number;
  readonly auditSink?: AuditSinkPort;
  readonly autoInitialize?: boolean;
  readonly maxConcurrentBackgroundTasks?: number;
}

export type { TaskExecutionAuthorizer, AuthoritativeIdentityDirectoryPort };

interface VerifiedIssuanceEntry {
  readonly issuanceId: string;
  readonly tenantContext: TenantContext;
  readonly principalSnapshot: Principal;
  readonly installationRef: string;
}

function freezePrincipalSnapshot(principal: Principal): Principal {
  return Object.freeze({
    actorId: principal.actorId,
    subject: principal.subject,
    provider: principal.provider,
    status: principal.status,
    ...(principal.displayName !== undefined ? { displayName: principal.displayName } : {}),
    ...(principal.email !== undefined ? { email: principal.email } : {}),
    mfaStatus: principal.mfaStatus,
  });
}

function isAuthoritativeIdentityDirectory(
  candidate: unknown
): candidate is AuthoritativeIdentityDirectoryPort {
  if (typeof candidate !== "object" || candidate === null) return false;
  const c = candidate as Partial<AuthoritativeIdentityDirectoryPort>;
  return (
    typeof c.resolveLivePrincipal === "function" &&
    typeof c.getSyncFencingOracle === "function"
  );
}

/**
 * Trusted NIOP API composition bootstrap for M1-09 ephemeral persistence and
 * background execution, compiled directly inside `apps/api` (never shipped
 * as a publicly importable composition or authority-minting module inside
 * `@niop/storage-ports`).
 *
 * Strictly binds `InMemoryStorageAdapter` and `InMemoryBackgroundExecutor` to:
 * - M1-02 `deriveVerifiedTenantContext` provenance & live `DetailedTenantContextResolverPort`,
 * - Authoritative M1-03 `FencedAuthorizationServicePort` (`SyncAuthorizationFencingOracle`) and
 *   authoritative M1-02 `AuthoritativeIdentityDirectoryPort` (`SyncIdentityFencingOracle`),
 *   failing closed if either authoritative synchronous verification oracle is unavailable or un-fenced.
 */
export function createNiopApiStorageComposition(
  options: NiopApiStorageCompositionOptions
): TrustedServerStorageComposition {
  if (
    !options ||
    typeof options !== "object" ||
    !options.tenantContextResolver ||
    typeof options.tenantContextResolver.resolve !== "function" ||
    typeof options.tenantContextResolver.resolveDetailed !== "function"
  ) {
    throw new StorageError("invalid_tenant_context", "tenant_context_resolver_required");
  }

  const tenantContextResolver = options.tenantContextResolver;
  const authorityName = options.authorityName?.trim() || "niop-api-trusted-storage";
  const tenantIssuanceEntries = new Map<string, VerifiedIssuanceEntry>();

  let workerAuthService: FencedAuthorizationServicePort | undefined;
  let workerSecurityAuthority: AuthoritativeWorkerSecurityAuthority | undefined;

  if (options.systemWorkers !== undefined) {
    if (
      !options.systemWorkers ||
      typeof options.systemWorkers !== "object" ||
      !options.systemWorkers.authorizationService ||
      typeof options.systemWorkers.authorizationService.authorize !== "function"
    ) {
      throw new StorageError("unauthorized_access", "system_worker_authorization_service_required");
    }
    workerAuthService = options.systemWorkers.authorizationService;

    const resolvedIdentityDir =
      options.systemWorkers.identityDirectory ??
      (isAuthoritativeIdentityDirectory(tenantContextResolver) ? tenantContextResolver : undefined);
    if (!resolvedIdentityDir) {
      throw new StorageError("unauthorized_access", "authoritative_identity_fencing_required");
    }

    const workerSystemName =
      options.systemWorkers.workerSystemName?.trim() || `${authorityName}:workers`;

    workerSecurityAuthority = new AuthoritativeWorkerSecurityAuthority({
      workerSystemName,
      authorizationService: workerAuthService,
      identityDirectory: resolvedIdentityDir,
    });
  }

  const internalTenantAuthority = createTenantScopeAuthority({
    authorityName,
    verify(candidate: unknown) {
      if (typeof candidate !== "object" || candidate === null || Array.isArray(candidate)) {
        return undefined;
      }
      const raw = candidate as Record<string, unknown>;
      const issuanceId = raw.issuanceId;
      if (typeof issuanceId !== "string") {
        return undefined;
      }
      const entry = tenantIssuanceEntries.get(issuanceId);
      if (!entry) {
        return undefined;
      }
      if (
        raw.tenantId !== entry.tenantContext.tenantId ||
        raw.actorId !== entry.tenantContext.actorId ||
        raw.channel !== entry.tenantContext.channel ||
        raw.correlationId !== entry.tenantContext.correlationId ||
        raw.installationRef !== entry.installationRef
      ) {
        return undefined;
      }
      return entry.tenantContext;
    },
  });

  registerAsyncMembershipRevalidator(internalTenantAuthority, async (_ctx, rawSnapshot) => {
    const issuanceId = rawSnapshot.issuanceId;
    if (typeof issuanceId !== "string") {
      return { valid: false, reasonCode: "trusted_tenant_scope_required" };
    }
    const entry = tenantIssuanceEntries.get(issuanceId);
    if (!entry) {
      return { valid: false, reasonCode: "trusted_tenant_scope_required" };
    }
    const outcome = await tenantContextResolver.resolveDetailed(
      freezePrincipalSnapshot(clonePlainStorageValue(entry.principalSnapshot)),
      entry.installationRef,
      entry.tenantContext.correlationId,
      entry.tenantContext.channel
    );
    if (!outcome || !outcome.ok) {
      return {
        valid: false,
        reasonCode: outcome && !outcome.ok ? outcome.reasonCode : "membership_inactive",
      };
    }
    if (
      outcome.context.tenantId !== entry.tenantContext.tenantId ||
      outcome.context.actorId !== entry.tenantContext.actorId
    ) {
      return { valid: false, reasonCode: "tenant_authority_context_changed" };
    }
    return {
      valid: true,
      tenantContext: Object.freeze({
        tenantId: outcome.context.tenantId,
        actorId: outcome.context.actorId,
        roles: Object.freeze([...outcome.context.roles]) as string[],
        channel: outcome.context.channel,
        correlationId: outcome.context.correlationId,
      }),
    };
  });

  const storage = new InMemoryStorageAdapter({
    acceptedAuthority: internalTenantAuthority,
    ...(workerSecurityAuthority
      ? { acceptedSystemWorkerAuthority: workerSecurityAuthority.systemWorkerAuthority }
      : {}),
    ...(options.claimLeaseTtlMs !== undefined ? { claimLeaseTtlMs: options.claimLeaseTtlMs } : {}),
    ...(options.nowProvider ? { nowProvider: options.nowProvider } : {}),
    ...(options.nowMsProvider ? { nowMsProvider: options.nowMsProvider } : {}),
    ...(options.auditSink ? { auditSink: options.auditSink } : {}),
    ...(options.autoInitialize !== undefined ? { autoInitialize: options.autoInitialize } : {}),
  });

  const background = new InMemoryBackgroundExecutor({
    acceptedAuthority: internalTenantAuthority,
    ...(options.authorizeBackgroundExecution
      ? { authorizeExecution: options.authorizeBackgroundExecution }
      : {}),
    ...(options.authorizationService
      ? { authorizationService: options.authorizationService }
      : {}),
    idempotencyStore: storage.idempotency,
    ...(options.auditSink ? { auditSink: options.auditSink } : {}),
    ...(options.nowMsProvider ? { nowMsProvider: options.nowMsProvider } : {}),
    ...(options.maxConcurrentBackgroundTasks !== undefined
      ? { maxConcurrent: options.maxConcurrentBackgroundTasks }
      : {}),
  });

  let compositionRevoked = false;

  async function issueTenantScope(
    authResult: IdentityAuthenticationResult,
    scopeOptions?: TrustedTenantScopeOptions
  ): Promise<TrustedTenantScope> {
    if (compositionRevoked) {
      throw new StorageError("invalid_tenant_context", "tenant_authority_deactivated");
    }

    let verified: ReturnType<typeof deriveVerifiedTenantContext>;
    try {
      verified = deriveVerifiedTenantContext(authResult);
    } catch {
      throw new StorageError("invalid_tenant_context", "untrusted_authentication_context");
    }

    if (
      scopeOptions?.expectedTenantId !== undefined &&
      scopeOptions.expectedTenantId !== verified.tenantContext.tenantId
    ) {
      throw new StorageError("tenant_scope_mismatch", "tenant_scope_mismatch");
    }

    if (!authResult.authenticated) {
      throw new StorageError("invalid_tenant_context", "untrusted_authentication_context");
    }

    const principalSnapshot = freezePrincipalSnapshot(clonePlainStorageValue(authResult.principal));
    const outcome = await tenantContextResolver.resolveDetailed(
      principalSnapshot,
      verified.tenantInstallationId,
      verified.tenantContext.correlationId,
      verified.tenantContext.channel
    );
    if (!outcome || !outcome.ok) {
      throw new StorageError(
        "invalid_tenant_context",
        outcome && !outcome.ok ? outcome.reasonCode : "membership_inactive"
      );
    }
    if (
      outcome.context.tenantId !== verified.tenantContext.tenantId ||
      outcome.context.actorId !== verified.tenantContext.actorId
    ) {
      throw new StorageError("tenant_scope_mismatch", "tenant_scope_mismatch");
    }

    const immutableContext: TenantContext = Object.freeze({
      tenantId: verified.tenantContext.tenantId,
      actorId: verified.tenantContext.actorId,
      roles: Object.freeze([...outcome.context.roles]) as string[],
      channel: verified.tenantContext.channel,
      correlationId: verified.tenantContext.correlationId,
    });

    const issuanceId = `tiss_${crypto.randomUUID()}`;
    const carrier = Object.freeze({
      issuanceId,
      tenantId: immutableContext.tenantId,
      actorId: immutableContext.actorId,
      channel: immutableContext.channel,
      correlationId: immutableContext.correlationId,
      installationRef: verified.tenantInstallationId,
    });
    tenantIssuanceEntries.set(
      issuanceId,
      Object.freeze({
        issuanceId,
        tenantContext: immutableContext,
        principalSnapshot,
        installationRef: verified.tenantInstallationId,
      })
    );

    try {
      return internalTenantAuthority.issueScope(carrier);
    } catch (err) {
      tenantIssuanceEntries.delete(issuanceId);
      throw err;
    }
  }

  async function openTenantRepository<T extends TenantBoundRecord>(
    authResult: IdentityAuthenticationResult,
    collection: string,
    scopeOptions?: TrustedTenantScopeOptions
  ): Promise<BoundTenantRepositoryView<T>> {
    const scope = await issueTenantScope(authResult, scopeOptions);
    return storage.forTenant<T>(collection, scope);
  }

  async function provisionSingleRoleWorker(
    workerAuthResult: IdentityAuthenticationResult,
    role: "system_outbox_worker" | "system_queue_worker",
    action: "storage.outbox_worker.execute" | "storage.queue_worker.execute",
    workerOptions?: ProvisionSystemWorkerOptions
  ) {
    if (compositionRevoked) {
      throw new StorageError("unauthorized_access", "system_worker_authority_deactivated");
    }
    if (!workerSecurityAuthority || !workerAuthService) {
      throw new StorageError("unauthorized_access", "system_worker_authority_not_configured");
    }

    let verified: ReturnType<typeof deriveVerifiedTenantContext>;
    try {
      verified = deriveVerifiedTenantContext(workerAuthResult);
    } catch {
      throw new StorageError("unauthorized_access", "untrusted_authentication_context");
    }
    if (!workerAuthResult.authenticated) {
      throw new StorageError("unauthorized_access", "untrusted_authentication_context");
    }

    const principalSnapshot = freezePrincipalSnapshot(
      clonePlainStorageValue(workerAuthResult.principal)
    );
    const liveMembership = await tenantContextResolver.resolveDetailed(
      principalSnapshot,
      verified.tenantInstallationId,
      verified.tenantContext.correlationId,
      "system_worker"
    );
    if (!liveMembership || !liveMembership.ok) {
      throw new StorageError(
        "unauthorized_access",
        liveMembership && !liveMembership.ok ? liveMembership.reasonCode : "membership_inactive"
      );
    }
    if (
      liveMembership.context.tenantId !== verified.tenantContext.tenantId ||
      liveMembership.context.actorId !== verified.tenantContext.actorId
    ) {
      throw new StorageError("unauthorized_access", "worker_tenant_context_mismatch");
    }

    const liveWorkerContext: TenantContext = Object.freeze({
      tenantId: liveMembership.context.tenantId,
      actorId: liveMembership.context.actorId,
      roles: Object.freeze([...liveMembership.context.roles]) as string[],
      channel: liveMembership.context.channel,
      correlationId: verified.tenantContext.correlationId,
    });

    const decision = await workerAuthService.authorize({
      tenantContext: liveWorkerContext,
      action,
      resourceType: role,
      resourceId: workerOptions?.resourceId ?? verified.tenantContext.actorId,
      resourceTenantId: liveWorkerContext.tenantId,
    });
    if (!decision || decision.allowed !== true) {
      throw new StorageError(
        "unauthorized_access",
        decision?.reasonCode ?? decision?.reason ?? "system_worker_authorization_denied"
      );
    }

    const handle = workerSecurityAuthority.issueWorkerHandle({
      workerId: liveWorkerContext.actorId,
      tenantId: liveWorkerContext.tenantId,
      roles: [role],
      correlationId: liveWorkerContext.correlationId,
      installationRef: verified.tenantInstallationId,
    });

    const workerPorts = storage.asSystemWorker(handle);
    return role === "system_outbox_worker" ? workerPorts.outbox : workerPorts.queue;
  }

  const services: TrustedServerStorageServices = Object.freeze({
    storage,
    background,
    issueTenantScope,
    openTenantRepository,
  });

  function revokeAuthorities(): void {
    compositionRevoked = true;
    internalTenantAuthority.deactivate();
    workerSecurityAuthority?.deactivateAuthority();
  }

  const composition: TrustedServerStorageComposition = Object.freeze({
    services,
    ...(workerSecurityAuthority ? { workerSecurityAuthority } : {}),
    provisionOutboxWorker(
      workerAuthResult: IdentityAuthenticationResult,
      workerOptions?: ProvisionSystemWorkerOptions
    ): Promise<SystemOutboxWorkerPort> {
      return provisionSingleRoleWorker(
        workerAuthResult,
        "system_outbox_worker",
        "storage.outbox_worker.execute",
        workerOptions
      ) as Promise<SystemOutboxWorkerPort>;
    },
    provisionQueueWorker(
      workerAuthResult: IdentityAuthenticationResult,
      workerOptions?: ProvisionSystemWorkerOptions
    ): Promise<SystemQueueWorkerPort> {
      return provisionSingleRoleWorker(
        workerAuthResult,
        "system_queue_worker",
        "storage.queue_worker.execute",
        workerOptions
      ) as Promise<SystemQueueWorkerPort>;
    },
    revokeAuthorities,
    async shutdown(): Promise<void> {
      revokeAuthorities();
      await background.shutdown({ abortRunning: true });
      await storage.dispose();
    },
  });

  if (options.enforceProductionStorageGuard) {
    const mode = (options.nodeEnv ?? process.env.NODE_ENV ?? "development").trim().toLowerCase();
    assertStorageAdapterForRuntimeMode(composition.services.storage, { nodeEnv: mode });
    assertBackgroundExecutorForRuntimeMode(composition.services.background, { nodeEnv: mode });
  }

  return composition;
}
