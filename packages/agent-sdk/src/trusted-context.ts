import type { Identifier, TenantContext } from "@niop/core-contracts";

export interface VerifiedTenantInvocationSnapshot {
  readonly tenantId: Identifier;
  readonly actorId: Identifier;
  readonly roles: readonly string[];
  readonly channel: string;
  readonly correlationId: Identifier;
  readonly verifiedBy: string;
}

export interface TrustedTenantContextVerifier {
  verify(context: unknown): VerifiedTenantInvocationSnapshot | undefined;
}

export interface AuthenticatableIdentityOutcome {
  readonly authenticated: boolean;
  readonly principal?: {
    readonly actorId: Identifier;
    readonly status: string;
  };
  readonly externalIdentity?: {
    readonly actorId: Identifier;
    readonly status: string;
  };
  readonly tenantContext?: TenantContext;
}

export interface TrustedTenantContextBoundaryOptions {
  readonly boundaryId?: string;
  /**
   * Optional verifier hook from an upstream identity pipeline (for example
   * M1-02/M1-03 `deriveAssignRoleActorContext`) that throws if the upstream
   * authentication result is not genuinely sealed.
   */
  readonly assertUpstreamAuthentication?: (authResult: AuthenticatableIdentityOutcome) => void;
}

export interface TrustedTenantContextBoundary {
  readonly verifier: TrustedTenantContextVerifier;
  issueTrustedContext(source: TenantContext): TenantContext;
  issueFromAuthenticationResult(authResult: AuthenticatableIdentityOutcome): TenantContext;
}

function isValidNonEmptyString(value: unknown): value is string {
  return typeof value === "string" && value.trim().length > 0;
}

function freezeTenantContextHandle(source: TenantContext): TenantContext {
  return Object.freeze({
    tenantId: source.tenantId,
    actorId: source.actorId,
    roles: Object.freeze([...source.roles]),
    channel: source.channel,
    correlationId: source.correlationId,
  }) as TenantContext;
}

/**
 * Creates a server-side trusted tenant-context boundary paired with a WeakMap-backed
 * verifier. Only handles issued through this boundary's capability are accepted by a
 * bound `BoundedAgentRuntime`; arbitrary plain objects, spread clones, or handles from
 * another boundary fail closed.
 */
export function createTrustedTenantContextBoundary(
  options: TrustedTenantContextBoundaryOptions = {}
): TrustedTenantContextBoundary {
  const boundaryId = options.boundaryId?.trim() || "server_auth_boundary";
  const sealedSnapshots = new WeakMap<object, VerifiedTenantInvocationSnapshot>();

  const issueInternal = (source: TenantContext, verifiedBy: string): TenantContext => {
    if (
      typeof source !== "object" ||
      source === null ||
      Array.isArray(source) ||
      !isValidNonEmptyString(source.tenantId) ||
      !isValidNonEmptyString(source.actorId) ||
      !isValidNonEmptyString(source.channel) ||
      !isValidNonEmptyString(source.correlationId) ||
      !Array.isArray(source.roles) ||
      source.roles.some((r) => typeof r !== "string" || !r.trim())
    ) {
      throw new Error("invalid_trusted_tenant_context");
    }

    const handle = freezeTenantContextHandle(source);
    const snapshot: VerifiedTenantInvocationSnapshot = Object.freeze({
      tenantId: source.tenantId,
      actorId: source.actorId,
      roles: Object.freeze([...source.roles]),
      channel: source.channel,
      correlationId: source.correlationId,
      verifiedBy,
    });
    sealedSnapshots.set(handle, snapshot);
    return handle;
  };

  return Object.freeze({
    verifier: Object.freeze({
      verify(context: unknown): VerifiedTenantInvocationSnapshot | undefined {
        if (typeof context !== "object" || context === null) {
          return undefined;
        }
        return sealedSnapshots.get(context);
      },
    }),

    issueTrustedContext(source: TenantContext): TenantContext {
      return issueInternal(source, boundaryId);
    },

    issueFromAuthenticationResult(authResult: AuthenticatableIdentityOutcome): TenantContext {
      if (
        typeof authResult !== "object" ||
        authResult === null ||
        authResult.authenticated !== true ||
        !authResult.principal ||
        authResult.principal.status !== "active" ||
        !authResult.externalIdentity ||
        authResult.externalIdentity.status !== "active" ||
        authResult.externalIdentity.actorId !== authResult.principal.actorId ||
        !authResult.tenantContext ||
        authResult.tenantContext.actorId !== authResult.principal.actorId
      ) {
        throw new Error("untrusted_authentication_context");
      }

      if (options.assertUpstreamAuthentication) {
        options.assertUpstreamAuthentication(authResult);
      }

      return issueInternal(authResult.tenantContext, `${boundaryId}:auth_pipeline`);
    },
  });
}
