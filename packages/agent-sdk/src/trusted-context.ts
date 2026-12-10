import type { Identifier, TenantContext } from "@niop/core-contracts";
import {
  deriveAssignRoleActorContext,
  deriveVerifiedTenantContext,
  type IdentityAuthenticationResult,
} from "@niop/authorization";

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

export interface TrustedTenantContextBoundaryOptions {
  readonly boundaryId?: string;
  /**
   * Optional additional verifier hook run after mandatory M1-02 authentication
   * provenance verification (`deriveVerifiedTenantContext` & `deriveAssignRoleActorContext`).
   * Cannot bypass the mandatory upstream WeakMap check.
   */
  readonly assertUpstreamAuthentication?: (authResult: IdentityAuthenticationResult) => void;
}

export interface TrustedTenantContextBoundary {
  readonly verifier: TrustedTenantContextVerifier;
  issueFromAuthenticationResult(authResult: IdentityAuthenticationResult): TenantContext;
}

function freezeTenantContextHandle(
  source: Pick<TenantContext, "tenantId" | "actorId" | "roles" | "channel" | "correlationId">
): TenantContext {
  return Object.freeze({
    tenantId: source.tenantId,
    actorId: source.actorId,
    roles: Object.freeze([...source.roles]) as string[],
    channel: source.channel,
    correlationId: source.correlationId,
  });
}

/**
 * Creates a fail-closed server-side trusted tenant-context boundary paired with a
 * WeakMap-backed verifier. Contexts are derived exclusively from the sealed M1-02
 * snapshot stored inside `@niop/authorization`, never trusting mutable caller-visible
 * fields post-authentication. Arbitrary plain objects, spread clones, forged or
 * post-auth mutated `IdentityAuthenticationResult`s, or handles from another
 * boundary fail closed.
 */
export function createTrustedTenantContextBoundary(
  options: TrustedTenantContextBoundaryOptions = {}
): TrustedTenantContextBoundary {
  const boundaryId = options.boundaryId?.trim() || "server_auth_boundary";
  const sealedSnapshots = new WeakMap<object, VerifiedTenantInvocationSnapshot>();

  return Object.freeze({
    verifier: Object.freeze({
      verify(context: unknown): VerifiedTenantInvocationSnapshot | undefined {
        if (typeof context !== "object" || context === null) {
          return undefined;
        }
        return sealedSnapshots.get(context);
      },
    }),

    issueFromAuthenticationResult(authResult: IdentityAuthenticationResult): TenantContext {
      // Mandatory M1-02 provenance check: returns complete sealed snapshot from
      // @niop/authorization's private WeakMap and rejects any unsealed or mutated result.
      const verifiedRuntime = deriveVerifiedTenantContext(authResult);
      const verifiedActor = deriveAssignRoleActorContext(authResult);

      if (
        verifiedActor.actorId !== verifiedRuntime.tenantContext.actorId ||
        verifiedActor.tenantId !== verifiedRuntime.tenantContext.tenantId
      ) {
        throw new Error("untrusted_authentication_context");
      }

      if (options.assertUpstreamAuthentication) {
        options.assertUpstreamAuthentication(authResult);
      }

      const sealedContext = verifiedRuntime.tenantContext;
      const handle = freezeTenantContextHandle(sealedContext);
      const snapshot: VerifiedTenantInvocationSnapshot = Object.freeze({
        tenantId: sealedContext.tenantId,
        actorId: sealedContext.actorId,
        roles: Object.freeze([...sealedContext.roles]),
        channel: sealedContext.channel,
        correlationId: sealedContext.correlationId,
        verifiedBy: `${boundaryId}:m1_02_sealed_snapshot`,
      });
      sealedSnapshots.set(handle, snapshot);
      return handle;
    },
  });
}
