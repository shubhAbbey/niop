import type { Identifier } from "@niop/core-contracts";

/**
 * Sealed runtime actor handle derived strictly from an authenticated
 * IdentityAuthenticationPipeline result. Never carries caller-asserted
 * platform or delegation privilege flags.
 */
export interface AssignRoleActorContext {
  readonly actorId: Identifier;
  readonly tenantId: Identifier;
}

export interface VerifiedAssignRoleActor {
  readonly actorId: Identifier;
  readonly tenantId: Identifier;
  readonly channel: string;
  readonly correlationId: Identifier;
}

const verifiedAssignRoleActors = new WeakMap<object, VerifiedAssignRoleActor>();
let registrarClaimed = false;

/**
 * Package-internal single-use capability claimed at module initialization by
 * identity.ts so only verified IdentityAuthenticationPipeline results can
 * mint immutable AssignRoleActorContext handles. Not exported from package root
 * and blocked from subpath imports via package.json "exports".
 */
export function claimVerifiedAssignRoleActorRegistrar(): (
  snapshot: VerifiedAssignRoleActor
) => AssignRoleActorContext {
  if (registrarClaimed) {
    throw new Error("verified_actor_registrar_already_claimed");
  }
  registrarClaimed = true;

  return (snapshot: VerifiedAssignRoleActor): AssignRoleActorContext => {
    if (!snapshot.actorId.trim()) {
      throw new Error("trusted_actor_context_required");
    }
    if (!snapshot.tenantId.trim()) {
      throw new Error("tenant_scope_required");
    }

    const handle: AssignRoleActorContext = Object.freeze({
      actorId: snapshot.actorId,
      tenantId: snapshot.tenantId,
    });
    const frozenSnapshot: VerifiedAssignRoleActor = Object.freeze({
      actorId: snapshot.actorId,
      tenantId: snapshot.tenantId,
      channel: snapshot.channel,
      correlationId: snapshot.correlationId,
    });
    verifiedAssignRoleActors.set(handle, frozenSnapshot);
    return handle;
  };
}

/**
 * Package-internal lookup used by InMemoryRbacDirectory to extract immutable
 * verified actor identity and tenant strictly from sealed handles.
 */
export function readVerifiedAssignRoleActor(
  actorContext: unknown
): VerifiedAssignRoleActor | undefined {
  if (typeof actorContext !== "object" || actorContext === null) {
    return undefined;
  }
  return verifiedAssignRoleActors.get(actorContext);
}
