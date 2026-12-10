import { describe, it, expect } from "vitest";
import {
  assertDevelopmentSimulatorAllowed,
  DevelopmentSimulatorIdentityProvider,
  IdentityAuthenticationPipeline,
  InMemoryChannelInstallationBinding,
  InMemoryExternalIdentityResolver,
  InMemoryMfaStatusProvider,
  InMemorySessionManager,
  ProviderNeutralIdentityProvider,
  TrustedTenantContextResolver,
  deriveVerifiedTenantContext,
  type CredentialVerifierPort,
  type DetailedTenantContextResolverPort,
  type IdentityPipelinePorts,
} from "./identity.js";

describe("M1-02 Identity, External Identity, Session, MFA, and Tenant Context", () => {
  const basePrincipal = {
    actorId: "u_alice",
    subject: "oidc-sub-alice",
    provider: "oidc-neutral",
    status: "active" as const,
    displayName: "Alice",
    mfaStatus: "verified" as const,
  };

  function makeNeutralProvider(
    tokenValid = true,
    principalOverride: typeof basePrincipal | null = basePrincipal
  ) {
    const verifier: CredentialVerifierPort = {
      async verify(input) {
        if (!tokenValid || input.tokenOrRef !== "valid-oidc-token") {
          return { verified: false, reasonCode: "invalid_credential" };
        }
        return { verified: true, subject: "oidc-sub-alice" };
      },
    };
    return new ProviderNeutralIdentityProvider(
      "oidc-neutral",
      verifier,
      async () => principalOverride ?? undefined
    );
  }

  function makePipeline(overrides: {
    provider?: ReturnType<typeof makeNeutralProvider> | DevelopmentSimulatorIdentityProvider;
    externalStatus?: "active" | "revoked";
    omitExternal?: boolean;
    externalActorId?: string;
    membershipStatus?: "active" | "suspended" | "invited" | "removed";
    omitMembership?: boolean;
    duplicateMembership?: boolean;
    omitInstallation?: boolean;
    duplicateInstallation?: boolean;
    suspendedInstallation?: boolean;
    omitChannelBindingMap?: boolean;
  } = {}) {
    const provider = overrides.provider ?? makeNeutralProvider();
    const externalResolver = new InMemoryExternalIdentityResolver(
      overrides.omitExternal
        ? []
        : [
            {
              id: "ext_1",
              provider: provider.providerId,
              providerSubject: provider.isDevelopmentSimulator ? "sim-user-demo" : "oidc-sub-alice",
              actorId: overrides.externalActorId ?? (provider.isDevelopmentSimulator ? "user_demo" : "u_alice"),
              tenantInstallationId: "inst_acme",
              verifiedAt: "2026-12-09T00:00:00Z",
              status: overrides.externalStatus ?? "active",
            },
          ]
    );

    const installations = overrides.omitInstallation
      ? []
      : [
          {
            installationRef: "inst_acme",
            tenantId: "tenant_acme",
            status: (overrides.suspendedInstallation ? "suspended" : "active") as "active" | "suspended",
          },
          ...(overrides.duplicateInstallation
            ? [{ installationRef: "inst_acme", tenantId: "tenant_other", status: "active" as const }]
            : []),
        ];

    const actorId = provider.isDevelopmentSimulator ? "user_demo" : "u_alice";
    const memberships = overrides.omitMembership
      ? []
      : [
          {
            tenantId: "tenant_acme",
            userId: actorId,
            status: overrides.membershipStatus ?? "active",
            joinedAt: "2026-12-01T00:00:00Z",
          },
          ...(overrides.duplicateMembership
            ? [
                {
                  tenantId: "tenant_acme",
                  userId: actorId,
                  status: "active" as const,
                  joinedAt: "2026-12-02T00:00:00Z",
                },
              ]
            : []),
        ];

    const tenantResolver = new TrustedTenantContextResolver({
      installations,
      memberships,
    });
    const channelInstallationBinding = new InMemoryChannelInstallationBinding({
      defaultInstallationByChannel: overrides.omitChannelBindingMap ? {} : { web: "inst_acme" },
    });
    const mfaStatusProvider = new InMemoryMfaStatusProvider();

    return new IdentityAuthenticationPipeline({
      identityProvider: provider,
      externalIdentityResolver: externalResolver,
      tenantContextResolver: tenantResolver,
      channelInstallationBinding,
      mfaStatusProvider,
    });
  }

  it("resolves a trusted principal, external identity, and tenant context for valid credentials", async () => {
    const pipeline = makePipeline();
    const res = await pipeline.authenticate({
      credential: { mode: "bearer_token", tokenOrRef: "valid-oidc-token" },
      channel: "web",
      correlationId: "corr-1",
    });

    expect(res.authenticated).toBe(true);
    if (res.authenticated) {
      expect(res.principal.actorId).toBe("u_alice");
      expect(res.tenantContext).toEqual({
        tenantId: "tenant_acme",
        actorId: "u_alice",
        roles: [],
        channel: "web",
        correlationId: "corr-1",
      });
      expect(res.mfaStatus).toBe("verified");
    }
  });

  it("rejects missing, invalid, unknown, and inactive principals", async () => {
    const missingCred = await makePipeline().authenticate({
      credential: undefined,
      channel: "web",
      correlationId: "c1",
    });
    expect(missingCred).toEqual({ authenticated: false, reasonCode: "authentication_required" });

    const invalidCred = await makePipeline().authenticate({
      credential: { mode: "bearer_token", tokenOrRef: "bad-token" },
      channel: "web",
      correlationId: "c2",
    });
    expect(invalidCred).toEqual({ authenticated: false, reasonCode: "invalid_credential" });

    const unknownPrincipal = await makePipeline({ provider: makeNeutralProvider(true, null) }).authenticate({
      credential: { mode: "bearer_token", tokenOrRef: "valid-oidc-token" },
      channel: "web",
      correlationId: "c3",
    });
    expect(unknownPrincipal).toEqual({ authenticated: false, reasonCode: "principal_not_found" });

    const inactivePrincipal = await makePipeline({
      provider: makeNeutralProvider(true, { ...basePrincipal, status: "suspended" }),
    }).authenticate({
      credential: { mode: "bearer_token", tokenOrRef: "valid-oidc-token" },
      channel: "web",
      correlationId: "c4",
    });
    expect(inactivePrincipal).toEqual({ authenticated: false, reasonCode: "principal_inactive" });
  });

  it("rejects unknown, revoked, and actor-mismatched external identities", async () => {
    const unknownExt = await makePipeline({ omitExternal: true }).authenticate({
      credential: { mode: "bearer_token", tokenOrRef: "valid-oidc-token" },
      channel: "web",
      correlationId: "c1",
    });
    expect(unknownExt).toEqual({ authenticated: false, reasonCode: "external_identity_not_found" });

    const revokedExt = await makePipeline({ externalStatus: "revoked" }).authenticate({
      credential: { mode: "bearer_token", tokenOrRef: "valid-oidc-token" },
      channel: "web",
      correlationId: "c2",
    });
    expect(revokedExt).toEqual({ authenticated: false, reasonCode: "external_identity_revoked" });

    const mismatchedActor = await makePipeline({ externalActorId: "u_mallory" }).authenticate({
      credential: { mode: "bearer_token", tokenOrRef: "valid-oidc-token" },
      channel: "web",
      correlationId: "c3",
    });
    expect(mismatchedActor).toEqual({ authenticated: false, reasonCode: "external_identity_actor_mismatch" });
  });

  it("rejects missing, suspended, or ambiguous installation mappings and missing/inactive memberships", async () => {
    const missingInst = await makePipeline({ omitInstallation: true }).authenticate({
      credential: { mode: "bearer_token", tokenOrRef: "valid-oidc-token" },
      channel: "web",
      correlationId: "c1",
    });
    expect(missingInst).toEqual({ authenticated: false, reasonCode: "installation_mapping_missing" });

    const suspendedInst = await makePipeline({ suspendedInstallation: true }).authenticate({
      credential: { mode: "bearer_token", tokenOrRef: "valid-oidc-token" },
      channel: "web",
      correlationId: "c2",
    });
    expect(suspendedInst).toEqual({ authenticated: false, reasonCode: "installation_mapping_missing" });

    const ambiguousInst = await makePipeline({ duplicateInstallation: true }).authenticate({
      credential: { mode: "bearer_token", tokenOrRef: "valid-oidc-token" },
      channel: "web",
      correlationId: "c3",
    });
    expect(ambiguousInst).toEqual({ authenticated: false, reasonCode: "tenant_mapping_ambiguous" });

    const missingMember = await makePipeline({ omitMembership: true }).authenticate({
      credential: { mode: "bearer_token", tokenOrRef: "valid-oidc-token" },
      channel: "web",
      correlationId: "c4",
    });
    expect(missingMember).toEqual({ authenticated: false, reasonCode: "membership_missing" });

    const inactiveMember = await makePipeline({ membershipStatus: "suspended" }).authenticate({
      credential: { mode: "bearer_token", tokenOrRef: "valid-oidc-token" },
      channel: "web",
      correlationId: "c5",
    });
    expect(inactiveMember).toEqual({ authenticated: false, reasonCode: "membership_inactive" });

    const ambiguousMember = await makePipeline({ duplicateMembership: true }).authenticate({
      credential: { mode: "bearer_token", tokenOrRef: "valid-oidc-token" },
      channel: "web",
      correlationId: "c6",
    });
    expect(ambiguousMember).toEqual({ authenticated: false, reasonCode: "tenant_mapping_ambiguous" });
  });

  it("enforces development simulator production guard and prevents silent fallback", async () => {
    const devSim = new DevelopmentSimulatorIdentityProvider(undefined, () => "development");
    const devRes = await makePipeline({ provider: devSim }).authenticate({
      credential: { mode: "bearer_token", tokenOrRef: "dev-sim-user-demo" },
      channel: "web",
      correlationId: "c1",
    });
    expect(devRes.authenticated).toBe(true);

    expect(() =>
      assertDevelopmentSimulatorAllowed({
        nodeEnv: "production",
        authMode: "development",
        provider: devSim,
      })
    ).toThrow("dev_simulator_blocked_in_production");

    expect(() =>
      assertDevelopmentSimulatorAllowed({
        nodeEnv: "production",
        authMode: "oidc",
        provider: devSim,
      })
    ).toThrow("dev_simulator_blocked_in_production");

    expect(() =>
      assertDevelopmentSimulatorAllowed({
        nodeEnv: "production",
        authMode: "oidc",
        provider: undefined,
      })
    ).toThrow("identity_provider_required_in_production");

    const prodSim = new DevelopmentSimulatorIdentityProvider(undefined, () => "production");
    expect(
      await prodSim.verifyCredential({ mode: "bearer_token", tokenOrRef: "dev-sim-user-demo" })
    ).toEqual({
      verified: false,
      reasonCode: "dev_simulator_blocked_in_production",
    });
    expect(
      await prodSim.resolvePrincipal({ mode: "bearer_token", tokenOrRef: "dev-sim-user-demo" })
    ).toBeUndefined();
  });

  it("manages ephemeral sessions and MFA assurance without leaking inactive principals", async () => {
    const sessions = new InMemorySessionManager(60_000);
    expect(sessions.durability).toBe("ephemeral");

    await expect(sessions.create({ ...basePrincipal, status: "suspended" }, "tenant_acme")).rejects.toThrow(
      "principal_inactive"
    );

    const created = await sessions.create(basePrincipal, "tenant_acme");
    expect(await sessions.getActive(created.sessionId)).toBeDefined();
    const refreshed = await sessions.refresh(created.sessionId);
    expect(refreshed?.sessionId).toBe(created.sessionId);

    await sessions.revoke(created.sessionId, "logout");
    expect(await sessions.getActive(created.sessionId)).toBeUndefined();
    expect(await sessions.refresh(created.sessionId)).toBeUndefined();

    const mfa = new InMemoryMfaStatusProvider();
    expect(await mfa.getAssurance(basePrincipal)).toBe("verified");
    mfa.setAssurance(basePrincipal.actorId, "required_unverified");
    expect(await mfa.getAssurance(basePrincipal)).toBe("required_unverified");
  });

  it("blocks unauthorized installation switching even when user has valid memberships in two tenants, while allowing explicit authorized selection", async () => {
    const provider = makeNeutralProvider();
    const externalResolver = new InMemoryExternalIdentityResolver([
      {
        id: "ext_a",
        provider: "oidc-neutral",
        providerSubject: "oidc-sub-alice",
        actorId: "u_alice",
        tenantInstallationId: "inst_a",
        verifiedAt: "2026-12-09T00:00:00Z",
        status: "active",
      },
      {
        id: "ext_b",
        provider: "oidc-neutral",
        providerSubject: "oidc-sub-alice",
        actorId: "u_alice",
        tenantInstallationId: "inst_b",
        verifiedAt: "2026-12-09T00:00:00Z",
        status: "active",
      },
    ]);
    const tenantResolver = new TrustedTenantContextResolver({
      installations: [
        { installationRef: "inst_a", tenantId: "tenant_a", status: "active" },
        { installationRef: "inst_b", tenantId: "tenant_b", status: "active" },
      ],
      memberships: [
        { tenantId: "tenant_a", userId: "u_alice", status: "active", joinedAt: "2026-12-01T00:00:00Z" },
        { tenantId: "tenant_b", userId: "u_alice", status: "active", joinedAt: "2026-12-01T00:00:00Z" },
      ],
    });

    const strictBinding = new InMemoryChannelInstallationBinding({
      defaultInstallationByChannel: { web: "inst_a" },
      sessionInstallationBindings: { "valid-oidc-token": "inst_a" },
    });

    const strictPipeline = new IdentityAuthenticationPipeline({
      identityProvider: provider,
      externalIdentityResolver: externalResolver,
      tenantContextResolver: tenantResolver,
      channelInstallationBinding: strictBinding,
    });

    const unauthorizedSwitch = await strictPipeline.authenticate({
      credential: { mode: "bearer_token", tokenOrRef: "valid-oidc-token" },
      requestedInstallationRef: "inst_b",
      channel: "web",
      correlationId: "c-unauth-switch",
    });
    expect(unauthorizedSwitch).toEqual({
      authenticated: false,
      reasonCode: "untrusted_installation_selection",
    });

    const authorizedBinding = new InMemoryChannelInstallationBinding({
      defaultInstallationByChannel: { web: "inst_a" },
      sessionInstallationBindings: { "valid-oidc-token": "inst_a" },
      authorizedSelectionsByActor: { u_alice: ["inst_b"] },
    });

    const authorizedPipeline = new IdentityAuthenticationPipeline({
      identityProvider: provider,
      externalIdentityResolver: externalResolver,
      tenantContextResolver: tenantResolver,
      channelInstallationBinding: authorizedBinding,
    });

    const authorizedSwitch = await authorizedPipeline.authenticate({
      credential: { mode: "bearer_token", tokenOrRef: "valid-oidc-token" },
      requestedInstallationRef: "inst_b",
      channel: "web",
      correlationId: "c-auth-switch",
    });
    expect(authorizedSwitch.authenticated).toBe(true);
    if (authorizedSwitch.authenticated) {
      expect(authorizedSwitch.tenantContext.tenantId).toBe("tenant_b");
    }
  });

  it("fails closed when trusted channelInstallationBinding is missing even if an installation reference is supplied", async () => {
    const provider = makeNeutralProvider();
    const externalResolver = new InMemoryExternalIdentityResolver([
      {
        id: "ext_1",
        provider: "oidc-neutral",
        providerSubject: "oidc-sub-alice",
        actorId: "u_alice",
        tenantInstallationId: "inst_acme",
        verifiedAt: "2026-12-09T00:00:00Z",
        status: "active",
      },
    ]);
    const tenantResolver = new TrustedTenantContextResolver({
      installations: [{ installationRef: "inst_acme", tenantId: "tenant_acme", status: "active" }],
      memberships: [
        { tenantId: "tenant_acme", userId: "u_alice", status: "active", joinedAt: "2026-12-01T00:00:00Z" },
      ],
    });

    // Missing binding port entirely (untyped runtime caller simulation).
    const pipelineWithoutBinding = new IdentityAuthenticationPipeline({
      identityProvider: provider,
      externalIdentityResolver: externalResolver,
      tenantContextResolver: tenantResolver,
    } as unknown as IdentityPipelinePorts);

    const noPortRes = await pipelineWithoutBinding.authenticate({
      credential: { mode: "bearer_token", tokenOrRef: "valid-oidc-token" },
      requestedInstallationRef: "inst_acme",
      channel: "web",
      correlationId: "c-no-binding-port",
      ...({ installationRef: "inst_acme" } as Record<string, unknown>),
    });
    expect(noPortRes).toEqual({
      authenticated: false,
      reasonCode: "installation_mapping_missing",
    });

    // Present binding port but missing server-side mapping for channel.
    const emptyMapRes = await makePipeline({ omitChannelBindingMap: true }).authenticate({
      credential: { mode: "bearer_token", tokenOrRef: "valid-oidc-token" },
      requestedInstallationRef: "inst_acme",
      channel: "web",
      correlationId: "c-empty-binding-map",
    });
    expect(emptyMapRes).toEqual({
      authenticated: false,
      reasonCode: "installation_mapping_missing",
    });
  });

  it("rejects duplicate external identity mappings without silently overwriting existing records", async () => {
    const firstRecord = {
      id: "ext_original",
      provider: "oidc-neutral",
      providerSubject: "oidc-sub-alice",
      actorId: "u_alice",
      tenantInstallationId: "inst_acme",
      verifiedAt: "2026-12-09T00:00:00Z",
      status: "active" as const,
    };
    const duplicateRecord = {
      ...firstRecord,
      id: "ext_overwrite",
      actorId: "u_attacker",
    };

    const resolver = new InMemoryExternalIdentityResolver([firstRecord]);
    expect(() => resolver.register(duplicateRecord)).toThrow("duplicate_external_identity");
    expect(() => new InMemoryExternalIdentityResolver([firstRecord, duplicateRecord])).toThrow(
      "duplicate_external_identity"
    );

    const preserved = await resolver.resolve("oidc-neutral", "oidc-sub-alice", "inst_acme");
    expect(preserved?.id).toBe("ext_original");
    expect(preserved?.actorId).toBe("u_alice");
  });

  it("supports injecting an independent DetailedTenantContextResolverPort implementation", async () => {
    const customResolver: DetailedTenantContextResolverPort = {
      async resolve(principal, installationRef, correlationId) {
        const outcome = await this.resolveDetailed(principal, installationRef, correlationId, "web");
        return outcome.ok ? outcome.context : undefined;
      },
      async resolveDetailed(principal, installationRef, correlationId, channel) {
        if (installationRef !== "inst_custom") {
          return { ok: false, reasonCode: "installation_mapping_missing" };
        }
        return {
          ok: true,
          context: {
            tenantId: "tenant_custom_injected",
            actorId: principal.actorId,
            roles: ["custom_member"],
            channel,
            correlationId,
          },
        };
      },
    };

    const pipeline = new IdentityAuthenticationPipeline({
      identityProvider: makeNeutralProvider(),
      externalIdentityResolver: new InMemoryExternalIdentityResolver([
        {
          id: "ext_custom",
          provider: "oidc-neutral",
          providerSubject: "oidc-sub-alice",
          actorId: "u_alice",
          tenantInstallationId: "inst_custom",
          verifiedAt: "2026-12-09T00:00:00Z",
          status: "active",
        },
      ]),
      tenantContextResolver: customResolver,
      channelInstallationBinding: new InMemoryChannelInstallationBinding({
        defaultInstallationByChannel: { web: "inst_custom" },
      }),
    });

    const res = await pipeline.authenticate({
      credential: { mode: "bearer_token", tokenOrRef: "valid-oidc-token" },
      channel: "web",
      correlationId: "corr-custom",
    });

    expect(res.authenticated).toBe(true);
    if (res.authenticated) {
      expect(res.tenantContext).toEqual({
        tenantId: "tenant_custom_injected",
        actorId: "u_alice",
        roles: ["custom_member"],
        channel: "web",
        correlationId: "corr-custom",
      });
    }
  });

  it("seals complete immutable runtime context inside WeakMap snapshot and rejects post-auth mutations", async () => {
    const pipeline = new IdentityAuthenticationPipeline({
      identityProvider: makeNeutralProvider(),
      externalIdentityResolver: new InMemoryExternalIdentityResolver([
        {
          id: "ext_1",
          provider: "oidc-neutral",
          providerSubject: "oidc-sub-alice",
          actorId: "u_alice",
          tenantInstallationId: "inst_acme",
          verifiedAt: "2026-12-09T00:00:00Z",
          status: "active",
        },
      ]),
      tenantContextResolver: new TrustedTenantContextResolver({
        installations: [{ installationRef: "inst_acme", tenantId: "tenant_acme", status: "active" }],
        memberships: [{ tenantId: "tenant_acme", userId: "u_alice", status: "active" }],
        serverAssignedRoles: ["analyst", "operator"],
      }),
      channelInstallationBinding: new InMemoryChannelInstallationBinding({
        defaultInstallationByChannel: { web: "inst_acme" },
      }),
    });

    const verifiedRes = await pipeline.authenticate({
      credential: { mode: "bearer_token", tokenOrRef: "valid-oidc-token" },
      channel: "web",
      correlationId: "corr-sealed-1",
    });
    expect(verifiedRes.authenticated).toBe(true);
    if (!verifiedRes.authenticated) return;

    const derived = deriveVerifiedTenantContext(verifiedRes);
    expect(derived.tenantContext).toEqual({
      tenantId: "tenant_acme",
      actorId: "u_alice",
      roles: ["analyst", "operator"],
      channel: "web",
      correlationId: "corr-sealed-1",
    });
    expect(derived.tenantInstallationId).toBe("inst_acme");
    expect(Object.isFrozen(derived)).toBe(true);
    expect(Object.isFrozen(derived.tenantContext)).toBe(true);
    expect(Object.isFrozen(derived.tenantContext.roles)).toBe(true);

    // Clone/unsealed result fails closed.
    expect(() => deriveVerifiedTenantContext(structuredClone(verifiedRes))).toThrow(
      "untrusted_authentication_context"
    );

    // Any post-authentication mutation fails closed.
    verifiedRes.tenantContext.roles.push("platform_admin");
    expect(() => deriveVerifiedTenantContext(verifiedRes)).toThrow("untrusted_authentication_context");
  });
});
