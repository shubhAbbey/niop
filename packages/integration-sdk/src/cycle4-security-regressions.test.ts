import { describe, it, expect, vi } from "vitest";
import {
  IdentityAuthenticationPipeline,
  InMemoryAuditSink,
  InMemoryChannelInstallationBinding,
  InMemoryExternalIdentityResolver,
  InMemoryMfaStatusProvider,
  InMemoryRbacDirectory,
  ProviderNeutralIdentityProvider,
  RbacAuthorizationService,
  TrustedTenantContextResolver,
  deriveAssignRoleActorContext,
} from "@niop/authorization";
import type { ApprovalRequest, TenantContext } from "@niop/core-contracts";
import { InMemoryIdempotencyStore } from "@niop/workflow-sdk";
import * as IntegrationSdkExports from "./index.js";
import {
  CoordinatedAuthorizationAuthority,
  InMemoryApprovalService,
  InMemoryIntegrationRegistry,
  InMemoryToolRegistry,
  SecureToolExecutionBroker,
  computeCanonicalToolActionDigest,
  createTrustedBrokerCallerBoundary,
  type ApprovalExecutionClaimInput,
  type ApprovalVerificationDetail,
  type AuthorityBootstrapHandle,
  type AuthorizationConsistencyPort,
  type ExecutionClaimApprovalServicePort,
} from "./index.js";

function createDeferred() {
  let resolve!: () => void;
  let reject!: (err: unknown) => void;
  const promise = new Promise<void>((res, rej) => {
    resolve = res;
    reject = rej;
  });
  return { promise, resolve, reject };
}

function createCycle4Fixture(options: {
  readonly consistencyWrapper?: (inner: AuthorizationConsistencyPort) => AuthorizationConsistencyPort;
} = {}) {
  const clockMs = Date.UTC(2026, 11, 16, 17, 0, 0);
  const nowIso = () => new Date(clockMs).toISOString();

  const authUser = async (actorId: string, tenantId: string) => {
    const provider = new ProviderNeutralIdentityProvider(
      "oidc-c4",
      {
        async verify(input) {
          return input.tokenOrRef === `tok-${actorId}`
            ? { verified: true, subject: `sub-${actorId}` }
            : { verified: false, reasonCode: "invalid_credential" };
        },
      },
      async () => ({
        actorId,
        subject: `sub-${actorId}`,
        provider: "oidc-c4",
        status: "active",
        mfaStatus: "verified",
      })
    );
    const pipeline = new IdentityAuthenticationPipeline({
      identityProvider: provider,
      externalIdentityResolver: new InMemoryExternalIdentityResolver([
        {
          id: `ext_${actorId}`,
          provider: "oidc-c4",
          providerSubject: `sub-${actorId}`,
          actorId,
          tenantInstallationId: `inst_${tenantId}`,
          verifiedAt: nowIso(),
          status: "active",
        },
      ]),
      tenantContextResolver: new TrustedTenantContextResolver({
        installations: [{ installationRef: `inst_${tenantId}`, tenantId, status: "active" }],
        memberships: [{ tenantId, userId: actorId, status: "active", joinedAt: nowIso() }],
      }),
      channelInstallationBinding: new InMemoryChannelInstallationBinding({
        defaultInstallationByChannel: { web: `inst_${tenantId}` },
      }),
      mfaStatusProvider: new InMemoryMfaStatusProvider(),
    });
    return pipeline.authenticate({
      credential: { mode: "bearer_token", tokenOrRef: `tok-${actorId}` },
      channel: "web",
      correlationId: `corr_${actorId}`,
    });
  };

  const auditSink = new InMemoryAuditSink();
  const { authority, bootstrap } = CoordinatedAuthorizationAuthority.createBootstrap({
    auditSink,
    nowMsProvider: () => clockMs,
  });

  bootstrap.registerPermission({ id: "tool.exec", resource: "tool", action: "execute", description: "exec" });
  bootstrap.registerPermission({
    id: "approval.decide",
    resource: "approval_request",
    action: "decide",
    description: "decide",
  });
  bootstrap.registerPermission({
    id: "approval.revoke",
    resource: "approval_request",
    action: "revoke",
    description: "revoke",
  });
  bootstrap.registerPermission({
    id: "role.assign",
    resource: "role_assignment",
    action: "assign",
    description: "assign",
  });

  bootstrap.registerRole({
    id: "role_op",
    scope: "tenant",
    tenantId: "tenant_a",
    name: "Operator",
    description: "Operator",
    isSystem: false,
    status: "active",
  });
  bootstrap.registerRole({
    id: "role_approver",
    scope: "tenant",
    tenantId: "tenant_a",
    name: "Approver",
    description: "Approver",
    isSystem: false,
    status: "active",
  });
  bootstrap.registerRole({
    id: "role_admin",
    scope: "tenant",
    tenantId: "tenant_a",
    name: "Admin",
    description: "Tenant Admin",
    isSystem: false,
    status: "active",
  });

  bootstrap.grantRolePermission({ roleId: "role_op", permissionId: "tool.exec" });
  bootstrap.grantRolePermission({ roleId: "role_approver", permissionId: "approval.decide" });
  bootstrap.grantRolePermission({ roleId: "role_approver", permissionId: "approval.revoke" });
  bootstrap.grantRolePermission({ roleId: "role_admin", permissionId: "approval.decide" });
  bootstrap.grantRolePermission({ roleId: "role_admin", permissionId: "approval.revoke" });
  bootstrap.grantRolePermission({ roleId: "role_admin", permissionId: "role.assign" });
  bootstrap.registerDelegationRule({
    delegatorRoleId: "role_admin",
    allowedTargetRoleIds: ["role_approver"],
  });

  bootstrap.assignBootstrapRole({
    id: "a_alice",
    tenantId: "tenant_a",
    userId: "u_alice",
    roleId: "role_op",
    scopeType: "tenant",
    assignedBy: "bootstrap",
    assignedAt: nowIso(),
  });
  bootstrap.assignBootstrapRole({
    id: "a_bob",
    tenantId: "tenant_a",
    userId: "u_bob",
    roleId: "role_approver",
    scopeType: "tenant",
    assignedBy: "bootstrap",
    assignedAt: nowIso(),
  });
  bootstrap.assignBootstrapRole({
    id: "a_admin",
    tenantId: "tenant_a",
    userId: "u_admin",
    roleId: "role_admin",
    scopeType: "tenant",
    assignedBy: "bootstrap",
    assignedAt: nowIso(),
  });

  bootstrap.registerActiveApprover("tenant_a", "u_alice");
  bootstrap.registerActiveApprover("tenant_a", "u_bob");
  bootstrap.registerActiveApprover("tenant_a", "u_admin");
  bootstrap.registerActiveApprover("tenant_a", "u_eve_delegated");

  const initialRevision = bootstrap.activate();

  const consistency: AuthorizationConsistencyPort = options.consistencyWrapper
    ? options.consistencyWrapper(authority)
    : authority;

  const boundary = createTrustedBrokerCallerBoundary();
  const approvalService = new InMemoryApprovalService({
    auditSink,
    authorizationConsistency: consistency,
    tenantContextVerifier: (raw) => {
      const res = boundary.verifier.verify({
        tenantContext: raw as TenantContext,
        executionId: "ctx-check",
        toolId: "ctx-check",
        input: {},
        idempotencyKey: "ctx-check",
      });
      return res.verified ? res.tenantContext : undefined;
    },
    nowMsProvider: () => clockMs,
  });

  const tools = new InMemoryToolRegistry();
  tools.register({
    id: "critical-op",
    version: "1.0.0",
    permission: "tool.exec",
    risk: "high_impact",
    requiresApproval: true,
    sideEffectClass: "irreversible",
    idempotencyMode: "key_required",
    approvalPolicy: {
      required: true,
      allowSelfApproval: false,
    },
    adapterRef: "c4-adapter",
    lifecycleStatus: "enabled",
  });

  const makeBroker = (executeSpy: ReturnType<typeof vi.fn>) => {
    const integrations = new InMemoryIntegrationRegistry();
    integrations.registerAdapter({
      providerId: "c4-adapter",
      mode: "mock",
      authMode: "none",
      capabilities: [
        { id: "critical-op", description: "critical", requiredScopes: [], supportsIdempotency: true },
      ],
      async health() {
        return { healthy: true, mode: "mock" };
      },
      execute: executeSpy,
    });
    return new SecureToolExecutionBroker({
      callerContextVerifier: boundary.verifier,
      toolRegistry: tools,
      authorizationService: authority.getAuthorizationService(),
      approvalService,
      integrationRegistry: integrations,
      idempotencyStore: new InMemoryIdempotencyStore(nowIso),
      auditSink,
      nowMsProvider: () => clockMs,
    });
  };

  return {
    clockMs,
    nowIso,
    initialRevision,
    authority,
    bootstrap,
    boundary,
    auditSink,
    approvalService,
    tools,
    authUser,
    makeBroker,
  };
}

describe("M1-08 Corrective Cycle 4 Exclusive Authorization Mutation Boundary (Tests A-P)", () => {
  it("Tests A, B, C, D, E, F, G: direct public runtime mutators and uncoordinated bypasses are completely absent", async () => {
    const f = createCycle4Fixture();
    const statusView = f.authority.getApproverStatusLookup() as unknown as Record<string, unknown>;
    const rbacView = f.authority.getRbacDirectory() as unknown as Record<string, unknown>;
    const authView = f.authority.getAuthorizationService() as unknown as Record<string, unknown>;

    // Public root exports no longer expose InMemoryApproverStatusDirectory
    expect("InMemoryApproverStatusDirectory" in IntegrationSdkExports).toBe(false);

    // Tests A, B, C: direct approver status & registration mutators absent on consumer status interface and authority
    for (const view of [statusView, authView, rbacView]) {
      expect(view["setPrincipalStatus"]).toBeUndefined();
      expect("setPrincipalStatus" in view).toBe(false);
      expect(view["setMembershipStatus"]).toBeUndefined();
      expect("setMembershipStatus" in view).toBe(false);
      expect(view["registerActiveApprover"]).toBeUndefined();
      expect("registerActiveApprover" in view).toBe(false);
    }
    expect((f.authority as unknown as Record<string, unknown>)["setPrincipalStatus"]).toBeUndefined();
    expect((f.authority as unknown as Record<string, unknown>)["setMembershipStatus"]).toBeUndefined();
    expect((f.authority as unknown as Record<string, unknown>)["registerActiveApprover"]).toBeUndefined();
    expect((f.authority as unknown as Record<string, unknown>)["principals"]).toBeUndefined();
    expect((f.authority as unknown as Record<string, unknown>)["memberships"]).toBeUndefined();

    // Coordinated updatePrincipalStatus & updateMembershipStatus advance revision atomically
    expect(await f.authority.updatePrincipalStatus("u_bob", "suspended")).toBe(2);
    expect(await f.authority.getApproverStatusLookup().isApproverActive("tenant_a", "u_bob")).toEqual({
      active: false,
      tenantId: "tenant_a",
      reasonCode: "approver_inactive_or_revoked",
    });
    expect(await f.authority.updatePrincipalStatus("u_bob", "active")).toBe(3);
    expect(await f.authority.updateMembershipStatus("tenant_a", "u_bob", "suspended")).toBe(4);
    expect(await f.authority.getApproverStatusLookup().isApproverActive("tenant_a", "u_bob")).toEqual({
      active: false,
      tenantId: "tenant_a",
      reasonCode: "approver_membership_inactive",
    });

    // Tests D, E, F, G: direct RBAC mutators absent on consumer rbacView & authView
    const forbiddenRbacMutators = [
      "revokeRoleAssignment",
      "assignRole",
      "assignBootstrapRole",
      "grantRolePermission",
      "revokeRolePermission",
      "registerPermission",
      "registerRole",
      "registerDelegationRule",
    ];
    for (const methodName of forbiddenRbacMutators) {
      expect(rbacView[methodName]).toBeUndefined();
      expect(methodName in rbacView).toBe(false);
      expect(authView[methodName]).toBeUndefined();
      expect(methodName in authView).toBe(false);
    }
    expect((f.authority as unknown as Record<string, unknown>)["registerPermission"]).toBeUndefined();
    expect((f.authority as unknown as Record<string, unknown>)["registerRole"]).toBeUndefined();
    expect((f.authority as unknown as Record<string, unknown>)["registerDelegationRule"]).toBeUndefined();
  });

  it("Test H: read-only consumer interfaces return immutable cloned/frozen values and cannot mutate internal state", async () => {
    const f = createCycle4Fixture();
    const rbacView = f.authority.getRbacDirectory();
    const statusView = f.authority.getApproverStatusLookup();
    const authView = f.authority.getAuthorizationService();

    const perm = rbacView.getPermission("approval.decide")!;
    expect(Object.isFrozen(perm)).toBe(true);
    expect(() => {
      (perm as { action: string }).action = "tampered";
    }).toThrow(TypeError);
    expect(rbacView.getPermission("approval.decide")?.action).toBe("decide");

    const role = rbacView.getRole("role_approver")!;
    expect(Object.isFrozen(role)).toBe(true);
    expect(() => {
      (role as { status: string }).status = "deprecated";
    }).toThrow(TypeError);
    expect(rbacView.getRole("role_approver")?.status).toBe("active");

    const activeRoles = rbacView.getActiveRoleIds("tenant_a", "u_bob");
    expect(Object.isFrozen(activeRoles)).toBe(true);
    expect(() => {
      activeRoles.push("role_admin");
    }).toThrow(TypeError);
    expect(rbacView.getActiveRoleIds("tenant_a", "u_bob")).toEqual(["role_approver"]);

    const statusRes = await statusView.isApproverActive("tenant_a", "u_bob");
    expect(Object.isFrozen(statusRes)).toBe(true);
    expect(() => {
      (statusRes as { tenantId: string }).tenantId = "tenant_other";
    }).toThrow(TypeError);
    expect((await statusView.isApproverActive("tenant_a", "u_bob")).tenantId).toBe("tenant_a");

    const aliceCtx: TenantContext = {
      tenantId: "tenant_a",
      actorId: "u_bob",
      roles: [],
      channel: "web",
      correlationId: "c-h",
    };
    const authDec = await authView.authorize({
      tenantContext: aliceCtx,
      action: "approval.decide",
      resourceType: "approval_request",
      resourceTenantId: "tenant_a",
    });
    expect(Object.isFrozen(authDec)).toBe(true);
    expect(() => {
      authDec.policyIds.push("forged_policy");
    }).toThrow(TypeError);
  });

  it("Tests I & J: bootstrap lifecycle works only prior to activation and permanently rejects retained bootstrap references afterwards", async () => {
    const { authority, bootstrap } = CoordinatedAuthorizationAuthority.createBootstrap();

    expect(authority.getLifecycleState()).toBe("bootstrapping");
    expect(authority.getRevision()).toBe(0);

    // Pre-activation queries & runtime mutations fail closed
    expect(authority.getRbacDirectory().getPermission("approval.decide")).toBeUndefined();
    expect(await authority.getApproverStatusLookup().isApproverActive("tenant_a", "u_bob")).toEqual({
      active: false,
      tenantId: "tenant_a",
      reasonCode: "authority_not_activated",
    });
    expect(
      await authority.getAuthorizationService().authorize({
        tenantContext: { tenantId: "tenant_a", actorId: "u_bob", roles: [], channel: "web", correlationId: "c" },
        action: "approval.decide",
        resourceTenantId: "tenant_a",
      })
    ).toMatchObject({ allowed: false, reason: "authority_not_activated" });
    await expect(authority.updatePrincipalStatus("u_bob", "active")).rejects.toThrow("authority_not_activated");

    // Initialize during bootstrapping
    bootstrap.registerPermission({
      id: "approval.decide",
      resource: "approval_request",
      action: "decide",
      description: "decide",
    });
    bootstrap.registerRole({
      id: "role_ap",
      scope: "tenant",
      tenantId: "tenant_a",
      name: "Approver",
      description: "Approver",
      isSystem: false,
      status: "active",
    });
    bootstrap.grantRolePermission({ roleId: "role_ap", permissionId: "approval.decide" });
    bootstrap.assignBootstrapRole({
      id: "assign_1",
      tenantId: "tenant_a",
      userId: "u_bob",
      roleId: "role_ap",
      scopeType: "tenant",
      assignedBy: "bootstrap",
      assignedAt: new Date(Date.UTC(2026, 11, 16, 17, 0, 0)).toISOString(),
    });
    bootstrap.registerActiveApprover("tenant_a", "u_bob");

    // Explicit deterministic activation
    const rev = bootstrap.activate();
    expect(rev).toBe(1);
    expect(authority.getLifecycleState()).toBe("active");
    expect(authority.getRevision()).toBe(1);
    expect(authority.getRbacDirectory().getActiveRoleIds("tenant_a", "u_bob")).toEqual(["role_ap"]);
    expect(await authority.getApproverStatusLookup().isApproverActive("tenant_a", "u_bob")).toEqual({
      active: true,
      tenantId: "tenant_a",
    });

    // Test J: Retained bootstrap handle rejects ALL methods after activation without altering state/revision
    const retained: AuthorityBootstrapHandle = bootstrap;
    expect(() =>
      retained.registerPermission({ id: "extra.perm", resource: "x", action: "y", description: "z" })
    ).toThrow("authority_already_activated");
    expect(() =>
      retained.registerRole({
        id: "extra_role",
        scope: "tenant",
        tenantId: "tenant_a",
        name: "E",
        description: "E",
        isSystem: false,
        status: "active",
      })
    ).toThrow("authority_already_activated");
    expect(() =>
      retained.registerDelegationRule({ delegatorRoleId: "role_ap", allowedTargetRoleIds: ["role_ap"] })
    ).toThrow("authority_already_activated");
    expect(() => retained.grantRolePermission({ roleId: "role_ap", permissionId: "approval.decide" })).toThrow(
      "authority_already_activated"
    );
    expect(() =>
      retained.assignBootstrapRole({
        id: "assign_2",
        tenantId: "tenant_a",
        userId: "u_eve",
        roleId: "role_ap",
        scopeType: "tenant",
        assignedBy: "bootstrap",
        assignedAt: new Date(Date.UTC(2026, 11, 16, 17, 0, 0)).toISOString(),
      })
    ).toThrow("authority_already_activated");
    expect(() => retained.registerPrincipal("u_eve", "active")).toThrow("authority_already_activated");
    expect(() => retained.registerMembership("tenant_a", "u_eve", "active")).toThrow("authority_already_activated");
    expect(() => retained.registerActiveApprover("tenant_a", "u_eve")).toThrow("authority_already_activated");
    expect(() => retained.activate()).toThrow("authority_already_activated");

    expect(authority.getRevision()).toBe(1);
    expect(authority.getRbacDirectory().getPermission("extra.perm")).toBeUndefined();
    expect(authority.getRbacDirectory().getActiveRoleIds("tenant_a", "u_eve")).toEqual([]);
  });

  it("Test K: every coordinated mutation advances revision atomically and rejected mutations leave state & revision unchanged", async () => {
    const f = createCycle4Fixture();
    const adminAuth = await f.authUser("u_admin", "tenant_a");
    let expectedRev = 1;
    expect(f.authority.getRevision()).toBe(expectedRev);

    // 1. Failed mutations must NOT advance revision
    await expect(f.authority.updatePrincipalStatus("  ", "suspended")).rejects.toThrow("invalid_actor_id");
    expect(f.authority.getRevision()).toBe(expectedRev);

    await expect(f.authority.updateMembershipStatus("tenant_a", "  ", "removed")).rejects.toThrow(
      "invalid_membership_scope"
    );
    expect(f.authority.getRevision()).toBe(expectedRev);

    await expect(f.authority.revokeRoleAssignment("tenant_a", "nonexistent")).rejects.toThrow("role_assignment_not_found");
    expect(f.authority.getRevision()).toBe(expectedRev);

    await expect(
      f.authority.revokeRolePermission({ roleId: "role_op", permissionId: "approval.decide" })
    ).rejects.toThrow("role_permission_not_found");
    expect(f.authority.getRevision()).toBe(expectedRev);

    await expect(f.authority.setRoleStatus("missing_role", "deprecated")).rejects.toThrow("unknown_role");
    expect(f.authority.getRevision()).toBe(expectedRev);

    await expect(f.authority.updatePermissionDefinition("missing_perm", { scopeRules: ["platform"] })).rejects.toThrow(
      "unknown_permission"
    );
    expect(f.authority.getRevision()).toBe(expectedRev);

    await expect(f.authority.revokeDelegationRule("role_op", "role_approver")).rejects.toThrow("delegation_rule_not_found");
    expect(f.authority.getRevision()).toBe(expectedRev);

    // 2. Successful coordinated mutations advance revision +1 each atomically with state change
    expectedRev = await f.authority.assignRole(
      {
        id: "a_eve_delegated",
        tenantId: "tenant_a",
        userId: "u_eve_delegated",
        roleId: "role_approver",
        scopeType: "tenant",
        assignedBy: "u_admin",
        assignedAt: f.nowIso(),
      },
      deriveAssignRoleActorContext(adminAuth),
      f.clockMs
    );
    expect(expectedRev).toBe(2);
    expect(f.authority.getRbacDirectory().getActiveRoleIds("tenant_a", "u_eve_delegated")).toEqual(["role_approver"]);

    expectedRev = await f.authority.revokeRoleAssignment("tenant_a", "a_eve_delegated");
    expect(expectedRev).toBe(3);
    expect(f.authority.getRbacDirectory().getActiveRoleIds("tenant_a", "u_eve_delegated")).toEqual([]);

    expectedRev = await f.authority.grantRolePermission({ roleId: "role_op", permissionId: "approval.revoke" });
    expect(expectedRev).toBe(4);

    expectedRev = await f.authority.revokeRolePermission({ roleId: "role_op", permissionId: "approval.revoke" });
    expect(expectedRev).toBe(5);

    expectedRev = await f.authority.updatePrincipalStatus("u_bob", "suspended");
    expect(expectedRev).toBe(6);
    expect((await f.authority.getApproverStatusLookup().isApproverActive("tenant_a", "u_bob")).active).toBe(false);

    expectedRev = await f.authority.updatePrincipalStatus("u_bob", "active");
    expect(expectedRev).toBe(7);

    expectedRev = await f.authority.updateMembershipStatus("tenant_a", "u_bob", "removed");
    expect(expectedRev).toBe(8);
    expect((await f.authority.getApproverStatusLookup().isApproverActive("tenant_a", "u_bob")).active).toBe(false);

    expectedRev = await f.authority.updateMembershipStatus("tenant_a", "u_bob", "active");
    expect(expectedRev).toBe(9);

    expectedRev = await f.authority.updatePermissionDefinition("approval.decide", { scopeRules: ["platform"] });
    expect(expectedRev).toBe(10);
    expect(f.authority.getRbacDirectory().getPermission("approval.decide")?.scopeRules).toEqual(["platform"]);

    expectedRev = await f.authority.setRoleStatus("role_approver", "deprecated");
    expect(expectedRev).toBe(11);
    expect(f.authority.getRbacDirectory().getRole("role_approver")?.status).toBe("deprecated");

    expectedRev = await f.authority.updateDelegationRule({
      delegatorRoleId: "role_admin",
      allowedTargetRoleIds: ["role_op"],
    });
    expect(expectedRev).toBe(12);

    expectedRev = await f.authority.revokeDelegationRule("role_admin", "role_op");
    expect(expectedRev).toBe(13);
  });

  it("Test L: every supported runtime mutation category participates cleanly in deterministic claim serialization", async () => {
    const mutationScenarios: Array<{
      readonly name: string;
      readonly runMutation: (authority: CoordinatedAuthorizationAuthority) => Promise<number>;
    }> = [
      {
        name: "principal_deactivation",
        runMutation: (a) => a.updatePrincipalStatus("u_bob", "deactivated"),
      },
      {
        name: "tenant_membership_deactivation",
        runMutation: (a) => a.updateMembershipStatus("tenant_a", "u_bob", "removed"),
      },
      {
        name: "role_revocation",
        runMutation: (a) => a.revokeRoleAssignment("tenant_a", "a_bob"),
      },
      {
        name: "role_permission_removal",
        runMutation: (a) => a.revokeRolePermission({ roleId: "role_approver", permissionId: "approval.decide" }),
      },
      {
        name: "permission_definition_change",
        runMutation: (a) => a.updatePermissionDefinition("approval.decide", { scopeRules: ["platform"] }),
      },
      {
        name: "delegation_rule_change",
        runMutation: (a) => a.revokeDelegationRule("role_admin", "role_approver"),
      },
    ];

    for (const scenario of mutationScenarios) {
      // Ordering 1: Mutation lands before claim linearization -> claim fails closed, 0 dispatches, approval unclaimed
      {
        const prepDone = createDeferred();
        const releaseBeforeLinearization = createDeferred();
        const f = createCycle4Fixture({
          consistencyWrapper: (inner) => ({
            consistencyCapabilities: inner.consistencyCapabilities,
            getRevision: () => inner.getRevision(),
            getAuthorizationService: () => inner.getAuthorizationService(),
            getRbacDirectory: () => inner.getRbacDirectory(),
            getApproverStatusLookup: () => inner.getApproverStatusLookup(),
            getPolicyEvaluator: () => inner.getPolicyEvaluator(),
            prepareApprovalClaimAuthorization: (req) => inner.prepareApprovalClaimAuthorization(req),
            async executeAtomicApprovalClaim(req, commitFn) {
              prepDone.resolve();
              await releaseBeforeLinearization.promise;
              return inner.executeAtomicApprovalClaim(req, commitFn);
            },
          }),
        });

        const aliceCtx = f.boundary.issueFromAuthenticationResult(await f.authUser("u_alice", "tenant_a"));
        const bobCtx = f.boundary.issueFromAuthenticationResult(await f.authUser("u_bob", "tenant_a"));
        const creator = f.approvalService.issueCreatorHandle(aliceCtx);

        const execId = `exec-l1-${scenario.name}`;
        const aprId = `apr-l1-${scenario.name}`;
        const { actionDigest } = computeCanonicalToolActionDigest({
          tenantId: "tenant_a",
          executionId: execId,
          actionRef: "critical-op",
          toolVersion: "1.0.0",
          resourceType: "tool:critical-op",
          riskLevel: "high_impact",
          sideEffectClass: "irreversible",
          actionInput: { scenario: scenario.name, phase: 1 },
        });
        await f.approvalService.createRequest(
          {
            id: aprId,
            tenantId: "tenant_a",
            executionId: execId,
            actionRef: "critical-op",
            actionDigest,
            requestedBy: "u_alice",
            assignedApproverIds: ["u_bob"],
            expiresAt: new Date(f.clockMs + 60_000).toISOString(),
          },
          creator
        );
        await f.approvalService.decide(bobCtx, { approvalId: aprId, decision: "approve", expectedVersion: 1 });

        const execSpy = vi.fn(async () => ({ ok: true }));
        const broker = f.makeBroker(execSpy);
        const pExec = broker.execute({
          tenantContext: aliceCtx,
          executionId: execId,
          toolId: "critical-op",
          input: { scenario: scenario.name, phase: 1 },
          idempotencyKey: `k-l1-${scenario.name}`,
          approvalRequestId: aprId,
        });

        await prepDone.promise;
        expect(await scenario.runMutation(f.authority)).toBe(2);
        releaseBeforeLinearization.resolve();

        expect(await pExec).toEqual({ status: "denied", reasonCode: "stale_authorization_revision" });
        expect(execSpy).not.toHaveBeenCalled();
        const stored = f.approvalService.getForTenant("tenant_a", aprId) as
          | (ApprovalRequest & { readonly executionClaimedAt?: string })
          | undefined;
        expect(stored?.executionClaimedAt).toBeUndefined();
      }

      // Ordering 2: Claim wins linearization point -> mutation serializes strictly after claim commit -> 1 dispatch
      {
        const inLinearization = createDeferred();
        const releaseLinearization = createDeferred();
        const order: string[] = [];

        const f = createCycle4Fixture({
          consistencyWrapper: (inner) => ({
            consistencyCapabilities: inner.consistencyCapabilities,
            getRevision: () => inner.getRevision(),
            getAuthorizationService: () => inner.getAuthorizationService(),
            getRbacDirectory: () => inner.getRbacDirectory(),
            getApproverStatusLookup: () => inner.getApproverStatusLookup(),
            getPolicyEvaluator: () => inner.getPolicyEvaluator(),
            prepareApprovalClaimAuthorization: (req) => inner.prepareApprovalClaimAuthorization(req),
            async executeAtomicApprovalClaim(req, commitFn) {
              return inner.executeAtomicApprovalClaim(req, async (ctx) => {
                order.push("claim.linearization");
                inLinearization.resolve();
                await releaseLinearization.promise;
                const out = await commitFn(ctx);
                if (out.ok) {
                  order.push("claim.committed");
                }
                return out;
              });
            },
          }),
        });

        const aliceCtx = f.boundary.issueFromAuthenticationResult(await f.authUser("u_alice", "tenant_a"));
        const bobCtx = f.boundary.issueFromAuthenticationResult(await f.authUser("u_bob", "tenant_a"));
        const creator = f.approvalService.issueCreatorHandle(aliceCtx);

        const execId = `exec-l2-${scenario.name}`;
        const aprId = `apr-l2-${scenario.name}`;
        const { actionDigest } = computeCanonicalToolActionDigest({
          tenantId: "tenant_a",
          executionId: execId,
          actionRef: "critical-op",
          toolVersion: "1.0.0",
          resourceType: "tool:critical-op",
          riskLevel: "high_impact",
          sideEffectClass: "irreversible",
          actionInput: { scenario: scenario.name, phase: 2 },
        });
        await f.approvalService.createRequest(
          {
            id: aprId,
            tenantId: "tenant_a",
            executionId: execId,
            actionRef: "critical-op",
            actionDigest,
            requestedBy: "u_alice",
            assignedApproverIds: ["u_bob"],
            expiresAt: new Date(f.clockMs + 60_000).toISOString(),
          },
          creator
        );
        await f.approvalService.decide(bobCtx, { approvalId: aprId, decision: "approve", expectedVersion: 1 });

        const execSpy = vi.fn(async () => ({ ok: true }));
        const broker = f.makeBroker(execSpy);
        const pExec = broker.execute({
          tenantContext: aliceCtx,
          executionId: execId,
          toolId: "critical-op",
          input: { scenario: scenario.name, phase: 2 },
          idempotencyKey: `k-l2-${scenario.name}`,
          approvalRequestId: aprId,
        });

        await inLinearization.promise;
        let mutationSettled = false;
        const pMutate = scenario.runMutation(f.authority).then((r) => {
          mutationSettled = true;
          order.push("mutation.committed");
          return r;
        });
        await Promise.resolve();
        await Promise.resolve();
        expect(mutationSettled).toBe(false);

        releaseLinearization.resolve();
        const [execRes, finalRev] = await Promise.all([pExec, pMutate]);
        expect(execRes).toEqual({ status: "succeeded", mode: "mock", output: { ok: true } });
        expect(execSpy).toHaveBeenCalledTimes(1);
        expect(finalRev).toBe(2);
        expect(order).toEqual(["claim.linearization", "claim.committed", "mutation.committed"]);
      }
    }
  });

  it("Test M: authorization service uses the exclusive coordinated authoritative source and rejects separate stores", async () => {
    const f = createCycle4Fixture();
    const authService = f.authority.getAuthorizationService();

    const bobDecideCtx: TenantContext = {
      tenantId: "tenant_a",
      actorId: "u_bob",
      roles: [],
      channel: "web",
      correlationId: "c-m",
    };

    expect(
      (
        await authService.authorize({
          tenantContext: bobDecideCtx,
          action: "approval.decide",
          resourceType: "approval_request",
          resourceTenantId: "tenant_a",
        })
      ).allowed
    ).toBe(true);

    // Mutate exclusively through authority -> authService immediately observes change
    await f.authority.revokeRolePermission({ roleId: "role_approver", permissionId: "approval.decide" });
    expect(
      (
        await authService.authorize({
          tenantContext: bobDecideCtx,
          action: "approval.decide",
          resourceType: "approval_request",
          resourceTenantId: "tenant_a",
        })
      ).allowed
    ).toBe(false);

    // Injecting a separate uncoordinated RBAC / authorization / status source MUST fail closed
    const rogueRbac = new InMemoryRbacDirectory();
    const rogueAuth = new RbacAuthorizationService({ rbac: rogueRbac });
    const f2 = createCycle4Fixture();

    expect(() =>
      CoordinatedAuthorizationAuthority.createBootstrap({ rbacDirectory: rogueRbac } as never)
    ).toThrow("uncoordinated_authority_source_rejected");
    expect(() =>
      CoordinatedAuthorizationAuthority.createBootstrap({ authorizationService: rogueAuth } as never)
    ).toThrow("uncoordinated_authority_source_rejected");
    expect(() =>
      new InMemoryApprovalService({
        authorizationConsistency: f.authority,
        authorizationService: rogueAuth,
        tenantContextVerifier: () => undefined,
      })
    ).toThrow("uncoordinated_authority_source_rejected");
    expect(() =>
      new InMemoryApprovalService({
        authorizationConsistency: f.authority,
        rbacDirectory: rogueRbac,
        tenantContextVerifier: () => undefined,
      })
    ).toThrow("uncoordinated_authority_source_rejected");
    expect(() =>
      new InMemoryApprovalService({
        authorizationConsistency: f.authority,
        authorizationService: f2.authority.getAuthorizationService(),
        tenantContextVerifier: () => undefined,
      })
    ).toThrow("uncoordinated_authority_source_rejected");
    expect(() =>
      new InMemoryApprovalService({
        authorizationConsistency: f.authority,
        approverStatusLookup: f2.authority.getApproverStatusLookup(),
        tenantContextVerifier: () => undefined,
      })
    ).toThrow("uncoordinated_authority_source_rejected");
  });

  it("Test N: zero raw mutable store references or escape hatches exist across public exports and getters", () => {
    const f = createCycle4Fixture();
    const forbiddenGetters = [
      "getRawStore",
      "getMutableDirectory",
      "getInternalAuthority",
      "getRbacStore",
      "getStatusMap",
    ];
    for (const target of [
      f.authority,
      f.authority.getRbacDirectory(),
      f.authority.getApproverStatusLookup(),
      f.authority.getAuthorizationService(),
      f.approvalService,
    ]) {
      const ownKeys = Reflect.ownKeys(target as object);
      for (const fg of forbiddenGetters) {
        expect(ownKeys).not.toContain(fg);
        expect((target as unknown as Record<string, unknown>)[fg]).toBeUndefined();
      }
      expect(Object.keys(target as object)).not.toContain("principals");
      expect(Object.keys(target as object)).not.toContain("memberships");
      expect(Object.keys(target as object)).not.toContain("assignments");
      expect(Object.keys(target as object)).not.toContain("rolePermissions");
    }
    expect(() => new CoordinatedAuthorizationAuthority()).toThrow(
      "use_CoordinatedAuthorizationAuthority_createBootstrap"
    );
  });

  it("Test O: external ExecutionClaimApprovalServicePort must declare consistency capabilities AND return tenant/approver-bound attestation", async () => {
    const f = createCycle4Fixture();
    const aliceCtx = f.boundary.issueFromAuthenticationResult(await f.authUser("u_alice", "tenant_a"));
    const verifySpy = vi.fn(async () => ({ valid: true }));
    const executeSpy = vi.fn(async () => ({ ok: true }));
    const integrations = new InMemoryIntegrationRegistry();
    integrations.registerAdapter({
      providerId: "c4-adapter",
      mode: "mock",
      authMode: "none",
      capabilities: [
        { id: "critical-op", description: "critical", requiredScopes: [], supportsIdempotency: true },
      ],
      async health() {
        return { healthy: true, mode: "mock" };
      },
      execute: executeSpy,
    });

    const { actionDigest } = computeCanonicalToolActionDigest({
      tenantId: "tenant_a",
      executionId: "exec-c4-o",
      actionRef: "critical-op",
      toolVersion: "1.0.0",
      resourceType: "tool:critical-op",
      riskLevel: "high_impact",
      sideEffectClass: "irreversible",
      actionInput: { op: "O" },
    });

    // Adversarial custom service claiming capability flag true while returning invalid/forged attestation
    const spoofedFlagService: ExecutionClaimApprovalServicePort = {
      claimConsistencyCapabilities: {
        model: "shared_atomic_boundary_with_revision_fencing",
        atomicAuthorizationLinearization: true,
        supportsRevisionFencing: true,
      },
      createRequest: async () => {
        throw new Error("unused");
      },
      decide: async () => {
        throw new Error("unused");
      },
      verifyForExecution: verifySpy,
      async verifyDetailedForExecution(input) {
        return {
          valid: true,
          approval: {
            id: input.approvalId,
            tenantId: input.tenantId,
            executionId: "exec-c4-o",
            actionRef: "critical-op",
            actionDigest,
            requestedBy: "u_alice",
            assignedApproverIds: ["u_bob"],
            decidedBy: "u_bob",
            status: "approved",
            expiresAt: new Date(f.clockMs + 60_000).toISOString(),
            version: 2,
          },
        };
      },
      async claimForExecution(input: ApprovalExecutionClaimInput): Promise<ApprovalVerificationDetail> {
        return {
          valid: true,
          approval: {
            id: input.approvalId,
            tenantId: input.tenantId,
            executionId: "exec-c4-o",
            actionRef: "critical-op",
            actionDigest,
            requestedBy: "u_alice",
            assignedApproverIds: ["u_bob"],
            decidedBy: "u_bob",
            status: "approved",
            expiresAt: new Date(f.clockMs + 60_000).toISOString(),
            version: 2,
          },
          claimAttestation: {
            tenantId: "tenant_WRONG",
            approvalId: input.approvalId,
            approverId: "u_bob",
            authorizationRevision: 1,
            authorizationDecisionId: "dec-1",
            consistencyModel: "shared_atomic_boundary_with_revision_fencing",
          },
        };
      },
    };

    const brokerSpoofed = new SecureToolExecutionBroker({
      callerContextVerifier: f.boundary.verifier,
      toolRegistry: f.tools,
      authorizationService: f.authority.getAuthorizationService(),
      approvalService: spoofedFlagService,
      integrationRegistry: integrations,
      idempotencyStore: new InMemoryIdempotencyStore(f.nowIso),
      nowMsProvider: () => f.clockMs,
    });
    expect(
      await brokerSpoofed.execute({
        tenantContext: aliceCtx,
        executionId: "exec-c4-o",
        toolId: "critical-op",
        input: { op: "O" },
        idempotencyKey: "k-c4-o-1",
        approvalRequestId: "apr-c4-o",
      })
    ).toEqual({ status: "denied", reasonCode: "authorization_consistency_attestation_invalid" });
    expect(executeSpy).not.toHaveBeenCalled();
    expect(verifySpy).not.toHaveBeenCalled();

    // Conforming custom external service backed by f.authority enforces single-claim & stale rejection
    let externalClaimed = false;
    const externalConforming: ExecutionClaimApprovalServicePort = {
      claimConsistencyCapabilities: {
        model: "shared_atomic_boundary_with_revision_fencing",
        atomicAuthorizationLinearization: true,
        supportsRevisionFencing: true,
      },
      createRequest: async () => {
        throw new Error("unused");
      },
      decide: async () => {
        throw new Error("unused");
      },
      verifyForExecution: verifySpy,
      async verifyDetailedForExecution(input) {
        const prep = await f.authority.prepareApprovalClaimAuthorization({
          tenantId: input.tenantId,
          approverId: "u_bob",
          approvalId: input.approvalId,
          requestedBy: "u_alice",
          correlationId: "exec-c4-o",
          requiredApproverRoles: [],
          nowMs: f.clockMs,
          ...(input.toolAuthorization !== undefined ? { toolAuthorization: input.toolAuthorization } : {}),
        });
        return prep.allowed
          ? {
              valid: true,
              approval: {
                id: input.approvalId,
                tenantId: input.tenantId,
                executionId: "exec-c4-o",
                actionRef: "critical-op",
                actionDigest,
                requestedBy: "u_alice",
                assignedApproverIds: ["u_bob"],
                decidedBy: "u_bob",
                status: "approved",
                expiresAt: new Date(f.clockMs + 60_000).toISOString(),
                version: 2,
              },
            }
          : { valid: false, reasonCode: prep.reasonCode };
      },
      async claimForExecution(input) {
        const prep = await f.authority.prepareApprovalClaimAuthorization({
          tenantId: input.tenantId,
          approverId: "u_bob",
          approvalId: input.approvalId,
          requestedBy: "u_alice",
          correlationId: "exec-c4-o",
          requiredApproverRoles: [],
          nowMs: f.clockMs,
          ...(input.toolAuthorization !== undefined ? { toolAuthorization: input.toolAuthorization } : {}),
        });
        if (!prep.allowed) {
          return { valid: false, reasonCode: prep.reasonCode };
        }
        const committed = await f.authority.executeAtomicApprovalClaim(
          {
            tenantId: input.tenantId,
            approverId: "u_bob",
            approvalId: input.approvalId,
            requestedBy: "u_alice",
            correlationId: "exec-c4-o",
            requiredApproverRoles: [],
            nowMs: f.clockMs,
            ...(input.toolAuthorization !== undefined ? { toolAuthorization: input.toolAuthorization } : {}),
            token: prep.token,
          },
          async () => {
            if (externalClaimed) {
              return { ok: false, reasonCode: "approval_already_consumed" };
            }
            externalClaimed = true;
            return {
              ok: true,
              value: {
                id: input.approvalId,
                tenantId: input.tenantId,
                executionId: "exec-c4-o",
                actionRef: "critical-op",
                actionDigest,
                requestedBy: "u_alice",
                assignedApproverIds: ["u_bob"],
                decidedBy: "u_bob",
                status: "approved",
                expiresAt: new Date(f.clockMs + 60_000).toISOString(),
                version: 2,
              },
            };
          }
        );
        return committed.committed
          ? { valid: true, approval: committed.value, claimAttestation: committed.attestation }
          : { valid: false, reasonCode: committed.reasonCode };
      },
    };
    const brokerConforming = new SecureToolExecutionBroker({
      callerContextVerifier: f.boundary.verifier,
      toolRegistry: f.tools,
      authorizationService: f.authority.getAuthorizationService(),
      approvalService: externalConforming,
      integrationRegistry: integrations,
      idempotencyStore: new InMemoryIdempotencyStore(f.nowIso),
      nowMsProvider: () => f.clockMs,
    });
    expect(
      await brokerConforming.execute({
        tenantContext: aliceCtx,
        executionId: "exec-c4-o",
        toolId: "critical-op",
        input: { op: "O" },
        idempotencyKey: "k-c4-o-2",
        approvalRequestId: "apr-c4-o",
      })
    ).toEqual({ status: "succeeded", mode: "mock", output: { ok: true } });
    expect(executeSpy).toHaveBeenCalledTimes(1);
    expect(
      await brokerConforming.execute({
        tenantContext: aliceCtx,
        executionId: "exec-c4-o",
        toolId: "critical-op",
        input: { op: "O" },
        idempotencyKey: "k-c4-o-3",
        approvalRequestId: "apr-c4-o",
      })
    ).toEqual({ status: "denied", reasonCode: "approval_already_consumed" });
    expect(executeSpy).toHaveBeenCalledTimes(1);
    expect(verifySpy).not.toHaveBeenCalled();
  });

  it("Test P: comprehensive adversarial bypass sweep across all public runtime & retained bootstrap references", async () => {
    const f = createCycle4Fixture();
    const aliceCtx = f.boundary.issueFromAuthenticationResult(await f.authUser("u_alice", "tenant_a"));
    const bobCtx = f.boundary.issueFromAuthenticationResult(await f.authUser("u_bob", "tenant_a"));
    const creator = f.approvalService.issueCreatorHandle(aliceCtx);

    const { actionDigest } = computeCanonicalToolActionDigest({
      tenantId: "tenant_a",
      executionId: "exec-c4-p",
      actionRef: "critical-op",
      toolVersion: "1.0.0",
      resourceType: "tool:critical-op",
      riskLevel: "high_impact",
      sideEffectClass: "irreversible",
      actionInput: { op: "P" },
    });
    await f.approvalService.createRequest(
      {
        id: "apr-c4-p",
        tenantId: "tenant_a",
        executionId: "exec-c4-p",
        actionRef: "critical-op",
        actionDigest,
        requestedBy: "u_alice",
        assignedApproverIds: ["u_bob"],
        expiresAt: new Date(f.clockMs + 60_000).toISOString(),
      },
      creator
    );
    await f.approvalService.decide(bobCtx, {
      approvalId: "apr-c4-p",
      decision: "approve",
      expectedVersion: 1,
    });

    // Prepare a valid consistency token at revision 1
    const prepTokenRes = await f.authority.prepareApprovalClaimAuthorization({
      tenantId: "tenant_a",
      approverId: "u_bob",
      approvalId: "apr-c4-p",
      requestedBy: "u_alice",
      correlationId: "exec-c4-p",
      requiredApproverRoles: [],
      nowMs: f.clockMs,
    });
    expect(prepTokenRes.allowed).toBe(true);
    if (!prepTokenRes.allowed) {
      throw new Error("expected_allowed");
    }

    // Attacker attempts every conceivable direct/retained bypass against read views, authority, and bootstrap
    const rbacView = f.authority.getRbacDirectory() as unknown as Record<string, unknown>;
    const statusView = f.authority.getApproverStatusLookup() as unknown as Record<string, unknown>;
    for (const k of [
      "setPrincipalStatus",
      "setMembershipStatus",
      "registerActiveApprover",
      "registerPermission",
      "registerRole",
      "registerDelegationRule",
      "grantRolePermission",
      "assignRole",
      "revokeRoleAssignment",
    ]) {
      expect(typeof rbacView[k]).toBe("undefined");
      expect(typeof statusView[k]).toBe("undefined");
    }
    expect(() => f.bootstrap.registerActiveApprover("tenant_a", "u_attacker")).toThrow("authority_already_activated");
    expect(() => f.bootstrap.registerMembership("tenant_a", "u_bob", "removed")).toThrow("authority_already_activated");

    // Revision and authorization state remained completely intact after all failed bypass attempts
    expect(f.authority.getRevision()).toBe(1);
    expect(
      (await f.authority.getApproverStatusLookup().isApproverActive("tenant_a", "u_bob")).active
    ).toBe(true);

    // Only real coordinated mutation succeeds and bumps revision to 2, invalidating the revision-1 token
    expect(await f.authority.revokeRolePermission({ roleId: "role_approver", permissionId: "approval.decide" })).toBe(2);

    const execSpy = vi.fn(async () => ({ ok: true }));
    const broker = f.makeBroker(execSpy);

    const commitWithStale = await f.authority.executeAtomicApprovalClaim(
      {
        tenantId: "tenant_a",
        approverId: "u_bob",
        approvalId: "apr-c4-p",
        requestedBy: "u_alice",
        correlationId: "exec-c4-p",
        requiredApproverRoles: [],
        nowMs: f.clockMs,
        token: prepTokenRes.token,
      },
      async () => ({ ok: true, value: "should_not_commit" })
    );
    expect(commitWithStale.committed).toBe(false);
    if (!commitWithStale.committed) {
      expect(commitWithStale.reasonCode).toBe("stale_authorization_revision");
    }

    // Live execution attempt through broker also fails closed with 0 dispatches
    expect(
      await broker.execute({
        tenantContext: aliceCtx,
        executionId: "exec-c4-p",
        toolId: "critical-op",
        input: { op: "P" },
        idempotencyKey: "k-c4-p",
        approvalRequestId: "apr-c4-p",
      })
    ).toEqual({ status: "denied", reasonCode: "permission_denied" });
    expect(execSpy).not.toHaveBeenCalled();
  });
});
