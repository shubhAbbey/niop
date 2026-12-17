import { describe, it, expect, vi } from "vitest";
import {
  IdentityAuthenticationPipeline,
  InMemoryAuditSink,
  InMemoryChannelInstallationBinding,
  InMemoryExternalIdentityResolver,
  InMemoryMfaStatusProvider,
  ProviderNeutralIdentityProvider,
  TrustedTenantContextResolver,
} from "@niop/authorization";
import type { ApprovalRequest, TenantContext } from "@niop/core-contracts";
import { InMemoryIdempotencyStore } from "@niop/workflow-sdk";
import {
  CoordinatedAuthorizationAuthority,
  InMemoryApprovalService,
  InMemoryIntegrationRegistry,
  InMemoryToolRegistry,
  SecureToolExecutionBroker,
  computeCanonicalToolActionDigest,
  createTrustedBrokerCallerBoundary,
  validateApproverActiveStatusLookup,
  type ApprovalExecutionClaimInput,
  type ApprovalVerificationDetail,
  type ApproverActiveStatusPort,
  type ApproverActiveStatusResult,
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

function createCycle3Harness(options: {
  readonly consistencyWrapper?: (inner: AuthorizationConsistencyPort) => AuthorizationConsistencyPort;
  readonly toolApproverRoles?: readonly string[];
} = {}) {
  const clockMs = Date.UTC(2026, 11, 16, 16, 0, 0);
  const nowIso = () => new Date(clockMs).toISOString();

  const authUser = async (actorId: string, tenantId: string) => {
    const provider = new ProviderNeutralIdentityProvider(
      "oidc-c3",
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
        provider: "oidc-c3",
        status: "active",
        mfaStatus: "verified",
      })
    );
    const pipeline = new IdentityAuthenticationPipeline({
      identityProvider: provider,
      externalIdentityResolver: new InMemoryExternalIdentityResolver([
        {
          id: `ext_${actorId}`,
          provider: "oidc-c3",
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

  const baseAuthority = CoordinatedAuthorizationAuthority.fromBootstrapSeed(
    {
      permissions: [
        { id: "tool.exec", resource: "tool", action: "execute" },
        { id: "approval.decide", resource: "approval_request", action: "decide" },
        { id: "approval.revoke", resource: "approval_request", action: "revoke" },
      ],
      roles: [
        {
          id: "role_op",
          scope: "tenant",
          tenantId: "tenant_a",
          name: "Operator",
          description: "Operator",
          isSystem: false,
          status: "active",
        },
        {
          id: "role_approver",
          scope: "tenant",
          tenantId: "tenant_a",
          name: "Approver",
          description: "Approver",
          isSystem: false,
          status: "active",
        },
      ],
      rolePermissions: [
        { roleId: "role_op", permissionId: "tool.exec" },
        { roleId: "role_approver", permissionId: "approval.decide" },
        { roleId: "role_approver", permissionId: "approval.revoke" },
      ],
      assignments: [
        {
          id: "a_alice",
          tenantId: "tenant_a",
          userId: "u_alice",
          roleId: "role_op",
          scopeType: "tenant",
          assignedBy: "bootstrap",
          assignedAt: nowIso(),
        },
        {
          id: "a_bob",
          tenantId: "tenant_a",
          userId: "u_bob",
          roleId: "role_approver",
          scopeType: "tenant",
          assignedBy: "bootstrap",
          assignedAt: nowIso(),
        },
      ],
      principals: [
        { actorId: "u_alice", status: "active" },
        { actorId: "u_bob", status: "active" },
      ],
      memberships: [
        { tenantId: "tenant_a", actorId: "u_alice", status: "active" },
        { tenantId: "tenant_a", actorId: "u_bob", status: "active" },
      ],
    },
    {
      nowMsProvider: () => clockMs,
    }
  );
  const authorizationConsistency: AuthorizationConsistencyPort = options.consistencyWrapper
    ? options.consistencyWrapper(baseAuthority)
    : baseAuthority;

  const boundary = createTrustedBrokerCallerBoundary();
  const auditSink = new InMemoryAuditSink();
  const approvalService = new InMemoryApprovalService({
    auditSink,
    authorizationConsistency,
    tenantContextVerifier: (raw) => {
      const res = boundary.verifier.verify({
        tenantContext: raw as TenantContext,
        executionId: "verify-ctx",
        toolId: "verify-ctx",
        input: {},
        idempotencyKey: "verify-ctx",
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
      ...(options.toolApproverRoles ? { approverRoles: options.toolApproverRoles } : {}),
    },
    adapterRef: "c3-adapter",
    lifecycleStatus: "enabled",
  });

  const makeBroker = (executeSpy: ReturnType<typeof vi.fn>) => {
    const integrations = new InMemoryIntegrationRegistry();
    integrations.registerAdapter({
      providerId: "c3-adapter",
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
      authorizationService: baseAuthority.getAuthorizationService(),
      approvalService,
      integrationRegistry: integrations,
      idempotencyStore: new InMemoryIdempotencyStore(nowIso),
      auditSink,
      nowMsProvider: () => clockMs,
    });
  };

  return {
    getClockMs: () => clockMs,
    nowIso,
    authUser,
    rbac: baseAuthority.getRbacDirectory(),
    authService: baseAuthority.getAuthorizationService(),
    statusPort: baseAuthority.getApproverStatusLookup(),
    baseAuthority,
    authorizationConsistency,
    boundary,
    auditSink,
    approvalService,
    tools,
    makeBroker,
  };
}

describe("M1-08 Corrective Cycle 3 Security Regressions (Atomic Authorization & Mandatory Tenant Binding)", () => {
  it("Test A: authorization succeeds at pre-commit phase, permission removal commits before linearization -> claim fails with 0 dispatches and approval remains unclaimed", async () => {
    const prepSucceeded = createDeferred();
    const pauseBeforeLinearization = createDeferred();
    let capturedRevision: number | undefined;

    const h = createCycle3Harness({
      consistencyWrapper: (inner) => ({
        consistencyCapabilities: inner.consistencyCapabilities,
        getRevision: () => inner.getRevision(),
        getAuthorizationService: () => inner.getAuthorizationService(),
        getRbacDirectory: () => inner.getRbacDirectory(),
        getApproverStatusLookup: () => inner.getApproverStatusLookup(),
        getPolicyEvaluator: () => inner.getPolicyEvaluator(),
        async prepareApprovalClaimAuthorization(req) {
          const res = await inner.prepareApprovalClaimAuthorization(req);
          if (res.allowed) {
            capturedRevision = res.revision;
          }
          return res;
        },
        async executeAtomicApprovalClaim(req, commitFn) {
          prepSucceeded.resolve();
          await pauseBeforeLinearization.promise;
          return inner.executeAtomicApprovalClaim(req, commitFn);
        },
      }),
    });

    const aliceCtx = h.boundary.issueFromAuthenticationResult(await h.authUser("u_alice", "tenant_a"));
    const bobCtx = h.boundary.issueFromAuthenticationResult(await h.authUser("u_bob", "tenant_a"));
    const creator = h.approvalService.issueCreatorHandle(aliceCtx);

    const { actionDigest } = computeCanonicalToolActionDigest({
      tenantId: "tenant_a",
      executionId: "exec-c3-a",
      actionRef: "critical-op",
      toolVersion: "1.0.0",
      resourceType: "tool:critical-op",
      riskLevel: "high_impact",
      sideEffectClass: "irreversible",
      actionInput: { op: "A" },
    });

    await h.approvalService.createRequest(
      {
        id: "apr-c3-a",
        tenantId: "tenant_a",
        executionId: "exec-c3-a",
        actionRef: "critical-op",
        actionDigest,
        requestedBy: "u_alice",
        assignedApproverIds: ["u_bob"],
        expiresAt: new Date(h.getClockMs() + 60_000).toISOString(),
      },
      creator
    );
    await h.approvalService.decide(bobCtx, {
      approvalId: "apr-c3-a",
      decision: "approve",
      expectedVersion: 1,
    });

    const execSpy = vi.fn(async () => ({ ok: true }));
    const broker = h.makeBroker(execSpy);

    const execPromise = broker.execute({
      tenantContext: aliceCtx,
      executionId: "exec-c3-a",
      toolId: "critical-op",
      input: { op: "A" },
      idempotencyKey: "k-c3-a",
      approvalRequestId: "apr-c3-a",
    });

    // Wait until Phase 1 authorization evaluation succeeded and produced a decision at revision N.
    await prepSucceeded.promise;
    expect(capturedRevision).toBe(1);

    // Pause before linearization point -> revoke approval.decide permission through authoritative mutation boundary.
    const nextRevision = await h.baseAuthority.revokeRoleAssignment("tenant_a", "a_bob");
    expect(nextRevision).toBe(2);

    pauseBeforeLinearization.resolve();
    const res = await execPromise;
    expect(res).toEqual({ status: "denied", reasonCode: "stale_authorization_revision" });
    expect(execSpy).not.toHaveBeenCalled();

    const stored = h.approvalService.getForTenant("tenant_a", "apr-c3-a") as
      | (ApprovalRequest & { readonly executionClaimedAt?: string })
      | undefined;
    expect(stored?.status).toBe("approved");
    expect(stored?.executionClaimedAt).toBeUndefined();
  });

  it("Test B: claim enters linearization point -> concurrent permission removal waits behind shared lock -> claim commits once cleanly before removal takes effect", async () => {
    const enteredLinearization = createDeferred();
    const releaseLinearization = createDeferred();
    const timeline: string[] = [];

    const h = createCycle3Harness({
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
            timeline.push("claim.entered_linearization");
            enteredLinearization.resolve();
            await releaseLinearization.promise;
            const out = await commitFn(ctx);
            if (out.ok) {
              timeline.push("claim.committed");
            }
            return out;
          });
        },
      }),
    });

    const aliceCtx = h.boundary.issueFromAuthenticationResult(await h.authUser("u_alice", "tenant_a"));
    const bobCtx = h.boundary.issueFromAuthenticationResult(await h.authUser("u_bob", "tenant_a"));
    const creator = h.approvalService.issueCreatorHandle(aliceCtx);

    const { actionDigest } = computeCanonicalToolActionDigest({
      tenantId: "tenant_a",
      executionId: "exec-c3-b",
      actionRef: "critical-op",
      toolVersion: "1.0.0",
      resourceType: "tool:critical-op",
      riskLevel: "high_impact",
      sideEffectClass: "irreversible",
      actionInput: { op: "B" },
    });

    await h.approvalService.createRequest(
      {
        id: "apr-c3-b",
        tenantId: "tenant_a",
        executionId: "exec-c3-b",
        actionRef: "critical-op",
        actionDigest,
        requestedBy: "u_alice",
        assignedApproverIds: ["u_bob"],
        expiresAt: new Date(h.getClockMs() + 60_000).toISOString(),
      },
      creator
    );
    await h.approvalService.decide(bobCtx, {
      approvalId: "apr-c3-b",
      decision: "approve",
      expectedVersion: 1,
    });

    const execSpy = vi.fn(async () => ({ executed: true }));
    const broker = h.makeBroker(execSpy);

    const execPromise = broker.execute({
      tenantContext: aliceCtx,
      executionId: "exec-c3-b",
      toolId: "critical-op",
      input: { op: "B" },
      idempotencyKey: "k-c3-b",
      approvalRequestId: "apr-c3-b",
    });

    await enteredLinearization.promise;

    let revokeCompleted = false;
    const revokePromise = h.baseAuthority.revokeRoleAssignment("tenant_a", "a_bob").then((rev) => {
      revokeCompleted = true;
      timeline.push("permission.revoked");
      return rev;
    });

    // Yield across microtasks; permission removal MUST serialize behind active linearization lock.
    await Promise.resolve();
    await Promise.resolve();
    expect(revokeCompleted).toBe(false);

    releaseLinearization.resolve();
    const [execRes, newRev] = await Promise.all([execPromise, revokePromise]);

    expect(execRes).toEqual({ status: "succeeded", mode: "mock", output: { executed: true } });
    expect(execSpy).toHaveBeenCalledTimes(1);
    expect(newRev).toBe(2);
    expect(timeline).toEqual([
      "claim.entered_linearization",
      "claim.committed",
      "permission.revoked",
    ]);

    const stored = h.approvalService.getForTenant("tenant_a", "apr-c3-b") as
      | (ApprovalRequest & { readonly executionClaimedAt?: string })
      | undefined;
    expect(stored?.executionClaimedAt).toBeDefined();
    expect(h.rbac.getActiveRoleIds("tenant_a", "u_bob")).toEqual([]);
  });

  it("Test C: concurrent execution claims and permission mutation serialize deterministically with at most 1 claim and consistent final state", async () => {
    // Subcase C1: Claim 1 wins linearization; Claim 2 & permission removal race behind barriers.
    {
      const enteredClaim1 = createDeferred();
      const releaseClaim1 = createDeferred();
      let claimAttempts = 0;

      const h = createCycle3Harness({
        consistencyWrapper: (inner) => ({
          consistencyCapabilities: inner.consistencyCapabilities,
          getRevision: () => inner.getRevision(),
          getAuthorizationService: () => inner.getAuthorizationService(),
          getRbacDirectory: () => inner.getRbacDirectory(),
          getApproverStatusLookup: () => inner.getApproverStatusLookup(),
          getPolicyEvaluator: () => inner.getPolicyEvaluator(),
          prepareApprovalClaimAuthorization: (req) => inner.prepareApprovalClaimAuthorization(req),
          async executeAtomicApprovalClaim(req, commitFn) {
            claimAttempts += 1;
            const currentAttempt = claimAttempts;
            return inner.executeAtomicApprovalClaim(req, async (ctx) => {
              if (currentAttempt === 1) {
                enteredClaim1.resolve();
                await releaseClaim1.promise;
              }
              return commitFn(ctx);
            });
          },
        }),
      });

      const aliceCtx = h.boundary.issueFromAuthenticationResult(await h.authUser("u_alice", "tenant_a"));
      const bobCtx = h.boundary.issueFromAuthenticationResult(await h.authUser("u_bob", "tenant_a"));
      const creator = h.approvalService.issueCreatorHandle(aliceCtx);

      const { actionDigest } = computeCanonicalToolActionDigest({
        tenantId: "tenant_a",
        executionId: "exec-c3-c1",
        actionRef: "critical-op",
        toolVersion: "1.0.0",
        resourceType: "tool:critical-op",
        riskLevel: "high_impact",
        sideEffectClass: "irreversible",
        actionInput: { op: "C1" },
      });
      await h.approvalService.createRequest(
        {
          id: "apr-c3-c1",
          tenantId: "tenant_a",
          executionId: "exec-c3-c1",
          actionRef: "critical-op",
          actionDigest,
          requestedBy: "u_alice",
          assignedApproverIds: ["u_bob"],
          expiresAt: new Date(h.getClockMs() + 60_000).toISOString(),
        },
        creator
      );
      await h.approvalService.decide(bobCtx, {
        approvalId: "apr-c3-c1",
        decision: "approve",
        expectedVersion: 1,
      });

      const execSpy = vi.fn(async () => ({ won: true }));
      const broker = h.makeBroker(execSpy);

      const exec1Promise = broker.execute({
        tenantContext: aliceCtx,
        executionId: "exec-c3-c1",
        toolId: "critical-op",
        input: { op: "C1" },
        idempotencyKey: "k-c3-c1-1",
        approvalRequestId: "apr-c3-c1",
      });
      await enteredClaim1.promise;

      // Launch second concurrent execution claim AND permission removal while Claim 1 holds linearization lock.
      const exec2Promise = broker.execute({
        tenantContext: aliceCtx,
        executionId: "exec-c3-c1",
        toolId: "critical-op",
        input: { op: "C1" },
        idempotencyKey: "k-c3-c1-2",
        approvalRequestId: "apr-c3-c1",
      });
      const revokePromise = h.baseAuthority.revokeRoleAssignment("tenant_a", "a_bob");

      releaseClaim1.resolve();
      const [res1, res2] = await Promise.all([exec1Promise, exec2Promise, revokePromise]);

      expect(res1).toEqual({ status: "succeeded", mode: "mock", output: { won: true } });
      expect(res2.status).toBe("denied");
      expect(execSpy).toHaveBeenCalledTimes(1);
      expect(h.rbac.getActiveRoleIds("tenant_a", "u_bob")).toEqual([]);
      const stored = h.approvalService.getForTenant("tenant_a", "apr-c3-c1") as
        | (ApprovalRequest & { readonly executionClaimedAt?: string })
        | undefined;
      expect(stored?.executionClaimedAt).toBeDefined();
    }

    // Subcase C2: Permission removal wins before either concurrent claim reaches linearization -> 0 dispatches & unclaimed.
    {
      const pausedBeforeCommit = createDeferred();
      const releaseCommit = createDeferred();
      let preCommitPauses = 0;

      const h = createCycle3Harness({
        consistencyWrapper: (inner) => ({
          consistencyCapabilities: inner.consistencyCapabilities,
          getRevision: () => inner.getRevision(),
          getAuthorizationService: () => inner.getAuthorizationService(),
          getRbacDirectory: () => inner.getRbacDirectory(),
          getApproverStatusLookup: () => inner.getApproverStatusLookup(),
          getPolicyEvaluator: () => inner.getPolicyEvaluator(),
          prepareApprovalClaimAuthorization: (req) => inner.prepareApprovalClaimAuthorization(req),
          async executeAtomicApprovalClaim(req, commitFn) {
            preCommitPauses += 1;
            if (preCommitPauses === 1) {
              pausedBeforeCommit.resolve();
              await releaseCommit.promise;
            }
            return inner.executeAtomicApprovalClaim(req, commitFn);
          },
        }),
      });

      const aliceCtx = h.boundary.issueFromAuthenticationResult(await h.authUser("u_alice", "tenant_a"));
      const bobCtx = h.boundary.issueFromAuthenticationResult(await h.authUser("u_bob", "tenant_a"));
      const creator = h.approvalService.issueCreatorHandle(aliceCtx);

      const { actionDigest } = computeCanonicalToolActionDigest({
        tenantId: "tenant_a",
        executionId: "exec-c3-c2",
        actionRef: "critical-op",
        toolVersion: "1.0.0",
        resourceType: "tool:critical-op",
        riskLevel: "high_impact",
        sideEffectClass: "irreversible",
        actionInput: { op: "C2" },
      });
      await h.approvalService.createRequest(
        {
          id: "apr-c3-c2",
          tenantId: "tenant_a",
          executionId: "exec-c3-c2",
          actionRef: "critical-op",
          actionDigest,
          requestedBy: "u_alice",
          assignedApproverIds: ["u_bob"],
          expiresAt: new Date(h.getClockMs() + 60_000).toISOString(),
        },
        creator
      );
      await h.approvalService.decide(bobCtx, {
        approvalId: "apr-c3-c2",
        decision: "approve",
        expectedVersion: 1,
      });

      const execSpy = vi.fn(async () => ({ won: true }));
      const broker = h.makeBroker(execSpy);

      const exec1Promise = broker.execute({
        tenantContext: aliceCtx,
        executionId: "exec-c3-c2",
        toolId: "critical-op",
        input: { op: "C2" },
        idempotencyKey: "k-c3-c2-1",
        approvalRequestId: "apr-c3-c2",
      });
      await pausedBeforeCommit.promise;

      await h.baseAuthority.revokeRoleAssignment("tenant_a", "a_bob");
      const exec2Promise = broker.execute({
        tenantContext: aliceCtx,
        executionId: "exec-c3-c2",
        toolId: "critical-op",
        input: { op: "C2" },
        idempotencyKey: "k-c3-c2-2",
        approvalRequestId: "apr-c3-c2",
      });
      releaseCommit.resolve();

      const [res1, res2] = await Promise.all([exec1Promise, exec2Promise]);
      expect(res1.status).toBe("denied");
      expect(res2.status).toBe("denied");
      expect(execSpy).not.toHaveBeenCalled();

      const stored = h.approvalService.getForTenant("tenant_a", "apr-c3-c2") as
        | (ApprovalRequest & { readonly executionClaimedAt?: string })
        | undefined;
      expect(stored?.status).toBe("approved");
      expect(stored?.executionClaimedAt).toBeUndefined();
    }
  });

  it("Test D: stale authorization revision / fencing token at N is rejected after state moves to N+1 with 0 dispatches", async () => {
    let stalePrepResult:
      | Awaited<ReturnType<AuthorizationConsistencyPort["prepareApprovalClaimAuthorization"]>>
      | undefined;
    let injectStalePrep = false;

    const h = createCycle3Harness({
      consistencyWrapper: (inner) => ({
        consistencyCapabilities: inner.consistencyCapabilities,
        getRevision: () => inner.getRevision(),
        getAuthorizationService: () => inner.getAuthorizationService(),
        getRbacDirectory: () => inner.getRbacDirectory(),
        getApproverStatusLookup: () => inner.getApproverStatusLookup(),
        getPolicyEvaluator: () => inner.getPolicyEvaluator(),
        async prepareApprovalClaimAuthorization(req) {
          if (injectStalePrep && stalePrepResult) {
            return stalePrepResult;
          }
          return inner.prepareApprovalClaimAuthorization(req);
        },
        executeAtomicApprovalClaim: (req, commitFn) => inner.executeAtomicApprovalClaim(req, commitFn),
      }),
    });

    const aliceCtx = h.boundary.issueFromAuthenticationResult(await h.authUser("u_alice", "tenant_a"));
    const bobCtx = h.boundary.issueFromAuthenticationResult(await h.authUser("u_bob", "tenant_a"));
    const creator = h.approvalService.issueCreatorHandle(aliceCtx);

    const { actionDigest } = computeCanonicalToolActionDigest({
      tenantId: "tenant_a",
      executionId: "exec-c3-d",
      actionRef: "critical-op",
      toolVersion: "1.0.0",
      resourceType: "tool:critical-op",
      riskLevel: "high_impact",
      sideEffectClass: "irreversible",
      actionInput: { op: "D" },
    });
    await h.approvalService.createRequest(
      {
        id: "apr-c3-d",
        tenantId: "tenant_a",
        executionId: "exec-c3-d",
        actionRef: "critical-op",
        actionDigest,
        requestedBy: "u_alice",
        assignedApproverIds: ["u_bob"],
        expiresAt: new Date(h.getClockMs() + 60_000).toISOString(),
      },
      creator
    );
    await h.approvalService.decide(bobCtx, {
      approvalId: "apr-c3-d",
      decision: "approve",
      expectedVersion: 1,
    });

    // 1. Capture genuine authorization decision/token at revision N (1).
    stalePrepResult = await h.baseAuthority.prepareApprovalClaimAuthorization({
      tenantId: "tenant_a",
      approverId: "u_bob",
      approvalId: "apr-c3-d",
      requestedBy: "u_alice",
      correlationId: "exec-c3-d",
      requiredApproverRoles: [],
      nowMs: h.getClockMs(),
    });
    expect(stalePrepResult.allowed).toBe(true);
    if (!stalePrepResult.allowed) {
      throw new Error("expected_allowed_prep");
    }
    expect(stalePrepResult.revision).toBe(1);

    // 2. Mutate authorization state from revision N to N+1 (even without revoking Bob's approval.decide role).
    const revAfterMutation = await h.baseAuthority.grantRolePermission({
      roleId: "role_op",
      permissionId: "approval.revoke",
    });
    expect(revAfterMutation).toBe(2);

    // 3. Attempting direct atomic commit with revision N token fails closed.
    const commitSpy = vi.fn(async () => ({ ok: true as const, value: "should_never_run" }));
    const directAttempt = await h.baseAuthority.executeAtomicApprovalClaim(
      {
        tenantId: "tenant_a",
        approverId: "u_bob",
        approvalId: "apr-c3-d",
        requestedBy: "u_alice",
        correlationId: "exec-c3-d",
        requiredApproverRoles: [],
        nowMs: h.getClockMs(),
        token: stalePrepResult.token,
      },
      commitSpy
    );
    expect(directAttempt).toEqual({
      committed: false,
      reasonCode: "stale_authorization_revision",
      auditAction: "approval.claim_reauthorization_denied",
      check: "revision_fencing",
    });
    expect(commitSpy).not.toHaveBeenCalled();

    // 4. Attempting broker execution replaying a revision N token at revision N+1 fails closed with 0 dispatches.
    const execSpy = vi.fn(async () => ({ ok: true }));
    const broker = h.makeBroker(execSpy);
    injectStalePrep = true;
    const brokerAttempt = await broker.execute({
      tenantContext: aliceCtx,
      executionId: "exec-c3-d",
      toolId: "critical-op",
      input: { op: "D" },
      idempotencyKey: "k-c3-d",
      approvalRequestId: "apr-c3-d",
    });
    expect(brokerAttempt.status).toBe("denied");
    expect(execSpy).not.toHaveBeenCalled();
  });

  it("Test F: unavailable or throwing consistency authority fails closed, preserves unclaimed state, and audits without secret leaks", async () => {
    let throwOnExecute: Error | undefined;
    const h = createCycle3Harness({
      consistencyWrapper: (inner) => ({
        consistencyCapabilities: inner.consistencyCapabilities,
        getRevision: () => inner.getRevision(),
        getAuthorizationService: () => inner.getAuthorizationService(),
        getRbacDirectory: () => inner.getRbacDirectory(),
        getApproverStatusLookup: () => inner.getApproverStatusLookup(),
        getPolicyEvaluator: () => inner.getPolicyEvaluator(),
        prepareApprovalClaimAuthorization: (req) => inner.prepareApprovalClaimAuthorization(req),
        async executeAtomicApprovalClaim(req, commitFn) {
          if (throwOnExecute) {
            throw throwOnExecute;
          }
          return inner.executeAtomicApprovalClaim(req, commitFn);
        },
      }),
    });

    const aliceCtx = h.boundary.issueFromAuthenticationResult(await h.authUser("u_alice", "tenant_a"));
    const bobCtx = h.boundary.issueFromAuthenticationResult(await h.authUser("u_bob", "tenant_a"));
    const creator = h.approvalService.issueCreatorHandle(aliceCtx);

    const { actionDigest } = computeCanonicalToolActionDigest({
      tenantId: "tenant_a",
      executionId: "exec-c3-f",
      actionRef: "critical-op",
      toolVersion: "1.0.0",
      resourceType: "tool:critical-op",
      riskLevel: "high_impact",
      sideEffectClass: "irreversible",
      actionInput: { op: "F" },
    });
    await h.approvalService.createRequest(
      {
        id: "apr-c3-f",
        tenantId: "tenant_a",
        executionId: "exec-c3-f",
        actionRef: "critical-op",
        actionDigest,
        requestedBy: "u_alice",
        assignedApproverIds: ["u_bob"],
        expiresAt: new Date(h.getClockMs() + 60_000).toISOString(),
      },
      creator
    );
    await h.approvalService.decide(bobCtx, {
      approvalId: "apr-c3-f",
      decision: "approve",
      expectedVersion: 1,
    });

    const execSpy = vi.fn(async () => ({ ok: true }));
    const broker = h.makeBroker(execSpy);

    throwOnExecute = new Error("consistency_store_down token=SUPER_SECRET_VAULT_KEY_999");
    const denied = await broker.execute({
      tenantContext: aliceCtx,
      executionId: "exec-c3-f",
      toolId: "critical-op",
      input: { op: "F" },
      idempotencyKey: "k-c3-f-1",
      approvalRequestId: "apr-c3-f",
    });
    expect(denied).toEqual({ status: "denied", reasonCode: "approver_authority_unavailable" });
    expect(execSpy).not.toHaveBeenCalled();

    const storedAfterErr = h.approvalService.getForTenant("tenant_a", "apr-c3-f") as
      | (ApprovalRequest & { readonly executionClaimedAt?: string })
      | undefined;
    expect(storedAfterErr?.status).toBe("approved");
    expect(storedAfterErr?.executionClaimedAt).toBeUndefined();

    const auditJson = JSON.stringify(h.auditSink.getEvents());
    expect(auditJson).toContain("approver_authority_unavailable");
    expect(auditJson).not.toContain("SUPER_SECRET_VAULT_KEY_999");

    // Once consistency authority recovers, valid execution claims and runs once.
    throwOnExecute = undefined;
    expect(
      await broker.execute({
        tenantContext: aliceCtx,
        executionId: "exec-c3-f",
        toolId: "critical-op",
        input: { op: "F" },
        idempotencyKey: "k-c3-f-2",
        approvalRequestId: "apr-c3-f",
      })
    ).toEqual({ status: "succeeded", mode: "mock", output: { ok: true } });
    expect(execSpy).toHaveBeenCalledTimes(1);
  });

  it("Test G: external non-InMemory ApprovalServicePort conformance — enforces consistent atomic claim, rejects stale/unattested claims, and never falls back to verifyForExecution", async () => {
    const h = createCycle3Harness();
    const aliceCtx = h.boundary.issueFromAuthenticationResult(await h.authUser("u_alice", "tenant_a"));

    const { actionDigest } = computeCanonicalToolActionDigest({
      tenantId: "tenant_a",
      executionId: "exec-c3-g",
      actionRef: "critical-op",
      toolVersion: "1.0.0",
      resourceType: "tool:critical-op",
      riskLevel: "high_impact",
      sideEffectClass: "irreversible",
      actionInput: { op: "G" },
    });

    const verifySpy = vi.fn(async () => ({ valid: true }));
    const executeSpy = vi.fn(async () => ({ externalEngine: true }));
    const integrations = new InMemoryIntegrationRegistry();
    integrations.registerAdapter({
      providerId: "c3-adapter",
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

    // External conforming custom service backed by CoordinatedAuthorizationAuthority
    let claimedApproval = false;
    const pauseBeforeLinearization = createDeferred();
    let shouldPauseBeforeLinearization = false;
    const prepReady = createDeferred();
    let holdAtCustomCommit: ReturnType<typeof createDeferred> | undefined;
    const enteredCustomCommit = createDeferred();
    let claimCount = 0;

    const externalConformingService: ExecutionClaimApprovalServicePort = {
      claimConsistencyCapabilities: {
        model: "shared_atomic_boundary_with_revision_fencing",
        atomicAuthorizationLinearization: true,
        supportsRevisionFencing: true,
      },
      async createRequest() {
        throw new Error("unused");
      },
      async decide() {
        throw new Error("unused");
      },
      verifyForExecution: verifySpy,
      async verifyDetailedForExecution(input) {
        const prep = await h.baseAuthority.prepareApprovalClaimAuthorization({
          tenantId: input.tenantId,
          approverId: "u_bob",
          approvalId: input.approvalId,
          requestedBy: "u_alice",
          correlationId: "exec-c3-g",
          requiredApproverRoles: input.requiredApproverRoles ?? [],
          nowMs: h.getClockMs(),
          ...(input.toolAuthorization !== undefined ? { toolAuthorization: input.toolAuthorization } : {}),
        });
        if (!prep.allowed) {
          return { valid: false, reasonCode: prep.reasonCode };
        }
        return {
          valid: true,
          approval: {
            id: input.approvalId,
            tenantId: input.tenantId,
            executionId: "exec-c3-g",
            actionRef: "critical-op",
            actionDigest,
            requestedBy: "u_alice",
            assignedApproverIds: ["u_bob"],
            decidedBy: "u_bob",
            status: "approved",
            expiresAt: new Date(h.getClockMs() + 60_000).toISOString(),
            version: 2,
          },
        };
      },
      async claimForExecution(input: ApprovalExecutionClaimInput): Promise<ApprovalVerificationDetail> {
        claimCount += 1;
        const prep = await h.baseAuthority.prepareApprovalClaimAuthorization({
          tenantId: input.tenantId,
          approverId: "u_bob",
          approvalId: input.approvalId,
          requestedBy: "u_alice",
          correlationId: "exec-c3-g",
          requiredApproverRoles: input.requiredApproverRoles ?? [],
          nowMs: h.getClockMs(),
          ...(input.toolAuthorization !== undefined ? { toolAuthorization: input.toolAuthorization } : {}),
        });
        if (!prep.allowed) {
          return { valid: false, reasonCode: prep.reasonCode };
        }
        if (shouldPauseBeforeLinearization) {
          prepReady.resolve();
          await pauseBeforeLinearization.promise;
        }
        const commitRes = await h.baseAuthority.executeAtomicApprovalClaim(
          {
            tenantId: input.tenantId,
            approverId: "u_bob",
            approvalId: input.approvalId,
            requestedBy: "u_alice",
            correlationId: "exec-c3-g",
            requiredApproverRoles: input.requiredApproverRoles ?? [],
            nowMs: h.getClockMs(),
            ...(input.toolAuthorization !== undefined ? { toolAuthorization: input.toolAuthorization } : {}),
            token: prep.token,
          },
          async () => {
            if (holdAtCustomCommit) {
              enteredCustomCommit.resolve();
              await holdAtCustomCommit.promise;
            }
            if (claimedApproval) {
              return { ok: false, reasonCode: "approval_already_consumed" };
            }
            claimedApproval = true;
            return {
              ok: true,
              value: {
                id: input.approvalId,
                tenantId: input.tenantId,
                executionId: "exec-c3-g",
                actionRef: "critical-op",
                actionDigest,
                requestedBy: "u_alice",
                assignedApproverIds: ["u_bob"],
                decidedBy: "u_bob",
                status: "approved",
                expiresAt: new Date(h.getClockMs() + 60_000).toISOString(),
                version: 2,
              } satisfies ApprovalRequest,
            };
          }
        );
        if (!commitRes.committed) {
          return { valid: false, reasonCode: commitRes.reasonCode };
        }
        return {
          valid: true,
          approval: commitRes.value,
          claimAttestation: commitRes.attestation,
        };
      },
    };
    expect(externalConformingService).not.toBeInstanceOf(InMemoryApprovalService);

    const conformingBroker = new SecureToolExecutionBroker({
      callerContextVerifier: h.boundary.verifier,
      toolRegistry: h.tools,
      authorizationService: h.authService,
      approvalService: externalConformingService,
      integrationRegistry: integrations,
      idempotencyStore: new InMemoryIdempotencyStore(h.nowIso),
      nowMsProvider: h.getClockMs,
    });

    // 1. Stale decision before linearization fails closed in external service.
    shouldPauseBeforeLinearization = true;
    const pStale = conformingBroker.execute({
      tenantContext: aliceCtx,
      executionId: "exec-c3-g",
      toolId: "critical-op",
      input: { op: "G" },
      idempotencyKey: "k-c3-g-1",
      approvalRequestId: "apr-c3-g",
    });
    await prepReady.promise;
    await h.baseAuthority.revokeRoleAssignment("tenant_a", "a_bob");
    pauseBeforeLinearization.resolve();
    expect(await pStale).toEqual({ status: "denied", reasonCode: "stale_authorization_revision" });
    expect(claimedApproval).toBe(false);
    expect(executeSpy).not.toHaveBeenCalled();
    expect(verifySpy).not.toHaveBeenCalled();
    expect(claimCount).toBe(1);

    // 2. Verify concurrent permission removal serializes cleanly after committed claim in external service.
    shouldPauseBeforeLinearization = false;

    // Assign role_approver_2 to Bob via bootstrap on a fresh external fixture? Simpler: grant via CoordinatedAuthorizationAuthority + Test H harness uses a clean harness. Let's use a second isolated harness for external claim-wins vs concurrent revoke!
    const h2 = createCycle3Harness();
    const aliceCtx2 = h2.boundary.issueFromAuthenticationResult(await h2.authUser("u_alice", "tenant_a"));
    const integrations2 = new InMemoryIntegrationRegistry();
    const executeSpy2 = vi.fn(async () => ({ externalEngine: true }));
    integrations2.registerAdapter({
      providerId: "c3-adapter",
      mode: "mock",
      authMode: "none",
      capabilities: [
        { id: "critical-op", description: "critical", requiredScopes: [], supportsIdempotency: true },
      ],
      async health() {
        return { healthy: true, mode: "mock" };
      },
      execute: executeSpy2,
    });
    holdAtCustomCommit = createDeferred();
    let external2Claimed = false;
    const externalOrder: string[] = [];
    const externalConforming2: ExecutionClaimApprovalServicePort = {
      claimConsistencyCapabilities: {
        model: "shared_atomic_boundary_with_revision_fencing",
        atomicAuthorizationLinearization: true,
        supportsRevisionFencing: true,
      },
      async createRequest() {
        throw new Error("unused");
      },
      async decide() {
        throw new Error("unused");
      },
      verifyForExecution: verifySpy,
      async verifyDetailedForExecution(input) {
        const prep = await h2.baseAuthority.prepareApprovalClaimAuthorization({
          tenantId: input.tenantId,
          approverId: "u_bob",
          approvalId: input.approvalId,
          requestedBy: "u_alice",
          correlationId: "exec-c3-g2",
          requiredApproverRoles: [],
          nowMs: h2.getClockMs(),
          ...(input.toolAuthorization !== undefined ? { toolAuthorization: input.toolAuthorization } : {}),
        });
        return prep.allowed
          ? {
              valid: true,
              approval: {
                id: input.approvalId,
                tenantId: input.tenantId,
                executionId: "exec-c3-g2",
                actionRef: "critical-op",
                actionDigest,
                requestedBy: "u_alice",
                assignedApproverIds: ["u_bob"],
                decidedBy: "u_bob",
                status: "approved",
                expiresAt: new Date(h2.getClockMs() + 60_000).toISOString(),
                version: 2,
              },
            }
          : { valid: false, reasonCode: prep.reasonCode };
      },
      async claimForExecution(input) {
        const prep = await h2.baseAuthority.prepareApprovalClaimAuthorization({
          tenantId: input.tenantId,
          approverId: "u_bob",
          approvalId: input.approvalId,
          requestedBy: "u_alice",
          correlationId: "exec-c3-g2",
          requiredApproverRoles: [],
          nowMs: h2.getClockMs(),
          ...(input.toolAuthorization !== undefined ? { toolAuthorization: input.toolAuthorization } : {}),
        });
        if (!prep.allowed) {
          return { valid: false, reasonCode: prep.reasonCode };
        }
        const commitRes = await h2.baseAuthority.executeAtomicApprovalClaim(
          {
            tenantId: input.tenantId,
            approverId: "u_bob",
            approvalId: input.approvalId,
            requestedBy: "u_alice",
            correlationId: "exec-c3-g2",
            requiredApproverRoles: [],
            nowMs: h2.getClockMs(),
            ...(input.toolAuthorization !== undefined ? { toolAuthorization: input.toolAuthorization } : {}),
            token: prep.token,
          },
          async () => {
            enteredCustomCommit.resolve();
            await holdAtCustomCommit!.promise;
            external2Claimed = true;
            externalOrder.push("external.claim.committed");
            return {
              ok: true,
              value: {
                id: input.approvalId,
                tenantId: input.tenantId,
                executionId: "exec-c3-g2",
                actionRef: "critical-op",
                actionDigest,
                requestedBy: "u_alice",
                assignedApproverIds: ["u_bob"],
                decidedBy: "u_bob",
                status: "approved",
                expiresAt: new Date(h2.getClockMs() + 60_000).toISOString(),
                version: 2,
              } satisfies ApprovalRequest,
            };
          }
        );
        if (!commitRes.committed) {
          return { valid: false, reasonCode: commitRes.reasonCode };
        }
        return {
          valid: true,
          approval: commitRes.value,
          claimAttestation: commitRes.attestation,
        };
      },
    };
    const brokerConforming2 = new SecureToolExecutionBroker({
      callerContextVerifier: h2.boundary.verifier,
      toolRegistry: h2.tools,
      authorizationService: h2.authService,
      approvalService: externalConforming2,
      integrationRegistry: integrations2,
      idempotencyStore: new InMemoryIdempotencyStore(h2.nowIso),
      nowMsProvider: h2.getClockMs,
    });
    const d2 = computeCanonicalToolActionDigest({
      tenantId: "tenant_a",
      executionId: "exec-c3-g2",
      actionRef: "critical-op",
      toolVersion: "1.0.0",
      resourceType: "tool:critical-op",
      riskLevel: "high_impact",
      sideEffectClass: "irreversible",
      actionInput: { op: "G2" },
    }).actionDigest;
    expect(d2).toHaveLength(64);
    const pWin = brokerConforming2.execute({
      tenantContext: aliceCtx2,
      executionId: "exec-c3-g2",
      toolId: "critical-op",
      input: { op: "G2" },
      idempotencyKey: "k-c3-g2",
      approvalRequestId: "apr-c3-g2",
    });
    await enteredCustomCommit.promise;
    const revokeAfterWin = h2.baseAuthority.revokeRoleAssignment("tenant_a", "a_bob").then(() => {
      externalOrder.push("permission.revoked");
    });
    holdAtCustomCommit.resolve();
    expect(await pWin).toEqual({ status: "succeeded", mode: "mock", output: { externalEngine: true } });
    await revokeAfterWin;
    expect(external2Claimed).toBe(true);
    expect(executeSpy2).toHaveBeenCalledTimes(1);
    expect(externalOrder).toEqual(["external.claim.committed", "permission.revoked"]);
    expect(verifySpy).not.toHaveBeenCalled();

    // 3. Non-conforming external services fail closed with 0 dispatches & 0 fallback to verifyForExecution.
    const noCapService = {
      createRequest: async () => {
        throw new Error("unused");
      },
      decide: async () => {
        throw new Error("unused");
      },
      verifyForExecution: verifySpy,
      claimForExecution: async () => ({ valid: true }),
    } as unknown as ExecutionClaimApprovalServicePort;
    const brokerNoCap = new SecureToolExecutionBroker({
      callerContextVerifier: h.boundary.verifier,
      toolRegistry: h.tools,
      authorizationService: h.authService,
      approvalService: noCapService,
      integrationRegistry: integrations,
      idempotencyStore: new InMemoryIdempotencyStore(h.nowIso),
      nowMsProvider: h.getClockMs,
    });
    expect(
      await brokerNoCap.execute({
        tenantContext: aliceCtx,
        executionId: "exec-c3-g",
        toolId: "critical-op",
        input: { op: "G" },
        idempotencyKey: "k-c3-g-nocap",
        approvalRequestId: "apr-c3-g",
      })
    ).toEqual({ status: "denied", reasonCode: "atomic_approval_claim_unsupported" });
    expect(verifySpy).not.toHaveBeenCalled();
    expect(executeSpy).not.toHaveBeenCalled();

    const unattestedService: ExecutionClaimApprovalServicePort = {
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
            executionId: "exec-c3-g",
            actionRef: "critical-op",
            actionDigest,
            requestedBy: "u_alice",
            assignedApproverIds: ["u_bob"],
            decidedBy: "u_bob",
            status: "approved",
            expiresAt: new Date(h.getClockMs() + 60_000).toISOString(),
            version: 2,
          },
        };
      },
      async claimForExecution(input) {
        return {
          valid: true,
          approval: {
            id: input.approvalId,
            tenantId: input.tenantId,
            executionId: "exec-c3-g",
            actionRef: "critical-op",
            actionDigest,
            requestedBy: "u_alice",
            assignedApproverIds: ["u_bob"],
            decidedBy: "u_bob",
            status: "approved",
            expiresAt: new Date(h.getClockMs() + 60_000).toISOString(),
            version: 2,
          },
        } as unknown as ApprovalVerificationDetail;
      },
    };
    const brokerUnattested = new SecureToolExecutionBroker({
      callerContextVerifier: h.boundary.verifier,
      toolRegistry: h.tools,
      authorizationService: h.authService,
      approvalService: unattestedService,
      integrationRegistry: integrations,
      idempotencyStore: new InMemoryIdempotencyStore(h.nowIso),
      nowMsProvider: h.getClockMs,
    });
    expect(
      await brokerUnattested.execute({
        tenantContext: aliceCtx,
        executionId: "exec-c3-g",
        toolId: "critical-op",
        input: { op: "G" },
        idempotencyKey: "k-c3-g-2",
        approvalRequestId: "apr-c3-g",
      })
    ).toEqual({ status: "denied", reasonCode: "authorization_consistency_attestation_invalid" });
    expect(executeSpy).not.toHaveBeenCalled();
    expect(verifySpy).not.toHaveBeenCalled();
  });

  it("Tests H, I, J, K: mandatory tenantId binding on ApproverActiveStatusResult (missing, valid, mismatch, unavailable)", async () => {
    let customStatusFn:
      | ((tenantId: string, approverId: string) => Promise<ApproverActiveStatusResult>)
      | undefined;

    const h = createCycle3Harness();
    const customStatusPort: ApproverActiveStatusPort = {
      async isApproverActive(tenantId, approverId) {
        if (customStatusFn) {
          return customStatusFn(tenantId, approverId);
        }
        return h.statusPort.isApproverActive(tenantId, approverId);
      },
    };
    const customConsistency: AuthorizationConsistencyPort = {
      consistencyCapabilities: h.baseAuthority.consistencyCapabilities,
      getRevision: () => h.baseAuthority.getRevision(),
      getAuthorizationService: () => h.baseAuthority.getAuthorizationService(),
      getRbacDirectory: () => h.baseAuthority.getRbacDirectory(),
      getApproverStatusLookup: () => customStatusPort,
      getPolicyEvaluator: () => h.baseAuthority.getPolicyEvaluator(),
      async prepareApprovalClaimAuthorization(req) {
        const s = await validateApproverActiveStatusLookup(customStatusPort, req.tenantId, req.approverId);
        if (!s.allowed) {
          return s;
        }
        return h.baseAuthority.prepareApprovalClaimAuthorization(req);
      },
      async executeAtomicApprovalClaim(req, commitFn) {
        const s = await validateApproverActiveStatusLookup(customStatusPort, req.tenantId, req.approverId);
        if (!s.allowed) {
          return {
            committed: false,
            reasonCode: s.reasonCode,
            ...(s.auditAction ? { auditAction: s.auditAction } : {}),
            check: s.check,
          };
        }
        return h.baseAuthority.executeAtomicApprovalClaim(req, commitFn);
      },
    };
    const statusApprovalSvc = new InMemoryApprovalService({
      auditSink: h.auditSink,
      authorizationConsistency: customConsistency,
      tenantContextVerifier: (raw) => {
        const res = h.boundary.verifier.verify({
          tenantContext: raw as TenantContext,
          executionId: "verify-ctx",
          toolId: "verify-ctx",
          input: {},
          idempotencyKey: "verify-ctx",
        });
        return res.verified ? res.tenantContext : undefined;
      },
      nowMsProvider: h.getClockMs,
    });

    const aliceCtx = h.boundary.issueFromAuthenticationResult(await h.authUser("u_alice", "tenant_a"));
    const bobCtx = h.boundary.issueFromAuthenticationResult(await h.authUser("u_bob", "tenant_a"));
    const creator = statusApprovalSvc.issueCreatorHandle(aliceCtx);

    const { actionDigest } = computeCanonicalToolActionDigest({
      tenantId: "tenant_a",
      executionId: "exec-c3-status",
      actionRef: "critical-op",
      toolVersion: "1.0.0",
      resourceType: "tool:critical-op",
      riskLevel: "high_impact",
      sideEffectClass: "irreversible",
      actionInput: { op: "STATUS" },
    });
    await statusApprovalSvc.createRequest(
      {
        id: "apr-c3-status",
        tenantId: "tenant_a",
        executionId: "exec-c3-status",
        actionRef: "critical-op",
        actionDigest,
        requestedBy: "u_alice",
        assignedApproverIds: ["u_bob"],
        expiresAt: new Date(h.getClockMs() + 60_000).toISOString(),
      },
      creator
    );
    await statusApprovalSvc.decide(bobCtx, {
      approvalId: "apr-c3-status",
      decision: "approve",
      expectedVersion: 1,
    });

    const execSpy = vi.fn(async () => ({ statusChecked: true }));
    const integrationsStatus = new InMemoryIntegrationRegistry();
    integrationsStatus.registerAdapter({
      providerId: "c3-adapter",
      mode: "mock",
      authMode: "none",
      capabilities: [
        { id: "critical-op", description: "critical", requiredScopes: [], supportsIdempotency: true },
      ],
      async health() {
        return { healthy: true, mode: "mock" };
      },
      execute: execSpy,
    });
    const broker = new SecureToolExecutionBroker({
      callerContextVerifier: h.boundary.verifier,
      toolRegistry: h.tools,
      authorizationService: h.authService,
      approvalService: statusApprovalSvc,
      integrationRegistry: integrationsStatus,
      idempotencyStore: new InMemoryIdempotencyStore(h.nowIso),
      auditSink: h.auditSink,
      nowMsProvider: h.getClockMs,
    });

    // Test H: Missing tenantId (and whitespace tenantId) fails closed at both decide() and claimForExecution() with 0 dispatches and leaves approval unclaimed
    customStatusFn = async () => ({ active: true } as unknown as ApproverActiveStatusResult);
    await statusApprovalSvc.createRequest(
      {
        id: "apr-c3-status-decide",
        tenantId: "tenant_a",
        executionId: "exec-c3-status",
        actionRef: "critical-op",
        actionDigest,
        requestedBy: "u_alice",
        assignedApproverIds: ["u_bob"],
        expiresAt: new Date(h.getClockMs() + 60_000).toISOString(),
      },
      creator
    );
    await expect(
      statusApprovalSvc.decide(bobCtx, {
        approvalId: "apr-c3-status-decide",
        decision: "approve",
        expectedVersion: 1,
      })
    ).rejects.toThrow("approver_tenant_binding_missing");
    expect(
      await broker.execute({
        tenantContext: aliceCtx,
        executionId: "exec-c3-status",
        toolId: "critical-op",
        input: { op: "STATUS" },
        idempotencyKey: "k-c3-h1",
        approvalRequestId: "apr-c3-status",
      })
    ).toEqual({ status: "denied", reasonCode: "approver_tenant_binding_missing" });
    expect(execSpy).not.toHaveBeenCalled();

    customStatusFn = async () => ({ active: true, tenantId: "   " });
    expect(
      await broker.execute({
        tenantContext: aliceCtx,
        executionId: "exec-c3-status",
        toolId: "critical-op",
        input: { op: "STATUS" },
        idempotencyKey: "k-c3-h2",
        approvalRequestId: "apr-c3-status",
      })
    ).toEqual({ status: "denied", reasonCode: "approver_tenant_binding_missing" });
    expect(execSpy).not.toHaveBeenCalled();

    // Test J: Wrong tenantId ("tenant_b") fails closed with 0 dispatches
    customStatusFn = async () => ({ active: true, tenantId: "tenant_b" });
    expect(
      await broker.execute({
        tenantContext: aliceCtx,
        executionId: "exec-c3-status",
        toolId: "critical-op",
        input: { op: "STATUS" },
        idempotencyKey: "k-c3-j",
        approvalRequestId: "apr-c3-status",
      })
    ).toEqual({ status: "denied", reasonCode: "approver_inactive_or_revoked" });
    expect(execSpy).not.toHaveBeenCalled();

    // Test K: Throwing or invalid status lookup fails closed, does not consume approval, and audits safely
    customStatusFn = async () => {
      throw new Error("identity_directory_timeout secret=STATUS_DIR_TOKEN_777");
    };
    expect(
      await broker.execute({
        tenantContext: aliceCtx,
        executionId: "exec-c3-status",
        toolId: "critical-op",
        input: { op: "STATUS" },
        idempotencyKey: "k-c3-k",
        approvalRequestId: "apr-c3-status",
      })
    ).toEqual({ status: "denied", reasonCode: "approver_authority_unavailable" });
    expect(execSpy).not.toHaveBeenCalled();
    const auditText = JSON.stringify(h.auditSink.getEvents());
    expect(auditText).toContain("approver_authority_unavailable");
    expect(auditText).not.toContain("STATUS_DIR_TOKEN_777");

    // Verify approval remained unclaimed across Tests H, J, K
    const beforeValid = statusApprovalSvc.getForTenant("tenant_a", "apr-c3-status") as
      | (ApprovalRequest & { readonly executionClaimedAt?: string })
      | undefined;
    expect(beforeValid?.status).toBe("approved");
    expect(beforeValid?.executionClaimedAt).toBeUndefined();

    // Test I: Authoritative coordinated approver status lookup returning explicit tenant_a -> succeeds once
    customStatusFn = undefined;
    const directStatus = await h.statusPort.isApproverActive("tenant_a", "u_bob");
    expect(directStatus).toEqual({ active: true, tenantId: "tenant_a" });
    expect(
      await broker.execute({
        tenantContext: aliceCtx,
        executionId: "exec-c3-status",
        toolId: "critical-op",
        input: { op: "STATUS" },
        idempotencyKey: "k-c3-i",
        approvalRequestId: "apr-c3-status",
      })
    ).toEqual({ status: "succeeded", mode: "mock", output: { statusChecked: true } });
    expect(execSpy).toHaveBeenCalledTimes(1);
  });

  it("Test L: TypeScript compile-time contract rejects ApproverActiveStatusResult without tenantId and non-atomic ExecutionClaimApprovalServicePort", () => {
    // @ts-expect-error tenantId is mandatory on ApproverActiveStatusResult
    const missingTenantStatus: ApproverActiveStatusResult = { active: true };

    // Valid tenant-bound ApproverActiveStatusResult compiles cleanly
    const validStatus: ApproverActiveStatusResult = { active: true, tenantId: "tenant_a" };

    // @ts-expect-error claimConsistencyCapabilities is mandatory on ExecutionClaimApprovalServicePort
    const missingConsistencyContract: ExecutionClaimApprovalServicePort = {
      createRequest: async () => {
        throw new Error("unused");
      },
      decide: async () => {
        throw new Error("unused");
      },
      verifyForExecution: async () => ({ valid: true }),
      claimForExecution: async () => ({ valid: false, reasonCode: "denied" }),
    };

    expect(missingTenantStatus.active).toBe(true);
    expect(validStatus.tenantId).toBe("tenant_a");
    expect(typeof missingConsistencyContract.claimForExecution).toBe("function");
  });
});
