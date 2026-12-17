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
import type {
  ApprovalDecisionRequest,
  ApprovalRequest,
  ApprovalServicePort,
  TenantContext,
} from "@niop/core-contracts";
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
  type ApproverActiveStatusResult,
  type AuthorizationConsistencyPort,
  type ExecutionClaimApprovalServicePort,
} from "./index.js";

function createCycle2Harness(options: {
  readonly toolApproverRoles?: readonly string[];
} = {}) {
  let clockMs = Date.UTC(2026, 11, 16, 15, 0, 0);
  const nowIso = () => new Date(clockMs).toISOString();

  const authUser = async (actorId: string, tenantId: string) => {
    const provider = new ProviderNeutralIdentityProvider(
      "oidc-c2",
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
        provider: "oidc-c2",
        status: "active",
        mfaStatus: "verified",
      })
    );
    const pipeline = new IdentityAuthenticationPipeline({
      identityProvider: provider,
      externalIdentityResolver: new InMemoryExternalIdentityResolver([
        {
          id: `ext_${actorId}`,
          provider: "oidc-c2",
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

  let authBarrier: (() => Promise<void>) | undefined;
  let authErrorOnPrepare: Error | undefined;
  let authErrorOnCommit: Error | undefined;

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
        {
          id: "role_cfo",
          scope: "tenant",
          tenantId: "tenant_a",
          name: "CFO",
          description: "CFO approver",
          isSystem: false,
          status: "active",
        },
      ],
      rolePermissions: [
        { roleId: "role_op", permissionId: "tool.exec" },
        { roleId: "role_approver", permissionId: "approval.decide" },
        { roleId: "role_approver", permissionId: "approval.revoke" },
        { roleId: "role_cfo", permissionId: "approval.decide" },
        { roleId: "role_cfo", permissionId: "approval.revoke" },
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
        {
          id: "a_cfo_1",
          tenantId: "tenant_a",
          userId: "u_cfo",
          roleId: "role_approver",
          scopeType: "tenant",
          assignedBy: "bootstrap",
          assignedAt: nowIso(),
        },
        {
          id: "a_cfo_2",
          tenantId: "tenant_a",
          userId: "u_cfo",
          roleId: "role_cfo",
          scopeType: "tenant",
          assignedBy: "bootstrap",
          assignedAt: nowIso(),
        },
      ],
      principals: [
        { actorId: "u_alice", status: "active" },
        { actorId: "u_bob", status: "active" },
        { actorId: "u_cfo", status: "active" },
      ],
      memberships: [
        { tenantId: "tenant_a", actorId: "u_alice", status: "active" },
        { tenantId: "tenant_a", actorId: "u_bob", status: "active" },
        { tenantId: "tenant_a", actorId: "u_cfo", status: "active" },
      ],
    },
    {
      nowMsProvider: () => clockMs,
    }
  );

  const consistencyWrapper: AuthorizationConsistencyPort = {
    consistencyCapabilities: baseAuthority.consistencyCapabilities,
    getRevision: () => baseAuthority.getRevision(),
    getAuthorizationService: () => baseAuthority.getAuthorizationService(),
    getRbacDirectory: () => baseAuthority.getRbacDirectory(),
    getApproverStatusLookup: () => baseAuthority.getApproverStatusLookup(),
    getPolicyEvaluator: () => baseAuthority.getPolicyEvaluator(),
    async prepareApprovalClaimAuthorization(req) {
      if (authErrorOnPrepare) {
        throw authErrorOnPrepare;
      }
      return baseAuthority.prepareApprovalClaimAuthorization(req);
    },
    async executeAtomicApprovalClaim(req, commitFn) {
      if (authBarrier) {
        await authBarrier();
      }
      if (authErrorOnCommit) {
        throw authErrorOnCommit;
      }
      return baseAuthority.executeAtomicApprovalClaim(req, commitFn);
    },
  };

  const boundary = createTrustedBrokerCallerBoundary();
  const auditSink = new InMemoryAuditSink();
  const approvalService = new InMemoryApprovalService({
    auditSink,
    authorizationConsistency: consistencyWrapper,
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
    adapterRef: "c2-adapter",
    lifecycleStatus: "enabled",
  });

  return {
    getClockMs: () => clockMs,
    nowIso,
    authUser,
    boundary,
    auditSink,
    authority: baseAuthority,
    authService: baseAuthority.getAuthorizationService(),
    rbac: baseAuthority.getRbacDirectory(),
    approvalService,
    tools,
    setAuthBarrier: (fn: (() => Promise<void>) | undefined) => {
      authBarrier = fn;
    },
    setAuthErrorOnDecide: (err: Error | undefined) => {
      authErrorOnPrepare = err;
      authErrorOnCommit = err;
    },
  };
}

describe("M1-08 Corrective Cycle 2 Security Regressions (Tests A-J)", () => {
  it("Test A: non-InMemory generic ExecutionClaimApprovalServicePort implementation must claim atomically before dispatch", async () => {
    const h = createCycle2Harness();
    const aliceCtx = h.boundary.issueFromAuthenticationResult(await h.authUser("u_alice", "tenant_a"));

    const callOrder: string[] = [];
    const executeSpy = vi.fn(async () => {
      callOrder.push("adapter.execute");
      return { executedByGenericClaim: true };
    });
    const integrations = new InMemoryIntegrationRegistry();
    integrations.registerAdapter({
      providerId: "c2-adapter",
      mode: "mock",
      authMode: "none",
      capabilities: [{ id: "critical-op", description: "critical", requiredScopes: [], supportsIdempotency: true }],
      async health() {
        callOrder.push("adapter.health");
        return { healthy: true, mode: "mock" };
      },
      execute: executeSpy,
    });

    const { actionDigest } = computeCanonicalToolActionDigest({
      tenantId: "tenant_a",
      executionId: "exec-a",
      actionRef: "critical-op",
      toolVersion: "1.0.0",
      resourceType: "tool:critical-op",
      riskLevel: "high_impact",
      sideEffectClass: "irreversible",
      actionInput: { op: "A" },
    });

    let claimed = false;
    let shouldDenyClaim = false;
    const customService: ExecutionClaimApprovalServicePort = {
      claimConsistencyCapabilities: {
        model: "shared_atomic_boundary_with_revision_fencing",
        atomicAuthorizationLinearization: true,
        supportsRevisionFencing: true,
      },
      async createRequest() {
        throw new Error("not_needed_in_test");
      },
      async decide() {
        throw new Error("not_needed_in_test");
      },
      async verifyForExecution() {
        callOrder.push("approval.verifyForExecution");
        return { valid: true };
      },
      async claimForExecution(input: ApprovalExecutionClaimInput): Promise<ApprovalVerificationDetail> {
        callOrder.push("approval.claimForExecution");
        if (shouldDenyClaim || claimed) {
          return { valid: false, reasonCode: "custom_claim_denied" };
        }
        claimed = true;
        return {
          valid: true,
          approval: {
            id: input.approvalId,
            tenantId: input.tenantId,
            executionId: "exec-a",
            actionRef: "critical-op",
            actionDigest,
            requestedBy: "u_alice",
            assignedApproverIds: ["u_bob"],
            decidedBy: "u_bob",
            status: "approved",
            expiresAt: new Date(h.getClockMs() + 60_000).toISOString(),
            version: 2,
          },
          claimAttestation: {
            tenantId: input.tenantId,
            approvalId: input.approvalId,
            approverId: "u_bob",
            authorizationRevision: 1,
            authorizationDecisionId: "custom-auth-dec-1",
            consistencyModel: "shared_atomic_boundary_with_revision_fencing",
            ...(input.toolAuthorization
              ? {
                  toolActionDigest: input.toolAuthorization.toolActionDigest,
                  toolAuthDigest: input.toolAuthorization.toolAuthDigest,
                }
              : {}),
          },
        };
      },
    };

    expect(customService).not.toBeInstanceOf(InMemoryApprovalService);

    const broker = new SecureToolExecutionBroker({
      callerContextVerifier: h.boundary.verifier,
      toolRegistry: h.tools,
      authorizationService: h.authService,
      approvalService: customService,
      integrationRegistry: integrations,
      idempotencyStore: new InMemoryIdempotencyStore(h.nowIso),
      nowMsProvider: h.getClockMs,
    });

    const okRes = await broker.execute({
      tenantContext: aliceCtx,
      executionId: "exec-a",
      toolId: "critical-op",
      input: { op: "A" },
      idempotencyKey: "k-a-1",
      approvalRequestId: "apr-generic-1",
    });
    expect(okRes).toEqual({
      status: "succeeded",
      mode: "mock",
      output: { executedByGenericClaim: true },
    });
    expect(executeSpy).toHaveBeenCalledTimes(1);
    expect(callOrder.indexOf("approval.claimForExecution")).toBeGreaterThan(-1);
    expect(callOrder.indexOf("approval.claimForExecution")).toBeLessThan(
      callOrder.indexOf("adapter.execute")
    );

    // Denied generic claim blocks adapter execution
    shouldDenyClaim = true;
    const deniedRes = await broker.execute({
      tenantContext: aliceCtx,
      executionId: "exec-a",
      toolId: "critical-op",
      input: { op: "A" },
      idempotencyKey: "k-a-2",
      approvalRequestId: "apr-generic-1",
    });
    expect(deniedRes).toEqual({ status: "denied", reasonCode: "custom_claim_denied" });
    expect(executeSpy).toHaveBeenCalledTimes(1);
  });

  it("Test B: unsupported ApprovalServicePort without claimForExecution fails closed with 0 adapter calls", async () => {
    const h = createCycle2Harness();
    const aliceCtx = h.boundary.issueFromAuthenticationResult(await h.authUser("u_alice", "tenant_a"));
    const executeSpy = vi.fn(async () => ({ ok: true }));
    const verifySpy = vi.fn(async () => ({ valid: true }));

    const integrations = new InMemoryIntegrationRegistry();
    integrations.registerAdapter({
      providerId: "c2-adapter",
      mode: "mock",
      authMode: "none",
      capabilities: [{ id: "critical-op", description: "critical", requiredScopes: [], supportsIdempotency: true }],
      async health() {
        return { healthy: true, mode: "mock" };
      },
      execute: executeSpy,
    });

    const legacyUnsupportedApprovalService: ApprovalServicePort = {
      createRequest: async () => {
        throw new Error("unused");
      },
      decide: async (_ctx: TenantContext, _d: ApprovalDecisionRequest): Promise<ApprovalRequest> => {
        throw new Error("unused");
      },
      verifyForExecution: verifySpy,
    };

    const broker = new SecureToolExecutionBroker({
      callerContextVerifier: h.boundary.verifier,
      toolRegistry: h.tools,
      authorizationService: h.authService,
      approvalService: legacyUnsupportedApprovalService as never,
      integrationRegistry: integrations,
      idempotencyStore: new InMemoryIdempotencyStore(h.nowIso),
      nowMsProvider: h.getClockMs,
    });

    const res = await broker.execute({
      tenantContext: aliceCtx,
      executionId: "exec-b",
      toolId: "critical-op",
      input: { op: "B" },
      idempotencyKey: "k-b",
      approvalRequestId: "apr-legacy",
    });
    expect(res).toEqual({ status: "denied", reasonCode: "atomic_approval_claim_unsupported" });
    expect(verifySpy).not.toHaveBeenCalled();
    expect(executeSpy).not.toHaveBeenCalled();
  });

  it("Test C: concurrent executions sharing the same approval allow exactly one claim and one dispatch", async () => {
    const h = createCycle2Harness();
    const aliceCtx = h.boundary.issueFromAuthenticationResult(await h.authUser("u_alice", "tenant_a"));
    const bobCtx = h.boundary.issueFromAuthenticationResult(await h.authUser("u_bob", "tenant_a"));
    const creator = h.approvalService.issueCreatorHandle(aliceCtx);

    const { actionDigest } = computeCanonicalToolActionDigest({
      tenantId: "tenant_a",
      executionId: "exec-c",
      actionRef: "critical-op",
      toolVersion: "1.0.0",
      resourceType: "tool:critical-op",
      riskLevel: "high_impact",
      sideEffectClass: "irreversible",
      actionInput: { op: "C" },
    });
    await h.approvalService.createRequest(
      {
        id: "apr-c",
        tenantId: "tenant_a",
        executionId: "exec-c",
        actionRef: "critical-op",
        actionDigest,
        requestedBy: "u_alice",
        assignedApproverIds: ["u_bob"],
        expiresAt: new Date(h.getClockMs() + 60_000).toISOString(),
      },
      creator
    );
    await h.approvalService.decide(bobCtx, {
      approvalId: "apr-c",
      decision: "approve",
      expectedVersion: 1,
    });

    const execSpy = vi.fn(async () => ({ won: true }));
    let healthEnteredCount = 0;
    let bothInHealthResolve!: () => void;
    const bothInHealth = new Promise<void>((r) => {
      bothInHealthResolve = r;
    });
    let releaseHealth!: () => void;
    const healthGate = new Promise<void>((r) => {
      releaseHealth = r;
    });

    const integrations = new InMemoryIntegrationRegistry();
    integrations.registerAdapter({
      providerId: "c2-adapter",
      mode: "mock",
      authMode: "none",
      capabilities: [{ id: "critical-op", description: "critical", requiredScopes: [], supportsIdempotency: true }],
      async health() {
        healthEnteredCount += 1;
        if (healthEnteredCount === 2) {
          bothInHealthResolve();
        }
        await healthGate;
        return { healthy: true, mode: "mock" };
      },
      execute: execSpy,
    });

    const broker = new SecureToolExecutionBroker({
      callerContextVerifier: h.boundary.verifier,
      toolRegistry: h.tools,
      authorizationService: h.authService,
      approvalService: h.approvalService,
      integrationRegistry: integrations,
      idempotencyStore: new InMemoryIdempotencyStore(h.nowIso),
      nowMsProvider: h.getClockMs,
    });

    const p1 = broker.execute({
      tenantContext: aliceCtx,
      executionId: "exec-c",
      toolId: "critical-op",
      input: { op: "C" },
      idempotencyKey: "k-conc-1",
      approvalRequestId: "apr-c",
    });
    const p2 = broker.execute({
      tenantContext: aliceCtx,
      executionId: "exec-c",
      toolId: "critical-op",
      input: { op: "C" },
      idempotencyKey: "k-conc-2",
      approvalRequestId: "apr-c",
    });

    await bothInHealth;
    releaseHealth();

    const [r1, r2] = await Promise.all([p1, p2]);
    const outcomes = [r1, r2];
    const successes = outcomes.filter((r) => r.status === "succeeded");
    const denials = outcomes.filter((r) => r.status === "denied");

    expect(successes).toHaveLength(1);
    expect(denials).toHaveLength(1);
    expect(denials[0]!.reasonCode).toBe("approval_already_consumed");
    expect(execSpy).toHaveBeenCalledTimes(1);
  });

  it("Test D: deterministic barriers control revocation-vs-claim ordering with zero duplicate or unclaimed dispatches", async () => {
    // 1. Revocation wins before claim
    {
      const h = createCycle2Harness();
      const aliceCtx = h.boundary.issueFromAuthenticationResult(await h.authUser("u_alice", "tenant_a"));
      const bobCtx = h.boundary.issueFromAuthenticationResult(await h.authUser("u_bob", "tenant_a"));
      const creator = h.approvalService.issueCreatorHandle(aliceCtx);

      const { actionDigest } = computeCanonicalToolActionDigest({
        tenantId: "tenant_a",
        executionId: "exec-d1",
        actionRef: "critical-op",
        toolVersion: "1.0.0",
        resourceType: "tool:critical-op",
        riskLevel: "high_impact",
        sideEffectClass: "irreversible",
        actionInput: { op: "D1" },
      });
      await h.approvalService.createRequest(
        {
          id: "apr-d1",
          tenantId: "tenant_a",
          executionId: "exec-d1",
          actionRef: "critical-op",
          actionDigest,
          requestedBy: "u_alice",
          assignedApproverIds: ["u_bob"],
          expiresAt: new Date(h.getClockMs() + 60_000).toISOString(),
        },
        creator
      );
      await h.approvalService.decide(bobCtx, {
        approvalId: "apr-d1",
        decision: "approve",
        expectedVersion: 1,
      });

      let enterH!: () => void;
      const inH = new Promise<void>((r) => { enterH = r; });
      let relH!: () => void;
      const hGate = new Promise<void>((r) => { relH = r; });
      const execSpy = vi.fn(async () => ({ ok: true }));

      const integrations = new InMemoryIntegrationRegistry();
      integrations.registerAdapter({
        providerId: "c2-adapter",
        mode: "mock",
        authMode: "none",
        capabilities: [{ id: "critical-op", description: "critical", requiredScopes: [], supportsIdempotency: true }],
        async health() {
          enterH();
          await hGate;
          return { healthy: true, mode: "mock" };
        },
        execute: execSpy,
      });

      const broker = new SecureToolExecutionBroker({
        callerContextVerifier: h.boundary.verifier,
        toolRegistry: h.tools,
        authorizationService: h.authService,
        approvalService: h.approvalService,
        integrationRegistry: integrations,
        idempotencyStore: new InMemoryIdempotencyStore(h.nowIso),
        nowMsProvider: h.getClockMs,
      });

      const p = broker.execute({
        tenantContext: aliceCtx,
        executionId: "exec-d1",
        toolId: "critical-op",
        input: { op: "D1" },
        idempotencyKey: "k-d1",
        approvalRequestId: "apr-d1",
      });
      await inH;
      await h.approvalService.revokeOrCancel(bobCtx, "apr-d1", "revoked_before_claim");
      relH();

      expect(await p).toEqual({ status: "denied", reasonCode: "approval_revoked" });
      expect(execSpy).not.toHaveBeenCalled();
    }

    // 2. Claim wins before revocation -> concurrent revoke fails closed
    {
      const h = createCycle2Harness();
      const aliceCtx = h.boundary.issueFromAuthenticationResult(await h.authUser("u_alice", "tenant_a"));
      const bobCtx = h.boundary.issueFromAuthenticationResult(await h.authUser("u_bob", "tenant_a"));
      const creator = h.approvalService.issueCreatorHandle(aliceCtx);

      const { actionDigest } = computeCanonicalToolActionDigest({
        tenantId: "tenant_a",
        executionId: "exec-d2",
        actionRef: "critical-op",
        toolVersion: "1.0.0",
        resourceType: "tool:critical-op",
        riskLevel: "high_impact",
        sideEffectClass: "irreversible",
        actionInput: { op: "D2" },
      });
      await h.approvalService.createRequest(
        {
          id: "apr-d2",
          tenantId: "tenant_a",
          executionId: "exec-d2",
          actionRef: "critical-op",
          actionDigest,
          requestedBy: "u_alice",
          assignedApproverIds: ["u_bob"],
          expiresAt: new Date(h.getClockMs() + 60_000).toISOString(),
        },
        creator
      );
      await h.approvalService.decide(bobCtx, {
        approvalId: "apr-d2",
        decision: "approve",
        expectedVersion: 1,
      });

      let enterE!: () => void;
      const inE = new Promise<void>((r) => { enterE = r; });
      let relE!: () => void;
      const eGate = new Promise<void>((r) => { relE = r; });
      const execSpy = vi.fn(async () => {
        enterE();
        await eGate;
        return { ok: true };
      });

      const integrations = new InMemoryIntegrationRegistry();
      integrations.registerAdapter({
        providerId: "c2-adapter",
        mode: "mock",
        authMode: "none",
        capabilities: [{ id: "critical-op", description: "critical", requiredScopes: [], supportsIdempotency: true }],
        async health() {
          return { healthy: true, mode: "mock" };
        },
        execute: execSpy,
      });

      const broker = new SecureToolExecutionBroker({
        callerContextVerifier: h.boundary.verifier,
        toolRegistry: h.tools,
        authorizationService: h.authService,
        approvalService: h.approvalService,
        integrationRegistry: integrations,
        idempotencyStore: new InMemoryIdempotencyStore(h.nowIso),
        nowMsProvider: h.getClockMs,
      });

      const p = broker.execute({
        tenantContext: aliceCtx,
        executionId: "exec-d2",
        toolId: "critical-op",
        input: { op: "D2" },
        idempotencyKey: "k-d2",
        approvalRequestId: "apr-d2",
      });
      await inE;

      await expect(
        h.approvalService.revokeOrCancel(bobCtx, "apr-d2", "after_claim")
      ).rejects.toThrow("approval_already_claimed_for_execution");

      relE();
      expect(await p).toEqual({ status: "succeeded", mode: "mock", output: { ok: true } });
      expect(execSpy).toHaveBeenCalledTimes(1);
    }
  });

  it("Tests E, F, G, H, I: claim-time mandatory approver status, approval.decide permission, approverRoles, unavailable authority audit, and tenant isolation", async () => {
    // Test E: Approver deactivated after approval (no optional callback, no tool approverRoles)
    {
      const h = createCycle2Harness();
      const aliceCtx = h.boundary.issueFromAuthenticationResult(await h.authUser("u_alice", "tenant_a"));
      const bobCtx = h.boundary.issueFromAuthenticationResult(await h.authUser("u_bob", "tenant_a"));
      const creator = h.approvalService.issueCreatorHandle(aliceCtx);

      const { actionDigest } = computeCanonicalToolActionDigest({
        tenantId: "tenant_a",
        executionId: "exec-e",
        actionRef: "critical-op",
        toolVersion: "1.0.0",
        resourceType: "tool:critical-op",
        riskLevel: "high_impact",
        sideEffectClass: "irreversible",
        actionInput: { op: "E" },
      });
      await h.approvalService.createRequest(
        {
          id: "apr-e",
          tenantId: "tenant_a",
          executionId: "exec-e",
          actionRef: "critical-op",
          actionDigest,
          requestedBy: "u_alice",
          assignedApproverIds: ["u_bob"],
          expiresAt: new Date(h.getClockMs() + 60_000).toISOString(),
        },
        creator
      );
      await h.approvalService.decide(bobCtx, { approvalId: "apr-e", decision: "approve", expectedVersion: 1 });

      const execSpy = vi.fn(async () => ({ ok: true }));
      const integrations = new InMemoryIntegrationRegistry();
      integrations.registerAdapter({
        providerId: "c2-adapter",
        mode: "mock",
        authMode: "none",
        capabilities: [{ id: "critical-op", description: "critical", requiredScopes: [], supportsIdempotency: true }],
        async health() {
          return { healthy: true, mode: "mock" };
        },
        execute: execSpy,
      });
      const broker = new SecureToolExecutionBroker({
        callerContextVerifier: h.boundary.verifier,
        toolRegistry: h.tools,
        authorizationService: h.authService,
        approvalService: h.approvalService,
        integrationRegistry: integrations,
        idempotencyStore: new InMemoryIdempotencyStore(h.nowIso),
        nowMsProvider: h.getClockMs,
      });

      await h.authority.updatePrincipalStatus("u_bob", "deactivated");
      expect(
        await broker.execute({
          tenantContext: aliceCtx,
          executionId: "exec-e",
          toolId: "critical-op",
          input: { op: "E" },
          idempotencyKey: "k-e",
          approvalRequestId: "apr-e",
        })
      ).toEqual({ status: "denied", reasonCode: "approver_inactive_or_revoked" });
      expect(execSpy).not.toHaveBeenCalled();

      // Reactivate principal, deactivate tenant membership -> still blocked
      await h.authority.updatePrincipalStatus("u_bob", "active");
      await h.authority.updateMembershipStatus("tenant_a", "u_bob", "removed");
      expect(
        await broker.execute({
          tenantContext: aliceCtx,
          executionId: "exec-e",
          toolId: "critical-op",
          input: { op: "E" },
          idempotencyKey: "k-e-2",
          approvalRequestId: "apr-e",
        })
      ).toEqual({ status: "denied", reasonCode: "approver_membership_inactive" });
      expect(execSpy).not.toHaveBeenCalled();
    }

    // Test F: approval.decide permission removed after approval (even with no tool approverRoles)
    {
      const h = createCycle2Harness();
      const aliceCtx = h.boundary.issueFromAuthenticationResult(await h.authUser("u_alice", "tenant_a"));
      const bobCtx = h.boundary.issueFromAuthenticationResult(await h.authUser("u_bob", "tenant_a"));
      const creator = h.approvalService.issueCreatorHandle(aliceCtx);

      const { actionDigest } = computeCanonicalToolActionDigest({
        tenantId: "tenant_a",
        executionId: "exec-f",
        actionRef: "critical-op",
        toolVersion: "1.0.0",
        resourceType: "tool:critical-op",
        riskLevel: "high_impact",
        sideEffectClass: "irreversible",
        actionInput: { op: "F" },
      });
      await h.approvalService.createRequest(
        {
          id: "apr-f",
          tenantId: "tenant_a",
          executionId: "exec-f",
          actionRef: "critical-op",
          actionDigest,
          requestedBy: "u_alice",
          assignedApproverIds: ["u_bob"],
          expiresAt: new Date(h.getClockMs() + 60_000).toISOString(),
        },
        creator
      );
      await h.approvalService.decide(bobCtx, { approvalId: "apr-f", decision: "approve", expectedVersion: 1 });

      const execSpy = vi.fn(async () => ({ ok: true }));
      const integrations = new InMemoryIntegrationRegistry();
      integrations.registerAdapter({
        providerId: "c2-adapter",
        mode: "mock",
        authMode: "none",
        capabilities: [{ id: "critical-op", description: "critical", requiredScopes: [], supportsIdempotency: true }],
        async health() {
          return { healthy: true, mode: "mock" };
        },
        execute: execSpy,
      });
      const broker = new SecureToolExecutionBroker({
        callerContextVerifier: h.boundary.verifier,
        toolRegistry: h.tools,
        authorizationService: h.authService,
        approvalService: h.approvalService,
        integrationRegistry: integrations,
        idempotencyStore: new InMemoryIdempotencyStore(h.nowIso),
        nowMsProvider: h.getClockMs,
      });

      await h.authority.revokeRolePermission({
        roleId: "role_approver",
        permissionId: "approval.decide",
      });
      expect(
        await broker.execute({
          tenantContext: aliceCtx,
          executionId: "exec-f",
          toolId: "critical-op",
          input: { op: "F" },
          idempotencyKey: "k-f",
          approvalRequestId: "apr-f",
        })
      ).toEqual({ status: "denied", reasonCode: "permission_denied" });
      expect(execSpy).not.toHaveBeenCalled();
    }

    // Test G: tool-specific approverRole removed after approval -> claim fails, 0 dispatches
    {
      const h = createCycle2Harness({ toolApproverRoles: ["role_cfo"] });
      const aliceCtx = h.boundary.issueFromAuthenticationResult(await h.authUser("u_alice", "tenant_a"));
      const cfoCtx = h.boundary.issueFromAuthenticationResult(await h.authUser("u_cfo", "tenant_a"));
      const creator = h.approvalService.issueCreatorHandle(aliceCtx);

      const { actionDigest } = computeCanonicalToolActionDigest({
        tenantId: "tenant_a",
        executionId: "exec-g",
        actionRef: "critical-op",
        toolVersion: "1.0.0",
        resourceType: "tool:critical-op",
        riskLevel: "high_impact",
        sideEffectClass: "irreversible",
        actionInput: { op: "G" },
      });
      await h.approvalService.createRequest(
        {
          id: "apr-g",
          tenantId: "tenant_a",
          executionId: "exec-g",
          actionRef: "critical-op",
          actionDigest,
          requestedBy: "u_alice",
          assignedApproverIds: ["u_cfo"],
          requiredApproverRoles: ["role_cfo"],
          expiresAt: new Date(h.getClockMs() + 60_000).toISOString(),
        },
        creator
      );
      await h.approvalService.decide(cfoCtx, { approvalId: "apr-g", decision: "approve", expectedVersion: 1 });

      const execSpy = vi.fn(async () => ({ ok: true }));
      const integrations = new InMemoryIntegrationRegistry();
      integrations.registerAdapter({
        providerId: "c2-adapter",
        mode: "mock",
        authMode: "none",
        capabilities: [{ id: "critical-op", description: "critical", requiredScopes: [], supportsIdempotency: true }],
        async health() {
          return { healthy: true, mode: "mock" };
        },
        execute: execSpy,
      });
      const broker = new SecureToolExecutionBroker({
        callerContextVerifier: h.boundary.verifier,
        toolRegistry: h.tools,
        authorizationService: h.authService,
        approvalService: h.approvalService,
        integrationRegistry: integrations,
        idempotencyStore: new InMemoryIdempotencyStore(h.nowIso),
        nowMsProvider: h.getClockMs,
      });

      await h.authority.revokeRoleAssignment("tenant_a", "a_cfo_2"); // Removed role_cfo while keeping generic role_approver
      expect(
        await broker.execute({
          tenantContext: aliceCtx,
          executionId: "exec-g",
          toolId: "critical-op",
          input: { op: "G" },
          idempotencyKey: "k-g",
          approvalRequestId: "apr-g",
        })
      ).toEqual({ status: "denied", reasonCode: "missing_required_approver_role" });
      expect(execSpy).not.toHaveBeenCalled();
    }

    // Test H: Authorization dependency unavailable -> fail closed, 0 dispatches, NOT consumed, sanitized audit
    {
      const h = createCycle2Harness();
      const aliceCtx = h.boundary.issueFromAuthenticationResult(await h.authUser("u_alice", "tenant_a"));
      const bobCtx = h.boundary.issueFromAuthenticationResult(await h.authUser("u_bob", "tenant_a"));
      const creator = h.approvalService.issueCreatorHandle(aliceCtx);

      const { actionDigest } = computeCanonicalToolActionDigest({
        tenantId: "tenant_a",
        executionId: "exec-h",
        actionRef: "critical-op",
        toolVersion: "1.0.0",
        resourceType: "tool:critical-op",
        riskLevel: "high_impact",
        sideEffectClass: "irreversible",
        actionInput: { op: "H" },
      });
      await h.approvalService.createRequest(
        {
          id: "apr-h",
          tenantId: "tenant_a",
          executionId: "exec-h",
          actionRef: "critical-op",
          actionDigest,
          requestedBy: "u_alice",
          assignedApproverIds: ["u_bob"],
          expiresAt: new Date(h.getClockMs() + 60_000).toISOString(),
        },
        creator
      );
      await h.approvalService.decide(bobCtx, { approvalId: "apr-h", decision: "approve", expectedVersion: 1 });

      const execSpy = vi.fn(async () => ({ ok: true }));
      const integrations = new InMemoryIntegrationRegistry();
      integrations.registerAdapter({
        providerId: "c2-adapter",
        mode: "mock",
        authMode: "none",
        capabilities: [{ id: "critical-op", description: "critical", requiredScopes: [], supportsIdempotency: true }],
        async health() {
          return { healthy: true, mode: "mock" };
        },
        execute: execSpy,
      });
      const broker = new SecureToolExecutionBroker({
        callerContextVerifier: h.boundary.verifier,
        toolRegistry: h.tools,
        authorizationService: h.authService,
        approvalService: h.approvalService,
        integrationRegistry: integrations,
        idempotencyStore: new InMemoryIdempotencyStore(h.nowIso),
        auditSink: h.auditSink,
        nowMsProvider: h.getClockMs,
      });

      h.setAuthErrorOnDecide(new Error("ldap bind failed password=INTERNAL_LEAK_TOKEN_999"));
      expect(
        await broker.execute({
          tenantContext: aliceCtx,
          executionId: "exec-h",
          toolId: "critical-op",
          input: { op: "H" },
          idempotencyKey: "k-h-1",
          approvalRequestId: "apr-h",
        })
      ).toEqual({ status: "denied", reasonCode: "approver_authority_unavailable" });
      expect(execSpy).not.toHaveBeenCalled();

      // Approval must remain unclaimed ("approved", not consumed) and audit must not leak sensitive details
      expect(h.approvalService.getForTenant("tenant_a", "apr-h")?.status).toBe("approved");
      const auditJson = JSON.stringify(h.auditSink.getEvents());
      expect(auditJson).toContain("approver_authority_unavailable");
      expect(auditJson).not.toContain("INTERNAL_LEAK_TOKEN_999");

      // After authority source recovers, valid execution claim succeeds cleanly once
      h.setAuthErrorOnDecide(undefined);
      expect(
        await broker.execute({
          tenantContext: aliceCtx,
          executionId: "exec-h",
          toolId: "critical-op",
          input: { op: "H" },
          idempotencyKey: "k-h-2",
          approvalRequestId: "apr-h",
        })
      ).toEqual({ status: "succeeded", mode: "mock", output: { ok: true } });
      expect(execSpy).toHaveBeenCalledTimes(1);
    }

    // Test I: Cross-tenant authority & approval mismatch blocked cleanly
    {
      const h = createCycle2Harness();
      const aliceCtx = h.boundary.issueFromAuthenticationResult(await h.authUser("u_alice", "tenant_a"));
      const bobCtx = h.boundary.issueFromAuthenticationResult(await h.authUser("u_bob", "tenant_a"));
      const creator = h.approvalService.issueCreatorHandle(aliceCtx);

      const { actionDigest } = computeCanonicalToolActionDigest({
        tenantId: "tenant_a",
        executionId: "exec-i",
        actionRef: "critical-op",
        toolVersion: "1.0.0",
        resourceType: "tool:critical-op",
        riskLevel: "high_impact",
        sideEffectClass: "irreversible",
        actionInput: { op: "I" },
      });
      await h.approvalService.createRequest(
        {
          id: "apr-i",
          tenantId: "tenant_a",
          executionId: "exec-i",
          actionRef: "critical-op",
          actionDigest,
          requestedBy: "u_alice",
          assignedApproverIds: ["u_bob"],
          expiresAt: new Date(h.getClockMs() + 60_000).toISOString(),
        },
        creator
      );
      await h.approvalService.decide(bobCtx, { approvalId: "apr-i", decision: "approve", expectedVersion: 1 });

      // Verify custom/external status validator rejects cross-tenant active-status response ("tenant_b" instead of "tenant_a")
      const mismatchStatusCheck = await validateApproverActiveStatusLookup(
        { async isApproverActive() { return { active: true, tenantId: "tenant_b" }; } },
        "tenant_a",
        "u_bob"
      );
      expect(mismatchStatusCheck).toEqual({
        allowed: false,
        reasonCode: "approver_inactive_or_revoked",
        auditAction: "approval.claim_reauthorization_denied",
        check: "approver_status_lookup",
      });

      // Deactivating Bob's tenant_a membership blocks claim on apr-i with 0 consumption
      await h.authority.updateMembershipStatus("tenant_a", "u_bob", "removed");
      const claimMismatch = await h.approvalService.claimForExecution({
        tenantId: "tenant_a",
        approvalId: "apr-i",
        expectedActionDigest: actionDigest,
        claimId: "claim-x",
      });
      expect(claimMismatch).toEqual({ valid: false, reasonCode: "approver_membership_inactive" });

      // Tenant B trying to claim Tenant A approval directly fails
      expect(
        await h.approvalService.claimForExecution({
          tenantId: "tenant_b",
          approvalId: "apr-i",
          expectedActionDigest: actionDigest,
          claimId: "claim-y",
        })
      ).toEqual({ valid: false, reasonCode: "approval_not_found" });
    }
  });

  it("Test J: permission removal racing against atomic claim linearization point rejects cleanly with 0 adapter calls", async () => {
    const h = createCycle2Harness();
    const aliceCtx = h.boundary.issueFromAuthenticationResult(await h.authUser("u_alice", "tenant_a"));
    const bobCtx = h.boundary.issueFromAuthenticationResult(await h.authUser("u_bob", "tenant_a"));
    const creator = h.approvalService.issueCreatorHandle(aliceCtx);

    const { actionDigest } = computeCanonicalToolActionDigest({
      tenantId: "tenant_a",
      executionId: "exec-j",
      actionRef: "critical-op",
      toolVersion: "1.0.0",
      resourceType: "tool:critical-op",
      riskLevel: "high_impact",
      sideEffectClass: "irreversible",
      actionInput: { op: "J" },
    });
    await h.approvalService.createRequest(
      {
        id: "apr-j",
        tenantId: "tenant_a",
        executionId: "exec-j",
        actionRef: "critical-op",
        actionDigest,
        requestedBy: "u_alice",
        assignedApproverIds: ["u_bob"],
        expiresAt: new Date(h.getClockMs() + 60_000).toISOString(),
      },
      creator
    );
    await h.approvalService.decide(bobCtx, { approvalId: "apr-j", decision: "approve", expectedVersion: 1 });

    // Pause right before claim linearization commits!
    let enteredClaimAuth!: () => void;
    const claimAuthEntered = new Promise<void>((r) => {
      enteredClaimAuth = r;
    });
    let releaseClaimAuth!: () => void;
    const claimAuthGate = new Promise<void>((r) => {
      releaseClaimAuth = r;
    });
    h.setAuthBarrier(async () => {
      enteredClaimAuth();
      await claimAuthGate;
    });

    const execSpy = vi.fn(async () => ({ ok: true }));
    const integrations = new InMemoryIntegrationRegistry();
    integrations.registerAdapter({
      providerId: "c2-adapter",
      mode: "mock",
      authMode: "none",
      capabilities: [{ id: "critical-op", description: "critical", requiredScopes: [], supportsIdempotency: true }],
      async health() {
        return { healthy: true, mode: "mock" };
      },
      execute: execSpy,
    });
    const broker = new SecureToolExecutionBroker({
      callerContextVerifier: h.boundary.verifier,
      toolRegistry: h.tools,
      authorizationService: h.authService,
      approvalService: h.approvalService,
      integrationRegistry: integrations,
      idempotencyStore: new InMemoryIdempotencyStore(h.nowIso),
      nowMsProvider: h.getClockMs,
    });

    const execPromise = broker.execute({
      tenantContext: aliceCtx,
      executionId: "exec-j",
      toolId: "critical-op",
      input: { op: "J" },
      idempotencyKey: "k-j",
      approvalRequestId: "apr-j",
    });

    // Wait until preflight succeeded and claim entered atomic commit boundary
    await claimAuthEntered;

    // Remove approval.decide permission BEFORE claim linearizes
    await h.authority.revokeRolePermission({
      roleId: "role_approver",
      permissionId: "approval.decide",
    });
    releaseClaimAuth();

    expect(await execPromise).toEqual({ status: "denied", reasonCode: "stale_authorization_revision" });
    expect(execSpy).not.toHaveBeenCalled();

    // Even after restoring permission, prove stale preflight cannot bypass and second attempt validates fresh
    h.setAuthBarrier(undefined);
    await h.authority.grantRolePermission({
      roleId: "role_approver",
      permissionId: "approval.decide",
    });
    expect(
      await broker.execute({
        tenantContext: aliceCtx,
        executionId: "exec-j",
        toolId: "critical-op",
        input: { op: "J" },
        idempotencyKey: "k-j-retry",
        approvalRequestId: "apr-j",
      })
    ).toEqual({ status: "succeeded", mode: "mock", output: { ok: true } });
    expect(execSpy).toHaveBeenCalledTimes(1);
  });
});
