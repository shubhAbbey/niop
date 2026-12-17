import { describe, it, expect, vi } from "vitest";
import {
  IdentityAuthenticationPipeline,
  InMemoryAuditSink,
  InMemoryChannelInstallationBinding,
  InMemoryExternalIdentityResolver,
  InMemoryMfaStatusProvider,
  ProviderNeutralIdentityProvider,
  TrustedTenantContextResolver,
  type ExceptionalSelfApprovalPolicy,
} from "@niop/authorization";
import type { ApprovalRequest, PolicyEvaluatorPort, TenantContext } from "@niop/core-contracts";
import { InMemoryIdempotencyStore } from "@niop/workflow-sdk";
import {
  CoordinatedAuthorizationAuthority,
  DefaultApprovalPolicyEvaluator,
  InMemoryApprovalService,
  InMemoryIntegrationRegistry,
  InMemoryToolRegistry,
  SecureToolExecutionBroker,
  computeCanonicalToolActionDigest,
  createTrustedBrokerCallerBoundary,
  type AuthorizationConsistencyPort,
  type CoordinatedPolicyRule,
} from "./index.js";

function createDeferred<T = void>() {
  let resolve!: (value: T | PromiseLike<T>) => void;
  let reject!: (reason?: unknown) => void;
  const promise = new Promise<T>((res, rej) => {
    resolve = res;
    reject = rej;
  });
  return { promise, resolve, reject };
}

function createCycle5Fixture(
  options: {
    readonly consistencyWrapper?: (inner: AuthorizationConsistencyPort) => AuthorizationConsistencyPort;
    readonly policyRules?: readonly CoordinatedPolicyRule[];
    readonly exceptionalSelfApprovalPolicies?: readonly ExceptionalSelfApprovalPolicy[];
    readonly extraTenants?: readonly string[];
  } = {}
) {
  let clockMs = Date.parse("2026-12-16T12:00:00.000Z");
  const nowIso = () => new Date(clockMs).toISOString();
  const tenants = ["tenant_a", ...(options.extraTenants ?? [])];

  const authUser = async (actorId: string, tenantId: string) => {
    const provider = new ProviderNeutralIdentityProvider(
      "oidc-c5",
      {
        async verify(input) {
          return input.tokenOrRef === `tok_${actorId}_${tenantId}`
            ? { verified: true, subject: `sub_${actorId}_${tenantId}` }
            : { verified: false, reasonCode: "invalid_credential" };
        },
      },
      async () => ({
        actorId,
        subject: `sub_${actorId}_${tenantId}`,
        provider: "oidc-c5",
        status: "active",
        mfaStatus: "verified",
      })
    );
    const pipeline = new IdentityAuthenticationPipeline({
      identityProvider: provider,
      externalIdentityResolver: new InMemoryExternalIdentityResolver([
        {
          id: `ext_${actorId}_${tenantId}`,
          provider: "oidc-c5",
          providerSubject: `sub_${actorId}_${tenantId}`,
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
      credential: { mode: "bearer_token", tokenOrRef: `tok_${actorId}_${tenantId}` },
      channel: "web",
      correlationId: `corr_${actorId}_${tenantId}`,
    });
  };

  const auditSink = new InMemoryAuditSink();
  const { authority, bootstrap } = CoordinatedAuthorizationAuthority.createBootstrap({
    auditSink,
    nowMsProvider: () => clockMs,
  });

  bootstrap.registerPermission({ id: "tool.exec", resource: "tool", action: "execute", description: "exec" });
  bootstrap.registerPermission({ id: "tool.read", resource: "tool", action: "read", description: "read" });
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

  for (const tenantId of tenants) {
    bootstrap.registerRole({
      id: `role_op_${tenantId}`,
      scope: "tenant",
      tenantId,
      name: `Operator ${tenantId}`,
      description: "Operator",
      isSystem: false,
      status: "active",
    });
    bootstrap.registerRole({
      id: `role_approver_${tenantId}`,
      scope: "tenant",
      tenantId,
      name: `Approver ${tenantId}`,
      description: "Approver",
      isSystem: false,
      status: "active",
    });

    bootstrap.grantRolePermission({ roleId: `role_op_${tenantId}`, permissionId: "tool.exec" });
    bootstrap.grantRolePermission({ roleId: `role_op_${tenantId}`, permissionId: "tool.read" });
    bootstrap.grantRolePermission({ roleId: `role_approver_${tenantId}`, permissionId: "approval.decide" });
    bootstrap.grantRolePermission({ roleId: `role_approver_${tenantId}`, permissionId: "approval.revoke" });

    bootstrap.assignBootstrapRole({
      id: `a_alice_${tenantId}`,
      tenantId,
      userId: `u_alice_${tenantId}`,
      roleId: `role_op_${tenantId}`,
      scopeType: "tenant",
      assignedBy: "bootstrap",
      assignedAt: nowIso(),
    });
    bootstrap.assignBootstrapRole({
      id: `a_bob_${tenantId}`,
      tenantId,
      userId: `u_bob_${tenantId}`,
      roleId: `role_approver_${tenantId}`,
      scopeType: "tenant",
      assignedBy: "bootstrap",
      assignedAt: nowIso(),
    });

    bootstrap.registerActiveApprover(tenantId, `u_alice_${tenantId}`);
    bootstrap.registerActiveApprover(tenantId, `u_bob_${tenantId}`);
  }

  for (const pr of options.policyRules ?? []) {
    bootstrap.registerPolicyRule(pr);
  }
  for (const ep of options.exceptionalSelfApprovalPolicies ?? []) {
    bootstrap.registerExceptionalSelfApprovalPolicy(ep);
  }

  const initialRevision = bootstrap.activate();

  const consistency: AuthorizationConsistencyPort = options.consistencyWrapper
    ? options.consistencyWrapper(authority)
    : authority;

  const boundary = createTrustedBrokerCallerBoundary();
  const approvalPolicy = new DefaultApprovalPolicyEvaluator({
    authorizationConsistency: consistency,
  });
  const approvalService = new InMemoryApprovalService({
    auditSink,
    authorizationConsistency: consistency,
    tenantContextVerifier: (raw) => {
      const res = boundary.verifier.verify({
        tenantContext: raw as TenantContext,
        executionId: "c5-ctx-check",
        toolId: "c5-ctx-check",
        input: {},
        idempotencyKey: "c5-ctx-check",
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
    adapterRef: "c5-adapter",
    lifecycleStatus: "enabled",
    approvalPolicy: { required: true, allowSelfApproval: false },
  });
  tools.register({
    id: "low-read",
    version: "1.0.0",
    permission: "tool.read",
    risk: "read",
    requiresApproval: false,
    sideEffectClass: "none",
    idempotencyMode: "none",
    adapterRef: "c5-adapter",
    lifecycleStatus: "enabled",
  });

  const makeBroker = (executeSpy: ReturnType<typeof vi.fn>) => {
    const integrations = new InMemoryIntegrationRegistry();
    integrations.registerAdapter({
      providerId: "c5-adapter",
      mode: "mock",
      authMode: "none",
      capabilities: [
        { id: "critical-op", description: "critical", requiredScopes: [], supportsIdempotency: true },
        { id: "low-read", description: "read", requiredScopes: [], supportsIdempotency: false },
      ],
      async health() {
        return { healthy: true, mode: "mock" };
      },
      execute: executeSpy,
    });
    return new SecureToolExecutionBroker({
      callerContextVerifier: boundary.verifier,
      toolRegistry: tools,
      authorizationService: consistency.getAuthorizationService(),
      approvalPolicy,
      approvalService,
      integrationRegistry: integrations,
      idempotencyStore: new InMemoryIdempotencyStore(),
      auditSink,
      nowMsProvider: () => clockMs,
    });
  };

  return {
    authority,
    bootstrap,
    initialRevision,
    consistency,
    approvalPolicy,
    approvalService,
    auditSink,
    boundary,
    authUser,
    makeBroker,
    get clockMs() {
      return clockMs;
    },
    advanceClock(ms: number) {
      clockMs += ms;
    },
  };
}

describe("M1-08 Corrective Cycle 5 Security Regressions (Coordinated Policy Consistency)", () => {
  it("Test A: coordinated policy change before claim preparation immediately governs preflight & broker dispatch", async () => {
    const f = createCycle5Fixture();
    const aliceCtx = f.boundary.issueFromAuthenticationResult(
      await f.authUser("u_alice_tenant_a", "tenant_a")
    );
    const bobCtx = f.boundary.issueFromAuthenticationResult(
      await f.authUser("u_bob_tenant_a", "tenant_a")
    );
    const creator = f.approvalService.issueCreatorHandle(aliceCtx);

    const { actionDigest } = computeCanonicalToolActionDigest({
      tenantId: "tenant_a",
      executionId: "exec-c5-a",
      actionRef: "critical-op",
      toolVersion: "1.0.0",
      resourceType: "tool:critical-op",
      riskLevel: "high_impact",
      sideEffectClass: "irreversible",
      actionInput: { op: "A" },
    });

    await f.approvalService.createRequest(
      {
        id: "apr-c5-a",
        tenantId: "tenant_a",
        executionId: "exec-c5-a",
        actionRef: "critical-op",
        actionDigest,
        requestedBy: "u_alice_tenant_a",
        assignedApproverIds: ["u_bob_tenant_a"],
        expiresAt: new Date(f.clockMs + 60_000).toISOString(),
      },
      creator
    );
    await f.approvalService.decide(bobCtx, {
      approvalId: "apr-c5-a",
      decision: "approve",
      expectedVersion: 1,
    });

    // Preflight succeeds at revision 1 before policy mutation
    const preBefore = await f.approvalService.verifyDetailedForExecution({
      tenantId: "tenant_a",
      approvalId: "apr-c5-a",
      expectedActionDigest: actionDigest,
      expectedExecutionId: "exec-c5-a",
    });
    expect(preBefore.valid).toBe(true);

    // Mutate coordinated policy BEFORE next claim preparation to deny approval.decide
    const nextRev = await f.authority.addPolicyRule({
      tenantId: "tenant_a",
      rule: {
        id: "freeze-approval-decides",
        effect: "deny",
        actions: ["approval.decide"],
        resourceTypes: ["approval_request"],
        reason: "policy_freeze_active",
      },
    });
    expect(nextRev).toBe(2);
    expect(f.authority.getRevision()).toBe(2);

    const preAfter = await f.approvalService.verifyDetailedForExecution({
      tenantId: "tenant_a",
      approvalId: "apr-c5-a",
      expectedActionDigest: actionDigest,
      expectedExecutionId: "exec-c5-a",
    });
    expect(preAfter).toEqual({ valid: false, reasonCode: "permission_denied" });

    const execSpy = vi.fn(async () => ({ ok: true }));
    const broker = f.makeBroker(execSpy);
    const res = await broker.execute({
      tenantContext: aliceCtx,
      executionId: "exec-c5-a",
      toolId: "critical-op",
      input: { op: "A" },
      idempotencyKey: "k-c5-a",
      approvalRequestId: "apr-c5-a",
    });
    expect(res).toEqual({ status: "denied", reasonCode: "permission_denied" });
    expect(execSpy).not.toHaveBeenCalled();

    const stored = f.approvalService.getForTenant("tenant_a", "apr-c5-a") as
      | (ApprovalRequest & { readonly executionClaimedAt?: string })
      | undefined;
    expect(stored?.executionClaimedAt).toBeUndefined();
  });

  it("Test B: policy change after claim preparation (rev N) before claim commit (rev N+1) rejects stale claim with 0 dispatches", async () => {
    const prepReady = createDeferred();
    const releaseClaimCommit = createDeferred();
    let capturedPrepRev: number | undefined;

    const f = createCycle5Fixture({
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
            capturedPrepRev = res.revision;
          }
          return res;
        },
        async executeAtomicApprovalClaim(req, commitFn) {
          prepReady.resolve();
          await releaseClaimCommit.promise;
          return inner.executeAtomicApprovalClaim(req, commitFn);
        },
      }),
    });

    const aliceCtx = f.boundary.issueFromAuthenticationResult(
      await f.authUser("u_alice_tenant_a", "tenant_a")
    );
    const bobCtx = f.boundary.issueFromAuthenticationResult(
      await f.authUser("u_bob_tenant_a", "tenant_a")
    );
    const creator = f.approvalService.issueCreatorHandle(aliceCtx);

    const { actionDigest } = computeCanonicalToolActionDigest({
      tenantId: "tenant_a",
      executionId: "exec-c5-b",
      actionRef: "critical-op",
      toolVersion: "1.0.0",
      resourceType: "tool:critical-op",
      riskLevel: "high_impact",
      sideEffectClass: "irreversible",
      actionInput: { op: "B" },
    });

    await f.approvalService.createRequest(
      {
        id: "apr-c5-b",
        tenantId: "tenant_a",
        executionId: "exec-c5-b",
        actionRef: "critical-op",
        actionDigest,
        requestedBy: "u_alice_tenant_a",
        assignedApproverIds: ["u_bob_tenant_a"],
        expiresAt: new Date(f.clockMs + 60_000).toISOString(),
      },
      creator
    );
    await f.approvalService.decide(bobCtx, {
      approvalId: "apr-c5-b",
      decision: "approve",
      expectedVersion: 1,
    });

    const execSpy = vi.fn(async () => ({ ok: true }));
    const broker = f.makeBroker(execSpy);
    const execPromise = broker.execute({
      tenantContext: aliceCtx,
      executionId: "exec-c5-b",
      toolId: "critical-op",
      input: { op: "B" },
      idempotencyKey: "k-c5-b",
      approvalRequestId: "apr-c5-b",
    });

    await prepReady.promise;
    expect(capturedPrepRev).toBe(1);

    // Update policy BEFORE commit reaches shared linearization lock -> advances revision 1 -> 2
    const nextRev = await f.authority.setPolicyRule({
      tenantId: "tenant_a",
      rule: {
        id: "audit-obligation",
        effect: "allow",
        actions: ["approval.decide"],
        obligations: ["enhanced_review_logged"],
      },
    });
    expect(nextRev).toBe(2);

    releaseClaimCommit.resolve();
    const res = await execPromise;
    expect(res).toEqual({ status: "denied", reasonCode: "stale_authorization_revision" });
    expect(execSpy).not.toHaveBeenCalled();

    const stored = f.approvalService.getForTenant("tenant_a", "apr-c5-b") as
      | (ApprovalRequest & { readonly executionClaimedAt?: string })
      | undefined;
    expect(stored?.executionClaimedAt).toBeUndefined();
  });

  it("Test C: deterministic barrier linearization between policy mutation and final atomic claim execution", async () => {
    // Subcase C1: Claim wins linearization lock FIRST -> policy mutation serializes strictly after commit
    {
      const enteredLinearization = createDeferred();
      const releaseLinearization = createDeferred();
      const timeline: string[] = [];

      const f = createCycle5Fixture({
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

      const aliceCtx = f.boundary.issueFromAuthenticationResult(
        await f.authUser("u_alice_tenant_a", "tenant_a")
      );
      const bobCtx = f.boundary.issueFromAuthenticationResult(
        await f.authUser("u_bob_tenant_a", "tenant_a")
      );
      const creator = f.approvalService.issueCreatorHandle(aliceCtx);

      const { actionDigest } = computeCanonicalToolActionDigest({
        tenantId: "tenant_a",
        executionId: "exec-c5-c1",
        actionRef: "critical-op",
        toolVersion: "1.0.0",
        resourceType: "tool:critical-op",
        riskLevel: "high_impact",
        sideEffectClass: "irreversible",
        actionInput: { op: "C1" },
      });

      await f.approvalService.createRequest(
        {
          id: "apr-c5-c1",
          tenantId: "tenant_a",
          executionId: "exec-c5-c1",
          actionRef: "critical-op",
          actionDigest,
          requestedBy: "u_alice_tenant_a",
          assignedApproverIds: ["u_bob_tenant_a"],
          expiresAt: new Date(f.clockMs + 60_000).toISOString(),
        },
        creator
      );
      await f.approvalService.decide(bobCtx, {
        approvalId: "apr-c5-c1",
        decision: "approve",
        expectedVersion: 1,
      });

      const execSpy = vi.fn(async () => ({ executed: "c1" }));
      const broker = f.makeBroker(execSpy);

      const execPromise = broker.execute({
        tenantContext: aliceCtx,
        executionId: "exec-c5-c1",
        toolId: "critical-op",
        input: { op: "C1" },
        idempotencyKey: "k-c5-c1",
        approvalRequestId: "apr-c5-c1",
      });

      await enteredLinearization.promise;

      const policyMutPromise = f.authority
        .addPolicyRule({
          tenantId: "tenant_a",
          rule: {
            id: "deny-post-claim",
            effect: "deny",
            actions: ["approval.decide"],
            resourceTypes: ["approval_request"],
            reason: "post_claim_freeze",
          },
        })
        .then((rev) => {
          timeline.push("policy.mutated");
          return rev;
        });

      await Promise.resolve();
      expect(timeline).toEqual(["claim.entered_linearization"]);

      releaseLinearization.resolve();
      const [execRes, mutRev] = await Promise.all([execPromise, policyMutPromise]);

      expect(execRes).toEqual({ status: "succeeded", mode: "mock", output: { executed: "c1" } });
      expect(mutRev).toBe(2);
      expect(timeline).toEqual([
        "claim.entered_linearization",
        "claim.committed",
        "policy.mutated",
      ]);
      expect(execSpy).toHaveBeenCalledTimes(1);
    }

    // Subcase C2: Self-approval break-glass policy revoked before commit fails closed even after prior approve()
    {
      const pausedBeforeCommit = createDeferred();
      const releaseCommit = createDeferred();

      const f = createCycle5Fixture({
        exceptionalSelfApprovalPolicies: [
          {
            id: "self-apr-c5",
            tenantId: "tenant_a",
            action: "approval.decide",
            authorizedActorIds: ["u_alice_tenant_a"],
            resourceTypes: ["approval_request"],
            reason: "Break-glass self-approval",
          },
        ],
        consistencyWrapper: (inner) => ({
          consistencyCapabilities: inner.consistencyCapabilities,
          getRevision: () => inner.getRevision(),
          getAuthorizationService: () => inner.getAuthorizationService(),
          getRbacDirectory: () => inner.getRbacDirectory(),
          getApproverStatusLookup: () => inner.getApproverStatusLookup(),
          getPolicyEvaluator: () => inner.getPolicyEvaluator(),
          prepareApprovalClaimAuthorization: (req) => inner.prepareApprovalClaimAuthorization(req),
          async executeAtomicApprovalClaim(req, commitFn) {
            pausedBeforeCommit.resolve();
            await releaseCommit.promise;
            return inner.executeAtomicApprovalClaim(req, commitFn);
          },
        }),
      });

      // Give Alice approval.decide RBAC permission via authority coordinator? Wait:
      // Alice is role_op_tenant_a; grant approval.decide to role_op_tenant_a cleanly!
      await f.authority.grantRolePermission({ roleId: "role_op_tenant_a", permissionId: "approval.decide" });

      const aliceCtx = f.boundary.issueFromAuthenticationResult(
        await f.authUser("u_alice_tenant_a", "tenant_a")
      );
      const creator = f.approvalService.issueCreatorHandle(aliceCtx);

      const { actionDigest } = computeCanonicalToolActionDigest({
        tenantId: "tenant_a",
        executionId: "exec-c5-c2",
        actionRef: "critical-op",
        toolVersion: "1.0.0",
        resourceType: "tool:critical-op",
        riskLevel: "high_impact",
        sideEffectClass: "irreversible",
        actionInput: { op: "C2" },
      });

      await f.approvalService.createRequest(
        {
          id: "apr-c5-c2",
          tenantId: "tenant_a",
          executionId: "exec-c5-c2",
          actionRef: "critical-op",
          actionDigest,
          requestedBy: "u_alice_tenant_a",
          assignedApproverIds: ["u_alice_tenant_a"],
          expiresAt: new Date(f.clockMs + 60_000).toISOString(),
        },
        creator
      );
      await f.approvalService.decide(aliceCtx, {
        approvalId: "apr-c5-c2",
        decision: "approve",
        expectedVersion: 1,
      });

      const execSpy = vi.fn(async () => ({ ok: true }));
      const broker = f.makeBroker(execSpy);
      const pExec = broker.execute({
        tenantContext: aliceCtx,
        executionId: "exec-c5-c2",
        toolId: "critical-op",
        input: { op: "C2" },
        idempotencyKey: "k-c5-c2",
        approvalRequestId: "apr-c5-c2",
      });

      await pausedBeforeCommit.promise;
      await f.authority.revokeExceptionalSelfApprovalPolicy("tenant_a", "self-apr-c5");
      releaseCommit.resolve();

      const res = await pExec;
      expect(res).toEqual({ status: "denied", reasonCode: "stale_authorization_revision" });
      expect(execSpy).not.toHaveBeenCalled();
    }
  });

  it("Test D: concurrent policy update and competing execution claims serialize cleanly with zero stale commits", async () => {
    // Subcase D1: Policy denial lands cleanly between preparation and linearization -> all claims fail, 0 dispatches
    {
      const claim1Ready = createDeferred();
      const releaseClaims = createDeferred();
      let prepCount = 0;

      const f = createCycle5Fixture({
        consistencyWrapper: (inner) => ({
          consistencyCapabilities: inner.consistencyCapabilities,
          getRevision: () => inner.getRevision(),
          getAuthorizationService: () => inner.getAuthorizationService(),
          getRbacDirectory: () => inner.getRbacDirectory(),
          getApproverStatusLookup: () => inner.getApproverStatusLookup(),
          getPolicyEvaluator: () => inner.getPolicyEvaluator(),
          prepareApprovalClaimAuthorization: (req) => inner.prepareApprovalClaimAuthorization(req),
          async executeAtomicApprovalClaim(req, commitFn) {
            prepCount += 1;
            if (prepCount === 1) {
              claim1Ready.resolve();
              await releaseClaims.promise;
            }
            return inner.executeAtomicApprovalClaim(req, commitFn);
          },
        }),
      });

      const aliceCtx = f.boundary.issueFromAuthenticationResult(
        await f.authUser("u_alice_tenant_a", "tenant_a")
      );
      const bobCtx = f.boundary.issueFromAuthenticationResult(
        await f.authUser("u_bob_tenant_a", "tenant_a")
      );
      const creator = f.approvalService.issueCreatorHandle(aliceCtx);

      const { actionDigest } = computeCanonicalToolActionDigest({
        tenantId: "tenant_a",
        executionId: "exec-c5-d1",
        actionRef: "critical-op",
        toolVersion: "1.0.0",
        resourceType: "tool:critical-op",
        riskLevel: "high_impact",
        sideEffectClass: "irreversible",
        actionInput: { op: "D1" },
      });

      await f.approvalService.createRequest(
        {
          id: "apr-c5-d1",
          tenantId: "tenant_a",
          executionId: "exec-c5-d1",
          actionRef: "critical-op",
          actionDigest,
          requestedBy: "u_alice_tenant_a",
          assignedApproverIds: ["u_bob_tenant_a"],
          expiresAt: new Date(f.clockMs + 60_000).toISOString(),
        },
        creator
      );
      await f.approvalService.decide(bobCtx, {
        approvalId: "apr-c5-d1",
        decision: "approve",
        expectedVersion: 1,
      });

      const execSpy = vi.fn(async () => ({ ok: true }));
      const broker = f.makeBroker(execSpy);

      const p1 = broker.execute({
        tenantContext: aliceCtx,
        executionId: "exec-c5-d1",
        toolId: "critical-op",
        input: { op: "D1" },
        idempotencyKey: "k-c5-d1-1",
        approvalRequestId: "apr-c5-d1",
      });
      const p2 = broker.execute({
        tenantContext: aliceCtx,
        executionId: "exec-c5-d1",
        toolId: "critical-op",
        input: { op: "D1" },
        idempotencyKey: "k-c5-d1-2",
        approvalRequestId: "apr-c5-d1",
      });

      await claim1Ready.promise;
      await f.authority.addPolicyRule({
        tenantId: "tenant_a",
        rule: {
          id: "deny-all-claims",
          effect: "deny",
          actions: ["approval.decide"],
          reason: "policy_revoked",
        },
      });
      releaseClaims.resolve();

      const [r1, r2] = await Promise.all([p1, p2]);
      expect(r1).toEqual({ status: "denied", reasonCode: "stale_authorization_revision" });
      expect(r2).toEqual({ status: "denied", reasonCode: "permission_denied" });
      expect(execSpy).not.toHaveBeenCalled();

      const stored = f.approvalService.getForTenant("tenant_a", "apr-c5-d1") as
        | (ApprovalRequest & { readonly executionClaimedAt?: string })
        | undefined;
      expect(stored?.executionClaimedAt).toBeUndefined();
    }

    // Subcase D2: Competing claims & policy update without pre-commit barrier: at most 1 succeeds and no stale commit
    {
      const f = createCycle5Fixture();
      const aliceCtx = f.boundary.issueFromAuthenticationResult(
        await f.authUser("u_alice_tenant_a", "tenant_a")
      );
      const bobCtx = f.boundary.issueFromAuthenticationResult(
        await f.authUser("u_bob_tenant_a", "tenant_a")
      );
      const creator = f.approvalService.issueCreatorHandle(aliceCtx);

      const { actionDigest } = computeCanonicalToolActionDigest({
        tenantId: "tenant_a",
        executionId: "exec-c5-d2",
        actionRef: "critical-op",
        toolVersion: "1.0.0",
        resourceType: "tool:critical-op",
        riskLevel: "high_impact",
        sideEffectClass: "irreversible",
        actionInput: { op: "D2" },
      });

      await f.approvalService.createRequest(
        {
          id: "apr-c5-d2",
          tenantId: "tenant_a",
          executionId: "exec-c5-d2",
          actionRef: "critical-op",
          actionDigest,
          requestedBy: "u_alice_tenant_a",
          assignedApproverIds: ["u_bob_tenant_a"],
          expiresAt: new Date(f.clockMs + 60_000).toISOString(),
        },
        creator
      );
      await f.approvalService.decide(bobCtx, {
        approvalId: "apr-c5-d2",
        decision: "approve",
        expectedVersion: 1,
      });

      const execSpy = vi.fn(async () => ({ ok: true }));
      const broker = f.makeBroker(execSpy);

      const results = await Promise.all([
        broker.execute({
          tenantContext: aliceCtx,
          executionId: "exec-c5-d2",
          toolId: "critical-op",
          input: { op: "D2" },
          idempotencyKey: "k-c5-d2-1",
          approvalRequestId: "apr-c5-d2",
        }),
        broker.execute({
          tenantContext: aliceCtx,
          executionId: "exec-c5-d2",
          toolId: "critical-op",
          input: { op: "D2" },
          idempotencyKey: "k-c5-d2-2",
          approvalRequestId: "apr-c5-d2",
        }),
        f.authority.addPolicyRule({
          tenantId: "tenant_a",
          rule: {
            id: "concurrent-deny",
            effect: "deny",
            actions: ["approval.decide"],
          },
        }),
      ]);

      const succeededCount = [results[0], results[1]].filter((r) => r.status === "succeeded").length;
      expect(succeededCount).toBeLessThanOrEqual(1);
      expect(execSpy).toHaveBeenCalledTimes(succeededCount);
      expect(f.authority.getRevision()).toBe(2);
    }
  });

  it("Test E: external mutable PolicyEvaluatorPort injection is rejected across authority, approval service, and approval policy evaluator", () => {
    const f = createCycle5Fixture();
    const f2 = createCycle5Fixture();

    const mutableExternalPolicy: PolicyEvaluatorPort = {
      async evaluate() {
        return { allowed: true, reason: "rogue_allow", policyIds: ["rogue"] };
      },
    };

    expect(() =>
      CoordinatedAuthorizationAuthority.createBootstrap({
        policyEvaluator: mutableExternalPolicy,
      } as never)
    ).toThrow("uncoordinated_policy_evaluator_rejected");

    expect(() =>
      CoordinatedAuthorizationAuthority.fromBootstrapSeed({}, {
        policyEvaluator: mutableExternalPolicy,
      } as never)
    ).toThrow("uncoordinated_policy_evaluator_rejected");

    expect(
      () =>
        new InMemoryApprovalService({
          authorizationConsistency: f.authority,
          policyEvaluator: mutableExternalPolicy,
          tenantContextVerifier: () => undefined,
        } as never)
    ).toThrow("uncoordinated_policy_evaluator_rejected");

    expect(
      () =>
        new InMemoryApprovalService({
          authorizationConsistency: f.authority,
          policyEvaluator: f2.authority.getPolicyEvaluator(),
          tenantContextVerifier: () => undefined,
        } as never)
    ).toThrow("uncoordinated_policy_evaluator_rejected");

    expect(
      () =>
        new DefaultApprovalPolicyEvaluator({
          policyEvaluator: mutableExternalPolicy,
        })
    ).toThrow("uncoordinated_policy_evaluator_rejected");

    expect(
      () =>
        new DefaultApprovalPolicyEvaluator({
          authorizationConsistency: f.authority,
          policyEvaluator: mutableExternalPolicy,
        })
    ).toThrow("uncoordinated_policy_evaluator_rejected");

    // Passing the exact coordinated view owned by the SAME authority works cleanly
    const legitimateSvc = new InMemoryApprovalService({
      authorizationConsistency: f.authority,
      policyEvaluator: f.authority.getPolicyEvaluator(),
      tenantContextVerifier: () => undefined,
    } as never);
    expect(legitimateSvc).toBeInstanceOf(InMemoryApprovalService);

    expect(Object.isFrozen(f.authority.getPolicyEvaluator())).toBe(true);
    expect(Reflect.ownKeys(f.authority)).not.toContain("policyRules");
    expect(Reflect.ownKeys(f.authority)).not.toContain("policyEvaluator");
  });

  it("Test F: policy inputs and returned policy/decision snapshots are deeply frozen & isolated from caller mutation", async () => {
    const mutableActions = ["tool.read"];
    const mutableResourceTypes = ["tool:low-read"];
    const mutableActors = ["u_alice_tenant_a"];

    const f = createCycle5Fixture();
    await f.authority.addPolicyRule({
      tenantId: "tenant_a",
      rule: {
        id: "rule-snap-test",
        effect: "require_approval",
        actions: mutableActions,
        resourceTypes: mutableResourceTypes,
        obligations: ["audit_obligation"],
      },
    });
    await f.authority.setExceptionalSelfApprovalPolicy({
      id: "ex-snap-test",
      tenantId: "tenant_a",
      action: "approval.decide",
      authorizedActorIds: mutableActors,
      resourceTypes: ["approval_request"],
      reason: "Snapshot isolation test",
    });

    // Mutate caller's original arrays/strings after submission
    mutableActions.push("tampered.action");
    mutableResourceTypes[0] = "tampered:type";
    mutableActors.push("u_attacker");

    const rulesSnap = f.authority.getPolicyRulesSnapshot("tenant_a");
    expect(rulesSnap).toHaveLength(1);
    expect(rulesSnap[0].actions).toEqual(["tool.read"]);
    expect(rulesSnap[0].resourceTypes).toEqual(["tool:low-read"]);
    expect(Object.isFrozen(rulesSnap)).toBe(true);
    expect(Object.isFrozen(rulesSnap[0])).toBe(true);
    expect(Object.isFrozen(rulesSnap[0].actions)).toBe(true);
    expect(() => {
      (rulesSnap[0].actions as string[]).push("injected");
    }).toThrow(TypeError);

    const exSnap = f.authority.getExceptionalSelfApprovalPoliciesSnapshot("tenant_a");
    expect(exSnap).toHaveLength(1);
    expect(exSnap[0].authorizedActorIds).toEqual(["u_alice_tenant_a"]);
    expect(Object.isFrozen(exSnap[0].authorizedActorIds)).toBe(true);
    expect(() => {
      (exSnap[0].authorizedActorIds as string[]).push("u_attacker");
    }).toThrow(TypeError);

    const aliceCtx = f.boundary.issueFromAuthenticationResult(
      await f.authUser("u_alice_tenant_a", "tenant_a")
    );
    const evalDecision = await f.authority.getPolicyEvaluator().evaluate({
      tenantContext: aliceCtx,
      action: "tool.read",
      resourceType: "tool:low-read",
      resourceTenantId: "tenant_a",
      riskLevel: "read",
    });
    expect(evalDecision.allowed).toBe(true);
    expect(evalDecision.requiresApproval).toBe(true);
    expect(Object.isFrozen(evalDecision)).toBe(true);
    expect(Object.isFrozen(evalDecision.policyIds)).toBe(true);
    expect(() => {
      (evalDecision.policyIds as string[]).push("forged_policy");
    }).toThrow(TypeError);

    const attackerEval = await f.authority.getPolicyEvaluator().evaluate({
      tenantContext: Object.freeze({
        ...aliceCtx,
        actorId: "u_attacker",
      }),
      action: "approval.decide",
      resourceType: "approval_request",
      resourceTenantId: "tenant_a",
      requestedBy: "u_attacker",
    });
    expect(attackerEval.allowed).toBe(false);
    expect(attackerEval.reason).toBe("self_approval_forbidden");
  });

  it("Test G: policy updates in Tenant B cannot affect approval decisions, preflight, or execution claims in Tenant A", async () => {
    const f = createCycle5Fixture({ extraTenants: ["tenant_b"] });

    const aliceA = f.boundary.issueFromAuthenticationResult(
      await f.authUser("u_alice_tenant_a", "tenant_a")
    );
    const bobA = f.boundary.issueFromAuthenticationResult(
      await f.authUser("u_bob_tenant_a", "tenant_a")
    );
    const aliceB = f.boundary.issueFromAuthenticationResult(
      await f.authUser("u_alice_tenant_b", "tenant_b")
    );
    const bobB = f.boundary.issueFromAuthenticationResult(
      await f.authUser("u_bob_tenant_b", "tenant_b")
    );

    const creatorA = f.approvalService.issueCreatorHandle(aliceA);
    const creatorB = f.approvalService.issueCreatorHandle(aliceB);

    const digestA = computeCanonicalToolActionDigest({
      tenantId: "tenant_a",
      executionId: "exec-iso-a",
      actionRef: "critical-op",
      toolVersion: "1.0.0",
      resourceType: "tool:critical-op",
      riskLevel: "high_impact",
      sideEffectClass: "irreversible",
      actionInput: { tenant: "A" },
    }).actionDigest;

    const digestB = computeCanonicalToolActionDigest({
      tenantId: "tenant_b",
      executionId: "exec-iso-b",
      actionRef: "critical-op",
      toolVersion: "1.0.0",
      resourceType: "tool:critical-op",
      riskLevel: "high_impact",
      sideEffectClass: "irreversible",
      actionInput: { tenant: "B" },
    }).actionDigest;

    await f.approvalService.createRequest(
      {
        id: "apr-iso-a",
        tenantId: "tenant_a",
        executionId: "exec-iso-a",
        actionRef: "critical-op",
        actionDigest: digestA,
        requestedBy: "u_alice_tenant_a",
        assignedApproverIds: ["u_bob_tenant_a", "u_alice_tenant_a"],
        expiresAt: new Date(f.clockMs + 60_000).toISOString(),
      },
      creatorA
    );
    await f.approvalService.createRequest(
      {
        id: "apr-iso-b",
        tenantId: "tenant_b",
        executionId: "exec-iso-b",
        actionRef: "critical-op",
        actionDigest: digestB,
        requestedBy: "u_alice_tenant_b",
        assignedApproverIds: ["u_bob_tenant_b"],
        expiresAt: new Date(f.clockMs + 60_000).toISOString(),
      },
      creatorB
    );

    // Restrict Tenant B completely (deny decide & deny tool execution) AND enable self-approval ONLY for Tenant B
    await f.authority.addPolicyRule({
      tenantId: "tenant_b",
      rule: {
        id: "shared-rule-id",
        effect: "deny",
        actions: ["approval.decide", "tool.exec"],
        reason: "tenant_b_lockdown",
      },
    });
    await f.authority.setExceptionalSelfApprovalPolicy({
      id: "self-apr-shared",
      tenantId: "tenant_b",
      action: "approval.decide",
      authorizedActorIds: ["u_alice_tenant_a", "u_alice_tenant_b"],
      resourceTypes: ["approval_request"],
      reason: "Tenant B only exception",
    });

    // Tenant B is denied
    await expect(
      f.approvalService.decide(bobB, {
        approvalId: "apr-iso-b",
        decision: "approve",
        expectedVersion: 1,
      })
    ).rejects.toThrow("permission_denied:tenant_b_lockdown");

    // Tenant A cannot steal Tenant B's self-approval exception
    await expect(
      f.approvalService.decide(aliceA, {
        approvalId: "apr-iso-a",
        decision: "approve",
        expectedVersion: 1,
      })
    ).rejects.toThrow("self_approval_forbidden:self_approval_forbidden");

    // Tenant A normal approval & execution claim remain completely unaffected by Tenant B lockdown
    await f.approvalService.decide(bobA, {
      approvalId: "apr-iso-a",
      decision: "approve",
      expectedVersion: 1,
    });
    const execSpy = vi.fn(async () => ({ ok: "tenant_a_ok" }));
    const broker = f.makeBroker(execSpy);
    const resA = await broker.execute({
      tenantContext: aliceA,
      executionId: "exec-iso-a",
      toolId: "critical-op",
      input: { tenant: "A" },
      idempotencyKey: "k-iso-a",
      approvalRequestId: "apr-iso-a",
    });
    expect(resA).toEqual({ status: "succeeded", mode: "mock", output: { ok: "tenant_a_ok" } });
    expect(execSpy).toHaveBeenCalledTimes(1);
  });

  it("Test H: unavailable/throwing policy evaluator or revision mismatch fails closed, leaves approval unclaimed, and redacts audit", async () => {
    let corruptPolicyEval = false;
    const f = createCycle5Fixture({
      consistencyWrapper: (inner) => ({
        consistencyCapabilities: inner.consistencyCapabilities,
        getRevision: () => inner.getRevision(),
        getAuthorizationService: () => inner.getAuthorizationService(),
        getRbacDirectory: () => inner.getRbacDirectory(),
        getApproverStatusLookup: () => inner.getApproverStatusLookup(),
        getPolicyEvaluator: () => ({
          async evaluate(input) {
            if (corruptPolicyEval) {
              throw new Error("SECRET_POLICY_STORE_TOKEN_999 unavailable");
            }
            return inner.getPolicyEvaluator().evaluate(input);
          },
        }),
        async prepareApprovalClaimAuthorization(req) {
          if (corruptPolicyEval) {
            throw new Error("SECRET_POLICY_STORE_TOKEN_999 unavailable");
          }
          return inner.prepareApprovalClaimAuthorization(req);
        },
        executeAtomicApprovalClaim: (req, commitFn) => inner.executeAtomicApprovalClaim(req, commitFn),
      }),
    });

    // Mutators before bootstrap activation fail closed without touching state
    const unactivated = CoordinatedAuthorizationAuthority.createBootstrap();
    await expect(
      unactivated.authority.addPolicyRule({
        tenantId: "tenant_a",
        rule: { id: "r1", effect: "deny" },
      })
    ).rejects.toThrow("authority_not_activated");
    expect(unactivated.authority.getRevision()).toBe(0);

    // Invalid runtime policy mutation leaves revision unchanged
    await expect(
      f.authority.addPolicyRule({
        tenantId: "tenant_a",
        rule: { id: "bad", effect: "invalid_effect" as never },
      })
    ).rejects.toThrow("invalid_policy_rule_effect");
    expect(f.authority.getRevision()).toBe(f.initialRevision);

    const aliceCtx = f.boundary.issueFromAuthenticationResult(
      await f.authUser("u_alice_tenant_a", "tenant_a")
    );
    const bobCtx = f.boundary.issueFromAuthenticationResult(
      await f.authUser("u_bob_tenant_a", "tenant_a")
    );
    const creator = f.approvalService.issueCreatorHandle(aliceCtx);

    const { actionDigest } = computeCanonicalToolActionDigest({
      tenantId: "tenant_a",
      executionId: "exec-c5-h",
      actionRef: "critical-op",
      toolVersion: "1.0.0",
      resourceType: "tool:critical-op",
      riskLevel: "high_impact",
      sideEffectClass: "irreversible",
      actionInput: { op: "H" },
    });
    await f.approvalService.createRequest(
      {
        id: "apr-c5-h",
        tenantId: "tenant_a",
        executionId: "exec-c5-h",
        actionRef: "critical-op",
        actionDigest,
        requestedBy: "u_alice_tenant_a",
        assignedApproverIds: ["u_bob_tenant_a", "u_alice_tenant_a"],
        expiresAt: new Date(f.clockMs + 60_000).toISOString(),
      },
      creator
    );

    // Self-approval attempt during unavailable policy fails closed without secret leak & leaves pending
    corruptPolicyEval = true;
    await expect(
      f.approvalService.decide(aliceCtx, {
        approvalId: "apr-c5-h",
        decision: "approve",
        expectedVersion: 1,
      })
    ).rejects.toThrow("approver_authority_unavailable");
    expect(f.approvalService.getForTenant("tenant_a", "apr-c5-h")?.status).toBe("pending");

    // Normal approve with policy online, then policy fails during claim -> unclaimed & secret-redacted
    corruptPolicyEval = false;
    await f.approvalService.decide(bobCtx, {
      approvalId: "apr-c5-h",
      decision: "approve",
      expectedVersion: 1,
    });
    corruptPolicyEval = true;

    const execSpy = vi.fn(async () => ({ ok: true }));
    const broker = f.makeBroker(execSpy);
    const brokerRes = await broker.execute({
      tenantContext: aliceCtx,
      executionId: "exec-c5-h",
      toolId: "critical-op",
      input: { op: "H" },
      idempotencyKey: "k-c5-h",
      approvalRequestId: "apr-c5-h",
    });
    expect(brokerRes).toEqual({ status: "denied", reasonCode: "policy_authority_unavailable" });
    expect(execSpy).not.toHaveBeenCalled();

    const stored = f.approvalService.getForTenant("tenant_a", "apr-c5-h") as
      | (ApprovalRequest & { readonly executionClaimedAt?: string })
      | undefined;
    expect(stored?.executionClaimedAt).toBeUndefined();

    // DefaultApprovalPolicyEvaluator also fails closed on throwing policy view
    const policyEvalRes = await f.approvalPolicy.evaluateRequirement(
      {
        id: "low-read",
        version: "1.0.0",
        permission: "tool.read",
        risk: "read",
        requiresApproval: false,
        sideEffectClass: "none",
        idempotencyMode: "none",
        lifecycleStatus: "enabled",
      },
      aliceCtx,
      "tenant_a"
    );
    expect(policyEvalRes).toEqual({
      allowed: false,
      requiresApproval: false,
      reason: "policy_authority_unavailable",
      policyIds: [],
    });

    const allAudits = f.auditSink.getEvents();
    expect(allAudits.some((e) => e.reasonCode === "approver_authority_unavailable")).toBe(true);
    expect(JSON.stringify(allAudits)).not.toContain("SECRET_POLICY_STORE_TOKEN_999");
  });

  it("Test I: coordinated broker approval policy escalation & post-approval policy tightening behave coherently end-to-end", async () => {
    const f = createCycle5Fixture();
    const aliceCtx = f.boundary.issueFromAuthenticationResult(
      await f.authUser("u_alice_tenant_a", "tenant_a")
    );
    const bobCtx = f.boundary.issueFromAuthenticationResult(
      await f.authUser("u_bob_tenant_a", "tenant_a")
    );
    const creator = f.approvalService.issueCreatorHandle(aliceCtx);

    const execSpy = vi.fn(async () => ({ read: true }));
    const broker = f.makeBroker(execSpy);

    // 1. Read tool executes without approval at baseline revision 1
    const firstRead = await broker.execute({
      tenantContext: aliceCtx,
      executionId: "exec-c5-i-1",
      toolId: "low-read",
      input: {},
      idempotencyKey: "k-c5-i-1",
    });
    expect(firstRead).toEqual({ status: "succeeded", mode: "mock", output: { read: true } });
    expect(execSpy).toHaveBeenCalledTimes(1);

    // 2. Dynamically escalate `low-read` via coordinated policy rule -> requires approval now!
    await f.authority.addPolicyRule({
      tenantId: "tenant_a",
      rule: {
        id: "escalate-low-read",
        effect: "require_approval",
        actions: ["tool.read"],
        resourceTypes: ["tool:low-read"],
        reason: "heightened_read_monitoring",
      },
    });

    const secondReadUnapproved = await broker.execute({
      tenantContext: aliceCtx,
      executionId: "exec-c5-i-2",
      toolId: "low-read",
      input: {},
      idempotencyKey: "k-c5-i-2",
    });
    expect(secondReadUnapproved).toEqual({
      status: "approval_required",
      reasonCode: "approval_required",
    });
    expect(execSpy).toHaveBeenCalledTimes(1);

    // 3. Approve `low-read` cleanly through InMemoryApprovalService and execute once
    const { actionDigest } = computeCanonicalToolActionDigest({
      tenantId: "tenant_a",
      executionId: "exec-c5-i-2",
      actionRef: "low-read",
      toolVersion: "1.0.0",
      resourceType: "tool:low-read",
      riskLevel: "read",
      sideEffectClass: "none",
      actionInput: {},
    });
    await f.approvalService.createRequest(
      {
        id: "apr-c5-i-2",
        tenantId: "tenant_a",
        executionId: "exec-c5-i-2",
        actionRef: "low-read",
        actionDigest,
        requestedBy: "u_alice_tenant_a",
        assignedApproverIds: ["u_bob_tenant_a"],
        expiresAt: new Date(f.clockMs + 60_000).toISOString(),
      },
      creator
    );
    await f.approvalService.decide(bobCtx, {
      approvalId: "apr-c5-i-2",
      decision: "approve",
      expectedVersion: 1,
    });

    const secondReadApproved = await broker.execute({
      tenantContext: aliceCtx,
      executionId: "exec-c5-i-2",
      toolId: "low-read",
      input: {},
      idempotencyKey: "k-c5-i-2",
      approvalRequestId: "apr-c5-i-2",
    });
    expect(secondReadApproved).toEqual({ status: "succeeded", mode: "mock", output: { read: true } });
    expect(execSpy).toHaveBeenCalledTimes(2);
  });
});
