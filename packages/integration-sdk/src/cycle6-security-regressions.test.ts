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
  ApprovalRequest,
  MfaAssuranceStatus,
  TenantContext,
} from "@niop/core-contracts";
import { InMemoryIdempotencyStore } from "@niop/workflow-sdk";
import {
  CoordinatedAuthorizationAuthority,
  DefaultApprovalPolicyEvaluator,
  InMemoryApprovalService,
  InMemoryIntegrationRegistry,
  InMemoryToolRegistry,
  SecureToolExecutionBroker,
  buildToolActionBindingPin,
  buildToolExecutionAuthorizationContext,
  computeCanonicalToolActionDigest,
  createTrustedBrokerCallerBoundary,
  validateToolExecutionAuthorizationContext,
  type AuthorizationConsistencyPort,
  type ToolExecutionAuthorizationContext,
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

function createCycle6Fixture(
  options: {
    readonly consistencyWrapper?: (inner: AuthorizationConsistencyPort) => AuthorizationConsistencyPort;
    readonly extraTenants?: readonly string[];
    readonly resourceScopedOp?: boolean;
  } = {}
) {
  let clockMs = Date.parse("2026-12-16T14:00:00.000Z");
  const nowIso = () => new Date(clockMs).toISOString();
  const tenants = ["tenant_a", ...(options.extraTenants ?? [])];

  const authUser = async (
    actorId: string,
    tenantId: string,
    mfaStatus: MfaAssuranceStatus = "verified"
  ) => {
    const provider = new ProviderNeutralIdentityProvider(
      "oidc-c6",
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
        provider: "oidc-c6",
        status: "active",
        mfaStatus,
      })
    );
    const pipeline = new IdentityAuthenticationPipeline({
      identityProvider: provider,
      externalIdentityResolver: new InMemoryExternalIdentityResolver([
        {
          id: `ext_${actorId}_${tenantId}`,
          provider: "oidc-c6",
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
    id: "resource.exec",
    resource: "doc_resource",
    action: "execute",
    scopeRules: ["resource"],
    description: "resource scoped execute",
  });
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
    bootstrap.registerRole({
      id: `role_res_${tenantId}`,
      scope: "tenant",
      tenantId,
      name: `Resource Operator ${tenantId}`,
      description: "Resource scoped operator",
      isSystem: false,
      status: "active",
    });

    bootstrap.grantRolePermission({ roleId: `role_op_${tenantId}`, permissionId: "tool.exec" });
    bootstrap.grantRolePermission({ roleId: `role_op_${tenantId}`, permissionId: "tool.read" });
    bootstrap.grantRolePermission({ roleId: `role_res_${tenantId}`, permissionId: "resource.exec" });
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
    if (options.resourceScopedOp) {
      bootstrap.assignBootstrapRole({
        id: `a_alice_res_${tenantId}`,
        tenantId,
        userId: `u_alice_${tenantId}`,
        roleId: `role_res_${tenantId}`,
        scopeType: "resource",
        scopeId: "res_rb_protected",
        assignedBy: "bootstrap",
        assignedAt: nowIso(),
      });
    }

    bootstrap.registerActiveApprover(tenantId, `u_alice_${tenantId}`);
    bootstrap.registerActiveApprover(tenantId, `u_bob_${tenantId}`);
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
        executionId: "c6-ctx-check",
        toolId: "c6-ctx-check",
        input: {},
        idempotencyKey: "c6-ctx-check",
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
    adapterRef: "c6-adapter",
    lifecycleStatus: "enabled",
    approvalPolicy: { required: true, allowSelfApproval: false },
  });
  tools.register({
    id: "res-critical-op",
    version: "1.0.0",
    permission: "resource.exec",
    risk: "high_impact",
    requiresApproval: true,
    sideEffectClass: "irreversible",
    idempotencyMode: "key_required",
    adapterRef: "c6-adapter",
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
    adapterRef: "c6-adapter",
    lifecycleStatus: "enabled",
  });
  tools.register({
    id: "rev-write",
    version: "1.0.0",
    permission: "tool.exec",
    risk: "reversible_write",
    requiresApproval: false,
    sideEffectClass: "reversible",
    idempotencyMode: "key_required",
    adapterRef: "c6-adapter",
    lifecycleStatus: "enabled",
  });

  const makeBroker = (
    executeSpy: ReturnType<typeof vi.fn>,
    overrides: {
      readonly authorizationService?: ReturnType<AuthorizationConsistencyPort["getAuthorizationService"]>;
      readonly approvalPolicy?: DefaultApprovalPolicyEvaluator;
      readonly idempotencyStore?: InMemoryIdempotencyStore;
    } = {}
  ) => {
    const integrations = new InMemoryIntegrationRegistry();
    integrations.registerAdapter({
      providerId: "c6-adapter",
      mode: "mock",
      authMode: "none",
      capabilities: [
        { id: "critical-op", description: "critical", requiredScopes: [], supportsIdempotency: true },
        { id: "res-critical-op", description: "res critical", requiredScopes: [], supportsIdempotency: true },
        { id: "low-read", description: "read", requiredScopes: [], supportsIdempotency: false },
        { id: "rev-write", description: "reversible write", requiredScopes: [], supportsIdempotency: true },
      ],
      async health() {
        return { healthy: true, mode: "mock" };
      },
      execute: executeSpy,
    });
    return new SecureToolExecutionBroker({
      callerContextVerifier: boundary.verifier,
      toolRegistry: tools,
      authorizationService: overrides.authorizationService ?? consistency.getAuthorizationService(),
      authorizationConsistency: consistency,
      approvalPolicy: overrides.approvalPolicy ?? approvalPolicy,
      approvalService,
      integrationRegistry: integrations,
      idempotencyStore: overrides.idempotencyStore ?? new InMemoryIdempotencyStore(),
      auditSink,
      nowMsProvider: () => clockMs,
    });
  };

  return {
    authority,
    initialRevision,
    consistency,
    approvalPolicy,
    approvalService,
    auditSink,
    boundary,
    tools,
    authUser,
    makeBroker,
    get clockMs() {
      return clockMs;
    },
  };
}

describe("M1-08 Corrective Cycle 6 Security Regressions (Final Tool Authorization Linearization)", () => {
  it("Test A: tool permission revoked via policy AFTER initial broker authorization fails final claim with 0 dispatches and approval unclaimed", async () => {
    const afterInitialAuth = createDeferred();
    const resumeExecution = createDeferred();

    const f = createCycle6Fixture();
    const innerIdem = new InMemoryIdempotencyStore();
    const pausingIdem = {
      durability: innerIdem.durability,
      capabilities: innerIdem.capabilities,
      lookup: innerIdem.lookup.bind(innerIdem),
      complete: innerIdem.complete.bind(innerIdem),
      fail: innerIdem.fail.bind(innerIdem),
      async reserve(input: Parameters<InMemoryIdempotencyStore["reserve"]>[0]) {
        afterInitialAuth.resolve();
        await resumeExecution.promise;
        return innerIdem.reserve(input);
      },
    };

    const aliceCtx = f.boundary.issueFromAuthenticationResult(
      await f.authUser("u_alice_tenant_a", "tenant_a")
    );
    const bobCtx = f.boundary.issueFromAuthenticationResult(
      await f.authUser("u_bob_tenant_a", "tenant_a")
    );
    const creator = f.approvalService.issueCreatorHandle(aliceCtx);

    const { actionDigest } = computeCanonicalToolActionDigest({
      tenantId: "tenant_a",
      executionId: "exec-c6-a",
      actionRef: "critical-op",
      toolVersion: "1.0.0",
      resourceType: "tool:critical-op",
      riskLevel: "high_impact",
      sideEffectClass: "irreversible",
      actionInput: { op: "A" },
    });
    await f.approvalService.createRequest(
      {
        id: "apr-c6-a",
        tenantId: "tenant_a",
        executionId: "exec-c6-a",
        actionRef: "critical-op",
        actionDigest,
        requestedBy: "u_alice_tenant_a",
        assignedApproverIds: ["u_bob_tenant_a"],
        expiresAt: new Date(f.clockMs + 60_000).toISOString(),
      },
      creator
    );
    await f.approvalService.decide(bobCtx, {
      approvalId: "apr-c6-a",
      decision: "approve",
      expectedVersion: 1,
    });

    const execSpy = vi.fn(async () => ({ ok: true }));
    const broker = f.makeBroker(execSpy, { idempotencyStore: pausingIdem as never });

    // Initial authorization (Step 6) & Step 8 succeed BEFORE pause at Step 10 reserve()
    const execPromise = broker.execute({
      tenantContext: aliceCtx,
      executionId: "exec-c6-a",
      toolId: "critical-op",
      input: { op: "A" },
      idempotencyKey: "k-c6-a",
      approvalRequestId: "apr-c6-a",
    });

    await afterInitialAuth.promise;

    // Deny the ACTUAL tool permission (approval.decide stays valid for Bob!)
    await f.authority.addPolicyRule({
      tenantId: "tenant_a",
      rule: {
        id: "deny-tool-exec-post-init",
        effect: "deny",
        actions: ["tool.exec"],
        reason: "tool_exec_revoked",
      },
    });
    resumeExecution.resolve();

    const res = await execPromise;
    expect(res).toEqual({ status: "denied", reasonCode: "permission_denied" });
    expect(execSpy).not.toHaveBeenCalled();

    const stored = f.approvalService.getForTenant("tenant_a", "apr-c6-a") as
      | (ApprovalRequest & { readonly executionClaimedAt?: string })
      | undefined;
    expect(stored?.status).toBe("approved");
    expect(stored?.executionClaimedAt).toBeUndefined();
  });

  it("Test B: resource-specific policy denial and resource-role revocation after initial auth reject final claim for target resource while other resources remain allowed", async () => {
    // Subcase B1: resourceIds-scoped coordinated policy denial revokes access only to res_protected
    {
      const pausedBeforeClaim = createDeferred();
      const releaseClaim = createDeferred();
      let pausedOnce = false;

      const f = createCycle6Fixture({
        consistencyWrapper: (inner) => ({
          consistencyCapabilities: inner.consistencyCapabilities,
          getRevision: () => inner.getRevision(),
          getAuthorizationService: () => inner.getAuthorizationService(),
          getRbacDirectory: () => inner.getRbacDirectory(),
          getApproverStatusLookup: () => inner.getApproverStatusLookup(),
          getPolicyEvaluator: () => inner.getPolicyEvaluator(),
          prepareApprovalClaimAuthorization: (req) => inner.prepareApprovalClaimAuthorization(req),
          async executeAtomicApprovalClaim(req, commitFn) {
            if (!pausedOnce) {
              pausedOnce = true;
              pausedBeforeClaim.resolve();
              await releaseClaim.promise;
            }
            return inner.executeAtomicApprovalClaim(req, commitFn);
          },
          executeAuthorizedDispatchHandoff: (req, fn) =>
            inner.executeAuthorizedDispatchHandoff!(req, fn),
        }),
      });

      const aliceCtx = f.boundary.issueFromAuthenticationResult(
        await f.authUser("u_alice_tenant_a", "tenant_a")
      );
      const bobCtx = f.boundary.issueFromAuthenticationResult(
        await f.authUser("u_bob_tenant_a", "tenant_a")
      );
      const creator = f.approvalService.issueCreatorHandle(aliceCtx);

      const digestProtected = computeCanonicalToolActionDigest({
        tenantId: "tenant_a",
        executionId: "exec-c6-b1-p",
        actionRef: "critical-op",
        toolVersion: "1.0.0",
        resourceType: "tool:critical-op",
        resourceId: "res_protected",
        riskLevel: "high_impact",
        sideEffectClass: "irreversible",
        actionInput: { target: "res_protected" },
      }).actionDigest;

      const digestSafe = computeCanonicalToolActionDigest({
        tenantId: "tenant_a",
        executionId: "exec-c6-b1-s",
        actionRef: "critical-op",
        toolVersion: "1.0.0",
        resourceType: "tool:critical-op",
        resourceId: "res_safe",
        riskLevel: "high_impact",
        sideEffectClass: "irreversible",
        actionInput: { target: "res_safe" },
      }).actionDigest;

      await f.approvalService.createRequest(
        {
          id: "apr-c6-b1-p",
          tenantId: "tenant_a",
          executionId: "exec-c6-b1-p",
          actionRef: "critical-op",
          actionDigest: digestProtected,
          requestedBy: "u_alice_tenant_a",
          assignedApproverIds: ["u_bob_tenant_a"],
          expiresAt: new Date(f.clockMs + 60_000).toISOString(),
        },
        creator
      );
      await f.approvalService.decide(bobCtx, {
        approvalId: "apr-c6-b1-p",
        decision: "approve",
        expectedVersion: 1,
      });

      await f.approvalService.createRequest(
        {
          id: "apr-c6-b1-s",
          tenantId: "tenant_a",
          executionId: "exec-c6-b1-s",
          actionRef: "critical-op",
          actionDigest: digestSafe,
          requestedBy: "u_alice_tenant_a",
          assignedApproverIds: ["u_bob_tenant_a"],
          expiresAt: new Date(f.clockMs + 60_000).toISOString(),
        },
        creator
      );
      await f.approvalService.decide(bobCtx, {
        approvalId: "apr-c6-b1-s",
        decision: "approve",
        expectedVersion: 1,
      });

      const execSpy = vi.fn(async () => ({ ok: true }));
      const broker = f.makeBroker(execSpy);

      const pProtected = broker.execute({
        tenantContext: aliceCtx,
        executionId: "exec-c6-b1-p",
        toolId: "critical-op",
        resourceId: "res_protected",
        input: { target: "res_protected" },
        idempotencyKey: "k-c6-b1-p",
        approvalRequestId: "apr-c6-b1-p",
      } as never);

      await pausedBeforeClaim.promise;

      await f.authority.addPolicyRule({
        tenantId: "tenant_a",
        resourceIds: ["res_protected"],
        rule: {
          id: "deny-specific-resource",
          effect: "deny",
          actions: ["tool.exec"],
          reason: "resource_locked",
        },
      });
      releaseClaim.resolve();

      expect(await pProtected).toEqual({ status: "denied", reasonCode: "stale_authorization_revision" });
      expect(execSpy).not.toHaveBeenCalled();

      // Re-attempting after revision settles STILL fails at final claim / auth on res_protected
      const retryProtected = await broker.execute({
        tenantContext: aliceCtx,
        executionId: "exec-c6-b1-p",
        toolId: "critical-op",
        resourceId: "res_protected",
        input: { target: "res_protected" },
        idempotencyKey: "k-c6-b1-p-2",
        approvalRequestId: "apr-c6-b1-p",
      } as never);
      expect(retryProtected).toEqual({ status: "denied", reasonCode: "permission_denied" });
      expect(execSpy).not.toHaveBeenCalled();

      // Execution on res_safe succeeds normally!
      const resSafe = await broker.execute({
        tenantContext: aliceCtx,
        executionId: "exec-c6-b1-s",
        toolId: "critical-op",
        resourceId: "res_safe",
        input: { target: "res_safe" },
        idempotencyKey: "k-c6-b1-s",
        approvalRequestId: "apr-c6-b1-s",
      } as never);
      expect(resSafe).toEqual({ status: "succeeded", mode: "mock", output: { ok: true } });
      expect(execSpy).toHaveBeenCalledTimes(1);
    }

    // Subcase B2: RBAC resource-scoped assignment revoked after Step 6 blocks claim cleanly
    {
      const pausedAtIdem = createDeferred();
      const releaseIdem = createDeferred();
      const f = createCycle6Fixture({ resourceScopedOp: true });
      const innerIdem = new InMemoryIdempotencyStore();
      const pausingIdem = {
        durability: innerIdem.durability,
        capabilities: innerIdem.capabilities,
        lookup: innerIdem.lookup.bind(innerIdem),
        complete: innerIdem.complete.bind(innerIdem),
        fail: innerIdem.fail.bind(innerIdem),
        async reserve(input: Parameters<InMemoryIdempotencyStore["reserve"]>[0]) {
          pausedAtIdem.resolve();
          await releaseIdem.promise;
          return innerIdem.reserve(input);
        },
      };

      const aliceCtx = f.boundary.issueFromAuthenticationResult(
        await f.authUser("u_alice_tenant_a", "tenant_a")
      );
      const bobCtx = f.boundary.issueFromAuthenticationResult(
        await f.authUser("u_bob_tenant_a", "tenant_a")
      );
      const creator = f.approvalService.issueCreatorHandle(aliceCtx);

      const { actionDigest } = computeCanonicalToolActionDigest({
        tenantId: "tenant_a",
        executionId: "exec-c6-b2",
        actionRef: "res-critical-op",
        toolVersion: "1.0.0",
        resourceType: "tool:res-critical-op",
        resourceId: "res_rb_protected",
        riskLevel: "high_impact",
        sideEffectClass: "irreversible",
        actionInput: { res: "rb" },
      });
      await f.approvalService.createRequest(
        {
          id: "apr-c6-b2",
          tenantId: "tenant_a",
          executionId: "exec-c6-b2",
          actionRef: "res-critical-op",
          actionDigest,
          requestedBy: "u_alice_tenant_a",
          assignedApproverIds: ["u_bob_tenant_a"],
          expiresAt: new Date(f.clockMs + 60_000).toISOString(),
        },
        creator
      );
      await f.approvalService.decide(bobCtx, {
        approvalId: "apr-c6-b2",
        decision: "approve",
        expectedVersion: 1,
      });

      const execSpy = vi.fn(async () => ({ ok: true }));
      const broker = f.makeBroker(execSpy, { idempotencyStore: pausingIdem as never });
      const pExec = broker.execute({
        tenantContext: aliceCtx,
        executionId: "exec-c6-b2",
        toolId: "res-critical-op",
        resourceId: "res_rb_protected",
        input: { res: "rb" },
        idempotencyKey: "k-c6-b2",
        approvalRequestId: "apr-c6-b2",
      } as never);

      await pausedAtIdem.promise;
      await f.authority.revokeRoleAssignment("tenant_a", "a_alice_res_tenant_a");
      releaseIdem.resolve();

      expect(await pExec).toEqual({ status: "denied", reasonCode: "permission_denied" });
      expect(execSpy).not.toHaveBeenCalled();
    }
  });

  it("Test C: coordinated MFA/tool policy update before final authorization governs the execution decision", async () => {
    const pausedBeforeFinal = createDeferred();
    const releaseFinal = createDeferred();

    const f = createCycle6Fixture();
    const innerIdem = new InMemoryIdempotencyStore();
    const pausingIdem = {
      durability: innerIdem.durability,
      capabilities: innerIdem.capabilities,
      lookup: innerIdem.lookup.bind(innerIdem),
      complete: innerIdem.complete.bind(innerIdem),
      fail: innerIdem.fail.bind(innerIdem),
      async reserve(input: Parameters<InMemoryIdempotencyStore["reserve"]>[0]) {
        pausedBeforeFinal.resolve();
        await releaseFinal.promise;
        return innerIdem.reserve(input);
      },
    };

    // Authenticate Alice with mfaStatus = "none" (unverified MFA)
    const aliceUnverifiedMfa = f.boundary.issueFromAuthenticationResult(
      await f.authUser("u_alice_tenant_a", "tenant_a", "none")
    );
    const bobCtx = f.boundary.issueFromAuthenticationResult(
      await f.authUser("u_bob_tenant_a", "tenant_a", "verified")
    );
    const creator = f.approvalService.issueCreatorHandle(aliceUnverifiedMfa);

    const { actionDigest } = computeCanonicalToolActionDigest({
      tenantId: "tenant_a",
      executionId: "exec-c6-c",
      actionRef: "critical-op",
      toolVersion: "1.0.0",
      resourceType: "tool:critical-op",
      riskLevel: "high_impact",
      sideEffectClass: "irreversible",
      actionInput: { op: "C" },
    });
    await f.approvalService.createRequest(
      {
        id: "apr-c6-c",
        tenantId: "tenant_a",
        executionId: "exec-c6-c",
        actionRef: "critical-op",
        actionDigest,
        requestedBy: "u_alice_tenant_a",
        assignedApproverIds: ["u_bob_tenant_a"],
        expiresAt: new Date(f.clockMs + 60_000).toISOString(),
      },
      creator
    );
    await f.approvalService.decide(bobCtx, {
      approvalId: "apr-c6-c",
      decision: "approve",
      expectedVersion: 1,
    });

    const execSpy = vi.fn(async () => ({ ok: true }));
    const broker = f.makeBroker(execSpy, { idempotencyStore: pausingIdem as never });
    const pExec = broker.execute({
      tenantContext: aliceUnverifiedMfa,
      executionId: "exec-c6-c",
      toolId: "critical-op",
      input: { op: "C" },
      idempotencyKey: "k-c6-c",
      approvalRequestId: "apr-c6-c",
    });

    await pausedBeforeFinal.promise;

    // Require MFA for operator role on tool.exec BEFORE final authorization claim runs
    await f.authority.addPolicyRule({
      tenantId: "tenant_a",
      rule: {
        id: "require-mfa-exec",
        effect: "allow",
        actions: ["tool.exec"],
        requireMfaForRoles: ["role_op_tenant_a"],
        reason: "mfa_required_for_exec",
      },
    });
    releaseFinal.resolve();

    expect(await pExec).toEqual({ status: "denied", reasonCode: "permission_denied" });
    expect(execSpy).not.toHaveBeenCalled();

    const stored = f.approvalService.getForTenant("tenant_a", "apr-c6-c") as
      | (ApprovalRequest & { readonly executionClaimedAt?: string })
      | undefined;
    expect(stored?.executionClaimedAt).toBeUndefined();
  });

  it("Test D: policy update after final linearization serializes after authorized dispatch handoff without holding lock across slow adapter execution", async () => {
    // Subcase D1: Approval-required claim linearization completes before concurrent policy denial takes effect
    {
      const inClaimCommit = createDeferred();
      const releaseClaimCommit = createDeferred();
      const timeline: string[] = [];

      const f = createCycle6Fixture({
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
              timeline.push("claim.linearized");
              inClaimCommit.resolve();
              await releaseClaimCommit.promise;
              const out = await commitFn(ctx);
              if (out.ok) {
                timeline.push("claim.committed");
              }
              return out;
            });
          },
          executeAuthorizedDispatchHandoff: (req, fn) =>
            inner.executeAuthorizedDispatchHandoff!(req, fn),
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
        executionId: "exec-c6-d1",
        actionRef: "critical-op",
        toolVersion: "1.0.0",
        resourceType: "tool:critical-op",
        riskLevel: "high_impact",
        sideEffectClass: "irreversible",
        actionInput: { op: "D1" },
      });
      await f.approvalService.createRequest(
        {
          id: "apr-c6-d1",
          tenantId: "tenant_a",
          executionId: "exec-c6-d1",
          actionRef: "critical-op",
          actionDigest,
          requestedBy: "u_alice_tenant_a",
          assignedApproverIds: ["u_bob_tenant_a"],
          expiresAt: new Date(f.clockMs + 60_000).toISOString(),
        },
        creator
      );
      await f.approvalService.decide(bobCtx, {
        approvalId: "apr-c6-d1",
        decision: "approve",
        expectedVersion: 1,
      });

      const execSpy = vi.fn(async () => {
        timeline.push("adapter.executed");
        return { ok: true };
      });
      const broker = f.makeBroker(execSpy);

      const pExec = broker.execute({
        tenantContext: aliceCtx,
        executionId: "exec-c6-d1",
        toolId: "critical-op",
        input: { op: "D1" },
        idempotencyKey: "k-c6-d1",
        approvalRequestId: "apr-c6-d1",
      });

      await inClaimCommit.promise;

      const pPolicyMut = f.authority
        .addPolicyRule({
          tenantId: "tenant_a",
          rule: { id: "deny-tool-after-claim", effect: "deny", actions: ["tool.exec"] },
        })
        .then((rev) => {
          timeline.push("policy.mutated");
          return rev;
        });

      await Promise.resolve();
      expect(timeline).toEqual(["claim.linearized"]);

      releaseClaimCommit.resolve();
      const [execRes, rev] = await Promise.all([pExec, pPolicyMut]);

      expect(execRes).toEqual({ status: "succeeded", mode: "mock", output: { ok: true } });
      expect(rev).toBe(2);
      expect(timeline.slice(0, 2)).toEqual(["claim.linearized", "claim.committed"]);
      expect(timeline.indexOf("policy.mutated")).toBeGreaterThan(timeline.indexOf("claim.committed"));
      expect(timeline).toContain("adapter.executed");
      expect(execSpy).toHaveBeenCalledTimes(1);
    }

    // Subcase D2: No-approval dispatch handoff wins linearization; policy update completes while slow adapter I/O is still in flight
    {
      const insideHandoff = createDeferred();
      const releaseHandoff = createDeferred();
      const slowAdapterFinish = createDeferred<{ readonly ok: boolean }>();
      const timeline: string[] = [];

      const f = createCycle6Fixture({
        consistencyWrapper: (inner) => ({
          consistencyCapabilities: inner.consistencyCapabilities,
          getRevision: () => inner.getRevision(),
          getAuthorizationService: () => inner.getAuthorizationService(),
          getRbacDirectory: () => inner.getRbacDirectory(),
          getApproverStatusLookup: () => inner.getApproverStatusLookup(),
          getPolicyEvaluator: () => inner.getPolicyEvaluator(),
          prepareApprovalClaimAuthorization: (req) => inner.prepareApprovalClaimAuthorization(req),
          executeAtomicApprovalClaim: (req, fn) => inner.executeAtomicApprovalClaim(req, fn),
          async executeAuthorizedDispatchHandoff(req, handoffFn) {
            return inner.executeAuthorizedDispatchHandoff!(req, async (ctx) => {
              timeline.push("dispatch.linearized");
              insideHandoff.resolve();
              await releaseHandoff.promise;
              const out = await handoffFn(ctx);
              timeline.push("dispatch.handoff_started");
              return out;
            });
          },
        }),
      });

      const aliceCtx = f.boundary.issueFromAuthenticationResult(
        await f.authUser("u_alice_tenant_a", "tenant_a")
      );

      const execSpy = vi.fn(async () => {
        timeline.push("adapter.invoked");
        const val = await slowAdapterFinish.promise;
        timeline.push("adapter.completed");
        return val;
      });
      const broker = f.makeBroker(execSpy);

      const pRead = broker.execute({
        tenantContext: aliceCtx,
        executionId: "exec-c6-d2",
        toolId: "low-read",
        input: {},
        idempotencyKey: "k-c6-d2",
      });

      await insideHandoff.promise;

      const pPolicyDeny = f.authority
        .addPolicyRule({
          tenantId: "tenant_a",
          rule: { id: "deny-read-after-handoff", effect: "deny", actions: ["tool.read"] },
        })
        .then((rev) => {
          timeline.push("policy.mutated");
          return rev;
        });

      await Promise.resolve();
      expect(timeline).toEqual(["dispatch.linearized"]);

      // Release handoff (still inside lock until handoffFn finishes!) while adapter awaits slow I/O externally!
      releaseHandoff.resolve();
      const newRev = await pPolicyDeny;
      expect(newRev).toBe(2);
      // Lock MUST have released before slowAdapterFinish resolves!
      expect(timeline).toEqual([
        "dispatch.linearized",
        "adapter.invoked",
        "dispatch.handoff_started",
        "policy.mutated",
      ]);

      // Resolve slow adapter afterwards
      slowAdapterFinish.resolve({ ok: true });
      expect(await pRead).toEqual({ status: "succeeded", mode: "mock", output: { ok: true } });
      expect(execSpy).toHaveBeenCalledTimes(1);

      // Next request sees the newly committed deny immediately
      const secondRead = await broker.execute({
        tenantContext: aliceCtx,
        executionId: "exec-c6-d2-next",
        toolId: "low-read",
        input: {},
        idempotencyKey: "k-c6-d2-next",
      });
      expect(secondRead).toEqual({ status: "denied", reasonCode: "permission_denied" });
      expect(execSpy).toHaveBeenCalledTimes(1);
    }
  });

  it("Test E: no-approval execution paused after initial auth fails closed with 0 dispatches on concurrent deny, require_approval, or missing linearization support", async () => {
    const aliceFixture = async (mode: "deny" | "require_approval") => {
      const pausedAfterInit = createDeferred();
      const resumeExec = createDeferred();
      const f = createCycle6Fixture();
      const innerIdem = new InMemoryIdempotencyStore();
      const pausingIdem = {
        durability: innerIdem.durability,
        capabilities: innerIdem.capabilities,
        lookup: innerIdem.lookup.bind(innerIdem),
        complete: innerIdem.complete.bind(innerIdem),
        fail: innerIdem.fail.bind(innerIdem),
        async reserve(input: Parameters<InMemoryIdempotencyStore["reserve"]>[0]) {
          pausedAfterInit.resolve();
          await resumeExec.promise;
          return innerIdem.reserve(input);
        },
      };

      const aliceCtx = f.boundary.issueFromAuthenticationResult(
        await f.authUser("u_alice_tenant_a", "tenant_a")
      );
      const execSpy = vi.fn(async () => ({ read: "ok" }));
      const broker = f.makeBroker(execSpy, { idempotencyStore: pausingIdem as never });

      const pExec = broker.execute({
        tenantContext: aliceCtx,
        executionId: `exec-c6-e-${mode}`,
        toolId: "low-read",
        input: {},
        idempotencyKey: `k-c6-e-${mode}`,
      });

      await pausedAfterInit.promise;
      await f.authority.addPolicyRule({
        tenantId: "tenant_a",
        rule: {
          id: `rule-${mode}`,
          effect: mode,
          actions: ["tool.read"],
          reason: `late_${mode}`,
        },
      });
      resumeExec.resolve();

      const res = await pExec;
      expect(execSpy).not.toHaveBeenCalled();
      return res;
    };

    expect(await aliceFixture("deny")).toEqual({ status: "denied", reasonCode: "permission_denied" });
    expect(await aliceFixture("require_approval")).toEqual({
      status: "approval_required",
      reasonCode: "approval_required",
    });

    // Missing executeAuthorizedDispatchHandoff on a stripped consistency port rejects cleanly
    const f = createCycle6Fixture();
    const aliceCtx = f.boundary.issueFromAuthenticationResult(
      await f.authUser("u_alice_tenant_a", "tenant_a")
    );
    const strippedConsistency: AuthorizationConsistencyPort = {
      consistencyCapabilities: f.authority.consistencyCapabilities,
      getRevision: () => f.authority.getRevision(),
      getAuthorizationService: () => f.authority.getAuthorizationService(),
      getRbacDirectory: () => f.authority.getRbacDirectory(),
      getApproverStatusLookup: () => f.authority.getApproverStatusLookup(),
      getPolicyEvaluator: () => f.authority.getPolicyEvaluator(),
      prepareApprovalClaimAuthorization: (r) => f.authority.prepareApprovalClaimAuthorization(r),
      executeAtomicApprovalClaim: (r, c) => f.authority.executeAtomicApprovalClaim(r, c),
    };
    const strippedSvc = new InMemoryApprovalService({
      authorizationConsistency: strippedConsistency,
      tenantContextVerifier: () => aliceCtx,
    });
    const integrations = new InMemoryIntegrationRegistry();
    const spy = vi.fn(async () => ({ ok: true }));
    integrations.registerAdapter({
      providerId: "c6-adapter",
      mode: "mock",
      authMode: "none",
      capabilities: [{ id: "low-read", description: "read", requiredScopes: [], supportsIdempotency: false }],
      async health() {
        return { healthy: true, mode: "mock" };
      },
      execute: spy,
    });
    const strippedBroker = new SecureToolExecutionBroker({
      callerContextVerifier: f.boundary.verifier,
      toolRegistry: f.tools,
      authorizationService: f.authority.getAuthorizationService(),
      approvalPolicy: f.approvalPolicy,
      approvalService: strippedSvc,
      integrationRegistry: integrations,
      idempotencyStore: new InMemoryIdempotencyStore(),
    });
    expect(
      await strippedBroker.execute({
        tenantContext: aliceCtx,
        executionId: "exec-c6-e-stripped",
        toolId: "low-read",
        input: {},
        idempotencyKey: "k-c6-e-stripped",
      })
    ).toEqual({ status: "denied", reasonCode: "dispatch_linearization_unsupported" });
    expect(spy).not.toHaveBeenCalled();
  });

  it("Test F: policy denial never becomes requiresApproval=true and cannot be bypassed with an existing approval", async () => {
    const f = createCycle6Fixture();
    const aliceCtx = f.boundary.issueFromAuthenticationResult(
      await f.authUser("u_alice_tenant_a", "tenant_a")
    );
    const bobCtx = f.boundary.issueFromAuthenticationResult(
      await f.authUser("u_bob_tenant_a", "tenant_a")
    );
    const creator = f.approvalService.issueCreatorHandle(aliceCtx);

    const lowTool = f.tools.get("low-read")!;
    const highTool = f.tools.get("critical-op")!;

    // 1. Policy `require_approval` produces allowed: true, requiresApproval: true on low-risk tool
    await f.authority.addPolicyRule({
      tenantId: "tenant_a",
      rule: { id: "r-esc", effect: "require_approval", actions: ["tool.read"] },
    });
    const escalated = await f.approvalPolicy.evaluateRequirement(
      lowTool,
      aliceCtx,
      "tenant_a",
      undefined,
      "tool:low-read"
    );
    expect(escalated.allowed).toBe(true);
    expect(escalated.requiresApproval).toBe(true);

    // 2. Replace with `deny` -> DefaultApprovalPolicyEvaluator returns allowed: false, requiresApproval: false
    await f.authority.removePolicyRule("tenant_a", "r-esc");
    await f.authority.addPolicyRule({
      tenantId: "tenant_a",
      rule: { id: "r-deny-read", effect: "deny", actions: ["tool.read"], reason: "blocked_by_policy" },
    });
    const deniedEval = await f.approvalPolicy.evaluateRequirement(
      lowTool,
      aliceCtx,
      "tenant_a",
      undefined,
      "tool:low-read"
    );
    expect(deniedEval).toEqual({
      allowed: false,
      requiresApproval: false,
      reason: "permission_denied",
      policyIds: ["r-deny-read"],
    });
    expect(await f.approvalPolicy.requiresHumanApproval(lowTool, aliceCtx)).toBe(false);

    // 3. Even if an approval was previously approved for critical-op, a `deny` rule on tool.exec yields `denied` (never `approval_required` or `succeeded`)
    const { actionDigest } = computeCanonicalToolActionDigest({
      tenantId: "tenant_a",
      executionId: "exec-c6-f",
      actionRef: "critical-op",
      toolVersion: "1.0.0",
      resourceType: "tool:critical-op",
      riskLevel: "high_impact",
      sideEffectClass: "irreversible",
      actionInput: { op: "F" },
    });
    await f.approvalService.createRequest(
      {
        id: "apr-c6-f",
        tenantId: "tenant_a",
        executionId: "exec-c6-f",
        actionRef: "critical-op",
        actionDigest,
        requestedBy: "u_alice_tenant_a",
        assignedApproverIds: ["u_bob_tenant_a"],
        expiresAt: new Date(f.clockMs + 60_000).toISOString(),
      },
      creator
    );
    await f.approvalService.decide(bobCtx, {
      approvalId: "apr-c6-f",
      decision: "approve",
      expectedVersion: 1,
    });

    await f.authority.addPolicyRule({
      tenantId: "tenant_a",
      rule: { id: "r-deny-critical", effect: "deny", actions: ["tool.exec"], reason: "critical_frozen" },
    });
    const execSpy = vi.fn(async () => ({ ok: true }));
    const broker = f.makeBroker(execSpy);

    const highDeniedEval = await f.approvalPolicy.evaluateRequirement(
      highTool,
      aliceCtx,
      "tenant_a",
      undefined,
      "tool:critical-op"
    );
    expect(highDeniedEval.allowed).toBe(false);
    expect(highDeniedEval.requiresApproval).toBe(false);

    const deniedWithValidApproval = await broker.execute({
      tenantContext: aliceCtx,
      executionId: "exec-c6-f",
      toolId: "critical-op",
      input: { op: "F" },
      idempotencyKey: "k-c6-f",
      approvalRequestId: "apr-c6-f",
    });
    expect(deniedWithValidApproval).toEqual({ status: "denied", reasonCode: "permission_denied" });
    expect(execSpy).not.toHaveBeenCalled();

    const stored = f.approvalService.getForTenant("tenant_a", "apr-c6-f") as
      | (ApprovalRequest & { readonly executionClaimedAt?: string })
      | undefined;
    expect(stored?.executionClaimedAt).toBeUndefined();
  });

  it("Test G: substitution or tampering of permission, resource, tenant, risk, or MFA context between initial auth and final claim fails closed", async () => {
    const f = createCycle6Fixture({ extraTenants: ["tenant_b"] });
    const aliceCtx = f.boundary.issueFromAuthenticationResult(
      await f.authUser("u_alice_tenant_a", "tenant_a", "none")
    );
    const bobCtx = f.boundary.issueFromAuthenticationResult(
      await f.authUser("u_bob_tenant_a", "tenant_a", "verified")
    );
    const creator = f.approvalService.issueCreatorHandle(aliceCtx);

    const highTool = f.tools.get("critical-op")!;
    const lowTool = f.tools.get("low-read")!;

    const bindingCritical = buildToolActionBindingPin(highTool, {
      tenantId: "tenant_a",
      executionId: "exec-c6-g",
      resourceType: "tool:critical-op",
      resourceId: "res_g1",
      actionInput: { op: "G" },
    });
    const bindingLow = buildToolActionBindingPin(lowTool, {
      tenantId: "tenant_a",
      executionId: "exec-c6-g",
      resourceType: "tool:low-read",
      actionInput: { op: "G" },
    });

    const authCritical = buildToolExecutionAuthorizationContext({
      tenantContext: aliceCtx,
      action: "tool.exec",
      resourceType: "tool:critical-op",
      resourceId: "res_g1",
      resourceTenantId: "tenant_a",
      riskLevel: "high_impact",
      sideEffectClass: "irreversible",
      mfaAssurance: "none",
      attributes: { toolId: "critical-op", toolVersion: "1.0.0" },
      executionId: "exec-c6-g",
      toolBinding: bindingCritical,
    });
    const authSwappedLow = buildToolExecutionAuthorizationContext({
      tenantContext: aliceCtx,
      action: "tool.read",
      resourceType: "tool:low-read",
      resourceTenantId: "tenant_a",
      riskLevel: "read",
      sideEffectClass: "none",
      mfaAssurance: "verified",
      attributes: { toolId: "low-read", toolVersion: "1.0.0" },
      executionId: "exec-c6-g",
      toolBinding: bindingLow,
    });

    await f.approvalService.createRequest(
      {
        id: "apr-c6-g",
        tenantId: "tenant_a",
        executionId: "exec-c6-g",
        actionRef: "critical-op",
        actionDigest: bindingCritical.toolActionDigest,
        requestedBy: "u_alice_tenant_a",
        assignedApproverIds: ["u_bob_tenant_a"],
        expiresAt: new Date(f.clockMs + 60_000).toISOString(),
        toolBinding: bindingCritical,
      },
      creator
    );
    await f.approvalService.decide(bobCtx, {
      approvalId: "apr-c6-g",
      decision: "approve",
      expectedVersion: 1,
    });

    // 1. Immutability: frozen context rejects mutation
    expect(Object.isFrozen(authCritical)).toBe(true);
    expect(() => {
      (authCritical as unknown as { action: string }).action = "tool.read";
    }).toThrow(TypeError);

    // 2. Unsealed spread-clone / forged permission, resource, tenant, risk, or MFA fails validation & claimForExecution
    const forgedVariants: Array<{ label: string; forged: ToolExecutionAuthorizationContext }> = [
      { label: "permission", forged: { ...authCritical, action: "tool.read" } },
      { label: "resourceId", forged: { ...authCritical, resourceId: "res_other" } },
      { label: "resourceType", forged: { ...authCritical, resourceType: "tool:low-read" } },
      { label: "tenant", forged: { ...authCritical, resourceTenantId: "tenant_b" } },
      { label: "risk", forged: { ...authCritical, riskLevel: "read" } },
      { label: "mfa", forged: { ...authCritical, mfaAssurance: "verified" } },
    ];
    for (const v of forgedVariants) {
      expect(validateToolExecutionAuthorizationContext(v.forged).valid).toBe(false);
      const claimRes = await f.approvalService.claimForExecution({
        tenantId: "tenant_a",
        approvalId: "apr-c6-g",
        expectedActionDigest: bindingCritical.toolActionDigest,
        expectedExecutionId: "exec-c6-g",
        expectedToolBinding: bindingCritical,
        toolAuthorization: v.forged,
        claimId: `claim-forged-${v.label}`,
      });
      expect(claimRes).toEqual({ valid: false, reasonCode: "untrusted_tool_authorization_context" });
    }

    // 3. Swapping even a GENUINE sealed context for a weaker tool fails binding validation at claimForExecution
    const swappedClaim = await f.approvalService.claimForExecution({
      tenantId: "tenant_a",
      approvalId: "apr-c6-g",
      expectedActionDigest: bindingCritical.toolActionDigest,
      expectedExecutionId: "exec-c6-g",
      expectedToolBinding: bindingCritical,
      toolAuthorization: authSwappedLow,
      claimId: "claim-swapped-genuine",
    });
    expect(swappedClaim).toEqual({ valid: false, reasonCode: "tool_authorization_binding_mismatch" });

    // 4. Swapping sealed context between prepareApprovalClaimAuthorization and executeAtomicApprovalClaim fails closed
    const prep = await f.authority.prepareApprovalClaimAuthorization({
      tenantId: "tenant_a",
      approverId: "u_bob_tenant_a",
      approvalId: "apr-c6-g",
      requestedBy: "u_alice_tenant_a",
      correlationId: "exec-c6-g",
      requiredApproverRoles: [],
      nowMs: f.clockMs,
      toolAuthorization: authCritical,
    });
    expect(prep.allowed).toBe(true);
    if (!prep.allowed) {
      throw new Error("expected_prep_allowed");
    }
    const commitSpy = vi.fn(async () => ({ ok: true as const, value: "should_not_commit" }));
    const swappedCommit = await f.authority.executeAtomicApprovalClaim(
      {
        tenantId: "tenant_a",
        approverId: "u_bob_tenant_a",
        approvalId: "apr-c6-g",
        requestedBy: "u_alice_tenant_a",
        correlationId: "exec-c6-g",
        requiredApproverRoles: [],
        nowMs: f.clockMs,
        toolAuthorization: authSwappedLow,
        token: prep.token,
      },
      commitSpy
    );
    expect(swappedCommit).toMatchObject({
      committed: false,
      reasonCode: "authorization_context_substitution_rejected",
    });
    expect(commitSpy).not.toHaveBeenCalled();

    // Approval must still remain unclaimed!
    const stored = f.approvalService.getForTenant("tenant_a", "apr-c6-g") as
      | (ApprovalRequest & { readonly executionClaimedAt?: string })
      | undefined;
    expect(stored?.executionClaimedAt).toBeUndefined();
  });

  it("Test H: tenant isolation, SoD, revocation, policy revisions, single claim, idempotency, and mock mode remain intact under Cycle 6", async () => {
    const f = createCycle6Fixture({ extraTenants: ["tenant_b"] });
    const aliceA = f.boundary.issueFromAuthenticationResult(
      await f.authUser("u_alice_tenant_a", "tenant_a")
    );
    const bobA = f.boundary.issueFromAuthenticationResult(
      await f.authUser("u_bob_tenant_a", "tenant_a")
    );
    const aliceB = f.boundary.issueFromAuthenticationResult(
      await f.authUser("u_alice_tenant_b", "tenant_b")
    );
    const creatorA = f.approvalService.issueCreatorHandle(aliceA);

    // Tenant B denial on tool.exec & tool.read cannot affect Tenant A
    const rev = await f.authority.addPolicyRule({
      tenantId: "tenant_b",
      rule: { id: "deny-b-all", effect: "deny", actions: ["tool.exec", "tool.read"] },
    });
    expect(rev).toBe(2);

    const execSpy = vi.fn(async () => ({ done: "ok" }));
    const broker = f.makeBroker(execSpy);

    expect(
      await broker.execute({
        tenantContext: aliceB,
        executionId: "exec-c6-h-b",
        toolId: "low-read",
        input: {},
        idempotencyKey: "k-c6-h-b",
      })
    ).toEqual({ status: "denied", reasonCode: "permission_denied" });
    expect(execSpy).not.toHaveBeenCalled();

    const { actionDigest } = computeCanonicalToolActionDigest({
      tenantId: "tenant_a",
      executionId: "exec-c6-h-a",
      actionRef: "critical-op",
      toolVersion: "1.0.0",
      resourceType: "tool:critical-op",
      riskLevel: "high_impact",
      sideEffectClass: "irreversible",
      actionInput: { ok: 1 },
    });
    await f.approvalService.createRequest(
      {
        id: "apr-c6-h-a",
        tenantId: "tenant_a",
        executionId: "exec-c6-h-a",
        actionRef: "critical-op",
        actionDigest,
        requestedBy: "u_alice_tenant_a",
        assignedApproverIds: ["u_bob_tenant_a", "u_alice_tenant_a"],
        expiresAt: new Date(f.clockMs + 60_000).toISOString(),
      },
      creatorA
    );

    // SoD blocks self-approval
    await expect(
      f.approvalService.decide(aliceA, {
        approvalId: "apr-c6-h-a",
        decision: "approve",
        expectedVersion: 1,
      })
    ).rejects.toThrow("self_approval_forbidden");

    await f.approvalService.decide(bobA, {
      approvalId: "apr-c6-h-a",
      decision: "approve",
      expectedVersion: 1,
    });

    // Competing claims serialize single-claim; idempotency replay returns cached result once
    const first = await broker.execute({
      tenantContext: aliceA,
      executionId: "exec-c6-h-a",
      toolId: "critical-op",
      input: { ok: 1 },
      idempotencyKey: "k-c6-h-a",
      approvalRequestId: "apr-c6-h-a",
    });
    expect(first).toEqual({ status: "succeeded", mode: "mock", output: { done: "ok" } });
    expect(execSpy).toHaveBeenCalledTimes(1);

    // Single-claim enforcement blocks reusing consumed approval
    const reusedApproval = await broker.execute({
      tenantContext: aliceA,
      executionId: "exec-c6-h-a",
      toolId: "critical-op",
      input: { ok: 1 },
      idempotencyKey: "k-c6-h-a-2",
      approvalRequestId: "apr-c6-h-a",
    });
    expect(reusedApproval).toEqual({
      status: "denied",
      reasonCode: "approval_already_consumed",
    });
    expect(execSpy).toHaveBeenCalledTimes(1);

    // Non-approval key_required reversible write preserves atomic idempotency replay under dispatch linearization
    const firstRev = await broker.execute({
      tenantContext: aliceA,
      executionId: "exec-c6-h-rev",
      toolId: "rev-write",
      input: { step: 1 },
      idempotencyKey: "k-c6-h-rev",
    });
    expect(firstRev).toEqual({ status: "succeeded", mode: "mock", output: { done: "ok" } });
    expect(execSpy).toHaveBeenCalledTimes(2);

    const replayRev = await broker.execute({
      tenantContext: aliceA,
      executionId: "exec-c6-h-rev",
      toolId: "rev-write",
      input: { step: 1 },
      idempotencyKey: "k-c6-h-rev",
    });
    expect(replayRev).toEqual({
      status: "succeeded",
      mode: "mock",
      output: { done: "ok" },
      reasonCode: "idempotent_replay",
    });
    expect(execSpy).toHaveBeenCalledTimes(2);
  });
});
