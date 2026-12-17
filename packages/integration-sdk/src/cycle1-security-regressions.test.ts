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
import type { EntitlementServicePort, TenantContext } from "@niop/core-contracts";
import {
  InMemoryIdempotencyStore,
  InMemoryWorkflowDefinitionRegistry,
  InMemoryWorkflowState,
  ManagedWorkflowEngine,
  computeCanonicalActionDigest,
} from "@niop/workflow-sdk";
import {
  CoordinatedAuthorizationAuthority,
  InMemoryApprovalService,
  InMemoryIntegrationRegistry,
  InMemoryToolRegistry,
  MockIntegrationAdapter,
  SecureToolExecutionBroker,
  buildToolActionBindingPin,
  computeCanonicalToolActionDigest,
  createCompositeCallerContextVerifier,
  createTrustedBrokerCallerBoundary,
  createWorkflowToolBrokerBridge,
} from "./index.js";

function setupSecurityFixture(options: {
  readonly roles?: Array<{ id: string; permissions: string[] }>;
  readonly userRoles?: Record<string, string[]>;
  readonly clockMs?: number;
} = {}) {
  let clockMs = options.clockMs ?? Date.UTC(2026, 11, 16, 14, 0, 0);
  const nowIso = () => new Date(clockMs).toISOString();

  const authUser = async (actorId: string, tenantId: string) => {
    const provider = new ProviderNeutralIdentityProvider(
      "oidc-c1",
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
        provider: "oidc-c1",
        status: "active",
        mfaStatus: "verified",
      })
    );
    const pipeline = new IdentityAuthenticationPipeline({
      identityProvider: provider,
      externalIdentityResolver: new InMemoryExternalIdentityResolver([
        {
          id: `ext_${actorId}`,
          provider: "oidc-c1",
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

  const roleDefs = options.roles ?? [
    { id: "role_op", permissions: ["tool.exec"] },
    { id: "role_approver", permissions: ["approval.decide", "approval.revoke"] },
    { id: "role_senior_approver", permissions: ["approval.decide", "approval.revoke", "role.assign"] },
    { id: "role_member", permissions: ["tool.exec"] },
    { id: "role_revoker_only", permissions: ["approval.revoke"] },
  ];

  const userRolesMap: Record<string, string[]> = {
    u_alice: ["role_op"],
    u_bob: ["role_approver"],
    u_senior: ["role_approver", "role_senior_approver"],
    u_member: ["role_member"],
    u_revoker: ["role_revoker_only"],
    ...(options.userRoles ?? {}),
  };

  const boundary = createTrustedBrokerCallerBoundary();
  const auditSink = new InMemoryAuditSink();
  const authority = CoordinatedAuthorizationAuthority.fromBootstrapSeed(
    {
      permissions: [
        { id: "tool.exec", resource: "tool", action: "execute" },
        { id: "approval.decide", resource: "approval_request", action: "decide" },
        { id: "approval.revoke", resource: "approval_request", action: "revoke" },
        { id: "role.assign", resource: "role_assignment", action: "assign" },
      ],
      roles: roleDefs.map((r) => ({
        id: r.id,
        scope: "tenant" as const,
        tenantId: "tenant_a",
        name: r.id,
        description: r.id,
        isSystem: false,
        status: "active" as const,
      })),
      rolePermissions: roleDefs.flatMap((r) =>
        r.permissions.map((perm) => ({ roleId: r.id, permissionId: perm }))
      ),
      assignments: Object.entries(userRolesMap).flatMap(([userId, rIds]) =>
        rIds.map((roleId, idx) => ({
          id: `a_${userId}_${idx}`,
          tenantId: "tenant_a",
          userId,
          roleId,
          scopeType: "tenant" as const,
          assignedBy: "bootstrap",
          assignedAt: nowIso(),
        }))
      ),
      principals: [
        { actorId: "u_alice", status: "active" },
        { actorId: "u_bob", status: "active" },
        { actorId: "u_senior", status: "active" },
        { actorId: "u_member", status: "active" },
        { actorId: "u_revoker", status: "active" },
      ],
      memberships: [
        { tenantId: "tenant_a", actorId: "u_alice", status: "active" },
        { tenantId: "tenant_a", actorId: "u_bob", status: "active" },
        { tenantId: "tenant_a", actorId: "u_senior", status: "active" },
        { tenantId: "tenant_a", actorId: "u_member", status: "active" },
        { tenantId: "tenant_a", actorId: "u_revoker", status: "active" },
      ],
    },
    {
      nowMsProvider: () => clockMs,
    }
  );
  const rbac = authority.getRbacDirectory();
  const authService = authority.getAuthorizationService();

  const entitlementService: EntitlementServicePort = {
    async isEntitled(tenantId) {
      return tenantId === "tenant_a";
    },
    async getEntitlement() {
      return undefined;
    },
  };

  const approvalService = new InMemoryApprovalService({
    auditSink,
    authorizationConsistency: authority,
    tenantContextVerifier: (raw) => {
      const r = boundary.verifier.verify({
        tenantContext: raw as TenantContext,
        executionId: "apr-verify",
        toolId: "apr-verify",
        input: {},
        idempotencyKey: "apr-verify",
      });
      return r.verified ? r.tenantContext : undefined;
    },
    nowMsProvider: () => clockMs,
  });

  return {
    getClockMs: () => clockMs,
    advanceClock: (ms: number) => {
      clockMs += ms;
    },
    setApproverActive: async (active: boolean) => {
      await authority.updatePrincipalStatus("u_senior", active ? "active" : "deactivated");
    },
    authority,
    authUser,
    boundary,
    rbac,
    authService,
    entitlementService,
    auditSink,
    approvalService,
    nowIso,
  };
}

describe("M1-08 Corrective Cycle 1 Security Regressions (Findings 1-4)", () => {
  it("Finding 1: workflow approval pins exact M1-08 tool version, risk, side-effect class & resource type and rejects changes with 0 adapter calls", async () => {
    const f = setupSecurityFixture();
    const aliceCtx = f.boundary.issueFromAuthenticationResult(await f.authUser("u_alice", "tenant_a"));
    const bobCtx = f.boundary.issueFromAuthenticationResult(await f.authUser("u_bob", "tenant_a"));
    const aliceCreator = f.approvalService.issueCreatorHandle(aliceCtx);

    const wfDefReg = new InMemoryWorkflowDefinitionRegistry();
    wfDefReg.register({
      id: "wf-pin-flow",
      version: "1.0.0",
      owner: "ops",
      status: "approved",
      requiredCapabilities: [{ moduleId: "ops", capability: "run" }],
      requiredPermissions: ["tool.exec"],
      input: {},
      inputSchema: { type: "object", properties: {}, additionalProperties: false },
      outputSchema: {
        type: "object",
        required: ["ok"],
        properties: { ok: { type: "boolean" } },
        additionalProperties: false,
      },
      steps: [
        { id: "gate", type: "approval", requiresApproval: true },
        { id: "act", type: "tool", targetRef: "tool-pinned", idempotencyStrategy: "idempotency_key" },
        { id: "end", type: "end" },
      ],
      transitions: [
        { from: "gate", to: "act" },
        { from: "act", to: "end" },
      ],
      retryPolicy: {
        maxAttempts: 2,
        initialBackoffMs: 50,
        maxBackoffMs: 100,
        backoffMultiplier: 2,
        jitterRatio: 0,
        retryableErrorCodes: ["transient"],
      },
      timeoutPolicy: { maxDurationMs: 60_000, maxStepDurationMs: 15_000, maxWaitDurationMs: 30_000 },
      cancellationPolicy: { allowCancelWhenRunning: true, allowCancelWhenWaiting: true, compensationRequired: false },
      approvalPolicy: { required: true, highImpactActionsRequireApproval: true, bindActionDigest: true },
    });

    const executeSpy = vi.fn(async () => ({ ok: true }));
    const integrations = new InMemoryIntegrationRegistry();
    integrations.registerAdapter(
      new MockIntegrationAdapter({
        providerId: "mock-pinned",
        mode: "mock",
        authMode: "none",
        capabilities: [{ id: "ops:run", description: "run", requiredScopes: [], supportsIdempotency: true }],
        onExecute: executeSpy,
      })
    );

    const runWorkflowMutationCase = async (
      caseId: string,
      mutateAfterApproval: (deps: {
        tools: InMemoryToolRegistry;
        setResourceType: (rt: string) => void;
      }) => void,
      expectedErrorSubstring?: string
    ) => {
      const tools = new InMemoryToolRegistry();
      tools.register({
        id: "tool-pinned",
        version: "1.0.0",
        permission: "tool.exec",
        risk: "reversible_write",
        requiresApproval: true,
        sideEffectClass: "reversible",
        requiredCapability: "ops:run",
        idempotencyMode: "key_required",
        adapterRef: "mock-pinned",
        lifecycleStatus: "enabled",
      });
      const v1Tool = tools.get("tool-pinned", "1.0.0")!;

      let activeResourceType = "resource:v1";
      const wfState = new InMemoryWorkflowState(f.nowIso);
      const bridge = createWorkflowToolBrokerBridge({
        workflowState: wfState,
        resolveInitiatingActor: () => ({ actorId: "u_alice", mfaStatus: "verified" }),
        resolveModuleCapability: () => ({ moduleId: "ops", capability: "run" }),
      });
      const broker = new SecureToolExecutionBroker({
        callerContextVerifier: createCompositeCallerContextVerifier([
          f.boundary.verifier,
          bridge.callerContextVerifier,
        ]),
        toolRegistry: tools,
        authorizationService: f.authService,
        entitlementService: f.entitlementService,
        requireEntitlement: true,
        approvalService: f.approvalService,
        integrationRegistry: integrations,
        resourceResolver: {
          async resolve(resIn) {
            return {
              allowed: true,
              resourceTenantId: resIn.tenantContext.tenantId,
              resourceType: activeResourceType,
            };
          },
        },
        idempotencyStore: new InMemoryIdempotencyStore(f.nowIso),
        auditSink: f.auditSink,
        nowMsProvider: f.getClockMs,
      });

      const engine = new ManagedWorkflowEngine({
        definitionRegistry: wfDefReg,
        workflowState: wfState,
        idempotencyStore: new InMemoryIdempotencyStore(f.nowIso),
        toolBroker: bridge.bindBroker(broker),
        approvalVerifier: f.approvalService.toWorkflowApprovalVerifier({ stepIdResolver: () => "gate" }),
        nowMsProvider: f.getClockMs,
      });

      const payload = { op: caseId };
      const started = await engine.start("tenant_a", "wf-pin-flow", {}, `k-${caseId}`, `c-${caseId}`);
      await engine.advanceStep("tenant_a", started.id, {
        toolId: "tool-pinned",
        resourceId: `res_${caseId}`,
        stepOutput: payload,
      });
      const { actionDigest } = computeCanonicalActionDigest({
        tenantId: "tenant_a",
        executionId: started.id,
        workflowId: "wf-pin-flow",
        workflowVersion: "1.0.0",
        stepId: "gate",
        toolId: "tool-pinned",
        resourceId: `res_${caseId}`,
        actionInput: payload,
      });

      await f.approvalService.createRequest(
        {
          id: `apr-${caseId}`,
          tenantId: "tenant_a",
          executionId: started.id,
          actionRef: "gate",
          actionDigest,
          requestedBy: "u_alice",
          assignedApproverIds: ["u_bob"],
          expiresAt: new Date(f.getClockMs() + 60_000).toISOString(),
          toolBinding:
            caseId === "missing_pin"
              ? undefined
              : buildToolActionBindingPin(v1Tool, {
                  tenantId: "tenant_a",
                  executionId: started.id,
                  resourceType: "resource:v1",
                  resourceId: `res_${caseId}`,
                  actionInput: payload,
                }),
        },
        aliceCreator
      );
      await f.approvalService.decide(bobCtx, {
        approvalId: `apr-${caseId}`,
        decision: "approve",
        expectedVersion: 1,
      });
      await engine.resumeAfterApproval("tenant_a", started.id, `apr-${caseId}`, true);
      await engine.advanceStep("tenant_a", started.id, {
        toolId: "tool-pinned",
        resourceId: `res_${caseId}`,
        stepOutput: payload,
      });

      mutateAfterApproval({
        tools,
        setResourceType: (rt) => {
          activeResourceType = rt;
        },
      });

      const stepCall = engine.advanceStep("tenant_a", started.id, {
        toolId: "tool-pinned",
        resourceId: `res_${caseId}`,
        stepOutput: payload,
      });
      if (expectedErrorSubstring) {
        await expect(stepCall).rejects.toThrow(expectedErrorSubstring);
      } else {
        const res = await stepCall;
        expect(res.status).toBe("completed");
      }
    };

    // 1. Version 1.0.0 approved, then 2.0.0 registered and becomes active -> blocked
    await runWorkflowMutationCase(
      "ver2",
      ({ tools }) => {
        tools.register({
          id: "tool-pinned",
          version: "2.0.0",
          permission: "tool.exec",
          risk: "reversible_write",
          requiresApproval: true,
          sideEffectClass: "reversible",
          requiredCapability: "ops:run",
          idempotencyMode: "key_required",
          adapterRef: "mock-pinned",
          lifecycleStatus: "enabled",
        });
      },
      "approval_tool_binding_mismatch"
    );

    // 2. Risk classification changed after approval -> blocked
    await runWorkflowMutationCase(
      "risk",
      ({ tools }) => {
        tools.register({
          id: "tool-pinned",
          version: "1.1.0",
          permission: "tool.exec",
          risk: "high_impact",
          requiresApproval: true,
          sideEffectClass: "reversible",
          requiredCapability: "ops:run",
          idempotencyMode: "key_required",
          adapterRef: "mock-pinned",
          lifecycleStatus: "enabled",
        });
      },
      "approval_tool_binding_mismatch"
    );

    // 3. Side-effect classification changed after approval -> blocked
    await runWorkflowMutationCase(
      "sidefx",
      ({ tools }) => {
        tools.register({
          id: "tool-pinned",
          version: "1.2.0",
          permission: "tool.exec",
          risk: "reversible_write",
          requiresApproval: true,
          sideEffectClass: "irreversible",
          requiredCapability: "ops:run",
          idempotencyMode: "key_required",
          adapterRef: "mock-pinned",
          lifecycleStatus: "enabled",
        });
      },
      "approval_tool_binding_mismatch"
    );

    // 4. Resource type changed after approval -> blocked
    await runWorkflowMutationCase(
      "rtype",
      ({ setResourceType }) => {
        setResourceType("resource:v2-elevated");
      },
      "approval_tool_binding_mismatch"
    );

    // 5. Workflow approval without M1-08 tool pin fails closed
    await runWorkflowMutationCase("missing_pin", () => undefined, "approval_tool_binding_missing");

    expect(executeSpy).not.toHaveBeenCalled();

    // 6. Unmodified v1.0.0 / reversible / resource:v1 succeeds cleanly once
    await runWorkflowMutationCase("valid_v1", () => undefined);
    expect(executeSpy).toHaveBeenCalledTimes(1);
  });

  it("Finding 2: fail-closed approval authorization, trusted request creation, tool approverRoles & revocation policy", async () => {
    const f = setupSecurityFixture();

    // 1. Missing verifier/consistency or uncoordinated store injection fails closed at construction
    expect(
      () =>
        new InMemoryApprovalService({
          authorizationConsistency: f.authority,
        } as never)
    ).toThrow("tenant_context_verifier_required");
    expect(
      () =>
        new InMemoryApprovalService({
          tenantContextVerifier: () => undefined,
        } as never)
    ).toThrow("authorization_consistency_required");
    const rogueRbac = new InMemoryRbacDirectory();
    const rogueAuthService = new RbacAuthorizationService({ rbac: rogueRbac });
    expect(
      () =>
        new InMemoryApprovalService({
          tenantContextVerifier: () => undefined,
          authorizationConsistency: f.authority,
          authorizationService: rogueAuthService,
        } as never)
    ).toThrow("uncoordinated_authority_source_rejected");
    expect(
      () =>
        new InMemoryApprovalService({
          tenantContextVerifier: () => undefined,
          authorizationConsistency: f.authority,
          rbacDirectory: rogueRbac,
        } as never)
    ).toThrow("uncoordinated_authority_source_rejected");
    expect(
      () =>
        CoordinatedAuthorizationAuthority.createBootstrap({
          rbacDirectory: rogueRbac,
        } as never)
    ).toThrow("uncoordinated_authority_source_rejected");

    const aliceCtx = f.boundary.issueFromAuthenticationResult(await f.authUser("u_alice", "tenant_a"));
    const bobCtx = f.boundary.issueFromAuthenticationResult(await f.authUser("u_bob", "tenant_a"));
    const seniorCtx = f.boundary.issueFromAuthenticationResult(await f.authUser("u_senior", "tenant_a"));
    const memberCtx = f.boundary.issueFromAuthenticationResult(await f.authUser("u_member", "tenant_a"));
    const revokerCtx = f.boundary.issueFromAuthenticationResult(await f.authUser("u_revoker", "tenant_a"));
    const eveCtx = f.boundary.issueFromAuthenticationResult(await f.authUser("u_eve", "tenant_b"));

    const { actionDigest } = computeCanonicalToolActionDigest({
      tenantId: "tenant_a",
      executionId: "exec-f2",
      actionRef: "high-tool",
      toolVersion: "1.0.0",
      resourceType: "tool:high-tool",
      resourceId: "res-f2",
      riskLevel: "high_impact",
      sideEffectClass: "irreversible",
      actionInput: { x: 1 },
    });

    // 2. Untrusted/forged createRequest rejected
    await expect(
      f.approvalService.createRequest({
        id: "apr-f2-forged",
        tenantId: "tenant_a",
        executionId: "exec-f2",
        actionRef: "high-tool",
        actionDigest,
        requestedBy: "u_alice",
        assignedApproverIds: ["u_bob"],
        expiresAt: new Date(f.getClockMs() + 60_000).toISOString(),
      })
    ).rejects.toThrow("untrusted_approval_request_creator");

    const aliceCreator = f.approvalService.issueCreatorHandle(aliceCtx);
    await expect(
      f.approvalService.createRequest(
        {
          id: "apr-f2-forged-actor",
          tenantId: "tenant_a",
          executionId: "exec-f2",
          actionRef: "high-tool",
          actionDigest,
          requestedBy: "u_someone_else",
          assignedApproverIds: ["u_bob"],
          expiresAt: new Date(f.getClockMs() + 60_000).toISOString(),
        },
        aliceCreator
      )
    ).rejects.toThrow("forged_requester_identity");

    // 3. Create approval requiring specific role "role_senior_approver" and assigning Bob + Senior
    await f.approvalService.createRequest(
      {
        id: "apr-f2-1",
        tenantId: "tenant_a",
        executionId: "exec-f2",
        actionRef: "high-tool",
        actionDigest,
        requestedBy: "u_alice",
        assignedApproverIds: ["u_bob", "u_senior", "u_member", "u_alice"],
        requiredApproverRoles: ["role_senior_approver"],
        expiresAt: new Date(f.getClockMs() + 60_000).toISOString(),
      },
      aliceCreator
    );

    // Forged plain object context cannot approve or revoke
    const plainForged: TenantContext = {
      tenantId: "tenant_a",
      actorId: "u_senior",
      roles: ["role_senior_approver"],
      channel: "web",
      correlationId: "corr-forged",
    };
    await expect(
      f.approvalService.decide(plainForged, { approvalId: "apr-f2-1", decision: "approve", expectedVersion: 1 })
    ).rejects.toThrow("unverified_actor_context");
    await expect(
      f.approvalService.revokeOrCancel(plainForged, "apr-f2-1", "forged")
    ).rejects.toThrow("unverified_actor_context");

    // Cross-tenant Eve cannot approve or revoke
    await expect(
      f.approvalService.decide(eveCtx, { approvalId: "apr-f2-1", decision: "approve", expectedVersion: 1 })
    ).rejects.toThrow("approval_not_found");
    await expect(
      f.approvalService.revokeOrCancel(eveCtx, "apr-f2-1", "cross_tenant")
    ).rejects.toThrow("approval_not_found");

    // Assigned user u_bob WITHOUT tool-specific role_senior_approver cannot approve
    await expect(
      f.approvalService.decide(bobCtx, { approvalId: "apr-f2-1", decision: "approve", expectedVersion: 1 })
    ).rejects.toThrow("missing_required_approver_role");

    // Authenticated member u_member without RBAC approval.revoke cannot revoke
    await expect(
      f.approvalService.revokeOrCancel(memberCtx, "apr-f2-1", "unauthorized_member")
    ).rejects.toThrow("missing_permission");

    // User u_revoker WITH approval.revoke RBAC permission but NO admin/assigned relationship cannot revoke
    await expect(
      f.approvalService.revokeOrCancel(revokerCtx, "apr-f2-1", "unassigned_non_admin")
    ).rejects.toThrow("revocation_actor_not_authorized");

    // Unassigned actor cannot approve (create separate request not assigning u_senior)
    await f.approvalService.createRequest(
      {
        id: "apr-f2-unassigned",
        tenantId: "tenant_a",
        executionId: "exec-f2-u",
        actionRef: "high-tool",
        actionDigest,
        requestedBy: "u_alice",
        assignedApproverIds: ["u_bob"],
        expiresAt: new Date(f.getClockMs() + 60_000).toISOString(),
      },
      aliceCreator
    );
    await expect(
      f.approvalService.decide(seniorCtx, {
        approvalId: "apr-f2-unassigned",
        decision: "approve",
        expectedVersion: 1,
      })
    ).rejects.toThrow("approver_not_assigned");

    // Self-approval blocked cleanly even if listed in assignedApproverIds & delegated role_senior_approver
    const seniorAuthRes = await f.authUser("u_senior", "tenant_a");
    await f.authority.assignRole(
      {
        id: "a_alice_sr_temp",
        tenantId: "tenant_a",
        userId: "u_alice",
        roleId: "role_senior_approver",
        scopeType: "tenant",
        assignedBy: "u_senior",
        assignedAt: f.nowIso(),
      },
      deriveAssignRoleActorContext(seniorAuthRes),
      f.getClockMs()
    );
    await expect(
      f.approvalService.decide(aliceCtx, { approvalId: "apr-f2-1", decision: "approve", expectedVersion: 1 })
    ).rejects.toThrow("self_approval_forbidden");
    await f.authority.revokeRoleAssignment("tenant_a", "a_alice_sr_temp");

    // Status untouched ("pending") throughout all denied attempts
    expect(f.approvalService.getForTenant("tenant_a", "apr-f2-1")?.status).toBe("pending");

    // Valid assigned senior approver approves cleanly
    const approved = await f.approvalService.decide(seniorCtx, {
      approvalId: "apr-f2-1",
      decision: "approve",
      expectedVersion: 1,
    });
    expect(approved.status).toBe("approved");

    // Authorized assigned approver u_bob WITH approval.revoke RBAC revokes cleanly
    const revoked = await f.approvalService.revokeOrCancel(bobCtx, "apr-f2-1", "authorized_revoke");
    expect(revoked.status).toBe("cancelled");
  });

  it("Finding 3: atomic execution-claim deterministically excludes concurrent revocation, expiry, and approver deactivation/role removal", async () => {
    const setupBarrierCase = async () => {
      const f = setupSecurityFixture();
      const aliceCtx = f.boundary.issueFromAuthenticationResult(await f.authUser("u_alice", "tenant_a"));
      const seniorCtx = f.boundary.issueFromAuthenticationResult(await f.authUser("u_senior", "tenant_a"));
      const creator = f.approvalService.issueCreatorHandle(aliceCtx);

      const tools = new InMemoryToolRegistry();
      tools.register({
        id: "claim-tool",
        version: "1.0.0",
        permission: "tool.exec",
        risk: "high_impact",
        requiresApproval: true,
        sideEffectClass: "irreversible",
        idempotencyMode: "key_required",
        approvalPolicy: { required: true, allowSelfApproval: false, approverRoles: ["role_senior_approver"] },
        adapterRef: "barrier-adapter",
        lifecycleStatus: "enabled",
      });

      const { actionDigest } = computeCanonicalToolActionDigest({
        tenantId: "tenant_a",
        executionId: "exec-c3",
        actionRef: "claim-tool",
        toolVersion: "1.0.0",
        resourceType: "tool:claim-tool",
        riskLevel: "high_impact",
        sideEffectClass: "irreversible",
        actionInput: { op: 1 },
      });
      await f.approvalService.createRequest(
        {
          id: "apr-c3",
          tenantId: "tenant_a",
          executionId: "exec-c3",
          actionRef: "claim-tool",
          actionDigest,
          requestedBy: "u_alice",
          assignedApproverIds: ["u_senior"],
          requiredApproverRoles: ["role_senior_approver"],
          expiresAt: new Date(f.getClockMs() + 60_000).toISOString(),
        },
        creator
      );
      await f.approvalService.decide(seniorCtx, {
        approvalId: "apr-c3",
        decision: "approve",
        expectedVersion: 1,
      });

      return { f, aliceCtx, seniorCtx, tools };
    };

    // 1. Revocation wins during paused pre-dispatch health check -> claim fails, 0 adapter calls
    {
      const { f, aliceCtx, seniorCtx, tools } = await setupBarrierCase();
      let enteredHealth!: () => void;
      const healthEntered = new Promise<void>((r) => { enteredHealth = r; });
      let releaseHealth!: () => void;
      const healthRelease = new Promise<void>((r) => { releaseHealth = r; });
      const execSpy = vi.fn(async () => ({ ok: true }));

      const integrations = new InMemoryIntegrationRegistry();
      integrations.registerAdapter({
        providerId: "barrier-adapter",
        mode: "mock",
        authMode: "none",
        capabilities: [{ id: "claim-tool", description: "claim", requiredScopes: [], supportsIdempotency: true }],
        async health() {
          enteredHealth();
          await healthRelease;
          return { healthy: true, mode: "mock" };
        },
        execute: execSpy,
      });

      const broker = new SecureToolExecutionBroker({
        callerContextVerifier: f.boundary.verifier,
        toolRegistry: tools,
        authorizationService: f.authService,
        approvalService: f.approvalService,
        integrationRegistry: integrations,
        idempotencyStore: new InMemoryIdempotencyStore(f.nowIso),
        nowMsProvider: f.getClockMs,
      });

      const runPromise = broker.execute({
        tenantContext: aliceCtx,
        executionId: "exec-c3",
        toolId: "claim-tool",
        input: { op: 1 },
        idempotencyKey: "k-c3-1",
        approvalRequestId: "apr-c3",
      });
      await healthEntered;
      await f.approvalService.revokeOrCancel(seniorCtx, "apr-c3", "revoked_mid_flight");
      releaseHealth();

      const res = await runPromise;
      expect(res).toEqual({ status: "denied", reasonCode: "approval_revoked" });
      expect(execSpy).not.toHaveBeenCalled();
    }

    // 2. Opposite ordering: execution claim commits first, concurrent revoke inside adapter.execute fails closed
    {
      const { f, aliceCtx, seniorCtx, tools } = await setupBarrierCase();
      let enteredExec!: () => void;
      const execEntered = new Promise<void>((r) => { enteredExec = r; });
      let releaseExec!: () => void;
      const execRelease = new Promise<void>((r) => { releaseExec = r; });
      const execSpy = vi.fn(async () => {
        enteredExec();
        await execRelease;
        return { ok: true };
      });

      const integrations = new InMemoryIntegrationRegistry();
      integrations.registerAdapter({
        providerId: "barrier-adapter",
        mode: "mock",
        authMode: "none",
        capabilities: [{ id: "claim-tool", description: "claim", requiredScopes: [], supportsIdempotency: true }],
        async health() {
          return { healthy: true, mode: "mock" };
        },
        execute: execSpy,
      });

      const broker = new SecureToolExecutionBroker({
        callerContextVerifier: f.boundary.verifier,
        toolRegistry: tools,
        authorizationService: f.authService,
        approvalService: f.approvalService,
        integrationRegistry: integrations,
        idempotencyStore: new InMemoryIdempotencyStore(f.nowIso),
        nowMsProvider: f.getClockMs,
      });

      const runPromise = broker.execute({
        tenantContext: aliceCtx,
        executionId: "exec-c3",
        toolId: "claim-tool",
        input: { op: 1 },
        idempotencyKey: "k-c3-2",
        approvalRequestId: "apr-c3",
      });
      await execEntered;

      await expect(
        f.approvalService.revokeOrCancel(seniorCtx, "apr-c3", "too_late_already_claimed")
      ).rejects.toThrow("approval_already_claimed_for_execution");

      releaseExec();
      const res = await runPromise;
      expect(res).toEqual({ status: "succeeded", mode: "mock", output: { ok: true } });
      expect(execSpy).toHaveBeenCalledTimes(1);
      expect(f.approvalService.getForTenant("tenant_a", "apr-c3")?.status).toBe("approved");
    }

    // 3. Expiry and Approver Deactivation/Role Revocation during paused pre-dispatch window -> 0 invocations
    for (const mode of ["expire", "deactivate", "revoke_role"] as const) {
      const { f, aliceCtx, tools } = await setupBarrierCase();
      let enteredHealth!: () => void;
      const healthEntered = new Promise<void>((r) => { enteredHealth = r; });
      let releaseHealth!: () => void;
      const healthRelease = new Promise<void>((r) => { releaseHealth = r; });
      const execSpy = vi.fn(async () => ({ ok: true }));

      const integrations = new InMemoryIntegrationRegistry();
      integrations.registerAdapter({
        providerId: "barrier-adapter",
        mode: "mock",
        authMode: "none",
        capabilities: [{ id: "claim-tool", description: "claim", requiredScopes: [], supportsIdempotency: true }],
        async health() {
          enteredHealth();
          await healthRelease;
          return { healthy: true, mode: "mock" };
        },
        execute: execSpy,
      });

      const broker = new SecureToolExecutionBroker({
        callerContextVerifier: f.boundary.verifier,
        toolRegistry: tools,
        authorizationService: f.authService,
        approvalService: f.approvalService,
        integrationRegistry: integrations,
        idempotencyStore: new InMemoryIdempotencyStore(f.nowIso),
        nowMsProvider: f.getClockMs,
      });

      const runPromise = broker.execute({
        tenantContext: aliceCtx,
        executionId: "exec-c3",
        toolId: "claim-tool",
        input: { op: 1 },
        idempotencyKey: `k-c3-${mode}`,
        approvalRequestId: "apr-c3",
      });
      await healthEntered;

      if (mode === "expire") {
        f.advanceClock(70_000);
      } else if (mode === "deactivate") {
        await f.setApproverActive(false);
      } else {
        await f.authority.revokeRoleAssignment("tenant_a", "a_u_senior_1");
      }
      releaseHealth();

      const res = await runPromise;
      expect(res).toEqual({
        status: "denied",
        reasonCode:
          mode === "expire"
            ? "approval_expired"
            : mode === "deactivate"
              ? "approver_inactive_or_revoked"
              : "missing_required_approver_role",
      });
      expect(execSpy).not.toHaveBeenCalled();
    }
  });

  it("Finding 4: enforces adapter supportsIdempotency, blocks ambiguous timeout retries unless reconciled, and preserves safe read behavior", async () => {
    const f = setupSecurityFixture();
    const aliceCtx = f.boundary.issueFromAuthenticationResult(await f.authUser("u_alice", "tenant_a"));
    const integrations = new InMemoryIntegrationRegistry();
    const tools = new InMemoryToolRegistry();
    const idempotencyStore = new InMemoryIdempotencyStore(f.nowIso);

    // 1. Side-effecting tool + adapter capability supportsIdempotency: false -> rejected, 0 calls
    const noIdempSpy = vi.fn(async () => ({ ok: true }));
    integrations.registerAdapter(
      new MockIntegrationAdapter({
        providerId: "no-idemp-erp",
        mode: "mock",
        authMode: "none",
        capabilities: [{ id: "op:write", description: "write", requiredScopes: [], supportsIdempotency: false }],
        onExecute: noIdempSpy,
      })
    );
    tools.register({
      id: "unsafe-write",
      version: "1.0.0",
      permission: "tool.exec",
      risk: "reversible_write",
      requiresApproval: false,
      sideEffectClass: "reversible",
      requiredCapability: "op:write",
      idempotencyMode: "key_required",
      adapterRef: "no-idemp-erp",
      lifecycleStatus: "enabled",
    });

    // 2. Ambiguous timeout on key_required tool -> reservation NOT retryable, retry blocked (no duplicate)
    let timeoutAdapterCalls = 0;
    const timeoutKeys: string[] = [];
    integrations.registerAdapter(
      new MockIntegrationAdapter({
        providerId: "slow-idemp-erp",
        mode: "mock",
        authMode: "none",
        capabilities: [{ id: "op:slow", description: "slow", requiredScopes: [], supportsIdempotency: true }],
        onExecute: (_cap, _in, _ctx, key) => {
          timeoutAdapterCalls += 1;
          timeoutKeys.push(key);
          return new Promise(() => {
            // continues hanging past timeout
          });
        },
      })
    );
    tools.register({
      id: "slow-write",
      version: "1.0.0",
      permission: "tool.exec",
      risk: "reversible_write",
      requiresApproval: false,
      sideEffectClass: "reversible",
      requiredCapability: "op:slow",
      idempotencyMode: "key_required",
      timeoutMs: 200,
      adapterRef: "slow-idemp-erp",
      lifecycleStatus: "enabled",
    });

    // 3. Read-only tool preserves safe retry behavior after timeout
    let readTimeoutAttempt = 0;
    integrations.registerAdapter(
      new MockIntegrationAdapter({
        providerId: "read-erp",
        mode: "mock",
        authMode: "none",
        capabilities: [{ id: "op:read", description: "read", requiredScopes: [], supportsIdempotency: false }],
        onExecute: async () => {
          readTimeoutAttempt += 1;
          if (readTimeoutAttempt === 1) {
            return new Promise(() => {});
          }
          return { rows: 5 };
        },
      })
    );
    tools.register({
      id: "safe-read",
      version: "1.0.0",
      permission: "tool.exec",
      risk: "read",
      requiresApproval: false,
      sideEffectClass: "none",
      requiredCapability: "op:read",
      idempotencyMode: "none",
      timeoutMs: 100,
      adapterRef: "read-erp",
      lifecycleStatus: "enabled",
    });

    // 4. Reconciled tool without adapter.reconcile rejected; with reconcile verifies before retry
    integrations.registerAdapter(
      new MockIntegrationAdapter({
        providerId: "no-rec-erp",
        mode: "mock",
        authMode: "none",
        capabilities: [{ id: "op:rec-missing", description: "rec", requiredScopes: [], supportsIdempotency: true }],
      })
    );
    tools.register({
      id: "rec-missing-tool",
      version: "1.0.0",
      permission: "tool.exec",
      risk: "reversible_write",
      requiresApproval: false,
      sideEffectClass: "reversible",
      requiredCapability: "op:rec-missing",
      idempotencyMode: "reconciled",
      adapterRef: "no-rec-erp",
      lifecycleStatus: "enabled",
    });

    let recExecCount = 0;
    let reconcileMode: "unknown" | "applied" | "not_applied" = "unknown";
    let reconcileCalls = 0;
    const recExecKeys: string[] = [];
    integrations.registerAdapter(
      new MockIntegrationAdapter({
        providerId: "rec-erp",
        mode: "mock",
        authMode: "none",
        capabilities: [{ id: "op:rec", description: "rec", requiredScopes: [], supportsIdempotency: true }],
        onExecute: async (_cap, _in, _ctx, key) => {
          recExecCount += 1;
          recExecKeys.push(key);
          if (recExecCount === 1) {
            return new Promise(() => {}); // initial timeout
          }
          return { settledAfterReconcile: true };
        },
        onReconcile: async () => {
          reconcileCalls += 1;
          if (reconcileMode === "applied") {
            return { status: "applied", output: { reconciledExisting: true } };
          }
          if (reconcileMode === "not_applied") {
            return { status: "not_applied" };
          }
          return { status: "unknown", reasonCode: "remote_status_ambiguous" };
        },
      })
    );
    tools.register({
      id: "rec-write",
      version: "1.0.0",
      permission: "tool.exec",
      risk: "reversible_write",
      requiresApproval: false,
      sideEffectClass: "reversible",
      requiredCapability: "op:rec",
      idempotencyMode: "reconciled",
      timeoutMs: 150,
      adapterRef: "rec-erp",
      lifecycleStatus: "enabled",
    });

    const broker = new SecureToolExecutionBroker({
      callerContextVerifier: f.boundary.verifier,
      toolRegistry: tools,
      authorizationService: f.authService,
      approvalService: f.approvalService,
      integrationRegistry: integrations,
      idempotencyStore,
      auditSink: f.auditSink,
      nowMsProvider: f.getClockMs,
    });

    // Reject supportsIdempotency: false -> 0 calls
    expect(
      await broker.execute({
        tenantContext: aliceCtx,
        executionId: "e-1",
        toolId: "unsafe-write",
        input: { n: 1 },
        idempotencyKey: "k-unsafe",
      })
    ).toEqual({ status: "denied", reasonCode: "adapter_idempotency_not_supported" });
    expect(noIdempSpy).not.toHaveBeenCalled();

    // Reject reconciled tool missing reconcile() -> 0 calls
    expect(
      await broker.execute({
        tenantContext: aliceCtx,
        executionId: "e-rec-miss",
        toolId: "rec-missing-tool",
        input: { n: 1 },
        idempotencyKey: "k-rec-miss",
      })
    ).toEqual({ status: "denied", reasonCode: "adapter_reconciliation_not_supported" });

    vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout"] });
    try {
      // Ambiguous timeout -> reservation NOT retryable, retry blocked with 0 duplicate calls
      const slowP = broker.execute({
        tenantContext: aliceCtx,
        executionId: "e-slow",
        toolId: "slow-write",
        input: { amt: 10 },
        idempotencyKey: "k-ambig-1",
      });
      await vi.advanceTimersByTimeAsync(200);
      expect(await slowP).toEqual({
        status: "failed",
        mode: "mock",
        reasonCode: "tool_timeout_exceeded:slow-write",
      });
      const rec = await idempotencyStore.lookup("tenant_a", "tool:slow-write@1.0.0", "k-ambig-1");
      expect(rec?.status).toBe("failed");
      expect(rec?.retryable).toBe(false);

      expect(
        await broker.execute({
          tenantContext: aliceCtx,
          executionId: "e-slow",
          toolId: "slow-write",
          input: { amt: 10 },
          idempotencyKey: "k-ambig-1",
        })
      ).toEqual({ status: "failed", reasonCode: "idempotency_conflict" });
      expect(timeoutAdapterCalls).toBe(1);

      // Reconciled workflow: timeout -> unknown fails closed -> applied returns without extra exec -> not_applied allows retry with same key
      const r1P = broker.execute({
        tenantContext: aliceCtx,
        executionId: "e-rec-1",
        toolId: "rec-write",
        input: { item: "x" },
        idempotencyKey: "k-rec-applied",
      });
      await vi.advanceTimersByTimeAsync(150);
      expect((await r1P).reasonCode).toBe("tool_timeout_exceeded:rec-write");
      expect(recExecCount).toBe(1);

      reconcileMode = "unknown";
      expect(
        await broker.execute({
          tenantContext: aliceCtx,
          executionId: "e-rec-1",
          toolId: "rec-write",
          input: { item: "x" },
          idempotencyKey: "k-rec-applied",
        })
      ).toEqual({ status: "failed", reasonCode: "remote_status_ambiguous" });
      expect(recExecCount).toBe(1);

      reconcileMode = "applied";
      expect(
        await broker.execute({
          tenantContext: aliceCtx,
          executionId: "e-rec-1",
          toolId: "rec-write",
          input: { item: "x" },
          idempotencyKey: "k-rec-applied",
        })
      ).toEqual({
        status: "succeeded",
        mode: "mock",
        output: { reconciledExisting: true },
        reasonCode: "reconciled_completed",
      });
      expect(recExecCount).toBe(1); // Still 1! Zero duplicate execution

      // Separate execution where reconcile proves not_applied -> retries using same key
      const r2P = broker.execute({
        tenantContext: aliceCtx,
        executionId: "e-rec-2",
        toolId: "rec-write",
        input: { item: "y" },
        idempotencyKey: "k-rec-not-applied",
      });
      await vi.advanceTimersByTimeAsync(150);
      await r2P;
      expect(recExecCount).toBe(2);

      // Let's also verify reconcile "not_applied" on a fresh key whose attempt hangs via explicit test spy:
      let recAttemptForNotApplied = 0;
      integrations.registerAdapter(
        new MockIntegrationAdapter({
          providerId: "rec-retry-erp",
          mode: "mock",
          authMode: "none",
          capabilities: [{ id: "op:rec2", description: "rec2", requiredScopes: [], supportsIdempotency: true }],
          onExecute: async (_c, _i, _ctx, key) => {
            recAttemptForNotApplied += 1;
            recExecKeys.push(key);
            if (recAttemptForNotApplied === 1) {
              return new Promise(() => {});
            }
            return { retriedAfterReconcile: true };
          },
          onReconcile: async () => ({ status: "not_applied" }),
        })
      );
      tools.register({
        id: "rec-write-2",
        version: "1.0.0",
        permission: "tool.exec",
        risk: "reversible_write",
        requiresApproval: false,
        sideEffectClass: "reversible",
        requiredCapability: "op:rec2",
        idempotencyMode: "reconciled",
        timeoutMs: 150,
        adapterRef: "rec-retry-erp",
        lifecycleStatus: "enabled",
      });
      const rNA1 = broker.execute({
        tenantContext: aliceCtx,
        executionId: "e-rec-3",
        toolId: "rec-write-2",
        input: { item: "z" },
        idempotencyKey: "k-stable-na",
      });
      await vi.advanceTimersByTimeAsync(150);
      expect((await rNA1).reasonCode).toBe("tool_timeout_exceeded:rec-write-2");

      const rNA2 = await broker.execute({
        tenantContext: aliceCtx,
        executionId: "e-rec-3",
        toolId: "rec-write-2",
        input: { item: "z" },
        idempotencyKey: "k-stable-na",
      });
      expect(rNA2).toEqual({
        status: "succeeded",
        mode: "mock",
        output: { retriedAfterReconcile: true },
      });
      expect(recAttemptForNotApplied).toBe(2);
      expect(recExecKeys.slice(-2)).toEqual(["k-stable-na", "k-stable-na"]);
      expect(reconcileCalls).toBeGreaterThanOrEqual(2);

      // Read-only timeout + retry succeeds cleanly
      const readTimeoutP = broker.execute({
        tenantContext: aliceCtx,
        executionId: "e-read-1",
        toolId: "safe-read",
        input: {},
        idempotencyKey: "k-read-t1",
      });
      await vi.advanceTimersByTimeAsync(100);
      expect((await readTimeoutP).reasonCode).toBe("tool_timeout_exceeded:safe-read");
      expect(
        await broker.execute({
          tenantContext: aliceCtx,
          executionId: "e-read-1",
          toolId: "safe-read",
          input: {},
          idempotencyKey: "k-read-t1",
        })
      ).toEqual({ status: "succeeded", mode: "mock", output: { rows: 5 } });
    } finally {
      vi.useRealTimers();
    }
  });
});
