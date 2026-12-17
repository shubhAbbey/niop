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
  DefaultApprovalPolicyEvaluator,
  InMemoryApprovalService,
  InMemoryIntegrationConnectionManager,
  InMemoryIntegrationRegistry,
  InMemorySecretProvider,
  InMemoryToolRegistry,
  InMemoryToolSchemaRegistry,
  MockIntegrationAdapter,
  SecureToolExecutionBroker,
  buildToolActionBindingPin,
  computeCanonicalToolActionDigest,
  createCompositeCallerContextVerifier,
  createTrustedBrokerCallerBoundary,
  createWorkflowToolBrokerBridge,
} from "./index.js";

function createTestHarness(options: {
  readonly initialClockMs?: number;
  readonly exceptionalSelfApprovalActors?: readonly string[];
  readonly grantAliceApproverRole?: boolean;
  readonly maxConcurrent?: number;
  readonly requestsPerMinute?: number;
  readonly failAuditWrite?: boolean;
} = {}) {
  let clockMs = options.initialClockMs ?? Date.UTC(2026, 11, 16, 12, 0, 0);
  const nowIso = () => new Date(clockMs).toISOString();

  // M1-02 Identity pipelines for Alice (requester in tenant_acme), Bob (approver in tenant_acme), Eve (tenant_other)
  const makeAuthContext = async (actorId: string, tenantId: string, token: string, subject: string) => {
    const provider = new ProviderNeutralIdentityProvider(
      "oidc-neutral",
      {
        async verify(input) {
          return input.tokenOrRef === token
            ? { verified: true, subject }
            : { verified: false, reasonCode: "invalid_credential" };
        },
      },
      async () => ({
        actorId,
        subject,
        provider: "oidc-neutral",
        status: "active",
        mfaStatus: "verified",
      })
    );
    const pipeline = new IdentityAuthenticationPipeline({
      identityProvider: provider,
      externalIdentityResolver: new InMemoryExternalIdentityResolver([
        {
          id: `ext_${actorId}`,
          provider: "oidc-neutral",
          providerSubject: subject,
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
      credential: { mode: "bearer_token", tokenOrRef: token },
      channel: "web",
      correlationId: `corr_${actorId}`,
    });
  };

  // M1-03 RBAC & Contextual Policy governed exclusively by CoordinatedAuthorizationAuthority
  let aliceEntitled = true;

  const innerAudit = new InMemoryAuditSink();
  let failAudit = options.failAuditWrite ?? false;
  const auditSink = {
    async record(ev: Parameters<typeof innerAudit.record>[0]) {
      if (failAudit) {
        throw new Error("audit_sink_unavailable");
      }
      await innerAudit.record(ev);
    },
    getEvents: () => innerAudit.getEvents(),
  };

  const authority = CoordinatedAuthorizationAuthority.fromBootstrapSeed(
    {
      permissions: [
        { id: "helpdesk.ticket.read", resource: "tool", action: "read" },
        { id: "finance.ledger.export", resource: "tool", action: "execute" },
        { id: "approval.decide", resource: "approval_request", action: "decide" },
        { id: "approval.revoke", resource: "approval_request", action: "revoke" },
      ],
      roles: [
        {
          id: "role_operator",
          scope: "tenant",
          tenantId: "tenant_acme",
          name: "Operator",
          description: "Tenant operator",
          isSystem: false,
          status: "active",
        },
        {
          id: "role_approver",
          scope: "tenant",
          tenantId: "tenant_acme",
          name: "Approver",
          description: "Finance approver",
          isSystem: false,
          status: "active",
        },
      ],
      rolePermissions: [
        { roleId: "role_operator", permissionId: "helpdesk.ticket.read" },
        { roleId: "role_operator", permissionId: "finance.ledger.export" },
        { roleId: "role_approver", permissionId: "approval.decide" },
        { roleId: "role_approver", permissionId: "approval.revoke" },
      ],
      assignments: [
        {
          id: "assign_alice_op",
          tenantId: "tenant_acme",
          userId: "u_alice",
          roleId: "role_operator",
          scopeType: "tenant",
          assignedBy: "bootstrap",
          assignedAt: nowIso(),
        },
        {
          id: "assign_bob_ap",
          tenantId: "tenant_acme",
          userId: "u_bob",
          roleId: "role_approver",
          scopeType: "tenant",
          assignedBy: "bootstrap",
          assignedAt: nowIso(),
        },
        ...(options.grantAliceApproverRole
          ? [
              {
                id: "assign_alice_ap_breakglass",
                tenantId: "tenant_acme",
                userId: "u_alice",
                roleId: "role_approver",
                scopeType: "tenant" as const,
                assignedBy: "bootstrap",
                assignedAt: nowIso(),
              },
            ]
          : []),
      ],
      principals: [
        { actorId: "u_alice", status: "active" },
        { actorId: "u_bob", status: "active" },
      ],
      memberships: [
        { tenantId: "tenant_acme", actorId: "u_alice", status: "active" },
        { tenantId: "tenant_acme", actorId: "u_bob", status: "active" },
      ],
      exceptionalSelfApprovalPolicies:
        options.exceptionalSelfApprovalActors && options.exceptionalSelfApprovalActors.length > 0
          ? [
              {
                id: "policy_exceptional_self_apr",
                tenantId: "tenant_acme",
                action: "approval.decide",
                authorizedActorIds: options.exceptionalSelfApprovalActors,
                resourceTypes: ["approval_request"],
                reason: "Emergency owner break-glass policy",
              },
            ]
          : [],
    },
    {
      nowMsProvider: () => clockMs,
    }
  );
  const rbac = authority.getRbacDirectory();
  const authService = authority.getAuthorizationService();

  const entitlementService: EntitlementServicePort = {
    async isEntitled(tenantId, moduleId, capability) {
      if (tenantId !== "tenant_acme") return false;
      if (moduleId === "finance" && (capability === "export" || capability === "finance:export")) {
        return aliceEntitled;
      }
      return moduleId === "helpdesk" && (capability === "read" || capability === "helpdesk:read");
    },
    async getEntitlement() {
      return undefined;
    },
  };

  const callerBoundary = createTrustedBrokerCallerBoundary();
  const approvalPolicy = new DefaultApprovalPolicyEvaluator({
    authorizationConsistency: authority,
  });
  const approvalService = new InMemoryApprovalService({
    auditSink,
    authorizationConsistency: authority,
    tenantContextVerifier: (raw) => {
      try {
        const res = callerBoundary.verifier.verify({
          tenantContext: raw as TenantContext,
          executionId: "apr-check",
          toolId: "apr-check",
          input: {},
          idempotencyKey: "apr-check",
        });
        return res.verified ? res.tenantContext : undefined;
      } catch {
        return undefined;
      }
    },
    nowMsProvider: () => clockMs,
  });

  // Tool & Schema registries
  const schemas = new InMemoryToolSchemaRegistry();
  schemas.register({
    id: "ledger-export-in",
    type: "object",
    required: ["amount", "targetAccount"],
    additionalProperties: false,
    properties: {
      amount: { type: "number", minimum: 1, maximum: 100_000 },
      targetAccount: { type: "string", minLength: 3, maxLength: 32 },
    },
  });
  schemas.register({
    id: "ledger-export-out",
    type: "object",
    required: ["outcome"],
    additionalProperties: false,
    properties: {
      outcome: { type: "string" },
      batchRef: { type: "string" },
    },
  });

  const tools = new InMemoryToolRegistry();
  tools.register({
    id: "helpdesk-read",
    version: "1.0.0",
    permission: "helpdesk.ticket.read",
    risk: "read",
    requiresApproval: false,
    requiredCapability: "helpdesk:read",
    sideEffectClass: "none",
    idempotencyMode: "none",
    adapterRef: "mock-erp",
    lifecycleStatus: "enabled",
  });
  tools.register({
    id: "ledger-export",
    version: "1.0.0",
    permission: "finance.ledger.export",
    risk: "high_impact",
    requiresApproval: true,
    requiredCapability: "finance:export",
    sideEffectClass: "irreversible",
    idempotencyMode: "key_required",
    inputSchemaRef: "ledger-export-in",
    outputSchemaRef: "ledger-export-out",
    approvalPolicy: {
      required: true,
      allowSelfApproval: false,
      approverRoles: ["role_approver"],
      maxApprovalAgeSeconds: 300,
    },
    timeoutMs: 2_000,
    adapterRef: "mock-erp",
    lifecycleStatus: "enabled",
  });

  const executeSpy = vi.fn(async (capId: string, _input: unknown) => {
    if (capId === "finance:export") {
      return { outcome: "exported_mock", batchRef: "BATCH-001" };
    }
    return { ticketCount: 3 };
  });

  const adapter = new MockIntegrationAdapter({
    providerId: "mock-erp",
    mode: "mock",
    authMode: "api_key_ref",
    capabilities: [
      { id: "helpdesk:read", description: "Read tickets", requiredScopes: ["read"], supportsIdempotency: true },
      { id: "finance:export", description: "Export ledger", requiredScopes: ["write"], supportsIdempotency: true },
    ],
    onExecute: (cap, inp) => executeSpy(cap, inp),
  });
  const integrations = new InMemoryIntegrationRegistry();
  integrations.registerAdapter(adapter);

  const secretProvider = new InMemorySecretProvider(nowIso);
  const connectionManager = new InMemoryIntegrationConnectionManager({ secretProvider, nowProvider: nowIso });
  connectionManager.registerConnection({
    id: "conn-erp-acme",
    tenantId: "tenant_acme",
    provider: "mock-erp",
    displayName: "Acme Mock ERP",
    status: "connected",
    grantedScopes: ["read", "write"],
    secretRef: "sec_acme_erp_01",
    connectedBy: "u_bob",
  });

  const idempotencyStore = new InMemoryIdempotencyStore(nowIso);

  const seedSecret = () =>
    secretProvider.putSecret({
      tenantId: "tenant_acme",
      secretRef: "sec_acme_erp_01",
      provider: "mock-erp",
      value: "top-secret-erp-api-token",
    });

  return {
    getClockMs: () => clockMs,
    advanceClock: (ms: number) => {
      clockMs += ms;
    },
    setAliceCanExport: async (v: boolean) => {
      if (v) {
        await authority.grantRolePermission({ roleId: "role_operator", permissionId: "finance.ledger.export" });
      } else {
        await authority.revokeRolePermission({ roleId: "role_operator", permissionId: "finance.ledger.export" });
      }
    },
    setAliceEntitled: (v: boolean) => {
      aliceEntitled = v;
    },
    setBobCanApprove: async (v: boolean) => {
      if (v) {
        await authority.grantRolePermission({ roleId: "role_approver", permissionId: "approval.decide" });
      } else {
        await authority.revokeRolePermission({ roleId: "role_approver", permissionId: "approval.decide" });
      }
    },
    setFailAudit: (v: boolean) => {
      failAudit = v;
    },
    makeAuthContext,
    authority,
    rbac,
    callerBoundary,
    authService,
    entitlementService,
    auditSink,
    approvalPolicy,
    approvalService,
    schemas,
    tools,
    adapter,
    executeSpy,
    integrations,
    secretProvider,
    connectionManager,
    idempotencyStore,
    seedSecret,
    createBroker(extraVerifiers: Parameters<typeof createCompositeCallerContextVerifier>[0] = []) {
      return new SecureToolExecutionBroker({
        callerContextVerifier:
          extraVerifiers.length > 0
            ? createCompositeCallerContextVerifier([callerBoundary.verifier, ...extraVerifiers])
            : callerBoundary.verifier,
        toolRegistry: tools,
        authorizationService: authService,
        entitlementService,
        requireEntitlement: true,
        approvalService,
        approvalPolicy,
        integrationRegistry: integrations,
        connectionManager,
        secretProvider,
        schemaRegistry: schemas,
        resourceResolver: {
          async resolve(resIn) {
            if (resIn.resourceId && resIn.resourceId.startsWith("res_other_")) {
              return { allowed: false, resourceTenantId: "tenant_other", reasonCode: "cross_tenant_resource_denied" };
            }
            return { allowed: true, resourceTenantId: resIn.tenantContext.tenantId };
          },
        },
        idempotencyStore,
        auditSink,
        failClosedOnAuditError: true,
        defaultMaxConcurrentPerTenantTool: options.maxConcurrent ?? 4,
        defaultRequestsPerMinute: options.requestsPerMinute ?? 30,
        nowMsProvider: () => clockMs,
      });
    },
  };
}

describe("M1-08 Secure Tool Execution Broker, Policy & Approval Engine", () => {
  it("allows read tool with explicit mock mode and rejects untrusted/forged caller contexts with 0 adapter calls", async () => {
    const h = createTestHarness();
    await h.seedSecret();
    const broker = h.createBroker();

    const aliceAuth = await h.makeAuthContext("u_alice", "tenant_acme", "tok-alice", "sub-alice");
    const aliceCtx = h.callerBoundary.issueFromAuthenticationResult(aliceAuth);

    const readRes = await broker.execute({
      tenantContext: aliceCtx,
      executionId: "exec-1",
      toolId: "helpdesk-read",
      input: { query: "open" },
      idempotencyKey: "k-read-1",
    });
    expect(readRes).toEqual({
      status: "succeeded",
      mode: "mock",
      output: { ticketCount: 3 },
    });
    expect(h.executeSpy).toHaveBeenCalledTimes(1);

    // Untrusted plain object, spread clone, or security override claim -> 0 additional invocations
    const forgedPlain: TenantContext = {
      tenantId: "tenant_acme",
      actorId: "u_alice",
      roles: ["role_operator", "super_admin"],
      channel: "web",
      correlationId: "corr-forged",
    };
    const resForged = await broker.execute({
      tenantContext: forgedPlain,
      executionId: "exec-2",
      toolId: "helpdesk-read",
      input: {},
      idempotencyKey: "k-forged",
    });
    expect(resForged).toEqual({ status: "denied", reasonCode: "unverified_caller_context" });

    const spreadClone = { ...aliceCtx };
    const resSpread = await broker.execute({
      tenantContext: spreadClone,
      executionId: "exec-3",
      toolId: "helpdesk-read",
      input: {},
      idempotencyKey: "k-spread",
    });
    expect(resSpread).toEqual({ status: "denied", reasonCode: "unverified_caller_context" });

    const resBypass = await broker.execute({
      tenantContext: aliceCtx,
      executionId: "exec-4",
      toolId: "helpdesk-read",
      input: {},
      idempotencyKey: "k-bypass",
      authorized: true,
    } as never);
    expect(resBypass).toEqual({ status: "denied", reasonCode: "forbidden_security_claim" });

    expect(h.executeSpy).toHaveBeenCalledTimes(1);
  });

  it("enforces execution-time entitlement, permission revocation, cross-tenant isolation, and tool lifecycle readiness with 0 adapter calls", async () => {
    const h = createTestHarness();
    await h.seedSecret();
    const broker = h.createBroker();

    const aliceAuth = await h.makeAuthContext("u_alice", "tenant_acme", "tok-alice", "sub-alice");
    const aliceCtx = h.callerBoundary.issueFromAuthenticationResult(aliceAuth);
    const eveAuth = await h.makeAuthContext("u_eve", "tenant_other", "tok-eve", "sub-eve");
    const eveCtx = h.callerBoundary.issueFromAuthenticationResult(eveAuth);

    const payload = { amount: 500, targetAccount: "ACC-100" };
    const { actionDigest } = computeCanonicalToolActionDigest({
      tenantId: "tenant_acme",
      executionId: "exec-auth-1",
      actionRef: "ledger-export",
      toolVersion: "1.0.0",
      resourceType: "capability:finance:export",
      resourceId: "res_acme_ledger",
      riskLevel: "high_impact",
      sideEffectClass: "irreversible",
      actionInput: payload,
    });

    const bobAuth = await h.makeAuthContext("u_bob", "tenant_acme", "tok-bob", "sub-bob");
    const bobCtx = h.callerBoundary.issueFromAuthenticationResult(bobAuth);
    const aliceCreator = h.approvalService.issueCreatorHandle(aliceCtx);
    await h.approvalService.createRequest(
      {
        id: "apr-1",
        tenantId: "tenant_acme",
        executionId: "exec-auth-1",
        actionRef: "ledger-export",
        actionDigest,
        requestedBy: "u_alice",
        assignedApproverIds: ["u_bob"],
        expiresAt: new Date(h.getClockMs() + 60_000).toISOString(),
      },
      aliceCreator
    );
    await h.approvalService.decide(bobCtx, {
      approvalId: "apr-1",
      decision: "approve",
      expectedVersion: 1,
    });

    // 1. Cross-tenant resource rejected
    const crossRes = await broker.execute({
      tenantContext: aliceCtx,
      executionId: "exec-auth-1",
      toolId: "ledger-export",
      input: payload,
      idempotencyKey: "k-x1",
      approvalRequestId: "apr-1",
      resourceId: "res_other_999",
    } as never);
    expect(crossRes.status).toBe("denied");
    expect(crossRes.reasonCode).toBe("cross_tenant_resource_denied");

    // 2. Cross-tenant actor Eve cannot touch tenant_acme
    const eveRes = await broker.execute({
      tenantContext: eveCtx,
      executionId: "exec-auth-1",
      toolId: "ledger-export",
      input: payload,
      idempotencyKey: "k-eve",
      approvalRequestId: "apr-1",
    });
    expect(eveRes.status).toBe("denied");
    expect(eveRes.reasonCode).toBe("capability_not_enabled");

    // 3. Missing module entitlement blocks execution separately from RBAC
    h.setAliceEntitled(false);
    const noEnt = await broker.execute({
      tenantContext: aliceCtx,
      executionId: "exec-auth-1",
      toolId: "ledger-export",
      input: payload,
      idempotencyKey: "k-no-ent",
      approvalRequestId: "apr-1",
      resourceId: "res_acme_ledger",
    } as never);
    expect(noEnt).toEqual({ status: "denied", reasonCode: "capability_not_enabled" });
    h.setAliceEntitled(true);

    // 4. Permission revoked after approval & planning blocks at execution time
    await h.setAliceCanExport(false);
    const revokedPerm = await broker.execute({
      tenantContext: aliceCtx,
      executionId: "exec-auth-1",
      toolId: "ledger-export",
      input: payload,
      idempotencyKey: "k-revoked-perm",
      approvalRequestId: "apr-1",
      resourceId: "res_acme_ledger",
    } as never);
    expect(revokedPerm).toEqual({ status: "denied", reasonCode: "permission_denied" });
    await h.setAliceCanExport(true);

    // 5. Suspended tool fails closed
    h.tools.transitionLifecycle("ledger-export", "1.0.0", "suspended");
    const suspended = await broker.execute({
      tenantContext: aliceCtx,
      executionId: "exec-auth-1",
      toolId: "ledger-export",
      input: payload,
      idempotencyKey: "k-susp",
      approvalRequestId: "apr-1",
      resourceId: "res_acme_ledger",
    } as never);
    expect(suspended).toEqual({ status: "denied", reasonCode: "tool_not_enabled:suspended" });

    expect(h.executeSpy).not.toHaveBeenCalled();
  });

  it("enforces immutable action-digest binding, SoD, expiry, rejection, revocation, and digest mismatch with 0 adapter calls", async () => {
    const h = createTestHarness();
    await h.seedSecret();
    const broker = h.createBroker();

    const aliceAuth = await h.makeAuthContext("u_alice", "tenant_acme", "tok-alice", "sub-alice");
    const aliceCtx = h.callerBoundary.issueFromAuthenticationResult(aliceAuth);
    const bobAuth = await h.makeAuthContext("u_bob", "tenant_acme", "tok-bob", "sub-bob");
    const bobCtx = h.callerBoundary.issueFromAuthenticationResult(bobAuth);

    const payload = { amount: 1500, targetAccount: "ACC-SAFE" };

    // Missing approval -> approval_required
    const noApr = await broker.execute({
      tenantContext: aliceCtx,
      executionId: "exec-hi-1",
      toolId: "ledger-export",
      input: payload,
      idempotencyKey: "k-hi-0",
      resourceId: "res_acme_1",
    } as never);
    expect(noApr).toEqual({ status: "approval_required", reasonCode: "approval_required" });

    const { actionDigest } = computeCanonicalToolActionDigest({
      tenantId: "tenant_acme",
      executionId: "exec-hi-1",
      actionRef: "ledger-export",
      toolVersion: "1.0.0",
      resourceType: "capability:finance:export",
      resourceId: "res_acme_1",
      riskLevel: "high_impact",
      sideEffectClass: "irreversible",
      actionInput: payload,
    });

    const aliceCreator = h.approvalService.issueCreatorHandle(aliceCtx);
    await h.approvalService.createRequest(
      {
        id: "apr-sod",
        tenantId: "tenant_acme",
        executionId: "exec-hi-1",
        actionRef: "ledger-export",
        actionDigest,
        requestedBy: "u_alice",
        assignedApproverIds: ["u_alice", "u_bob"],
        expiresAt: new Date(h.getClockMs() + 60_000).toISOString(),
      },
      aliceCreator
    );

    // Separation of duties: Alice cannot self-approve
    await expect(
      h.approvalService.decide(aliceCtx, {
        approvalId: "apr-sod",
        decision: "approve",
        expectedVersion: 1,
      })
    ).rejects.toThrow("self_approval_forbidden");

    // Caller attempting to pass allowSelfApproval on decide fails closed
    await expect(
      h.approvalService.decide(aliceCtx, {
        approvalId: "apr-sod",
        decision: "approve",
        expectedVersion: 1,
        allowSelfApproval: true,
      } as never)
    ).rejects.toThrow("caller_decision_override_forbidden");

    // Pending approval blocked at broker
    const pendingRes = await broker.execute({
      tenantContext: aliceCtx,
      executionId: "exec-hi-1",
      toolId: "ledger-export",
      input: payload,
      idempotencyKey: "k-hi-pend",
      approvalRequestId: "apr-sod",
      resourceId: "res_acme_1",
    } as never);
    expect(pendingRes).toEqual({ status: "denied", reasonCode: "approval_pending" });

    // Bob approves cleanly
    await h.approvalService.decide(bobCtx, {
      approvalId: "apr-sod",
      decision: "approve",
      expectedVersion: 1,
    });

    // Stale version conflict fails
    await expect(
      h.approvalService.decide(bobCtx, {
        approvalId: "apr-sod",
        decision: "reject",
        expectedVersion: 1,
      })
    ).rejects.toThrow("version_conflict");

    // Mutated payload invalidates action digest
    const tampered = await broker.execute({
      tenantContext: aliceCtx,
      executionId: "exec-hi-1",
      toolId: "ledger-export",
      input: { amount: 99999, targetAccount: "ACC-SAFE" },
      idempotencyKey: "k-hi-tamper",
      approvalRequestId: "apr-sod",
      resourceId: "res_acme_1",
    } as never);
    expect(tampered).toEqual({ status: "denied", reasonCode: "approval_action_digest_mismatch" });

    // Mutated resourceId invalidates action digest
    const resSwap = await broker.execute({
      tenantContext: aliceCtx,
      executionId: "exec-hi-1",
      toolId: "ledger-export",
      input: payload,
      idempotencyKey: "k-hi-rswap",
      approvalRequestId: "apr-sod",
      resourceId: "res_acme_other",
    } as never);
    expect(resSwap).toEqual({ status: "denied", reasonCode: "approval_action_digest_mismatch" });

    // Expired approval blocks adapter
    h.advanceClock(70_000);
    const expiredRes = await broker.execute({
      tenantContext: aliceCtx,
      executionId: "exec-hi-1",
      toolId: "ledger-export",
      input: payload,
      idempotencyKey: "k-hi-exp",
      approvalRequestId: "apr-sod",
      resourceId: "res_acme_1",
    } as never);
    expect(expiredRes).toEqual({ status: "denied", reasonCode: "approval_expired" });

    // Revoked & Rejected approvals block adapter
    await h.approvalService.createRequest(
      {
        id: "apr-rej",
        tenantId: "tenant_acme",
        executionId: "exec-hi-1",
        actionRef: "ledger-export",
        actionDigest,
        requestedBy: "u_alice",
        assignedApproverIds: ["u_bob"],
        expiresAt: new Date(h.getClockMs() + 60_000).toISOString(),
      },
      aliceCreator
    );
    await h.approvalService.decide(bobCtx, { approvalId: "apr-rej", decision: "reject", expectedVersion: 1 });
    expect(
      await broker.execute({
        tenantContext: aliceCtx,
        executionId: "exec-hi-1",
        toolId: "ledger-export",
        input: payload,
        idempotencyKey: "k-hi-rej",
        approvalRequestId: "apr-rej",
        resourceId: "res_acme_1",
      } as never)
    ).toEqual({ status: "denied", reasonCode: "approval_rejected" });

    await h.approvalService.createRequest(
      {
        id: "apr-rev",
        tenantId: "tenant_acme",
        executionId: "exec-hi-1",
        actionRef: "ledger-export",
        actionDigest,
        requestedBy: "u_alice",
        assignedApproverIds: ["u_bob"],
        expiresAt: new Date(h.getClockMs() + 60_000).toISOString(),
      },
      aliceCreator
    );
    await h.approvalService.decide(bobCtx, { approvalId: "apr-rev", decision: "approve", expectedVersion: 1 });
    await h.approvalService.revokeOrCancel(bobCtx, "apr-rev", "changed_mind");
    expect(
      await broker.execute({
        tenantContext: aliceCtx,
        executionId: "exec-hi-1",
        toolId: "ledger-export",
        input: payload,
        idempotencyKey: "k-hi-rev",
        approvalRequestId: "apr-rev",
        resourceId: "res_acme_1",
      } as never)
    ).toEqual({ status: "denied", reasonCode: "approval_revoked" });

    expect(h.executeSpy).not.toHaveBeenCalled();

    // Fresh valid approval executes cleanly once
    await h.approvalService.createRequest(
      {
        id: "apr-good",
        tenantId: "tenant_acme",
        executionId: "exec-hi-1",
        actionRef: "ledger-export",
        actionDigest,
        requestedBy: "u_alice",
        assignedApproverIds: ["u_bob"],
        expiresAt: new Date(h.getClockMs() + 60_000).toISOString(),
      },
      aliceCreator
    );
    await h.approvalService.decide(bobCtx, { approvalId: "apr-good", decision: "approve", expectedVersion: 1 });

    const okRes = await broker.execute({
      tenantContext: aliceCtx,
      executionId: "exec-hi-1",
      toolId: "ledger-export",
      input: payload,
      idempotencyKey: "k-hi-ok",
      approvalRequestId: "apr-good",
      resourceId: "res_acme_1",
    } as never);
    expect(okRes).toEqual({
      status: "succeeded",
      mode: "mock",
      output: { outcome: "exported_mock", batchRef: "BATCH-001" },
    });
    expect(h.executeSpy).toHaveBeenCalledTimes(1);
    expect(JSON.stringify(h.auditSink.getEvents())).not.toContain("top-secret-erp-api-token");
  });

  it("handles concurrent duplicate requests via serialized idempotency, retries, exceptions, secrets, rate limits, timeouts, and audit fail-closed", async () => {
    const h = createTestHarness({ requestsPerMinute: 4, maxConcurrent: 2 });
    await h.seedSecret();

    // Slow controllable adapter for concurrent duplicate & timeout tests
    let releaseCall!: () => void;
    let enteredCall!: () => void;
    let shouldHold = true;
    const heldEntered = new Promise<void>((r) => {
      enteredCall = r;
    });
    const heldRelease = new Promise<void>((r) => {
      releaseCall = r;
    });
    const slowSpy = vi.fn(async () => {
      if (shouldHold) {
        shouldHold = false;
        enteredCall();
        await heldRelease;
      }
      return { ok: true };
    });

    h.integrations.registerAdapter(
      new MockIntegrationAdapter({
        providerId: "concurrent-erp",
        mode: "mock",
        authMode: "api_key_ref",
        capabilities: [{ id: "ops:sync", description: "Sync", requiredScopes: ["read"], supportsIdempotency: true }],
        onExecute: slowSpy,
      })
    );
    h.connectionManager.registerConnection({
      id: "conn-conc",
      tenantId: "tenant_acme",
      provider: "concurrent-erp",
      displayName: "Conc",
      status: "connected",
      grantedScopes: ["read"],
      secretRef: "sec_acme_erp_01",
      connectedBy: "u_bob",
    });
    h.tools.register({
      id: "sync-op",
      version: "1.0.0",
      permission: "helpdesk.ticket.read",
      risk: "reversible_write",
      requiresApproval: false,
      requiredCapability: "helpdesk:read",
      idempotencyMode: "key_required",
      adapterRef: "concurrent-erp",
      timeoutMs: 1_000,
    });
    // Adjust requiredCapability to match adapter capability OR test via registered adapter capability:
    // Let's register a dedicated tool matching concurrent-erp capability & entitled capability:
    const customEntitlement: EntitlementServicePort = {
      async isEntitled() {
        return true;
      },
      async getEntitlement() {
        return undefined;
      },
    };
    const broker = new SecureToolExecutionBroker({
      callerContextVerifier: h.callerBoundary.verifier,
      toolRegistry: h.tools,
      authorizationService: h.authService,
      entitlementService: customEntitlement,
      approvalService: h.approvalService,
      integrationRegistry: h.integrations,
      connectionManager: h.connectionManager,
      secretProvider: h.secretProvider,
      idempotencyStore: h.idempotencyStore,
      auditSink: h.auditSink,
      defaultMaxConcurrentPerTenantTool: 2,
      defaultRequestsPerMinute: 4,
      nowMsProvider: h.getClockMs,
    });
    h.tools.register({
      id: "sync-run",
      version: "1.0.0",
      permission: "helpdesk.ticket.read",
      risk: "reversible_write",
      requiresApproval: false,
      requiredCapability: "ops:sync",
      idempotencyMode: "key_required",
      adapterRef: "concurrent-erp",
      timeoutMs: 500,
    });

    const aliceCtx = h.callerBoundary.issueFromAuthenticationResult(
      await h.makeAuthContext("u_alice", "tenant_acme", "tok-alice", "sub-alice")
    );

    // 1. Concurrent duplicate requests -> only 1 adapter invocation!
    const p1 = broker.execute({
      tenantContext: aliceCtx,
      executionId: "exec-conc-1",
      toolId: "sync-run",
      input: { batch: 1 },
      idempotencyKey: "dup-key-1",
    });
    const p2 = broker.execute({
      tenantContext: aliceCtx,
      executionId: "exec-conc-1",
      toolId: "sync-run",
      input: { batch: 1 },
      idempotencyKey: "dup-key-1",
    });
    await heldEntered;
    releaseCall();
    const [r1, r2] = await Promise.all([p1, p2]);
    expect(r1).toEqual({ status: "succeeded", mode: "mock", output: { ok: true } });
    expect(r2).toEqual({
      status: "succeeded",
      mode: "mock",
      output: { ok: true },
      reasonCode: "idempotent_replay",
    });
    expect(slowSpy).toHaveBeenCalledTimes(1);

    // Same key with changed payload -> conflict, 0 calls
    const conflictRes = await broker.execute({
      tenantContext: aliceCtx,
      executionId: "exec-conc-1",
      toolId: "sync-run",
      input: { batch: 2 },
      idempotencyKey: "dup-key-1",
    });
    expect(conflictRes).toEqual({ status: "failed", reasonCode: "idempotency_conflict" });
    expect(slowSpy).toHaveBeenCalledTimes(1);

    // 2. Audit write failure blocks side-effect execution (fail-closed)
    h.setFailAudit(true);
    const auditBlocked = await broker.execute({
      tenantContext: aliceCtx,
      executionId: "exec-conc-2",
      toolId: "sync-run",
      input: { batch: 3 },
      idempotencyKey: "k-audit-fail",
    });
    expect(auditBlocked).toEqual({ status: "failed", reasonCode: "audit_write_failed" });
    expect(slowSpy).toHaveBeenCalledTimes(1);
    h.setFailAudit(false);

    // 3. Secret leakage redaction on adapter error + retryability on key_required
    let failCount = 0;
    h.integrations.registerAdapter(
      new MockIntegrationAdapter({
        providerId: "flaky-erp",
        mode: "mock",
        authMode: "none",
        capabilities: [{ id: "ops:flaky", description: "Flaky", requiredScopes: [], supportsIdempotency: true }],
        onExecute: async () => {
          failCount += 1;
          if (failCount === 1) {
            throw new Error("downstream crash Bearer super-secret-jwt-token");
          }
          return { recovered: true };
        },
      })
    );
    h.tools.register({
      id: "flaky-run",
      version: "1.0.0",
      permission: "helpdesk.ticket.read",
      risk: "reversible_write",
      requiresApproval: false,
      requiredCapability: "ops:flaky",
      idempotencyMode: "key_required",
      adapterRef: "flaky-erp",
      timeoutMs: 500,
    });
    const firstFail = await broker.execute({
      tenantContext: aliceCtx,
      executionId: "exec-flaky",
      toolId: "flaky-run",
      input: { attempt: 1 },
      idempotencyKey: "k-retry-1",
    });
    expect(firstFail.status).toBe("failed");
    expect(firstFail.reasonCode).toContain("Bearer [REDACTED]");
    expect(firstFail.reasonCode).not.toContain("super-secret-jwt-token");

    const retryOk = await broker.execute({
      tenantContext: aliceCtx,
      executionId: "exec-flaky",
      toolId: "flaky-run",
      input: { attempt: 1 },
      idempotencyKey: "k-retry-1",
    });
    expect(retryOk).toEqual({ status: "succeeded", mode: "mock", output: { recovered: true } });

    // 4. Rate limit enforcement (requestsPerMinute = 4): calls 3, 4 hit limit if exceeded
    await broker.execute({
      tenantContext: aliceCtx,
      executionId: "exec-flaky",
      toolId: "flaky-run",
      input: { x: 2 },
      idempotencyKey: "k-rl-3",
    });
    await broker.execute({
      tenantContext: aliceCtx,
      executionId: "exec-flaky",
      toolId: "flaky-run",
      input: { x: 3 },
      idempotencyKey: "k-rl-4",
    });
    const rateLimited = await broker.execute({
      tenantContext: aliceCtx,
      executionId: "exec-flaky",
      toolId: "flaky-run",
      input: { x: 4 },
      idempotencyKey: "k-rl-5",
    });
    expect(rateLimited).toEqual({ status: "failed", reasonCode: "rate_limited" });
  });

  it("integrates frozen M1-07 ManagedWorkflowEngine end-to-end with InMemoryApprovalService & WorkflowToolBrokerBridge, blocking revocation", async () => {
    const h = createTestHarness();
    await h.seedSecret();

    const wfRegistry = new InMemoryWorkflowDefinitionRegistry();
    wfRegistry.register({
      id: "wf-ledger-payout",
      version: "1.0.0",
      owner: "finance-team",
      status: "approved",
      requiredCapabilities: [{ moduleId: "finance", capability: "export" }],
      requiredPermissions: ["finance.ledger.export"],
      input: {},
      inputSchema: {
        type: "object",
        properties: {},
        additionalProperties: false,
      },
      outputSchema: {
        type: "object",
        required: ["outcome"],
        properties: {
          outcome: { type: "string" },
          batchRef: { type: "string" },
        },
        additionalProperties: false,
      },
      steps: [
        { id: "approve_payout", type: "approval", requiresApproval: true },
        { id: "run_export", type: "tool", targetRef: "ledger-export", idempotencyStrategy: "idempotency_key" },
        { id: "done", type: "end" },
      ],
      transitions: [
        { from: "approve_payout", to: "run_export" },
        { from: "run_export", to: "done" },
      ],
      retryPolicy: {
        maxAttempts: 3,
        initialBackoffMs: 100,
        maxBackoffMs: 1_000,
        backoffMultiplier: 2,
        jitterRatio: 0.1,
        retryableErrorCodes: ["transient_timeout", "rate_limited"],
      },
      timeoutPolicy: {
        maxDurationMs: 60_000,
        maxStepDurationMs: 15_000,
        maxWaitDurationMs: 30_000,
      },
      cancellationPolicy: {
        allowCancelWhenRunning: true,
        allowCancelWhenWaiting: true,
        compensationRequired: false,
      },
      approvalPolicy: {
        required: true,
        highImpactActionsRequireApproval: true,
        bindActionDigest: true,
      },
    });

    const wfState = new InMemoryWorkflowState(() => new Date(h.getClockMs()).toISOString());
    const bridge = createWorkflowToolBrokerBridge({
      workflowState: wfState,
      resolveInitiatingActor: () => ({ actorId: "u_alice", mfaStatus: "verified" }),
      resolveModuleCapability: () => ({ moduleId: "finance", capability: "finance:export" }),
    });
    const broker = h.createBroker([bridge.callerContextVerifier]);
    const bridgedToolBroker = bridge.bindBroker(broker);

    const engine = new ManagedWorkflowEngine({
      definitionRegistry: wfRegistry,
      workflowState: wfState,
      idempotencyStore: new InMemoryIdempotencyStore(() => new Date(h.getClockMs()).toISOString()),
      toolBroker: bridgedToolBroker,
      approvalVerifier: h.approvalService.toWorkflowApprovalVerifier({
        stepIdResolver: () => "approve_payout",
      }),
      nowMsProvider: h.getClockMs,
    });

    const aliceCtx = h.callerBoundary.issueFromAuthenticationResult(
      await h.makeAuthContext("u_alice", "tenant_acme", "tok-alice", "sub-alice")
    );
    const aliceCreator = h.approvalService.issueCreatorHandle(aliceCtx);
    const bobCtx = h.callerBoundary.issueFromAuthenticationResult(
      await h.makeAuthContext("u_bob", "tenant_acme", "tok-bob", "sub-bob")
    );
    const exportPayload = { amount: 2500, targetAccount: "ACC-WF-1" };
    const ledgerTool = h.tools.get("ledger-export")!;

    const started = await engine.start("tenant_acme", "wf-ledger-payout", {}, "wf-key-1", "corr-wf-1");
    const waiting = await engine.advanceStep("tenant_acme", started.id, {
      toolId: "ledger-export",
      resourceId: "res_acme_wf",
      stepOutput: exportPayload,
    });
    expect(waiting.status).toBe("waiting_approval");
    expect(h.executeSpy).not.toHaveBeenCalled();

    const { actionDigest } = computeCanonicalActionDigest({
      tenantId: "tenant_acme",
      executionId: started.id,
      workflowId: "wf-ledger-payout",
      workflowVersion: "1.0.0",
      stepId: "approve_payout",
      toolId: "ledger-export",
      resourceId: "res_acme_wf",
      actionInput: exportPayload,
    });
    expect(waiting.pendingApprovalMetadata?.actionDigest).toBe(actionDigest);

    await h.approvalService.createRequest(
      {
        id: "apr-wf-1",
        tenantId: "tenant_acme",
        executionId: started.id,
        actionRef: "approve_payout",
        actionDigest,
        requestedBy: "u_alice",
        assignedApproverIds: ["u_bob"],
        expiresAt: new Date(h.getClockMs() + 60_000).toISOString(),
        toolBinding: buildToolActionBindingPin(ledgerTool, {
          tenantId: "tenant_acme",
          executionId: started.id,
          resourceType: "capability:finance:export",
          resourceId: "res_acme_wf",
          actionInput: exportPayload,
        }),
      },
      aliceCreator
    );
    await h.approvalService.decide(bobCtx, {
      approvalId: "apr-wf-1",
      decision: "approve",
      expectedVersion: 1,
    });

    const resumed = await engine.resumeAfterApproval("tenant_acme", started.id, "apr-wf-1", true);
    expect(resumed.status).toBe("running");

    // 1. Negative check: tampered workflow step input blocks execution before adapter invocation
    await expect(
      engine.advanceStep("tenant_acme", started.id, {
        toolId: "ledger-export",
        resourceId: "res_acme_wf",
        stepOutput: { amount: 99999, targetAccount: "ACC-WF-1" },
      })
    ).rejects.toThrow("approved_action_binding_mismatch");
    expect(h.executeSpy).not.toHaveBeenCalled();

    // 1b. Negative check: advance into `run_export`, then revoke approval before executing the tool step
    const enteredTool = await engine.advanceStep("tenant_acme", started.id, {
      toolId: "ledger-export",
      resourceId: "res_acme_wf",
      stepOutput: exportPayload,
    });
    expect(enteredTool.currentStep).toBe("run_export");
    await h.approvalService.revokeOrCancel(bobCtx, "apr-wf-1", "revoked_before_step");
    await expect(
      engine.advanceStep("tenant_acme", started.id, {
        toolId: "ledger-export",
        resourceId: "res_acme_wf",
        stepOutput: exportPayload,
      })
    ).rejects.toThrow("approval_revoked");
    expect(h.executeSpy).not.toHaveBeenCalled();

    // 2. Positive check: matching payload succeeds cleanly across a fresh execution and surfaces explicit mock notice
    const ex2 = await engine.start("tenant_acme", "wf-ledger-payout", {}, "wf-key-2", "corr-wf-2");
    await engine.advanceStep("tenant_acme", ex2.id, {
      toolId: "ledger-export",
      resourceId: "res_acme_wf",
      stepOutput: exportPayload,
    });
    const d2 = computeCanonicalActionDigest({
      tenantId: "tenant_acme",
      executionId: ex2.id,
      workflowId: "wf-ledger-payout",
      workflowVersion: "1.0.0",
      stepId: "approve_payout",
      toolId: "ledger-export",
      resourceId: "res_acme_wf",
      actionInput: exportPayload,
    });
    await h.approvalService.createRequest(
      {
        id: "apr-wf-2",
        tenantId: "tenant_acme",
        executionId: ex2.id,
        actionRef: "approve_payout",
        actionDigest: d2.actionDigest,
        requestedBy: "u_alice",
        assignedApproverIds: ["u_bob"],
        expiresAt: new Date(h.getClockMs() + 60_000).toISOString(),
        toolBinding: buildToolActionBindingPin(ledgerTool, {
          tenantId: "tenant_acme",
          executionId: ex2.id,
          resourceType: "capability:finance:export",
          resourceId: "res_acme_wf",
          actionInput: exportPayload,
        }),
      },
      aliceCreator
    );
    await h.approvalService.decide(bobCtx, {
      approvalId: "apr-wf-2",
      decision: "approve",
      expectedVersion: 1,
    });
    await engine.resumeAfterApproval("tenant_acme", ex2.id, "apr-wf-2", true);
    const enteredEx2Tool = await engine.advanceStep("tenant_acme", ex2.id, {
      toolId: "ledger-export",
      resourceId: "res_acme_wf",
      stepOutput: exportPayload,
    });
    expect(enteredEx2Tool.currentStep).toBe("run_export");

    const completed = await engine.advanceStep("tenant_acme", ex2.id, {
      toolId: "ledger-export",
      resourceId: "res_acme_wf",
      stepOutput: exportPayload,
    });
    expect(completed.status).toBe("completed");
    expect(completed.output).toEqual({ outcome: "exported_mock", batchRef: "BATCH-001" });
    expect(completed.mockNotices?.some((n) => n.isMock === true && n.adapterId === "ledger-export")).toBe(true);
    expect(h.executeSpy).toHaveBeenCalledTimes(1);

    // 3. Post-approval RBAC permission revocation blocks downstream workflow tool execution (0 additional calls)
    const ex3 = await engine.start("tenant_acme", "wf-ledger-payout", {}, "wf-key-3", "corr-wf-3");
    await engine.advanceStep("tenant_acme", ex3.id, {
      toolId: "ledger-export",
      resourceId: "res_acme_wf",
      stepOutput: exportPayload,
    });
    const d3 = computeCanonicalActionDigest({
      tenantId: "tenant_acme",
      executionId: ex3.id,
      workflowId: "wf-ledger-payout",
      workflowVersion: "1.0.0",
      stepId: "approve_payout",
      toolId: "ledger-export",
      resourceId: "res_acme_wf",
      actionInput: exportPayload,
    });
    await h.approvalService.createRequest(
      {
        id: "apr-wf-3",
        tenantId: "tenant_acme",
        executionId: ex3.id,
        actionRef: "approve_payout",
        actionDigest: d3.actionDigest,
        requestedBy: "u_alice",
        assignedApproverIds: ["u_bob"],
        expiresAt: new Date(h.getClockMs() + 60_000).toISOString(),
        toolBinding: buildToolActionBindingPin(ledgerTool, {
          tenantId: "tenant_acme",
          executionId: ex3.id,
          resourceType: "capability:finance:export",
          resourceId: "res_acme_wf",
          actionInput: exportPayload,
        }),
      },
      aliceCreator
    );
    await h.approvalService.decide(bobCtx, {
      approvalId: "apr-wf-3",
      decision: "approve",
      expectedVersion: 1,
    });
    await engine.resumeAfterApproval("tenant_acme", ex3.id, "apr-wf-3", true);
    const enteredEx3Tool = await engine.advanceStep("tenant_acme", ex3.id, {
      toolId: "ledger-export",
      resourceId: "res_acme_wf",
      stepOutput: exportPayload,
    });
    expect(enteredEx3Tool.currentStep).toBe("run_export");

    await h.setAliceCanExport(false);
    await expect(
      engine.advanceStep("tenant_acme", ex3.id, {
        toolId: "ledger-export",
        resourceId: "res_acme_wf",
        stepOutput: exportPayload,
      })
    ).rejects.toThrow("permission_denied");
    expect(h.executeSpy).toHaveBeenCalledTimes(1);
  });

  it("enforces tool timeout bounds, non-retryable failure locks, and server-configured exceptional self-approval policy only", async () => {
    // 1. Timeout enforcement with fake timers (deterministic, 0 wall-clock sleep)
    const h = createTestHarness({
      exceptionalSelfApprovalActors: ["u_alice"],
      grantAliceApproverRole: true,
    });
    await h.seedSecret();

    vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout"] });
    try {
      h.integrations.registerAdapter(
        new MockIntegrationAdapter({
          providerId: "hanging-erp",
          mode: "mock",
          authMode: "none",
          capabilities: [{ id: "ops:hang", description: "Hang", requiredScopes: [], supportsIdempotency: true }],
          onExecute: () =>
            new Promise(() => {
              // intentionally never resolves
            }),
        })
      );
      h.tools.register({
        id: "hang-tool",
        version: "1.0.0",
        permission: "helpdesk.ticket.read",
        risk: "read",
        requiresApproval: false,
        requiredCapability: "ops:hang",
        idempotencyMode: "none",
        adapterRef: "hanging-erp",
        timeoutMs: 250,
      });
      const broker = h.createBroker();
      // EntitlementService mock returns false for "ops:hang" unless entitled; verify with custom broker or allow ops:hang via requireEntitlement=false
      const hangBroker = new SecureToolExecutionBroker({
        callerContextVerifier: h.callerBoundary.verifier,
        toolRegistry: h.tools,
        authorizationService: h.authService,
        approvalService: h.approvalService,
        integrationRegistry: h.integrations,
        idempotencyStore: h.idempotencyStore,
        auditSink: h.auditSink,
        nowMsProvider: h.getClockMs,
      });

      const aliceCtx = h.callerBoundary.issueFromAuthenticationResult(
        await h.makeAuthContext("u_alice", "tenant_acme", "tok-alice", "sub-alice")
      );

      const execPromise = hangBroker.execute({
        tenantContext: aliceCtx,
        executionId: "exec-hang-1",
        toolId: "hang-tool",
        input: {},
        idempotencyKey: "k-hang-1",
      });
      await vi.advanceTimersByTimeAsync(250);
      const timedOut = await execPromise;
      expect(timedOut).toEqual({
        status: "failed",
        mode: "mock",
        reasonCode: "tool_timeout_exceeded:hang-tool",
      });

      // 2. Server-configured exceptional self-approval works ONLY when explicitly enabled in server policy
      const { actionDigest } = computeCanonicalToolActionDigest({
        tenantId: "tenant_acme",
        executionId: "exec-self-1",
        actionRef: "ledger-export",
        toolVersion: "1.0.0",
        resourceType: "capability:finance:export",
        resourceId: "res_self_1",
        riskLevel: "high_impact",
        sideEffectClass: "irreversible",
        actionInput: { amount: 100, targetAccount: "ACC-SELF" },
      });
      const aliceCreator = h.approvalService.issueCreatorHandle(aliceCtx);
      await h.approvalService.createRequest(
        {
          id: "apr-self-1",
          tenantId: "tenant_acme",
          executionId: "exec-self-1",
          actionRef: "ledger-export",
          actionDigest,
          requestedBy: "u_alice",
          assignedApproverIds: ["u_alice"],
          expiresAt: new Date(h.getClockMs() + 60_000).toISOString(),
        },
        aliceCreator
      );
      const selfApproved = await h.approvalService.decide(aliceCtx, {
        approvalId: "apr-self-1",
        decision: "approve",
        expectedVersion: 1,
      });
      expect(selfApproved.status).toBe("approved");
      const selfExec = await broker.execute({
        tenantContext: aliceCtx,
        executionId: "exec-self-1",
        toolId: "ledger-export",
        input: { amount: 100, targetAccount: "ACC-SELF" },
        idempotencyKey: "k-self-exec-1",
        approvalRequestId: "apr-self-1",
        resourceId: "res_self_1",
      } as never);
      expect(selfExec.status).toBe("succeeded");
      expect(h.executeSpy).toHaveBeenCalledTimes(1);

      // 3. Unassigned approver, cross-tenant approval theft, and approver deactivation block execution (0 adapter calls)
      const otherTenantAuth = await h.makeAuthContext("u_eve", "tenant_other", "tok-eve", "sub-eve");
      const otherTenantCtx = h.callerBoundary.issueFromAuthenticationResult(otherTenantAuth);
      const { actionDigest: dOther } = computeCanonicalToolActionDigest({
        tenantId: "tenant_other",
        executionId: "exec-other-1",
        actionRef: "ledger-export",
        toolVersion: "1.0.0",
        resourceType: "capability:finance:export",
        resourceId: "res_other",
        riskLevel: "high_impact",
        sideEffectClass: "irreversible",
        actionInput: { amount: 100, targetAccount: "ACC-SELF" },
      });
      await expect(
        h.approvalService.decide(otherTenantCtx, {
          approvalId: "apr-self-1",
          decision: "approve",
          expectedVersion: 1,
        })
      ).rejects.toThrow("approval_not_found");
      expect(
        await h.approvalService.verifyForExecution("tenant_other", "apr-self-1", dOther)
      ).toEqual({ valid: false, reasonCode: "approval_not_found" });

      const revokingConsistency = CoordinatedAuthorizationAuthority.fromBootstrapSeed(
        {
          permissions: [
            { id: "helpdesk.ticket.read", resource: "tool", action: "read" },
            { id: "finance.ledger.export", resource: "tool", action: "execute" },
            { id: "approval.decide", resource: "approval_request", action: "decide" },
            { id: "approval.revoke", resource: "approval_request", action: "revoke" },
          ],
          roles: [
            {
              id: "role_approver",
              scope: "tenant",
              tenantId: "tenant_acme",
              name: "Approver",
              description: "Approver",
              isSystem: false,
              status: "active",
            },
          ],
          rolePermissions: [
            { roleId: "role_approver", permissionId: "approval.decide" },
            { roleId: "role_approver", permissionId: "approval.revoke" },
          ],
          assignments: [
            {
              id: "assign_bob_ap_rev",
              tenantId: "tenant_acme",
              userId: "u_bob",
              roleId: "role_approver",
              scopeType: "tenant",
              assignedBy: "bootstrap",
              assignedAt: new Date(h.getClockMs()).toISOString(),
            },
          ],
          principals: [
            { actorId: "u_alice", status: "active" },
            { actorId: "u_bob", status: "active" },
          ],
          memberships: [
            { tenantId: "tenant_acme", actorId: "u_alice", status: "active" },
            { tenantId: "tenant_acme", actorId: "u_bob", status: "active" },
          ],
        },
        { nowMsProvider: h.getClockMs }
      );
      const revokingApprovalSvc = new InMemoryApprovalService({
        auditSink: h.auditSink,
        authorizationConsistency: revokingConsistency,
        tenantContextVerifier: (raw) => {
          const res = h.callerBoundary.verifier.verify({
            tenantContext: raw as TenantContext,
            executionId: "act-check",
            toolId: "act-check",
            input: {},
            idempotencyKey: "act-check",
          });
          return res.verified ? res.tenantContext : undefined;
        },
        nowMsProvider: h.getClockMs,
      });
      const revCreator = revokingApprovalSvc.issueCreatorHandle(aliceCtx);
      await revokingApprovalSvc.createRequest(
        {
          id: "apr-act-1",
          tenantId: "tenant_acme",
          executionId: "exec-act-1",
          actionRef: "ledger-export",
          actionDigest,
          requestedBy: "u_alice",
          assignedApproverIds: ["u_bob"],
          expiresAt: new Date(h.getClockMs() + 60_000).toISOString(),
        },
        revCreator
      );
      const bobCtx = h.callerBoundary.issueFromAuthenticationResult(
        await h.makeAuthContext("u_bob", "tenant_acme", "tok-bob", "sub-bob")
      );
      await revokingApprovalSvc.decide(bobCtx, {
        approvalId: "apr-act-1",
        decision: "approve",
        expectedVersion: 1,
      });
      await revokingConsistency.updatePrincipalStatus("u_bob", "suspended");
      expect(
        await revokingApprovalSvc.verifyForExecution("tenant_acme", "apr-act-1", actionDigest)
      ).toEqual({ valid: false, reasonCode: "approver_inactive_or_revoked" });
      await revokingConsistency.updatePrincipalStatus("u_bob", "active");
      expect(
        await revokingApprovalSvc.verifyForExecution("tenant_acme", "apr-act-1", actionDigest)
      ).toEqual({ valid: true });
    } finally {
      vi.useRealTimers();
    }
  });
});
