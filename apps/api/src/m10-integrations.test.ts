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
import { InMemoryIdempotencyStore } from "@niop/workflow-sdk";
import {
  CoordinatedAuthorizationAuthority,
  DefaultApprovalPolicyEvaluator,
  InMemoryApprovalService,
  InMemoryIntegrationConnectionManager,
  InMemoryIntegrationRegistry,
  InMemorySecretProvider,
  InMemoryToolRegistry,
  SecureToolExecutionBroker,
  computeCanonicalToolActionDigest,
  createTrustedBrokerCallerBoundary,
} from "@niop/integration-sdk";
import {
  MockTicketingIntegrationAdapter,
  UnconfiguredConnectorAdapter,
  type MockHelpdeskTicketRecord,
} from "../../../integrations/mock-ticketing/src/index.js";
import {
  MockDocumentExportIntegrationAdapter,
  type AuthoritativeDocumentExportValidator,
  type MockDocumentExportRecord,
} from "../../../integrations/mock-document-exporter/src/index.js";

function createM10IntegrationHarness() {
  let clockMs = Date.UTC(2026, 11, 17, 14, 0, 0);
  const nowIso = () => new Date(clockMs).toISOString();

  const makeAuth = async (actorId: string, tenantId: string, token: string, subject: string) => {
    const pipeline = new IdentityAuthenticationPipeline({
      identityProvider: new ProviderNeutralIdentityProvider(
        "oidc-m10",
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
          provider: "oidc-m10",
          status: "active",
          mfaStatus: "verified",
        })
      ),
      externalIdentityResolver: new InMemoryExternalIdentityResolver([
        {
          id: `ext_${actorId}`,
          provider: "oidc-m10",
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

  const auditSink = new InMemoryAuditSink();
  const authority = CoordinatedAuthorizationAuthority.fromBootstrapSeed(
    {
      permissions: [
        { id: "helpdesk.ticket.create", resource: "tool", action: "execute" },
        { id: "helpdesk.ticket.assign", resource: "tool", action: "execute" },
        { id: "helpdesk.ticket.read", resource: "tool", action: "read" },
        { id: "documents.export", resource: "tool", action: "execute" },
        { id: "approval.decide", resource: "approval_request", action: "decide" },
      ],
      roles: [
        { id: "r_operator", scope: "tenant", tenantId: "tenant_a", name: "Operator", description: "Op", isSystem: false, status: "active" },
        { id: "r_approver", scope: "tenant", tenantId: "tenant_a", name: "Approver", description: "Ap", isSystem: false, status: "active" },
      ],
      rolePermissions: [
        { roleId: "r_operator", permissionId: "helpdesk.ticket.create" },
        { roleId: "r_operator", permissionId: "helpdesk.ticket.assign" },
        { roleId: "r_operator", permissionId: "helpdesk.ticket.read" },
        { roleId: "r_operator", permissionId: "documents.export" },
        { roleId: "r_approver", permissionId: "approval.decide" },
      ],
      assignments: [
        { id: "a1", tenantId: "tenant_a", userId: "u_op_a", roleId: "r_operator", scopeType: "tenant", assignedBy: "boot", assignedAt: nowIso() },
        { id: "a2", tenantId: "tenant_a", userId: "u_apr_a", roleId: "r_approver", scopeType: "tenant", assignedBy: "boot", assignedAt: nowIso() },
      ],
      principals: [
        { actorId: "u_op_a", status: "active" },
        { actorId: "u_apr_a", status: "active" },
      ],
      memberships: [
        { tenantId: "tenant_a", actorId: "u_op_a", status: "active" },
        { tenantId: "tenant_a", actorId: "u_apr_a", status: "active" },
      ],
    },
    { nowMsProvider: () => clockMs }
  );

  const callerBoundary = createTrustedBrokerCallerBoundary();
  const entitlementService: EntitlementServicePort = {
    async isEntitled(tenantId, moduleId, cap) {
      if (tenantId !== "tenant_a") return false;
      if (moduleId === "it-helpdesk" && cap.startsWith("helpdesk.ticket.")) return true;
      if (moduleId === "document-intelligence" && cap === "documents.review") return true;
      return false;
    },
    async getEntitlement() {
      return undefined;
    },
  };

  const approvalService = new InMemoryApprovalService({
    auditSink,
    authorizationConsistency: authority,
    tenantContextVerifier: (raw) => {
      const res = callerBoundary.verifier.verify({
        tenantContext: raw as TenantContext,
        executionId: "m10-apr-check",
        toolId: "m10-apr-check",
        input: {},
        idempotencyKey: "m10-apr-check",
      });
      return res.verified ? res.tenantContext : undefined;
    },
    nowMsProvider: () => clockMs,
  });

  const tools = new InMemoryToolRegistry();
  tools.register({
    id: "helpdesk.ticket.create",
    version: "1.0.0",
    permission: "helpdesk.ticket.create",
    risk: "reversible_write",
    requiresApproval: false,
    requiredCapability: "helpdesk.ticket.create",
    sideEffectClass: "reversible",
    idempotencyMode: "key_required",
    adapterRef: "mock-ticketing",
    lifecycleStatus: "enabled",
  });
  tools.register({
    id: "document.export",
    version: "1.0.0",
    permission: "documents.export",
    risk: "high_impact",
    requiresApproval: true,
    requiredCapability: "document.export",
    sideEffectClass: "irreversible",
    idempotencyMode: "key_required",
    approvalPolicy: {
      required: true,
      allowSelfApproval: false,
      approverRoles: ["r_approver"],
      maxApprovalAgeSeconds: 300,
    },
    adapterRef: "mock-document-exporter",
    lifecycleStatus: "enabled",
  });

  const ticketingAdapter = new MockTicketingIntegrationAdapter({ nowIsoProvider: nowIso });
  const exportValidator: AuthoritativeDocumentExportValidator = {
    async validateAndBindExport(req) {
      if (req.tenantId === "tenant_a" && req.documentId === "doc-inv-1") {
        return {
          valid: true,
          authoritativeDigest: "a".repeat(64),
          authoritativeFields: { vendor: "Acme", amount: 500 },
        };
      }
      return { valid: false, reasonCode: "document_not_export_eligible" };
    },
  };
  const exportAdapter = new MockDocumentExportIntegrationAdapter({
    nowIsoProvider: nowIso,
    exportValidator,
  });
  const unconfiguredTeamsAdapter = new UnconfiguredConnectorAdapter({
    providerId: "msteams-connector",
    capabilities: [
      {
        id: "helpdesk.ticket.create",
        description: "Unconfigured live Teams integration placeholder",
        requiredScopes: ["ChannelMessage.Send"],
        supportsIdempotency: true,
      },
    ],
  });

  const integrations = new InMemoryIntegrationRegistry();
  integrations.registerAdapter(ticketingAdapter);
  integrations.registerAdapter(exportAdapter);
  integrations.registerAdapter(unconfiguredTeamsAdapter);

  const secretProvider = new InMemorySecretProvider(nowIso);
  secretProvider.putSecret({
    tenantId: "tenant_a",
    secretRef: "sec_tenant_a_ticketing",
    provider: "mock-ticketing",
    value: "mock-only-ticketing-credential-value",
  });
  secretProvider.putSecret({
    tenantId: "tenant_a",
    secretRef: "sec_tenant_a_exporter",
    provider: "mock-document-exporter",
    value: "mock-only-exporter-credential-value",
  });

  const connectionManager = new InMemoryIntegrationConnectionManager({
    secretProvider,
    nowProvider: nowIso,
  });
  connectionManager.registerConnection({
    id: "conn-ticketing-a",
    tenantId: "tenant_a",
    provider: "mock-ticketing",
    displayName: "Tenant A Mock Ticketing",
    status: "connected",
    grantedScopes: ["helpdesk.ticket.read", "helpdesk.ticket.create", "helpdesk.ticket.assign"],
    secretRef: "sec_tenant_a_ticketing",
    connectedBy: "u_op_a",
  });
  connectionManager.registerConnection({
    id: "conn-exporter-a",
    tenantId: "tenant_a",
    provider: "mock-document-exporter",
    displayName: "Tenant A Mock Exporter",
    status: "connected",
    grantedScopes: ["documents.export"],
    secretRef: "sec_tenant_a_exporter",
    connectedBy: "u_op_a",
  });

  const broker = new SecureToolExecutionBroker({
    callerContextVerifier: callerBoundary.verifier,
    toolRegistry: tools,
    authorizationService: authority.getAuthorizationService(),
    entitlementService,
    requireEntitlement: true,
    approvalService,
    approvalPolicy: new DefaultApprovalPolicyEvaluator({ authorizationConsistency: authority }),
    integrationRegistry: integrations,
    connectionManager,
    secretProvider,
    idempotencyStore: new InMemoryIdempotencyStore(nowIso),
    auditSink,
    failClosedOnAuditError: true,
    resolveModuleCapability: (tool) => {
      if (tool.id.startsWith("helpdesk.ticket.")) {
        return { moduleId: "it-helpdesk", capability: tool.id };
      }
      if (tool.id === "document.export") {
        return { moduleId: "document-intelligence", capability: "documents.review" };
      }
      return undefined;
    },
  });

  return {
    makeAuth,
    callerBoundary,
    approvalService,
    broker,
    tools,
    ticketingAdapter,
    exportAdapter,
    unconfiguredTeamsAdapter,
    secretProvider,
    connectionManager,
    auditSink,
  };
}

describe("M1-10.2 Mock & Unconfigured Integration Adapters (INT-003, OD-06)", () => {
  it("dispatches MockTicketingIntegrationAdapter via SecureToolExecutionBroker with explicit MOCK-HD-* and idempotency", async () => {
    const h = createM10IntegrationHarness();
    const authOp = await h.makeAuth("u_op_a", "tenant_a", "tok-op-a", "sub-op-a");
    const opCtx = h.callerBoundary.issueFromAuthenticationResult(authOp);

    const execSpy = vi.spyOn(h.ticketingAdapter, "execute");
    const first = await h.broker.execute({
      tenantContext: opCtx,
      executionId: "exec-hd-1",
      toolId: "helpdesk.ticket.create",
      idempotencyKey: "k-hd-1",
      input: {
        subject: "VPN outage on laptop",
        description: "Cannot authenticate to corporate VPN.",
        category: "network",
        urgency: "high",
      },
    });
    expect(first.reasonCode).toBeUndefined();
    expect(first.status).toBe("succeeded");
    expect(first.mode).toBe("mock");
    const ticket = first.output as MockHelpdeskTicketRecord;
    expect(ticket.ticketId).toBe("MOCK-HD-0001");
    expect(ticket.mode).toBe("mock");
    expect(ticket.isMock).toBe(true);
    expect(ticket.sla.responseTargetMinutes).toBe(30);
    expect(execSpy).toHaveBeenCalledTimes(1);

    // Replaying exact same idempotencyKey deduplicates cleanly without creating a second ticket.
    const replay = await h.broker.execute({
      tenantContext: opCtx,
      executionId: "exec-hd-1",
      toolId: "helpdesk.ticket.create",
      idempotencyKey: "k-hd-1",
      input: {
        subject: "VPN outage on laptop",
        description: "Cannot authenticate to corporate VPN.",
        category: "network",
        urgency: "high",
      },
    });
    expect(replay.status).toBe("succeeded");
    expect((replay.output as MockHelpdeskTicketRecord).ticketId).toBe("MOCK-HD-0001");
    expect(h.ticketingAdapter.listTicketsForTenant("tenant_a")).toHaveLength(1);
    expect(execSpy).toHaveBeenCalledTimes(1);
  });

  it("blocks revoked connections, revoked secrets, and secret-bearing payloads with ZERO adapter calls", async () => {
    const h = createM10IntegrationHarness();
    const authOp = await h.makeAuth("u_op_a", "tenant_a", "tok-op-a", "sub-op-a");
    const opCtx = h.callerBoundary.issueFromAuthenticationResult(authOp);
    const execSpy = vi.spyOn(h.ticketingAdapter, "execute");

    // 1. Secret pattern in tool payload blocked prior to dispatch.
    const secretPayload = await h.broker.execute({
      tenantContext: opCtx,
      executionId: "exec-sec-1",
      toolId: "helpdesk.ticket.create",
      idempotencyKey: "k-sec-1",
      input: {
        subject: "Token leak test",
        description: "Bearer super-secret-oauth-token-12345",
      },
    });
    expect(secretPayload.status).toBe("denied");
    expect(execSpy).toHaveBeenCalledTimes(0);

    // 2. Revoking integration connection blocks dispatch cleanly.
    h.connectionManager.transitionStatus("tenant_a", "conn-ticketing-a", "revoked");
    const revokedConn = await h.broker.execute({
      tenantContext: opCtx,
      executionId: "exec-rev-1",
      toolId: "helpdesk.ticket.create",
      idempotencyKey: "k-rev-1",
      input: { subject: "Printer broken", description: "Paper jam" },
    });
    expect(revokedConn.status).toBe("failed");
    expect(execSpy).toHaveBeenCalledTimes(0);

    // 3. Registering new connected connection but revoking its secret blocks dispatch cleanly.
    h.connectionManager.registerConnection({
      id: "conn-ticketing-a2",
      tenantId: "tenant_a",
      provider: "mock-ticketing",
      displayName: "Tenant A Mock Ticketing 2",
      status: "connected",
      grantedScopes: ["helpdesk.ticket.create"],
      secretRef: "sec_tenant_a_ticketing",
      connectedBy: "u_op_a",
    });
    await h.secretProvider.revokeSecret("tenant_a", "sec_tenant_a_ticketing", "compromised_rotation");
    const revokedSec = await h.broker.execute({
      tenantContext: opCtx,
      executionId: "exec-rev-2",
      toolId: "helpdesk.ticket.create",
      idempotencyKey: "k-rev-2",
      input: { subject: "Printer broken", description: "Paper jam" },
    });
    expect(revokedSec.status).toBe("failed");
    expect(revokedSec.reasonCode).toBe("integration_secret_revoked_or_missing");
    expect(execSpy).toHaveBeenCalledTimes(0);
  });

  it("fails closed on UnconfiguredConnectorAdapter and enforces high-impact approval on MockDocumentExportIntegrationAdapter", async () => {
    const h = createM10IntegrationHarness();
    const authOp = await h.makeAuth("u_op_a", "tenant_a", "tok-op-a", "sub-op-a");
    const authApr = await h.makeAuth("u_apr_a", "tenant_a", "tok-apr-a", "sub-apr-a");
    const opCtx = h.callerBoundary.issueFromAuthenticationResult(authOp);
    const aprCtx = h.callerBoundary.issueFromAuthenticationResult(authApr);

    // 1. Unconfigured vendor adapter health & execute fail closed with zero fabricated tickets.
    const health = await h.unconfiguredTeamsAdapter.health({
      tenantId: "tenant_a",
      credentialRef: "sec_unconfigured",
      correlationId: "corr-1",
    });
    expect(health.healthy).toBe(false);
    expect(health.mode).toBe("unconfigured");
    await expect(
      h.unconfiguredTeamsAdapter.execute(
        "helpdesk.ticket.create",
        { subject: "Test", description: "Test" },
        { tenantId: "tenant_a", credentialRef: "sec_unconfigured", correlationId: "corr-1" },
        "k-unconf-1"
      )
    ).rejects.toThrow("connector_unconfigured");

    // 2. Approved MockDocumentExportIntegrationAdapter requires formal approval and emits MOCK-EXP-*.
    const exportSpy = vi.spyOn(h.exportAdapter, "execute");
    const unapproved = await h.broker.execute({
      tenantContext: opCtx,
      executionId: "exec-exp-1",
      toolId: "document.export",
      idempotencyKey: "k-exp-1",
      input: { documentId: "doc-inv-1", fields: { vendor: "Acme", amount: 500 } },
    });
    expect(unapproved.status).toBe("approval_required");
    expect(exportSpy).toHaveBeenCalledTimes(0);

    const exportInput = { documentId: "doc-inv-1", fields: { vendor: "Acme", amount: 500 } };
    const digests = computeCanonicalToolActionDigest({
      tenantId: "tenant_a",
      executionId: "exec-exp-1",
      actionRef: "document.export",
      toolVersion: "1.0.0",
      resourceType: "capability:document.export",
      riskLevel: "high_impact",
      sideEffectClass: "irreversible",
      actionInput: exportInput,
    });
    const creator = h.approvalService.issueCreatorHandle(opCtx);
    const req = await h.approvalService.createRequest(
      {
        id: "apr-exp-1",
        tenantId: "tenant_a",
        executionId: "exec-exp-1",
        actionRef: "document.export",
        actionDigest: digests.actionDigest,
        requestedBy: "u_op_a",
        assignedApproverIds: ["u_apr_a"],
        expiresAt: new Date(Date.UTC(2026, 11, 17, 14, 15, 0)).toISOString(),
        toolBinding: {
          toolId: "document.export",
          toolVersion: "1.0.0",
          risk: "high_impact",
          sideEffectClass: "irreversible",
          resourceType: "capability:document.export",
          payloadDigest: digests.payloadDigest,
          toolActionDigest: digests.actionDigest,
          requiredApproverRoles: ["r_approver"],
        },
        requiredApproverRoles: ["r_approver"],
      },
      creator
    );
    await h.approvalService.decide(aprCtx, {
      tenantId: "tenant_a",
      approvalId: req.id,
      decision: "approve",
      expectedVersion: req.version,
    });

    const approved = await h.broker.execute({
      tenantContext: opCtx,
      executionId: "exec-exp-1",
      toolId: "document.export",
      idempotencyKey: "k-exp-1",
      approvalRequestId: req.id,
      input: exportInput,
    });
    expect(approved.reasonCode).toBeUndefined();
    expect(approved.status).toBe("succeeded");
    expect(approved.mode).toBe("mock");
    const rec = approved.output as MockDocumentExportRecord;
    expect(rec.exportId).toBe("MOCK-EXP-0001");
    expect(rec.mode).toBe("mock");
    expect(rec.isMock).toBe(true);
    expect(exportSpy).toHaveBeenCalledTimes(1);

    // Standalone MockDocumentExportIntegrationAdapter without exportValidator fails closed (B1).
    const unguardedExporter = new MockDocumentExportIntegrationAdapter();
    await expect(
      unguardedExporter.execute(
        "document.export",
        { documentId: "doc-arbitrary", fields: { vendor: "Fake", amount: 1 } },
        { tenantId: "tenant_a", credentialRef: "sec_tenant_a_exporter", correlationId: "c-unguarded" },
        "k-unguarded-1"
      )
    ).rejects.toThrow("missing_authoritative_document_validator");
  });

  it("G4: guarantees at-most-once execution under concurrent same-key requests and cleans up failed keys for retry", async () => {
    let opCalls = 0;
    let shouldFailFirst = true;

    class DelayedMockAdapter extends MockTicketingIntegrationAdapter {
      protected override async performMockOperation(
        capabilityId: string,
        rawInput: unknown,
        context: { tenantId: string; credentialRef: string; correlationId: string }
      ): Promise<unknown> {
        opCalls += 1;
        await new Promise((r) => setTimeout(r, 25));
        if (shouldFailFirst) {
          throw new Error("transient_mock_backend_error");
        }
        return super.performMockOperation(capabilityId, rawInput, context);
      }
    }

    const adapter = new DelayedMockAdapter();
    const ctxA = { tenantId: "tenant_a", credentialRef: "sec_a", correlationId: "corr-c" };
    const ctxB = { tenantId: "tenant_b", credentialRef: "sec_b", correlationId: "corr-b" };
    const payload = { subject: "Slow VPN", description: "Timeout on connect" };

    // 1. Concurrent failure clears in-flight entry cleanly so subsequent retry can succeed.
    await expect(
      Promise.all([
        adapter.execute("helpdesk.ticket.create", payload, ctxA, "k-fail-1"),
        adapter.execute("helpdesk.ticket.create", payload, ctxA, "k-fail-1"),
      ])
    ).rejects.toThrow("transient_mock_backend_error");
    expect(opCalls).toBe(1);
    expect(await adapter.reconcile("helpdesk.ticket.create", ctxA, "k-fail-1")).toMatchObject({
      status: "not_applied",
    });

    // 2. Retry succeeds cleanly and concurrent same-key calls invoke underlying mock op ONCE!
    shouldFailFirst = false;
    opCalls = 0;
    const [r1, r2, r3] = await Promise.all([
      adapter.execute<typeof payload, MockHelpdeskTicketRecord>("helpdesk.ticket.create", payload, ctxA, "k-concurrent-1"),
      adapter.execute<typeof payload, MockHelpdeskTicketRecord>("helpdesk.ticket.create", payload, ctxA, "k-concurrent-1"),
      adapter.execute<typeof payload, MockHelpdeskTicketRecord>("helpdesk.ticket.create", payload, ctxA, "k-concurrent-1"),
    ]);
    expect(opCalls).toBe(1);
    expect(r1.ticketId).toBe("MOCK-HD-0001");
    expect(r2.ticketId).toBe("MOCK-HD-0001");
    expect(r3.ticketId).toBe("MOCK-HD-0001");
    expect(adapter.listTicketsForTenant("tenant_a")).toHaveLength(1);

    // 3. Concurrent in-flight call with conflicting payload for same key fails closed with idempotency_conflict.
    const slowP = adapter.execute("helpdesk.ticket.create", { subject: "One", description: "D1" }, ctxA, "k-race-conflict");
    const conflictP = adapter.execute("helpdesk.ticket.create", { subject: "Two", description: "D2" }, ctxA, "k-race-conflict");
    await expect(conflictP).rejects.toThrow("idempotency_conflict");
    await expect(slowP).resolves.toMatchObject({ ticketId: "MOCK-HD-0002" });

    // 4. Separate tenant with identical key remains isolated and succeeds independently.
    const rB = await adapter.execute<typeof payload, MockHelpdeskTicketRecord>(
      "helpdesk.ticket.create",
      payload,
      ctxB,
      "k-concurrent-1"
    );
    expect(rB.ticketId).toBe("MOCK-HD-0003");
    expect(adapter.listTicketsForTenant("tenant_b")).toHaveLength(1);
  });
});
