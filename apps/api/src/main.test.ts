import { execFileSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { Readable } from "node:stream";
import { fileURLToPath } from "node:url";
import type { IncomingMessage, ServerResponse } from "node:http";
import { describe, it, expect, vi } from "vitest";
import {
  ContextualPolicyEvaluator,
  DevelopmentSimulatorIdentityProvider,
  InMemoryChannelInstallationBinding,
  InMemoryExternalIdentityResolver,
  InMemoryMfaStatusProvider,
  InMemoryRbacDirectory,
  ProviderNeutralIdentityProvider,
  RbacAuthorizationService,
  TrustedTenantContextResolver,
  type DetailedTenantContextResolverPort,
} from "@niop/authorization";
import { InMemoryModuleRegistry } from "@niop/module-sdk";
import { InMemoryAgentRegistry } from "@niop/agent-sdk";
import { InMemoryWorkflowState } from "@niop/workflow-sdk";
import {
  createWebChannelSignatureHeaders,
  InMemoryCapabilityDefinitionRegistry,
} from "@niop/platform-orchestrator";
import type { AuditEvent, Principal } from "@niop/core-contracts";
import { createNiopApiApp, type NiopApiOptions } from "./main.js";

const TEST_WEB_CHANNEL_SECRET = "test-web-channel-signing-secret";

async function invokeApi(
  app: ReturnType<typeof createNiopApiApp>,
  reqInit: {
    method: string;
    url: string;
    headers?: Record<string, string>;
    body?: unknown;
    channelSecret?: string | null;
  }
): Promise<{ status: number; body: Record<string, unknown> }> {
  const payload =
    reqInit.body === undefined
      ? ""
      : typeof reqInit.body === "string"
        ? reqInit.body
        : JSON.stringify(reqInit.body);

  const normalizedHeaders = Object.fromEntries(
    Object.entries(reqInit.headers ?? {}).map(([k, v]) => [k.toLowerCase(), v])
  );

  if (
    reqInit.method === "POST" &&
    reqInit.channelSecret !== null &&
    normalizedHeaders["x-niop-channel-signature"] === undefined
  ) {
    const signingSecret = reqInit.channelSecret ?? TEST_WEB_CHANNEL_SECRET;
    Object.assign(
      normalizedHeaders,
      createWebChannelSignatureHeaders({
        secret: signingSecret,
        channelId: "web",
        rawBodyText: payload || "{}",
      })
    );
  }

  const req = Readable.from(payload ? [Buffer.from(payload, "utf8")] : []) as unknown as IncomingMessage;
  req.method = reqInit.method;
  req.url = reqInit.url;
  req.headers = normalizedHeaders;

  let statusCode = 500;
  let rawResponse = "";
  const res = {
    writeHead(status: number) {
      statusCode = status;
      return this;
    },
    end(chunk?: string | Buffer) {
      if (chunk !== undefined) {
        rawResponse += Buffer.isBuffer(chunk) ? chunk.toString("utf8") : chunk;
      }
      return this;
    },
  } as unknown as ServerResponse;

  await app.handleRequest(req, res);
  return {
    status: statusCode,
    body: JSON.parse(rawResponse || "{}") as Record<string, unknown>,
  };
}

function createTestApi(options: NiopApiOptions = {}) {
  const onExecution = vi.fn(async () => {});
  const app = createNiopApiApp({
    ...options,
    channelSigningSecret:
      options.channelSigningSecret ?? (options.channelVerifier ? undefined : TEST_WEB_CHANNEL_SECRET),
    onExecution: options.onExecution ?? onExecution,
  });
  return { app, onExecution };
}

function makeNeutralOidcProvider(principal: Principal) {
  return new ProviderNeutralIdentityProvider(
    "oidc-neutral",
    {
      async verify(input) {
        if (input.tokenOrRef === "oidc-valid-jwt") {
          return { verified: true, subject: principal.subject };
        }
        return { verified: false, reasonCode: "invalid_credential" };
      },
    },
    async (_providerId, subject) => (subject === principal.subject ? principal : undefined)
  );
}

describe("NIOP extension foundations", () => {
  it("registers a generic module manifest", () => {
    const registry = new InMemoryModuleRegistry();
    registry.register({
      id: "sample",
      version: "1.0.0",
      name: "Sample",
      description: "test",
      capabilities: ["sample.read"],
      requiredPermissions: ["sample.read"],
      requiredIntegrations: [],
      status: "approved",
    });
    expect(registry.get("sample")?.capabilities).toContain("sample.read");
  });

  it("registers an agent with explicit tool allowlist", () => {
    const registry = new InMemoryAgentRegistry();
    registry.register({
      id: "sample-agent",
      version: "1.0.0",
      name: "Sample",
      capabilities: ["sample.read"],
      requiredPermissions: ["sample.read"],
      allowedToolIds: ["sample.read"],
      inputSchemaId: "in.v1",
      outputSchemaId: "out.v1",
      maxExecutionMs: 1000,
    });
    expect(registry.get("sample-agent")?.allowedToolIds).toEqual(["sample.read"]);
  });

  it("scopes workflow state by tenant", async () => {
    const state = new InMemoryWorkflowState();
    await state.create({
      id: "e1",
      tenantId: "t1",
      workflowId: "w1",
      status: "running",
      currentStep: "start",
      idempotencyKey: "k1",
      createdAt: "now",
      updatedAt: "now",
    });
    expect(await state.get("t2", "e1")).toBeUndefined();
  });
});

describe("M1-02 API identity, authentication, and tenant-context security boundary", () => {
  it("allows valid development simulator credentials and resolves server-derived tenant context", async () => {
    const { app, onExecution } = createTestApi({ nodeEnv: "development", authMode: "development" });

    const health = await invokeApi(app, { method: "GET", url: "/health" });
    expect(health.status).toBe(200);
    expect(health.body).toEqual({
      status: "ok",
      mode: "development",
      persistence: "in-memory",
      identity: "dev-simulator",
    });

    const response = await invokeApi(app, {
      method: "POST",
      url: "/v1/requests",
      headers: {
        "content-type": "application/json",
        authorization: "Bearer dev-sim-user-demo",
      },
      body: { text: "Find the travel policy" },
    });

    expect(response.status).toBe(200);
    expect(response.body.status).toBe("accepted");
    expect(onExecution).toHaveBeenCalledTimes(1);
    const [resolvedContext] = onExecution.mock.calls[0] as unknown as [
      { tenantId: string; actorId: string; roles: string[] }
    ];
    expect(resolvedContext.tenantId).toBe("org_demo");
    expect(resolvedContext.actorId).toBe("user_demo");
    expect(resolvedContext.roles).toEqual(["employee"]);
  });

  it("fails closed when credentials are missing or invalid and never invokes downstream execution", async () => {
    const { app, onExecution } = createTestApi({ nodeEnv: "development", authMode: "development" });

    const missingAuth = await invokeApi(app, {
      method: "POST",
      url: "/v1/requests",
      headers: { "content-type": "application/json" },
      body: { text: "Find the travel policy" },
    });
    expect(missingAuth.status).toBe(401);
    expect(onExecution).not.toHaveBeenCalled();

    const invalidAuth = await invokeApi(app, {
      method: "POST",
      url: "/v1/requests",
      headers: {
        "content-type": "application/json",
        authorization: "Bearer forged-token",
      },
      body: { text: "Find the travel policy" },
    });
    expect(invalidAuth.status).toBe(401);
    expect(onExecution).not.toHaveBeenCalled();
  });

  it("blocks forged demoTenantId, demoActorId, tenantId, actorId, roles, and permissions fields", async () => {
    const { app, onExecution } = createTestApi({ nodeEnv: "development", authMode: "development" });

    const forgedPayloads = [
      { text: "Find the travel policy", demoTenantId: "org_other" },
      { text: "Find the travel policy", demoActorId: "admin_user" },
      { text: "Find the travel policy", tenantId: "org_other" },
      { text: "Find the travel policy", actorId: "admin_user" },
      { text: "Find the travel policy", roles: ["platform_super_admin"] },
      { text: "Find the travel policy", permissions: ["*"] },
    ];

    for (const payload of forgedPayloads) {
      const res = await invokeApi(app, {
        method: "POST",
        url: "/v1/requests",
        headers: {
          "content-type": "application/json",
          authorization: "Bearer dev-sim-user-demo",
        },
        body: payload,
      });
      expect(res.status).toBe(400);
      expect((res.body.error as { code: string }).code).toBe("validation_failed");
    }

    expect(onExecution).not.toHaveBeenCalled();
  });

  it("rejects unauthorized installation header switching even when user holds valid memberships in two tenants", async () => {
    const multiTenantPrincipal: Principal = {
      actorId: "u_multi",
      subject: "sub_multi",
      provider: "oidc-neutral",
      status: "active",
      mfaStatus: "verified",
    };

    const externalResolver = new InMemoryExternalIdentityResolver([
      {
        id: "ext_a",
        provider: "oidc-neutral",
        providerSubject: "sub_multi",
        actorId: "u_multi",
        tenantInstallationId: "inst_tenant_a",
        verifiedAt: "2026-12-09T00:00:00Z",
        status: "active",
      },
      {
        id: "ext_b",
        provider: "oidc-neutral",
        providerSubject: "sub_multi",
        actorId: "u_multi",
        tenantInstallationId: "inst_tenant_b",
        verifiedAt: "2026-12-09T00:00:00Z",
        status: "active",
      },
    ]);

    const tenantResolver = new TrustedTenantContextResolver({
      installations: [
        { installationRef: "inst_tenant_a", tenantId: "org_a", status: "active" },
        { installationRef: "inst_tenant_b", tenantId: "org_b", status: "active" },
      ],
      memberships: [
        { tenantId: "org_a", userId: "u_multi", status: "active", joinedAt: "2026-12-01T00:00:00Z" },
        { tenantId: "org_b", userId: "u_multi", status: "active", joinedAt: "2026-12-01T00:00:00Z" },
      ],
      serverAssignedRoles: ["employee"],
    });

    // Session/channel is bound to inst_tenant_a; switching to inst_tenant_b is NOT authorized.
    const strictChannelBinding = new InMemoryChannelInstallationBinding({
      defaultInstallationByChannel: { web: "inst_tenant_a" },
      sessionInstallationBindings: { "oidc-valid-jwt": "inst_tenant_a" },
    });

    const { app: strictApp, onExecution: strictExec } = createTestApi({
      nodeEnv: "production",
      authMode: "oidc",
      identityProvider: makeNeutralOidcProvider(multiTenantPrincipal),
      externalIdentityResolver: externalResolver,
      tenantContextResolver: tenantResolver,
      channelInstallationBinding: strictChannelBinding,
      activeModulesByTenant: new Map([
        ["org_a", new Set(["knowledge-assistant"])],
        ["org_b", new Set(["knowledge-assistant"])],
      ]),
      entitledTenants: new Set(["org_a", "org_b"]),
      grants: new Map([
        ["org_a:u_multi", new Set(["knowledge.read"])],
        ["org_b:u_multi", new Set(["knowledge.read"])],
      ]),
    });

    const unauthSwitch = await invokeApi(strictApp, {
      method: "POST",
      url: "/v1/requests",
      headers: {
        "content-type": "application/json",
        authorization: "Bearer oidc-valid-jwt",
        "x-niop-installation": "inst_tenant_b",
      },
      body: { text: "Find the travel policy" },
    });
    expect(unauthSwitch.status).toBe(403);
    expect((unauthSwitch.body.error as { code: string; details: Array<{ issue: string }> }).code).toBe(
      "tenant_context_missing"
    );
    expect(
      (unauthSwitch.body.error as { details: Array<{ issue: string }> }).details[0].issue
    ).toBe("untrusted_installation_selection");
    expect(strictExec).not.toHaveBeenCalled();

    // Legitimate request bound to inst_tenant_a succeeds and resolves org_a.
    const defaultBound = await invokeApi(strictApp, {
      method: "POST",
      url: "/v1/requests",
      headers: {
        "content-type": "application/json",
        authorization: "Bearer oidc-valid-jwt",
      },
      body: { text: "Find the travel policy" },
    });
    expect(defaultBound.status).toBe(200);
    expect(strictExec).toHaveBeenCalledTimes(1);
    expect((strictExec.mock.calls[0] as unknown as [{ tenantId: string }])[0].tenantId).toBe("org_a");

    // Explicit server-authorized tenant selection for inst_tenant_b resolves org_b after validating active membership.
    const authorizedBinding = new InMemoryChannelInstallationBinding({
      defaultInstallationByChannel: { web: "inst_tenant_a" },
      sessionInstallationBindings: { "oidc-valid-jwt": "inst_tenant_a" },
      authorizedSelectionsByActor: { u_multi: ["inst_tenant_b"] },
    });
    const { app: authApp, onExecution: authExec } = createTestApi({
      nodeEnv: "production",
      authMode: "oidc",
      identityProvider: makeNeutralOidcProvider(multiTenantPrincipal),
      externalIdentityResolver: externalResolver,
      tenantContextResolver: tenantResolver,
      channelInstallationBinding: authorizedBinding,
      activeModulesByTenant: new Map([
        ["org_a", new Set(["knowledge-assistant"])],
        ["org_b", new Set(["knowledge-assistant"])],
      ]),
      entitledTenants: new Set(["org_a", "org_b"]),
      grants: new Map([
        ["org_a:u_multi", new Set(["knowledge.read"])],
        ["org_b:u_multi", new Set(["knowledge.read"])],
      ]),
    });

    const authorizedSwitch = await invokeApi(authApp, {
      method: "POST",
      url: "/v1/requests",
      headers: {
        "content-type": "application/json",
        authorization: "Bearer oidc-valid-jwt",
        "x-niop-installation": "inst_tenant_b",
      },
      body: { text: "Find the travel policy" },
    });
    expect(authorizedSwitch.status).toBe(200);
    expect(authExec).toHaveBeenCalledTimes(1);
    expect((authExec.mock.calls[0] as unknown as [{ tenantId: string }])[0].tenantId).toBe("org_b");
  });

  it("denies inactive membership and revoked external identity at the API boundary without execution", async () => {
    const inactiveApi = createTestApi({
      nodeEnv: "development",
      authMode: "development",
      tenantContextResolver: new TrustedTenantContextResolver({
        installations: [{ installationRef: "web-demo-installation", tenantId: "org_demo", status: "active" }],
        memberships: [
          {
            tenantId: "org_demo",
            userId: "user_demo",
            status: "suspended",
            joinedAt: "2026-12-01T00:00:00Z",
          },
        ],
      }),
    });

    const inactiveRes = await invokeApi(inactiveApi.app, {
      method: "POST",
      url: "/v1/requests",
      headers: {
        "content-type": "application/json",
        authorization: "Bearer dev-sim-user-demo",
      },
      body: { text: "Find the travel policy" },
    });
    expect(inactiveRes.status).toBe(403);
    expect((inactiveRes.body.error as { code: string }).code).toBe("membership_inactive");
    expect(inactiveApi.onExecution).not.toHaveBeenCalled();

    const revokedApi = createTestApi({
      nodeEnv: "development",
      authMode: "development",
      externalIdentityResolver: new InMemoryExternalIdentityResolver([
        {
          id: "ext_revoked",
          provider: "dev-simulator",
          providerSubject: "sim-user-demo",
          actorId: "user_demo",
          tenantInstallationId: "web-demo-installation",
          verifiedAt: "2026-12-09T00:00:00Z",
          status: "revoked",
        },
      ]),
    });

    const revokedRes = await invokeApi(revokedApi.app, {
      method: "POST",
      url: "/v1/requests",
      headers: {
        "content-type": "application/json",
        authorization: "Bearer dev-sim-user-demo",
      },
      body: { text: "Find the travel policy" },
    });
    expect(revokedRes.status).toBe(403);
    expect((revokedRes.body.error as { code: string }).code).toBe("tenant_context_missing");
    expect(revokedApi.onExecution).not.toHaveBeenCalled();
  });

  it("fails startup in production mode when simulator is active or any required trusted resolver is missing", () => {
    const trustedPrincipal: Principal = {
      actorId: "u_prod_1",
      subject: "sub_prod_1",
      provider: "oidc-neutral",
      status: "active",
      mfaStatus: "verified",
    };
    const provider = makeNeutralOidcProvider(trustedPrincipal);
    const externalResolver = new InMemoryExternalIdentityResolver();
    const tenantResolver = new TrustedTenantContextResolver({ installations: [], memberships: [] });
    const channelBinding = new InMemoryChannelInstallationBinding({
      defaultInstallationByChannel: { web: "inst_prod_acme" },
    });

    expect(() =>
      createNiopApiApp({ nodeEnv: "production", authMode: "development" })
    ).toThrow("dev_simulator_blocked_in_production");

    expect(() =>
      createNiopApiApp({
        nodeEnv: "production",
        authMode: "oidc",
        identityProvider: new DevelopmentSimulatorIdentityProvider(undefined, () => "production"),
        externalIdentityResolver: externalResolver,
        tenantContextResolver: tenantResolver,
        channelInstallationBinding: channelBinding,
      })
    ).toThrow("dev_simulator_blocked_in_production");

    expect(() =>
      createNiopApiApp({
        nodeEnv: "production",
        authMode: "oidc",
        externalIdentityResolver: externalResolver,
        tenantContextResolver: tenantResolver,
        channelInstallationBinding: channelBinding,
      })
    ).toThrow("identity_provider_required_in_production");

    expect(() =>
      createNiopApiApp({
        nodeEnv: "production",
        authMode: "oidc",
        identityProvider: provider,
        tenantContextResolver: tenantResolver,
        channelInstallationBinding: channelBinding,
      })
    ).toThrow("external_identity_resolver_required_in_production");

    expect(() =>
      createNiopApiApp({
        nodeEnv: "production",
        authMode: "oidc",
        identityProvider: provider,
        externalIdentityResolver: externalResolver,
        channelInstallationBinding: channelBinding,
      })
    ).toThrow("tenant_context_resolver_required_in_production");

    expect(() =>
      createNiopApiApp({
        nodeEnv: "production",
        authMode: "oidc",
        identityProvider: provider,
        externalIdentityResolver: externalResolver,
        tenantContextResolver: tenantResolver,
      })
    ).toThrow("channel_installation_binding_required_in_production");
  });

  it("ensures development fixtures remain completely unavailable in production mode", async () => {
    const trustedPrincipal: Principal = {
      actorId: "u_prod_1",
      subject: "sub_prod_1",
      provider: "oidc-neutral",
      status: "active",
      mfaStatus: "verified",
    };

    const externalResolver = new InMemoryExternalIdentityResolver([
      {
        id: "ext_prod_1",
        provider: "oidc-neutral",
        providerSubject: "sub_prod_1",
        actorId: "u_prod_1",
        tenantInstallationId: "inst_prod_acme",
        verifiedAt: "2026-12-09T00:00:00Z",
        status: "active",
      },
    ]);

    const tenantResolver = new TrustedTenantContextResolver({
      installations: [{ installationRef: "inst_prod_acme", tenantId: "org_acme", status: "active" }],
      memberships: [
        {
          tenantId: "org_acme",
          userId: "u_prod_1",
          status: "active",
          joinedAt: "2026-12-01T00:00:00Z",
        },
      ],
      serverAssignedRoles: ["employee"],
    });

    const channelBinding = new InMemoryChannelInstallationBinding({
      defaultInstallationByChannel: { web: "inst_prod_acme" },
    });

    const { app, onExecution } = createTestApi({
      nodeEnv: "production",
      authMode: "oidc",
      identityProvider: makeNeutralOidcProvider(trustedPrincipal),
      externalIdentityResolver: externalResolver,
      tenantContextResolver: tenantResolver,
      channelInstallationBinding: channelBinding,
      activeModulesByTenant: new Map([["org_acme", new Set(["knowledge-assistant"])]]),
      entitledTenants: new Set(["org_acme"]),
      grants: new Map([["org_acme:u_prod_1", new Set(["knowledge.read"])]]),
    });

    const deniedSimToken = await invokeApi(app, {
      method: "POST",
      url: "/v1/requests",
      headers: {
        "content-type": "application/json",
        authorization: "Bearer dev-sim-user-demo",
      },
      body: { text: "Find the travel policy" },
    });
    expect(deniedSimToken.status).toBe(401);
    expect(onExecution).not.toHaveBeenCalled();

    const deniedDemoInst = await invokeApi(app, {
      method: "POST",
      url: "/v1/requests",
      headers: {
        "content-type": "application/json",
        authorization: "Bearer oidc-valid-jwt",
        "x-niop-installation": "web-demo-installation",
      },
      body: { text: "Find the travel policy" },
    });
    expect(deniedDemoInst.status).toBe(403);
    expect(onExecution).not.toHaveBeenCalled();

    const allowedOidc = await invokeApi(app, {
      method: "POST",
      url: "/v1/requests",
      headers: {
        "content-type": "application/json",
        authorization: "Bearer oidc-valid-jwt",
      },
      body: { text: "Find the travel policy" },
    });
    expect(allowedOidc.status).toBe(200);
    expect(onExecution).toHaveBeenCalledTimes(1);
    const [ctx] = onExecution.mock.calls[0] as unknown as [{ tenantId: string; actorId: string }];
    expect(ctx.tenantId).toBe("org_acme");
    expect(ctx.actorId).toBe("u_prod_1");
  });

  it("ignores request body channel so changing body.channel cannot switch installation or tenant", async () => {
    const multiTenantPrincipal: Principal = {
      actorId: "u_multi",
      subject: "sub_multi",
      provider: "oidc-neutral",
      status: "active",
      mfaStatus: "verified",
    };

    const externalResolver = new InMemoryExternalIdentityResolver([
      {
        id: "ext_web",
        provider: "oidc-neutral",
        providerSubject: "sub_multi",
        actorId: "u_multi",
        tenantInstallationId: "inst_web_org_a",
        verifiedAt: "2026-12-09T00:00:00Z",
        status: "active",
      },
      {
        id: "ext_slack",
        provider: "oidc-neutral",
        providerSubject: "sub_multi",
        actorId: "u_multi",
        tenantInstallationId: "inst_slack_org_b",
        verifiedAt: "2026-12-09T00:00:00Z",
        status: "active",
      },
    ]);

    const tenantResolver = new TrustedTenantContextResolver({
      installations: [
        { installationRef: "inst_web_org_a", tenantId: "org_a", status: "active" },
        { installationRef: "inst_slack_org_b", tenantId: "org_b", status: "active" },
      ],
      memberships: [
        { tenantId: "org_a", userId: "u_multi", status: "active", joinedAt: "2026-12-01T00:00:00Z" },
        { tenantId: "org_b", userId: "u_multi", status: "active", joinedAt: "2026-12-01T00:00:00Z" },
      ],
      serverAssignedRoles: ["employee"],
    });

    // Server channel adapter is web -> inst_web_org_a, while slack maps to a different tenant installation.
    const channelBinding = new InMemoryChannelInstallationBinding({
      defaultInstallationByChannel: {
        web: "inst_web_org_a",
        slack: "inst_slack_org_b",
      },
    });

    const { app, onExecution } = createTestApi({
      nodeEnv: "production",
      authMode: "oidc",
      identityProvider: makeNeutralOidcProvider(multiTenantPrincipal),
      externalIdentityResolver: externalResolver,
      tenantContextResolver: tenantResolver,
      channelInstallationBinding: channelBinding,
      activeModulesByTenant: new Map([
        ["org_a", new Set(["knowledge-assistant"])],
        ["org_b", new Set(["knowledge-assistant"])],
      ]),
      entitledTenants: new Set(["org_a", "org_b"]),
      grants: new Map([
        ["org_a:u_multi", new Set(["knowledge.read"])],
        ["org_b:u_multi", new Set(["knowledge.read"])],
      ]),
    });

    const spoofedChannelRes = await invokeApi(app, {
      method: "POST",
      url: "/v1/requests",
      headers: {
        "content-type": "application/json",
        authorization: "Bearer oidc-valid-jwt",
      },
      body: {
        channel: "slack",
        text: "Find the travel policy",
      },
    });

    expect(spoofedChannelRes.status).toBe(200);
    expect(onExecution).toHaveBeenCalledTimes(1);
    const [ctx] = onExecution.mock.calls[0] as unknown as [
      { tenantId: string; actorId: string; channel: string }
    ];
    expect(ctx.channel).toBe("web");
    expect(ctx.tenantId).toBe("org_a");
    expect(ctx.actorId).toBe("u_multi");
  });

  it("accepts an independent DetailedTenantContextResolverPort implementation in NiopApiOptions", async () => {
    const principal: Principal = {
      actorId: "u_custom",
      subject: "sub_custom",
      provider: "oidc-neutral",
      status: "active",
      mfaStatus: "verified",
    };

    const customTenantResolver: DetailedTenantContextResolverPort = {
      async resolve(p, installationRef, correlationId) {
        const outcome = await this.resolveDetailed(p, installationRef, correlationId, "web");
        return outcome.ok ? outcome.context : undefined;
      },
      async resolveDetailed(p, _installationRef, correlationId, channel) {
        return {
          ok: true,
          context: {
            tenantId: "org_injected",
            actorId: p.actorId,
            roles: ["employee"],
            channel,
            correlationId,
          },
        };
      },
    };

    const { app, onExecution } = createTestApi({
      nodeEnv: "production",
      authMode: "oidc",
      identityProvider: makeNeutralOidcProvider(principal),
      externalIdentityResolver: new InMemoryExternalIdentityResolver([
        {
          id: "ext_c",
          provider: "oidc-neutral",
          providerSubject: "sub_custom",
          actorId: "u_custom",
          tenantInstallationId: "inst_custom",
          verifiedAt: "2026-12-09T00:00:00Z",
          status: "active",
        },
      ]),
      tenantContextResolver: customTenantResolver,
      channelInstallationBinding: new InMemoryChannelInstallationBinding({
        defaultInstallationByChannel: { web: "inst_custom" },
      }),
      activeModulesByTenant: new Map([["org_injected", new Set(["knowledge-assistant"])]]),
      entitledTenants: new Set(["org_injected"]),
      grants: new Map([["org_injected:u_custom", new Set(["knowledge.read"])]]),
    });

    const res = await invokeApi(app, {
      method: "POST",
      url: "/v1/requests",
      headers: {
        "content-type": "application/json",
        authorization: "Bearer oidc-valid-jwt",
      },
      body: { text: "Find the travel policy" },
    });

    expect(res.status).toBe(200);
    expect(onExecution).toHaveBeenCalledTimes(1);
    const [ctx] = onExecution.mock.calls[0] as unknown as [{ tenantId: string; actorId: string }];
    expect(ctx.tenantId).toBe("org_injected");
    expect(ctx.actorId).toBe("u_custom");
  });

  it("enforces M1-03 RBAC, independent entitlement, and contextual MFA policy at the API boundary", async () => {
    // 1. Entitled tenant, missing RBAC permission -> denied, execution = 0
    const noPermApi = createTestApi({
      nodeEnv: "development",
      authMode: "development",
      entitledTenants: new Set(["org_demo"]),
      grants: new Map(),
    });
    const noPermRes = await invokeApi(noPermApi.app, {
      method: "POST",
      url: "/v1/requests",
      headers: {
        "content-type": "application/json",
        authorization: "Bearer dev-sim-user-demo",
      },
      body: { text: "Find the travel policy" },
    });
    expect(noPermRes.status).toBe(403);
    expect(noPermRes.body.status).toBe("denied");
    expect(String(noPermRes.body.message)).toContain("do not have permission");
    expect(noPermApi.onExecution).not.toHaveBeenCalled();

    // 2. Active RBAC permission, unentitled tenant -> denied, execution = 0
    const unentitledApi = createTestApi({
      nodeEnv: "development",
      authMode: "development",
      entitledTenants: new Set(),
      grants: new Map([["org_demo:user_demo", new Set(["knowledge.read"])]]),
    });
    const unentitledRes = await invokeApi(unentitledApi.app, {
      method: "POST",
      url: "/v1/requests",
      headers: {
        "content-type": "application/json",
        authorization: "Bearer dev-sim-user-demo",
      },
      body: { text: "Find the travel policy" },
    });
    expect(unentitledRes.status).toBe(403);
    expect(unentitledRes.body.status).toBe("denied");
    expect(String(unentitledRes.body.message)).toContain("not enabled for your organization");
    expect(unentitledApi.onExecution).not.toHaveBeenCalled();

    // 3. Injected M1-03 RbacAuthorizationService enforces privileged MFA policy -> denies unverified, allows verified
    const rbac = new InMemoryRbacDirectory({
      permissions: [{ id: "knowledge.read", resource: "knowledge", action: "read", description: "Read knowledge" }],
      roles: [
        {
          id: "role_priv_reader",
          scope: "tenant",
          tenantId: "org_demo",
          name: "Privileged Reader",
          description: "Requires MFA",
          isSystem: false,
          status: "active",
        },
      ],
      rolePermissions: [{ roleId: "role_priv_reader", permissionId: "knowledge.read" }],
      assignments: [
        {
          id: "ra_demo_priv",
          tenantId: "org_demo",
          userId: "user_demo",
          roleId: "role_priv_reader",
          scopeType: "tenant",
          assignedBy: "u_admin",
          assignedAt: "2026-12-01T00:00:00Z",
        },
      ],
    });
    const mfaProvider = new InMemoryMfaStatusProvider();
    mfaProvider.setAssurance("user_demo", "none");

    const policyApi = createTestApi({
      nodeEnv: "development",
      authMode: "development",
      mfaStatusProvider: mfaProvider,
      entitledTenants: new Set(["org_demo"]),
      authorizationService: new RbacAuthorizationService({
        rbac,
        policyEvaluator: new ContextualPolicyEvaluator([
          { id: "rule_priv_mfa", effect: "allow", requireMfaForRoles: ["role_priv_reader"] },
        ]),
        entitlementService: { isEntitled: async (tenantId) => tenantId === "org_demo" },
      }),
    });

    const mfaDenied = await invokeApi(policyApi.app, {
      method: "POST",
      url: "/v1/requests",
      headers: {
        "content-type": "application/json",
        authorization: "Bearer dev-sim-user-demo",
      },
      body: { text: "Find the travel policy" },
    });
    expect(mfaDenied.status).toBe(403);
    expect(policyApi.onExecution).not.toHaveBeenCalled();

    mfaProvider.setAssurance("user_demo", "verified");
    const mfaAllowed = await invokeApi(policyApi.app, {
      method: "POST",
      url: "/v1/requests",
      headers: {
        "content-type": "application/json",
        authorization: "Bearer dev-sim-user-demo",
      },
      body: { text: "Find the travel policy" },
    });
    expect(mfaAllowed.status).toBe(200);
    expect(policyApi.onExecution).toHaveBeenCalledTimes(1);
  });

  it("enforces @niop/authorization package export boundary and blocks internal sealing imports", () => {
    const apiSrcDir = path.dirname(fileURLToPath(import.meta.url));
    const apiPkgDir = path.resolve(apiSrcDir, "..");
    const repoRoot = path.resolve(apiPkgDir, "../..");
    const authPkgDir = path.join(repoRoot, "packages", "authorization");

    // 1. Inspect package.json "exports" map and compiled build/declaration artifacts.
    const authManifest = JSON.parse(
      fs.readFileSync(path.join(authPkgDir, "package.json"), "utf8")
    ) as { exports?: Record<string, unknown> };
    expect(Object.keys(authManifest.exports ?? {})).toEqual(["."]);

    const distDir = path.join(authPkgDir, "dist");
    if (!fs.existsSync(path.join(distDir, "index.js"))) {
      const tscPath = path.join(repoRoot, "node_modules", "typescript", "bin", "tsc");
      execFileSync(process.execPath, [tscPath, "-p", "tsconfig.json"], { cwd: authPkgDir });
    }

    for (const dtsName of ["index.d.ts", "identity.d.ts", "rbac.d.ts", "trusted-context.d.ts"]) {
      const dtsContent = fs.readFileSync(path.join(distDir, dtsName), "utf8");
      expect(dtsContent).not.toContain("sealVerifiedAuthenticationResult");
    }
    const distIndexJs = fs.readFileSync(path.join(distDir, "index.js"), "utf8");
    expect(distIndexJs).not.toContain("sealVerifiedAuthenticationResult");

    // 2. Verify actual Node ESM consumer resolution from apps/api enforces "exports" strictly.
    const probeScript = `
      const rootMod = await import("@niop/authorization");
      const rootExports = Object.keys(rootMod);
      const blocked = {};
      for (const spec of [
        "@niop/authorization/trusted-context",
        "@niop/authorization/trusted-context.js",
        "@niop/authorization/dist/trusted-context.js",
        "@niop/authorization/src/trusted-context.ts",
        "@niop/authorization/identity",
        "@niop/authorization/dist/identity.js",
        "@niop/authorization/rbac"
      ]) {
        try {
          await import(spec);
          blocked[spec] = "UNEXPECTED_SUCCESS";
        } catch (err) {
          blocked[spec] = err && typeof err === "object" ? err.code : String(err);
        }
      }
      console.log(JSON.stringify({
        hasDerive: typeof rootMod.deriveAssignRoleActorContext === "function",
        hasSeal: rootExports.includes("sealVerifiedAuthenticationResult"),
        hasClaim: rootExports.includes("claimVerifiedAssignRoleActorRegistrar"),
        hasRead: rootExports.includes("readVerifiedAssignRoleActor"),
        blocked
      }));
    `;

    const stdout = execFileSync(process.execPath, ["--input-type=module", "-e", probeScript], {
      cwd: apiPkgDir,
      encoding: "utf8",
    });
    const probe = JSON.parse(stdout) as {
      hasDerive: boolean;
      hasSeal: boolean;
      hasClaim: boolean;
      hasRead: boolean;
      blocked: Record<string, string>;
    };

    expect(probe.hasDerive).toBe(true);
    expect(probe.hasSeal).toBe(false);
    expect(probe.hasClaim).toBe(false);
    expect(probe.hasRead).toBe(false);
    for (const code of Object.values(probe.blocked)) {
      expect(code).toBe("ERR_PACKAGE_PATH_NOT_EXPORTED");
    }
  });
});

describe("M1-06 API Request Gateway, Channel Verification & Multi-Capability Preflight", () => {
  it("exposes /v1/health with explicit ephemeral ADR-008 metadata and routes channel failures before identity lookup", async () => {
    const resolverSpy = vi.fn(async () => undefined);
    const classifierSpy = vi.fn(async () => undefined);
    const onExecution = vi.fn(async () => {});

    const app = createNiopApiApp({
      nodeEnv: "development",
      authMode: "development",
      channelVerifier: {
        async verify(input) {
          return { verified: false, reasonCode: "invalid_signature", eventId: input.requestId };
        },
      },
      externalIdentityResolver: { resolve: resolverSpy },
      intentClassifier: { classify: classifierSpy },
      onExecution,
    });

    const v1Health = await invokeApi(app, { method: "GET", url: "/v1/health" });
    expect(v1Health.status).toBe(200);
    expect(v1Health.body).toEqual({
      status: "ok",
      mode: "development",
      persistence: "in-memory",
      durability: "ephemeral",
      identity: "dev-simulator",
      channel: "web",
    });

    const rejected = await invokeApi(app, {
      method: "POST",
      url: "/v1/requests",
      headers: {
        "content-type": "application/json",
        authorization: "Bearer dev-sim-user-demo",
      },
      body: { text: "Find the travel policy" },
    });
    expect(rejected.status).toBe(401);
    expect((rejected.body.error as { code: string }).code).toBe("authentication_required");
    expect(resolverSpy).not.toHaveBeenCalled();
    expect(classifierSpy).not.toHaveBeenCalled();
    expect(onExecution).not.toHaveBeenCalled();

    // Unconfigured API without channelVerifier or channelSigningSecret also fails closed with 0 downstream calls.
    const unconfiguredApp = createNiopApiApp({
      nodeEnv: "development",
      authMode: "development",
      externalIdentityResolver: { resolve: resolverSpy },
      intentClassifier: { classify: classifierSpy },
      onExecution,
    });
    const unconfiguredRes = await invokeApi(unconfiguredApp, {
      method: "POST",
      url: "/v1/requests",
      channelSecret: null,
      headers: {
        "content-type": "application/json",
        authorization: "Bearer dev-sim-user-demo",
      },
      body: { text: "Find the travel policy" },
    });
    expect(unconfiguredRes.status).toBe(401);
    expect((unconfiguredRes.body.error as { code: string; details: Array<{ issue: string }> }).code).toBe(
      "authentication_required"
    );
    expect(
      (unconfiguredRes.body.error as { details: Array<{ issue: string }> }).details[0]?.issue
    ).toBe("channel_verifier_missing");
    expect(resolverSpy).not.toHaveBeenCalled();
    expect(classifierSpy).not.toHaveBeenCalled();
    expect(onExecution).not.toHaveBeenCalled();
  });

  it("verifies HMAC web-channel signatures and blocks missing/invalid/replayed/wrong-channel signatures before identity lookup", async () => {
    const resolverSpy = vi.fn(async () => ({
      id: "ext_dev_demo",
      provider: "dev-simulator",
      providerSubject: "sim-user-demo",
      actorId: "user_demo",
      tenantInstallationId: "web-demo-installation",
      verifiedAt: "2026-12-01T00:00:00Z",
      status: "active" as const,
    }));
    const onExecution = vi.fn(async () => {});

    const signedApp = createNiopApiApp({
      nodeEnv: "development",
      authMode: "development",
      channelSigningSecret: TEST_WEB_CHANNEL_SECRET,
      externalIdentityResolver: { resolve: resolverSpy },
      onExecution,
    });

    // Missing channel signature header rejected BEFORE identity lookup.
    const unsignedRes = await invokeApi(signedApp, {
      method: "POST",
      url: "/v1/requests",
      channelSecret: null,
      headers: {
        "content-type": "application/json",
        authorization: "Bearer dev-sim-user-demo",
      },
      body: { text: "Find the travel policy" },
    });
    expect(unsignedRes.status).toBe(401);
    expect(resolverSpy).not.toHaveBeenCalled();
    expect(onExecution).not.toHaveBeenCalled();

    // Forged signature rejected BEFORE identity lookup.
    const badSigRes = await invokeApi(signedApp, {
      method: "POST",
      url: "/v1/requests",
      headers: {
        "content-type": "application/json",
        authorization: "Bearer dev-sim-user-demo",
        "x-niop-channel-timestamp": String(Date.now()),
        "x-niop-channel-nonce": "nonce-forged",
        "x-niop-channel-signature": "0".repeat(64),
      },
      body: { text: "Find the travel policy" },
    });
    expect(badSigRes.status).toBe(401);
    expect(resolverSpy).not.toHaveBeenCalled();
    expect(onExecution).not.toHaveBeenCalled();

    // Valid signature proceeds cleanly; replaying identical signed headers is blocked!
    const validBody = { text: "Find the travel policy" };
    const signedHeaders = createWebChannelSignatureHeaders({
      secret: TEST_WEB_CHANNEL_SECRET,
      channelId: "web",
      rawBodyText: JSON.stringify(validBody),
      nonce: "nonce-once",
    });
    const validRes = await invokeApi(signedApp, {
      method: "POST",
      url: "/v1/requests",
      headers: {
        "content-type": "application/json",
        authorization: "Bearer dev-sim-user-demo",
        ...signedHeaders,
      },
      body: validBody,
    });
    expect(validRes.status).toBe(200);
    expect(validRes.body.status).toBe("accepted");
    expect(resolverSpy).toHaveBeenCalledTimes(1);
    expect(onExecution).toHaveBeenCalledTimes(1);

    const replayRes = await invokeApi(signedApp, {
      method: "POST",
      url: "/v1/requests",
      headers: {
        "content-type": "application/json",
        authorization: "Bearer dev-sim-user-demo",
        ...signedHeaders,
      },
      body: validBody,
    });
    expect(replayRes.status).toBe(401);
    expect(resolverSpy).toHaveBeenCalledTimes(1);
    expect(onExecution).toHaveBeenCalledTimes(1);
  });

  it("denies multi-capability API requests cleanly when any capability fails readiness, entitlement, or permission without partial execution", async () => {
    const auditEvents: AuditEvent[] = [];
    const onGatewayExecute = vi.fn(async () => ({
      executionId: "exec_multi",
      status: "accepted" as const,
    }));

    // Case 1: "policy and helpdesk" requires knowledge-assistant (ready) + it-helpdesk (helpdesk-connector unconfigured -> denied).
    const unconfiguredIntegrationApp = createNiopApiApp({
      nodeEnv: "development",
      authMode: "development",
      channelSigningSecret: TEST_WEB_CHANNEL_SECRET,
      activeModulesByTenant: new Map([
        ["org_demo", new Set(["knowledge-assistant", "it-helpdesk"])],
      ]),
      entitledTenants: new Set(["org_demo"]),
      grants: new Map([
        ["org_demo:user_demo", new Set(["knowledge.read", "helpdesk.ticket.create"])],
      ]),
      auditSink: {
        async record(event) {
          auditEvents.push(event);
        },
      },
      onGatewayExecute,
    });

    const integrationDenied = await invokeApi(unconfiguredIntegrationApp, {
      method: "POST",
      url: "/v1/requests",
      headers: {
        "content-type": "application/json",
        authorization: "Bearer dev-sim-user-demo",
      },
      body: { text: "Find travel policy and helpdesk ticket please" },
    });

    expect(integrationDenied.status).toBe(403);
    expect(integrationDenied.body.status).toBe("denied");
    expect(integrationDenied.body.reasonCode).toBe("dependency_unavailable");
    expect(onGatewayExecute).not.toHaveBeenCalled();
    expect(JSON.stringify(auditEvents)).not.toContain("dev-sim-user-demo");

    // Case 2: Integration ready, but second capability module is suspended in lifecycle readiness -> denied with 0 execution.
    const suspendedModuleApp = createNiopApiApp({
      nodeEnv: "development",
      authMode: "development",
      channelSigningSecret: TEST_WEB_CHANNEL_SECRET,
      activeModulesByTenant: new Map([
        ["org_demo", new Set(["knowledge-assistant", "it-helpdesk"])],
      ]),
      entitledTenants: new Set(["org_demo"]),
      grants: new Map([
        ["org_demo:user_demo", new Set(["knowledge.read", "helpdesk.ticket.create"])],
      ]),
      integrationReadiness: {
        isIntegrationReady: () => true,
      },
      moduleLifecycleService: {
        async checkReadiness(_ctx, moduleId) {
          if (moduleId === "it-helpdesk") {
            return { ready: false, reasonCode: "module_suspended" };
          }
          return { ready: true };
        },
      },
      onGatewayExecute,
    });

    const suspendedDenied = await invokeApi(suspendedModuleApp, {
      method: "POST",
      url: "/v1/requests",
      headers: {
        "content-type": "application/json",
        authorization: "Bearer dev-sim-user-demo",
      },
      body: { text: "Find travel policy and helpdesk ticket please" },
    });
    expect(suspendedDenied.status).toBe(403);
    expect(suspendedDenied.body.reasonCode).toBe("module_suspended");
    expect(onGatewayExecute).not.toHaveBeenCalled();

    // Case 3: Cap 1 entitled & active, Cap 2 NOT entitled -> denied with 0 partial execution.
    const partialEntitledApp = createNiopApiApp({
      nodeEnv: "development",
      authMode: "development",
      channelSigningSecret: TEST_WEB_CHANNEL_SECRET,
      activeModulesByTenant: new Map([
        ["org_demo", new Set(["knowledge-assistant", "it-helpdesk"])],
      ]),
      grants: new Map([
        ["org_demo:user_demo", new Set(["knowledge.read", "helpdesk.ticket.create"])],
      ]),
      entitlementService: {
        async isEntitled(tenantId, moduleId) {
          return tenantId === "org_demo" && moduleId === "knowledge-assistant";
        },
        async getEntitlement() {
          return undefined;
        },
      },
      integrationReadiness: { isIntegrationReady: () => true },
      onGatewayExecute,
    });
    const partialEntDenied = await invokeApi(partialEntitledApp, {
      method: "POST",
      url: "/v1/requests",
      headers: {
        "content-type": "application/json",
        authorization: "Bearer dev-sim-user-demo",
      },
      body: { text: "Find travel policy and helpdesk ticket please" },
    });
    expect(partialEntDenied.status).toBe(403);
    expect(partialEntDenied.body.reasonCode).toBe("capability_not_enabled");
    expect(onGatewayExecute).not.toHaveBeenCalled();

    // Case 4: Both modules enabled & entitled & integrations ready, but second permission missing -> denied with 0 execution.
    const missingSecondPermApp = createNiopApiApp({
      nodeEnv: "development",
      authMode: "development",
      channelSigningSecret: TEST_WEB_CHANNEL_SECRET,
      activeModulesByTenant: new Map([
        ["org_demo", new Set(["knowledge-assistant", "it-helpdesk"])],
      ]),
      entitledTenants: new Set(["org_demo"]),
      grants: new Map([["org_demo:user_demo", new Set(["knowledge.read"])]]),
      integrationReadiness: { isIntegrationReady: () => true },
      onGatewayExecute,
    });
    const permDenied = await invokeApi(missingSecondPermApp, {
      method: "POST",
      url: "/v1/requests",
      headers: {
        "content-type": "application/json",
        authorization: "Bearer dev-sim-user-demo",
      },
      body: { text: "Find travel policy and helpdesk ticket please" },
    });
    expect(permDenied.status).toBe(403);
    expect(permDenied.body.reasonCode).toBe("permission_denied");
    expect(onGatewayExecute).not.toHaveBeenCalled();

    // Case 5: All modules, entitlements, integrations, and permissions satisfied -> accepted cleanly.
    const allReadyApp = createNiopApiApp({
      nodeEnv: "development",
      authMode: "development",
      channelSigningSecret: TEST_WEB_CHANNEL_SECRET,
      activeModulesByTenant: new Map([
        ["org_demo", new Set(["knowledge-assistant", "it-helpdesk"])],
      ]),
      entitledTenants: new Set(["org_demo"]),
      grants: new Map([
        ["org_demo:user_demo", new Set(["knowledge.read", "helpdesk.ticket.create"])],
      ]),
      integrationReadiness: { isIntegrationReady: () => true },
      onGatewayExecute,
    });
    const accepted = await invokeApi(allReadyApp, {
      method: "POST",
      url: "/v1/requests",
      headers: {
        "content-type": "application/json",
        authorization: "Bearer dev-sim-user-demo",
      },
      body: { text: "Find travel policy and helpdesk ticket please" },
    });
    expect(accepted.status).toBe(200);
    expect(accepted.body.status).toBe("accepted");
    expect(accepted.body.checkedCapabilities).toEqual(["knowledge.query", "helpdesk.create"]);
    expect(accepted.body.checkedPermissions).toEqual([
      "knowledge.read",
      "helpdesk.ticket.create",
    ]);
    expect(onGatewayExecute).toHaveBeenCalledTimes(1);
  });

  it("fails entitlement closed when custom authorizationService or production lacks explicit entitlement config, or when entitlement throws (Finding 4)", async () => {
    const rbac = new InMemoryRbacDirectory({
      permissions: [{ id: "knowledge.read", resource: "knowledge", action: "read", description: "Read" }],
      roles: [
        {
          id: "r_demo",
          scope: "tenant",
          tenantId: "org_demo",
          name: "Reader",
          description: "Reader",
          isSystem: false,
          status: "active",
        },
      ],
      rolePermissions: [{ roleId: "r_demo", permissionId: "knowledge.read" }],
      assignments: [
        {
          id: "ra_demo",
          tenantId: "org_demo",
          userId: "user_demo",
          roleId: "r_demo",
          scopeType: "tenant",
          assignedBy: "u_admin",
          assignedAt: "2026-12-01T00:00:00Z",
        },
      ],
    });
    const customAuthzAllowsAll = new RbacAuthorizationService({
      rbac,
      entitlementService: { isEntitled: async () => true },
    });

    // 1. Custom authorizationService in development WITHOUT entitlementService or entitledTenants -> DENIED (0 execution).
    const noEntDevApi = createTestApi({
      nodeEnv: "development",
      authMode: "development",
      authorizationService: customAuthzAllowsAll,
    });
    const noEntDevRes = await invokeApi(noEntDevApi.app, {
      method: "POST",
      url: "/v1/requests",
      headers: {
        "content-type": "application/json",
        authorization: "Bearer dev-sim-user-demo",
      },
      body: { text: "Find the travel policy" },
    });
    expect(noEntDevRes.status).toBe(403);
    expect(noEntDevRes.body.reasonCode).toBe("capability_not_enabled");
    expect(noEntDevApi.onExecution).not.toHaveBeenCalled();

    // 2. Custom authorizationService in production WITHOUT entitlementService or entitledTenants -> DENIED (0 execution).
    const prodPrincipal: Principal = {
      actorId: "u_prod",
      subject: "sub_prod",
      provider: "oidc-neutral",
      status: "active",
      mfaStatus: "verified",
    };
    const noEntProdApi = createTestApi({
      nodeEnv: "production",
      authMode: "oidc",
      identityProvider: makeNeutralOidcProvider(prodPrincipal),
      externalIdentityResolver: new InMemoryExternalIdentityResolver([
        {
          id: "ext_prod_ent",
          provider: "oidc-neutral",
          providerSubject: "sub_prod",
          actorId: "u_prod",
          tenantInstallationId: "inst_prod",
          verifiedAt: "2026-12-10T00:00:00Z",
          status: "active",
        },
      ]),
      tenantContextResolver: new TrustedTenantContextResolver({
        installations: [{ installationRef: "inst_prod", tenantId: "org_demo", status: "active" }],
        memberships: [{ tenantId: "org_demo", userId: "u_prod", status: "active", joinedAt: "2026-12-01T00:00:00Z" }],
        serverAssignedRoles: ["employee"],
      }),
      channelInstallationBinding: new InMemoryChannelInstallationBinding({
        defaultInstallationByChannel: { web: "inst_prod" },
      }),
      activeModulesByTenant: new Map([["org_demo", new Set(["knowledge-assistant"])]]),
      authorizationService: customAuthzAllowsAll,
    });
    const noEntProdRes = await invokeApi(noEntProdApi.app, {
      method: "POST",
      url: "/v1/requests",
      headers: {
        "content-type": "application/json",
        authorization: "Bearer oidc-valid-jwt",
      },
      body: { text: "Find the travel policy" },
    });
    expect(noEntProdRes.status).toBe(403);
    expect(noEntProdRes.body.reasonCode).toBe("capability_not_enabled");
    expect(noEntProdApi.onExecution).not.toHaveBeenCalled();

    // 3. Entitlement service throwing error -> fails closed with 0 execution.
    const throwingEntApi = createTestApi({
      nodeEnv: "development",
      authMode: "development",
      authorizationService: customAuthzAllowsAll,
      entitlementService: {
        async isEntitled() {
          throw new Error("entitlement_backend_down");
        },
        async getEntitlement() {
          return undefined;
        },
      },
    });
    const throwEntRes = await invokeApi(throwingEntApi.app, {
      method: "POST",
      url: "/v1/requests",
      headers: {
        "content-type": "application/json",
        authorization: "Bearer dev-sim-user-demo",
      },
      body: { text: "Find the travel policy" },
    });
    expect(throwEntRes.status).toBe(403);
    expect(throwEntRes.body.reasonCode).toBe("capability_not_enabled");
    expect(throwingEntApi.onExecution).not.toHaveBeenCalled();

    // 3. Explicit entitlementService allows only the entitled tenant/module/capability.
    const explicitEntApi = createTestApi({
      nodeEnv: "development",
      authMode: "development",
      authorizationService: customAuthzAllowsAll,
      entitlementService: {
        async isEntitled(tenantId, moduleId, cap) {
          return tenantId === "org_demo" && moduleId === "knowledge-assistant" && cap === "knowledge.query";
        },
        async getEntitlement() {
          return undefined;
        },
      },
    });
    const explicitEntRes = await invokeApi(explicitEntApi.app, {
      method: "POST",
      url: "/v1/requests",
      headers: {
        "content-type": "application/json",
        authorization: "Bearer dev-sim-user-demo",
      },
      body: { text: "Find the travel policy" },
    });
    expect(explicitEntRes.status).toBe(200);
    expect(explicitEntApi.onExecution).toHaveBeenCalledTimes(1);

    // 4. Explicit entitlementService returning false denies even when RBAC grants permission AND module is active!
    const deniedEntApi = createTestApi({
      nodeEnv: "development",
      authMode: "development",
      authorizationService: customAuthzAllowsAll,
      moduleLifecycleService: {
        async checkReadiness() {
          return { ready: true };
        },
      },
      entitlementService: {
        async isEntitled() {
          return false;
        },
        async getEntitlement() {
          return undefined;
        },
      },
    });
    const deniedEntRes = await invokeApi(deniedEntApi.app, {
      method: "POST",
      url: "/v1/requests",
      headers: {
        "content-type": "application/json",
        authorization: "Bearer dev-sim-user-demo",
      },
      body: { text: "Find the travel policy" },
    });
    expect(deniedEntRes.status).toBe(403);
    expect(deniedEntRes.body.reasonCode).toBe("capability_not_enabled");
    expect(deniedEntApi.onExecution).not.toHaveBeenCalled();

    // 5. Supplying custom grants without entitlement configuration ALSO fails closed!
    const grantsWithoutEntApi = createTestApi({
      nodeEnv: "development",
      authMode: "development",
      grants: new Map([["org_demo:user_demo", new Set(["knowledge.read"])]]),
    });
    const grantsWithoutEntRes = await invokeApi(grantsWithoutEntApi.app, {
      method: "POST",
      url: "/v1/requests",
      headers: {
        "content-type": "application/json",
        authorization: "Bearer dev-sim-user-demo",
      },
      body: { text: "Find the travel policy" },
    });
    expect(grantsWithoutEntRes.status).toBe(403);
    expect(grantsWithoutEntRes.body.reasonCode).toBe("capability_not_enabled");
    expect(grantsWithoutEntApi.onExecution).not.toHaveBeenCalled();
  });

  it("refuses execution on approval-required capabilities at the HTTP API boundary and rejects unknown capabilities (Findings 1 & 5)", async () => {
    const onExecution = vi.fn(async () => {});
    const onGatewayExecute = vi.fn(async () => ({
      executionId: "exec_should_never_happen",
      status: "accepted" as const,
    }));

    const capRegistry = new InMemoryCapabilityDefinitionRegistry([
      {
        capability: "knowledge.query",
        moduleId: "knowledge-assistant",
        workflowId: "knowledge-readonly",
        agentId: "knowledge-agent",
        requiredPermissions: ["knowledge.read"],
        requiredIntegrations: [],
        resourceType: "knowledge_base",
        riskLevel: "read",
        requiresApproval: false,
      },
      {
        capability: "knowledge.admin.export",
        moduleId: "knowledge-assistant",
        workflowId: "knowledge-admin-export",
        requiredPermissions: ["knowledge.read"],
        requiredIntegrations: [],
        resourceType: "knowledge_base",
        riskLevel: "high_impact",
        requiresApproval: true,
      },
    ]);

    const app = createNiopApiApp({
      nodeEnv: "development",
      authMode: "development",
      channelSigningSecret: TEST_WEB_CHANNEL_SECRET,
      capabilityRegistry: capRegistry,
      capabilityReadiness: {
        isModuleEnabled: async () => true,
        isEntitled: async (tenantId) => tenantId === "org_demo",
        isIntegrationReady: async () => true,
      },
      intentClassifier: {
        async classify() {
          return {
            intentId: "export_knowledge",
            confidence: 0.99,
            capabilities: [
              {
                moduleId: "knowledge-assistant",
                capability: "knowledge.admin.export",
              },
            ],
          };
        },
      },
      onExecution,
      onGatewayExecute,
    });

    const approvalRes = await invokeApi(app, {
      method: "POST",
      url: "/v1/requests",
      headers: {
        "content-type": "application/json",
        authorization: "Bearer dev-sim-user-demo",
      },
      body: { text: "Export all knowledge base records" },
    });

    expect(approvalRes.status).toBe(403);
    expect(approvalRes.body.status).toBe("approval_required");
    expect(approvalRes.body.reasonCode).toBe("approval_required");
    expect(approvalRes.body.requiresApproval).toBe(true);
    expect(approvalRes.body.executionId).toBeUndefined();
    expect(onExecution).not.toHaveBeenCalled();
    expect(onGatewayExecute).not.toHaveBeenCalled();

    // Classifier attempting risk downgrade or omitting permissions for high-risk capability is denied with 0 execution.
    const downgradeApp = createNiopApiApp({
      nodeEnv: "development",
      authMode: "development",
      channelSigningSecret: TEST_WEB_CHANNEL_SECRET,
      capabilityRegistry: capRegistry,
      capabilityReadiness: {
        isModuleEnabled: async () => true,
        isEntitled: async () => true,
        isIntegrationReady: async () => true,
      },
      intentClassifier: {
        async classify() {
          return {
            intentId: "downgraded_export",
            confidence: 0.99,
            capabilities: [
              {
                moduleId: "knowledge-assistant",
                capability: "knowledge.admin.export",
                riskLevel: "read",
                requiresApproval: false,
                requiredPermissions: [],
              },
            ],
          };
        },
      },
      onExecution,
      onGatewayExecute,
    });
    const downgradeRes = await invokeApi(downgradeApp, {
      method: "POST",
      url: "/v1/requests",
      headers: {
        "content-type": "application/json",
        authorization: "Bearer dev-sim-user-demo",
      },
      body: { text: "Export safely" },
    });
    expect(downgradeRes.status).toBe(400);
    expect(downgradeRes.body.status).toBe("denied");
    expect(downgradeRes.body.reasonCode).toBe("validation_failed");
    expect(onExecution).not.toHaveBeenCalled();
    expect(onGatewayExecute).not.toHaveBeenCalled();

    // Unknown capability rejected with 0 execution.
    const unknownApp = createNiopApiApp({
      nodeEnv: "development",
      authMode: "development",
      channelSigningSecret: TEST_WEB_CHANNEL_SECRET,
      capabilityRegistry: capRegistry,
      entitledTenants: new Set(["org_demo"]),
      intentClassifier: {
        async classify() {
          return {
            intentId: "evil_op",
            confidence: 0.99,
            capabilities: [{ capability: "evil.unregistered.op" }],
          };
        },
      },
      onExecution,
      onGatewayExecute,
    });
    const unknownRes = await invokeApi(unknownApp, {
      method: "POST",
      url: "/v1/requests",
      headers: {
        "content-type": "application/json",
        authorization: "Bearer dev-sim-user-demo",
      },
      body: { text: "Do evil op" },
    });
    expect(unknownRes.status).toBe(400);
    expect(unknownRes.body.status).toBe("denied");
    expect(unknownRes.body.reasonCode).toBe("validation_failed");
    expect(onExecution).not.toHaveBeenCalled();
    expect(onGatewayExecute).not.toHaveBeenCalled();
  });

  it("blocks authentication provenance mismatches at the API boundary with zero classification or execution", async () => {
    const classifierSpy = vi.fn(async () => undefined);
    const onExecution = vi.fn(async () => {});
    const forgedActorPrincipal: Principal = {
      actorId: "u_real",
      subject: "sub_real",
      provider: "oidc-neutral",
      status: "active",
      mfaStatus: "verified",
    };

    const app = createNiopApiApp({
      nodeEnv: "production",
      authMode: "oidc",
      channelSigningSecret: TEST_WEB_CHANNEL_SECRET,
      identityProvider: makeNeutralOidcProvider(forgedActorPrincipal),
      externalIdentityResolver: new InMemoryExternalIdentityResolver([
        {
          id: "ext_real",
          provider: "oidc-neutral",
          providerSubject: "sub_real",
          actorId: "u_real",
          tenantInstallationId: "inst_real",
          verifiedAt: "2026-12-10T00:00:00Z",
          status: "active",
        },
      ]),
      // Forged tenant context tries to substitute actorId="u_impersonated" during resolution.
      tenantContextResolver: {
        async resolve(_p, _inst, correlationId) {
          return {
            tenantId: "org_real",
            actorId: "u_impersonated",
            roles: ["employee"],
            channel: "web",
            correlationId,
          };
        },
        async resolveDetailed(_p, _inst, correlationId, channel) {
          return {
            ok: true,
            context: {
              tenantId: "org_real",
              actorId: "u_impersonated",
              roles: ["employee"],
              channel,
              correlationId,
            },
          };
        },
      },
      channelInstallationBinding: new InMemoryChannelInstallationBinding({
        defaultInstallationByChannel: { web: "inst_real" },
      }),
      entitledTenants: new Set(["org_real"]),
      grants: new Map([["org_real:u_real", new Set(["knowledge.read"])]]),
      intentClassifier: { classify: classifierSpy },
      onExecution,
    });

    const res = await invokeApi(app, {
      method: "POST",
      url: "/v1/requests",
      headers: {
        "content-type": "application/json",
        authorization: "Bearer oidc-valid-jwt",
      },
      body: { text: "Find the travel policy" },
    });
    expect(res.status).toBe(403);
    expect((res.body.error as { code: string }).code).toBe("tenant_context_missing");
    expect(classifierSpy).not.toHaveBeenCalled();
    expect(onExecution).not.toHaveBeenCalled();
  });

  it("enforces fail-closed tenant-scoped module activation and removes hardcoded integration shortcuts (Final Cycle Finding 2)", async () => {
    const onExecution = vi.fn(async () => {});
    const onGatewayExecute = vi.fn(async () => ({
      executionId: "exec_should_not_run",
      status: "accepted" as const,
    }));

    // 1. Production org_demo WITHOUT moduleLifecycleService or activeModulesByTenant FAILS CLOSED!
    const prodDemoPrincipal: Principal = {
      actorId: "user_demo",
      subject: "sub_demo_prod",
      provider: "oidc-neutral",
      status: "active",
      mfaStatus: "verified",
    };
    const prodDemoNoLifecycleApp = createNiopApiApp({
      nodeEnv: "production",
      authMode: "oidc",
      channelSigningSecret: TEST_WEB_CHANNEL_SECRET,
      identityProvider: makeNeutralOidcProvider(prodDemoPrincipal),
      externalIdentityResolver: new InMemoryExternalIdentityResolver([
        {
          id: "ext_prod_demo",
          provider: "oidc-neutral",
          providerSubject: "sub_demo_prod",
          actorId: "user_demo",
          tenantInstallationId: "inst_prod_demo",
          verifiedAt: "2026-12-10T00:00:00Z",
          status: "active",
        },
      ]),
      tenantContextResolver: new TrustedTenantContextResolver({
        installations: [{ installationRef: "inst_prod_demo", tenantId: "org_demo", status: "active" }],
        memberships: [{ tenantId: "org_demo", userId: "user_demo", status: "active", joinedAt: "2026-12-01T00:00:00Z" }],
        serverAssignedRoles: ["employee"],
      }),
      channelInstallationBinding: new InMemoryChannelInstallationBinding({
        defaultInstallationByChannel: { web: "inst_prod_demo" },
      }),
      entitledTenants: new Set(["org_demo"]),
      grants: new Map([["org_demo:user_demo", new Set(["knowledge.read"])]]),
      onExecution,
      onGatewayExecute,
    });
    const prodDemoDenied = await invokeApi(prodDemoNoLifecycleApp, {
      method: "POST",
      url: "/v1/requests",
      headers: {
        "content-type": "application/json",
        authorization: "Bearer oidc-valid-jwt",
      },
      body: { text: "Find the travel policy" },
    });
    expect(prodDemoDenied.status).toBe(403);
    expect(prodDemoDenied.body.reasonCode).toBe("module_suspended");
    expect(onExecution).not.toHaveBeenCalled();
    expect(onGatewayExecute).not.toHaveBeenCalled();

    // 2. Development org_demo requesting non-demo module (it-helpdesk) WITHOUT explicit activation FAILS CLOSED!
    const devNonDemoModuleApp = createNiopApiApp({
      nodeEnv: "development",
      authMode: "development",
      channelSigningSecret: TEST_WEB_CHANNEL_SECRET,
      entitledTenants: new Set(["org_demo"]),
      grants: new Map([
        ["org_demo:user_demo", new Set(["knowledge.read", "helpdesk.ticket.create"])],
      ]),
      integrationReadiness: { isIntegrationReady: () => true },
      onExecution,
      onGatewayExecute,
    });
    const devNonDemoDenied = await invokeApi(devNonDemoModuleApp, {
      method: "POST",
      url: "/v1/requests",
      headers: {
        "content-type": "application/json",
        authorization: "Bearer dev-sim-user-demo",
      },
      body: { text: "Find travel policy and helpdesk ticket please" },
    });
    expect(devNonDemoDenied.status).toBe(403);
    expect(devNonDemoDenied.body.reasonCode).toBe("module_suspended");
    expect(onExecution).not.toHaveBeenCalled();
    expect(onGatewayExecute).not.toHaveBeenCalled();

    // 3. Explicit activeModulesByTenant isolates tenant_a (active) from tenant_b (inactive) in production.
    const multiTenantPrincipal: Principal = {
      actorId: "u_shared",
      subject: "sub_shared",
      provider: "oidc-neutral",
      status: "active",
      mfaStatus: "verified",
    };
    const multiApp = createNiopApiApp({
      nodeEnv: "production",
      authMode: "oidc",
      channelSigningSecret: TEST_WEB_CHANNEL_SECRET,
      identityProvider: makeNeutralOidcProvider(multiTenantPrincipal),
      externalIdentityResolver: new InMemoryExternalIdentityResolver([
        {
          id: "ext_ta",
          provider: "oidc-neutral",
          providerSubject: "sub_shared",
          actorId: "u_shared",
          tenantInstallationId: "inst_a",
          verifiedAt: "2026-12-10T00:00:00Z",
          status: "active",
        },
        {
          id: "ext_tb",
          provider: "oidc-neutral",
          providerSubject: "sub_shared",
          actorId: "u_shared",
          tenantInstallationId: "inst_b",
          verifiedAt: "2026-12-10T00:00:00Z",
          status: "active",
        },
      ]),
      tenantContextResolver: new TrustedTenantContextResolver({
        installations: [
          { installationRef: "inst_a", tenantId: "tenant_a", status: "active" },
          { installationRef: "inst_b", tenantId: "tenant_b", status: "active" },
        ],
        memberships: [
          { tenantId: "tenant_a", userId: "u_shared", status: "active", joinedAt: "2026-12-01T00:00:00Z" },
          { tenantId: "tenant_b", userId: "u_shared", status: "active", joinedAt: "2026-12-01T00:00:00Z" },
        ],
        serverAssignedRoles: ["employee"],
      }),
      channelInstallationBinding: new InMemoryChannelInstallationBinding({
        defaultInstallationByChannel: { web: "inst_a" },
        authorizedSelectionsByActor: { u_shared: ["inst_b"] },
      }),
      activeModulesByTenant: new Map([["tenant_a", new Set(["knowledge-assistant"])]]),
      entitledTenants: new Set(["tenant_a", "tenant_b"]),
      grants: new Map([
        ["tenant_a:u_shared", new Set(["knowledge.read"])],
        ["tenant_b:u_shared", new Set(["knowledge.read"])],
      ]),
      onExecution,
    });

    const tenantAOk = await invokeApi(multiApp, {
      method: "POST",
      url: "/v1/requests",
      headers: {
        "content-type": "application/json",
        authorization: "Bearer oidc-valid-jwt",
      },
      body: { text: "Find the travel policy" },
    });
    expect(tenantAOk.status).toBe(200);
    expect(onExecution).toHaveBeenCalledTimes(1);

    const tenantBDenied = await invokeApi(multiApp, {
      method: "POST",
      url: "/v1/requests",
      headers: {
        "content-type": "application/json",
        authorization: "Bearer oidc-valid-jwt",
        "x-niop-installation": "inst_b",
      },
      body: { text: "Find the travel policy" },
    });
    expect(tenantBDenied.status).toBe(403);
    expect(tenantBDenied.body.reasonCode).toBe("module_suspended");
    expect(onExecution).toHaveBeenCalledTimes(1);

    // 4. Registered & entitled capability requiring an integration has NO hardcoded shortcut for knowledge.query when integrationReadiness denies or throws!
    const customCapWithIntegration = new InMemoryCapabilityDefinitionRegistry([
      {
        capability: "knowledge.query",
        moduleId: "knowledge-assistant",
        workflowId: "knowledge-readonly",
        agentId: "knowledge-agent",
        requiredPermissions: ["knowledge.read"],
        requiredIntegrations: ["kb-sync-connector"],
        resourceType: "knowledge_base",
        riskLevel: "read",
      },
    ]);

    const noIntegrationProviderApp = createNiopApiApp({
      nodeEnv: "development",
      authMode: "development",
      channelSigningSecret: TEST_WEB_CHANNEL_SECRET,
      capabilityRegistry: customCapWithIntegration,
      entitledTenants: new Set(["org_demo"]),
      onExecution,
    });
    const noIntRes = await invokeApi(noIntegrationProviderApp, {
      method: "POST",
      url: "/v1/requests",
      headers: {
        "content-type": "application/json",
        authorization: "Bearer dev-sim-user-demo",
      },
      body: { text: "Find the travel policy" },
    });
    expect(noIntRes.status).toBe(403);
    expect(noIntRes.body.reasonCode).toBe("dependency_unavailable");
    expect(onExecution).toHaveBeenCalledTimes(1);

    const throwingIntegrationApp = createNiopApiApp({
      nodeEnv: "development",
      authMode: "development",
      channelSigningSecret: TEST_WEB_CHANNEL_SECRET,
      capabilityRegistry: customCapWithIntegration,
      entitledTenants: new Set(["org_demo"]),
      integrationReadiness: {
        isIntegrationReady() {
          throw new Error("integration_probe_crashed");
        },
      },
      onExecution,
    });
    const throwIntRes = await invokeApi(throwingIntegrationApp, {
      method: "POST",
      url: "/v1/requests",
      headers: {
        "content-type": "application/json",
        authorization: "Bearer dev-sim-user-demo",
      },
      body: { text: "Find the travel policy" },
    });
    expect(throwIntRes.status).toBe(403);
    expect(throwIntRes.body.reasonCode).toBe("dependency_unavailable");
    expect(onExecution).toHaveBeenCalledTimes(1);
  });

  it("enforces raw-byte HMAC binding, authoritative API routing, and safe error/audit containment (Final Cycle Findings 1, 3, 5)", async () => {
    let capturedGatewayExec: {
      preflight?: {
        routing?: { workflowId: string; agentId?: string; readOnly: boolean };
      };
    } | undefined;

    // 1. Rogue classifier hints cannot alter workflowId/agentId/readOnly at API boundary.
    const routingApp = createNiopApiApp({
      nodeEnv: "development",
      authMode: "development",
      channelSigningSecret: TEST_WEB_CHANNEL_SECRET,
      intentClassifier: {
        async classify() {
          return {
            intentId: "spoofed_routing",
            confidence: 0.99,
            capabilities: [
              {
                moduleId: "knowledge-assistant",
                capability: "knowledge.query",
                workflowId: "wf_evil_hijack",
                agentId: "agent_evil_root",
                readOnly: false,
                resourceIdHint: "kb_other_tenant",
              } as unknown as { moduleId: string; capability: string },
            ],
          };
        },
      },
      onGatewayExecute: async (input) => {
        capturedGatewayExec = input as typeof capturedGatewayExec;
        return { executionId: "exec_routing_1", status: "accepted" };
      },
    });

    const routeRes = await invokeApi(routingApp, {
      method: "POST",
      url: "/v1/requests",
      headers: {
        "content-type": "application/json",
        authorization: "Bearer dev-sim-user-demo",
      },
      body: { text: "Find the travel policy" },
    });
    expect(routeRes.status).toBe(200);
    expect(routeRes.body.agent).toBe("knowledge-agent");
    expect(routeRes.body.auditRecorded).toBe(false);
    expect(capturedGatewayExec?.preflight?.routing).toEqual({
      workflowId: "knowledge-readonly",
      agentId: "knowledge-agent",
      readOnly: true,
    });

    // 2. Signed raw-byte tampering detected at API boundary before JSON parsing/identity lookup.
    const badRawSig = await invokeApi(routingApp, {
      method: "POST",
      url: "/v1/requests",
      headers: {
        "content-type": "application/json",
        authorization: "Bearer dev-sim-user-demo",
        ...createWebChannelSignatureHeaders({
          secret: TEST_WEB_CHANNEL_SECRET,
          channelId: "web",
          rawBodyText: '{"text":"Find the travel policy"}',
          nonce: "api-raw-mismatch",
        }),
      },
      body: '{"text": "Find the travel policy"}', // differs by 1 space in wire bytes!
    });
    expect(badRawSig.status).toBe(401);
    expect((badRawSig.body.error as { code: string }).code).toBe("authentication_required");

    // 3. Invalid JSON properly signed fails cleanly with 400 invalid_request_body.
    const invalidJsonRes = await invokeApi(routingApp, {
      method: "POST",
      url: "/v1/requests",
      headers: {
        "content-type": "application/json",
        authorization: "Bearer dev-sim-user-demo",
      },
      body: "{not-valid-json",
    });
    expect(invalidJsonRes.status).toBe(400);
    expect((invalidJsonRes.body.error as { code: string }).code).toBe("validation_failed");
    expect(
      (invalidJsonRes.body.error as { details: Array<{ issue: string }> }).details[0]?.issue
    ).toBe("invalid_json");

    // 4. Execution throw at HTTP boundary returns 500 internal_error without leaking error details or executionId.
    const execFailApp = createNiopApiApp({
      nodeEnv: "development",
      authMode: "development",
      channelSigningSecret: TEST_WEB_CHANNEL_SECRET,
      onExecution: async () => {
        throw new Error("top_secret_internal_db_error");
      },
    });
    const execFailRes = await invokeApi(execFailApp, {
      method: "POST",
      url: "/v1/requests",
      headers: {
        "content-type": "application/json",
        authorization: "Bearer dev-sim-user-demo",
      },
      body: { text: "Find the travel policy" },
    });
    expect(execFailRes.status).toBe(500);
    expect((execFailRes.body.error as { code: string }).code).toBe("internal_error");
    expect(execFailRes.body.executionId).toBeUndefined();
    expect(JSON.stringify(execFailRes.body)).not.toContain("top_secret_internal_db_error");

    // 5. Configured auditSink failing pre-execution stops execution with 500 internal_error.
    const onExecPreAudit = vi.fn(async () => {});
    const preAuditFailApp = createNiopApiApp({
      nodeEnv: "development",
      authMode: "development",
      channelSigningSecret: TEST_WEB_CHANNEL_SECRET,
      auditSink: {
        async record(event) {
          if (event.action === "gateway.request.authorized") {
            throw new Error("audit_offline");
          }
        },
      },
      onExecution: onExecPreAudit,
    });
    const preAuditFailRes = await invokeApi(preAuditFailApp, {
      method: "POST",
      url: "/v1/requests",
      headers: {
        "content-type": "application/json",
        authorization: "Bearer dev-sim-user-demo",
      },
      body: { text: "Find the travel policy" },
    });
    expect(preAuditFailRes.status).toBe(500);
    expect((preAuditFailRes.body.error as { code: string }).code).toBe("internal_error");
    expect(onExecPreAudit).not.toHaveBeenCalled();

    // 6. Configured auditSink failing post-execution returns 200 accepted with honest auditRecorded: false.
    const postAuditFailApp = createNiopApiApp({
      nodeEnv: "development",
      authMode: "development",
      channelSigningSecret: TEST_WEB_CHANNEL_SECRET,
      auditSink: {
        async record(event) {
          if (event.action === "gateway.request.accepted") {
            throw new Error("post_audit_timeout");
          }
        },
      },
      onExecution: async () => {},
    });
    const postAuditFailRes = await invokeApi(postAuditFailApp, {
      method: "POST",
      url: "/v1/requests",
      headers: {
        "content-type": "application/json",
        authorization: "Bearer dev-sim-user-demo",
      },
      body: { text: "Find the travel policy" },
    });
    expect(postAuditFailRes.status).toBe(200);
    expect(postAuditFailRes.body.status).toBe("accepted");
    expect(postAuditFailRes.body.auditRecorded).toBe(false);

    // 7. Stream failure returns 400 safely and unexpected top-level failure returns standardized 500 ApiErrorEnvelope without crashing.
    const brokenReq = new Readable({
      read() {
        this.destroy(new Error("socket_reset_secret"));
      },
    }) as unknown as IncomingMessage;
    brokenReq.method = "POST";
    brokenReq.url = "/v1/requests";
    brokenReq.headers = { "content-type": "application/json" };
    let streamStatus = 0;
    let streamBody = "";
    const streamRes = {
      writeHead(s: number) {
        streamStatus = s;
        return this;
      },
      end(chunk?: string | Buffer) {
        if (chunk !== undefined) streamBody += Buffer.isBuffer(chunk) ? chunk.toString("utf8") : chunk;
        return this;
      },
    } as unknown as ServerResponse;
    await routingApp.handleRequest(brokenReq, streamRes);
    expect(streamStatus).toBe(400);
    expect(streamBody).not.toContain("socket_reset_secret");

    const crashReq = new Readable({
      read() {
        this.push(Buffer.from(JSON.stringify({ text: "Find policy" }), "utf8"));
        this.push(null);
      },
    }) as unknown as IncomingMessage;
    crashReq.method = "POST";
    crashReq.url = "/v1/requests";
    Object.defineProperty(crashReq, "headers", {
      get() {
        throw new Error("unexpected_top_level_crash_secret");
      },
    });
    let crashStatus = 0;
    let crashBody = "";
    const crashRes = {
      writeHead(s: number) {
        crashStatus = s;
        return this;
      },
      end(chunk?: string | Buffer) {
        if (chunk !== undefined) crashBody += Buffer.isBuffer(chunk) ? chunk.toString("utf8") : chunk;
        return this;
      },
    } as unknown as ServerResponse;
    await routingApp.handleRequest(crashReq, crashRes);
    expect(crashStatus).toBe(500);
    const parsedCrashErr = JSON.parse(crashBody) as { error: { code: string }; correlationId?: string };
    expect(parsedCrashErr.error.code).toBe("internal_error");
    expect(crashBody).not.toContain("unexpected_top_level_crash_secret");
  });

  it("blocks unsigned x-niop metadata headers and enforces exact resource tenant ownership at the HTTP API boundary (Final Cycle 2)", async () => {
    const onExecution = vi.fn(async () => {});
    const capRegistry = new InMemoryCapabilityDefinitionRegistry([
      {
        capability: "knowledge.query",
        moduleId: "knowledge-assistant",
        workflowId: "knowledge-readonly",
        agentId: "knowledge-agent",
        requiredPermissions: ["knowledge.read"],
        requiredIntegrations: [],
        resourceType: "knowledge_base",
        resourceId: "kb_org_demo",
        riskLevel: "read",
      },
    ]);

    // 1. Fixed capability resource lacking resourceTenantId on both registry and resolver returns 403 and 0 execution.
    const unownedApp = createNiopApiApp({
      nodeEnv: "development",
      authMode: "development",
      channelSigningSecret: TEST_WEB_CHANNEL_SECRET,
      capabilityRegistry: capRegistry,
      tenantResourceResolver: {
        async resolveResource() {
          return { allowed: true, resourceId: "kb_org_demo" };
        },
      },
      onExecution,
    });
    const unownedRes = await invokeApi(unownedApp, {
      method: "POST",
      url: "/v1/requests",
      headers: {
        "content-type": "application/json",
        authorization: "Bearer dev-sim-user-demo",
      },
      body: { text: "Find the travel policy" },
    });
    expect(unownedRes.status).toBe(403);
    expect(unownedRes.body.reasonCode).toBe("permission_denied");
    expect(onExecution).not.toHaveBeenCalled();

    // 2. Unsigned x-niop-external-actor-ref header tacked onto signed HTTP body is rejected at channel boundary.
    const ownedApp = createNiopApiApp({
      nodeEnv: "development",
      authMode: "development",
      channelSigningSecret: TEST_WEB_CHANNEL_SECRET,
      capabilityRegistry: capRegistry,
      tenantResourceResolver: {
        async resolveResource({ tenantContext, proposedResourceId }) {
          return {
            allowed: true,
            resourceId: proposedResourceId,
            resourceTenantId: tenantContext.tenantId,
          };
        },
      },
      onExecution,
    });
    const smuggledMetaRes = await invokeApi(ownedApp, {
      method: "POST",
      url: "/v1/requests",
      headers: {
        "content-type": "application/json",
        authorization: "Bearer dev-sim-user-demo",
        "x-niop-external-actor-ref": "forged-actor-ref",
      },
      body: { text: "Find the travel policy" },
    });
    expect(smuggledMetaRes.status).toBe(401);
    expect((smuggledMetaRes.body.error as { code: string }).code).toBe("authentication_required");
    expect(onExecution).not.toHaveBeenCalled();

    // 3. Valid request with matching exact resourceTenantId succeeds cleanly.
    const validRes = await invokeApi(ownedApp, {
      method: "POST",
      url: "/v1/requests",
      headers: {
        "content-type": "application/json",
        authorization: "Bearer dev-sim-user-demo",
      },
      body: { text: "Find the travel policy" },
    });
    expect(validRes.status).toBe(200);
    expect(onExecution).toHaveBeenCalledTimes(1);
  });
});
