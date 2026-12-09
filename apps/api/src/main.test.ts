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
import type { Principal } from "@niop/core-contracts";
import { createNiopApiApp, type NiopApiOptions } from "./main.js";

async function invokeApi(
  app: ReturnType<typeof createNiopApiApp>,
  reqInit: {
    method: string;
    url: string;
    headers?: Record<string, string>;
    body?: unknown;
  }
): Promise<{ status: number; body: Record<string, unknown> }> {
  const payload =
    reqInit.body === undefined
      ? ""
      : typeof reqInit.body === "string"
        ? reqInit.body
        : JSON.stringify(reqInit.body);

  const req = Readable.from(payload ? [Buffer.from(payload, "utf8")] : []) as unknown as IncomingMessage;
  req.method = reqInit.method;
  req.url = reqInit.url;
  req.headers = Object.fromEntries(
    Object.entries(reqInit.headers ?? {}).map(([k, v]) => [k.toLowerCase(), v])
  );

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
