import crypto from "node:crypto";
import { createServer, type IncomingMessage, type Server, type ServerResponse } from "node:http";
import path from "node:path";
import { pathToFileURL } from "node:url";
import {
  assertDevelopmentSimulatorAllowed,
  ContextualPolicyEvaluator,
  DevelopmentSimulatorIdentityProvider,
  IdentityAuthenticationPipeline,
  InMemoryChannelInstallationBinding,
  InMemoryExternalIdentityResolver,
  InMemoryMfaStatusProvider,
  InMemoryRbacDirectory,
  mapIdentityReasonToApiErrorCode,
  RbacAuthorizationService,
  TrustedTenantContextResolver,
  type ChannelInstallationBindingPort,
  type DetailedTenantContextResolverPort,
} from "@niop/authorization";
import { InMemoryModuleRegistry } from "@niop/module-sdk";
import { InMemoryAgentRegistry } from "@niop/agent-sdk";
import { InMemoryWorkflowState, type WorkflowExecution, type WorkflowStatePort } from "@niop/workflow-sdk";
import {
  createApiErrorEnvelope,
  findForbiddenSecurityFields,
  type AuthorizationServicePort,
  type ExternalIdentityResolverPort,
  type IdentityCredentialInput,
  type IdentityProviderPort,
  type IncomingRequest,
  type MfaStatusProviderPort,
  type OrganizationBrand,
  type TenantContext,
} from "@niop/core-contracts";

const DEFAULT_PORT = Number(process.env.API_PORT ?? 8080);
const DEFAULT_WEB_INSTALLATION_REF = "web-demo-installation";
const SERVER_CHANNEL_ID = "web";
const DEMO_FORBIDDEN_FIELDS = ["demoTenantId", "demoActorId"] as const;

export interface NiopApiOptions {
  readonly nodeEnv?: string;
  readonly authMode?: string;
  readonly channelId?: string;
  readonly identityProvider?: IdentityProviderPort;
  readonly externalIdentityResolver?: ExternalIdentityResolverPort;
  readonly tenantContextResolver?: DetailedTenantContextResolverPort;
  readonly channelInstallationBinding?: ChannelInstallationBindingPort;
  readonly mfaStatusProvider?: MfaStatusProviderPort;
  readonly authorizationService?: AuthorizationServicePort;
  readonly entitledTenants?: ReadonlySet<string>;
  readonly grants?: Map<string, Set<string>>;
  readonly workflowState?: WorkflowStatePort;
  readonly onExecution?: (context: TenantContext, execution: WorkflowExecution) => void | Promise<void>;
}

export interface NiopApiApp {
  readonly server: Server;
  readonly handleRequest: (req: IncomingMessage, res: ServerResponse) => Promise<void>;
  readonly workflowState: WorkflowStatePort;
  readonly identityMode: string;
}

function json(res: ServerResponse, status: number, body: unknown): void {
  res.writeHead(status, { "content-type": "application/json" });
  res.end(JSON.stringify(body));
}

async function readBody(req: IncomingMessage): Promise<unknown> {
  let body = "";
  for await (const chunk of req) {
    body += chunk;
    if (body.length > 64_000) {
      throw new Error("payload_too_large");
    }
  }
  return JSON.parse(body || "{}");
}

function extractBearerCredential(
  req: IncomingMessage,
  isDevelopmentSimulator: boolean
): IdentityCredentialInput | undefined {
  const authHeader = req.headers.authorization;
  if (typeof authHeader !== "string") {
    return undefined;
  }
  const match = /^Bearer\s+(.+)$/i.exec(authHeader.trim());
  if (!match || !match[1]?.trim()) {
    return undefined;
  }
  return {
    mode: isDevelopmentSimulator ? "dev_simulator" : "bearer_token",
    tokenOrRef: match[1].trim(),
  };
}

/**
 * Extracts an untrusted installation selection hint header, if provided.
 * This value is never trusted directly; ChannelInstallationBindingPort must
 * verify it against the server-side channel/session binding and active memberships.
 */
function readUntrustedInstallationSelection(req: IncomingMessage): string | undefined {
  const headerVal = req.headers["x-niop-installation"];
  if (typeof headerVal === "string" && headerVal.trim()) {
    return headerVal.trim();
  }
  return undefined;
}

function createDefaultDevExternalIdentities(): InMemoryExternalIdentityResolver {
  return new InMemoryExternalIdentityResolver([
    {
      id: "ext_demo_user",
      provider: "dev-simulator",
      providerSubject: "sim-user-demo",
      actorId: "user_demo",
      tenantInstallationId: DEFAULT_WEB_INSTALLATION_REF,
      verifiedAt: "2026-12-09T00:00:00Z",
      status: "active",
    },
  ]);
}

function createDefaultDevTenantResolver(): TrustedTenantContextResolver {
  return new TrustedTenantContextResolver({
    installations: [
      {
        installationRef: DEFAULT_WEB_INSTALLATION_REF,
        tenantId: "org_demo",
        status: "active",
      },
    ],
    memberships: [
      {
        tenantId: "org_demo",
        userId: "user_demo",
        status: "active",
        joinedAt: "2026-12-01T00:00:00Z",
      },
    ],
    serverAssignedRoles: ["employee"],
  });
}

function buildDefaultAuthorizationService(
  grants: Map<string, Set<string>>,
  entitledTenants: ReadonlySet<string>
): AuthorizationServicePort {
  const permissions = new Map<string, { id: string; resource: string; action: string; description: string }>([
    [
      "knowledge.read",
      {
        id: "knowledge.read",
        resource: "knowledge",
        action: "read",
        description: "Read tenant-scoped knowledge sources",
      },
    ],
  ]);

  const roles: Array<{
    id: string;
    scope: "tenant";
    tenantId: string;
    name: string;
    description: string;
    isSystem: boolean;
    status: "active";
  }> = [];
  const rolePermissions: Array<{ roleId: string; permissionId: string }> = [];
  const assignments: Array<{
    id: string;
    tenantId: string;
    userId: string;
    roleId: string;
    scopeType: "tenant";
    assignedBy: string;
    assignedAt: string;
  }> = [];

  let grantIndex = 0;
  for (const [composite, grantedPerms] of grants.entries()) {
    const separator = composite.indexOf(":");
    if (separator <= 0 || separator === composite.length - 1) continue;
    const tenantId = composite.slice(0, separator);
    const userId = composite.slice(separator + 1);
    const roleId = `role_grant_${grantIndex++}`;

    roles.push({
      id: roleId,
      scope: "tenant",
      tenantId,
      name: `Tenant Grant Role ${grantIndex}`,
      description: "Scoped demo role grant",
      isSystem: false,
      status: "active",
    });

    for (const permId of grantedPerms) {
      if (!permissions.has(permId)) {
        const [resource = permId, action = "execute"] = permId.split(".");
        permissions.set(permId, {
          id: permId,
          resource,
          action,
          description: `Registered permission ${permId}`,
        });
      }
      rolePermissions.push({ roleId, permissionId: permId });
    }

    assignments.push({
      id: `ra_${roleId}`,
      tenantId,
      userId,
      roleId,
      scopeType: "tenant",
      assignedBy: "system_bootstrap",
      assignedAt: "2026-12-01T00:00:00Z",
    });
  }

  const rbac = new InMemoryRbacDirectory({
    permissions: [...permissions.values()],
    roles,
    rolePermissions,
    assignments,
  });

  return new RbacAuthorizationService({
    rbac,
    policyEvaluator: new ContextualPolicyEvaluator(),
    entitlementService: {
      async isEntitled(tenantId: string) {
        return entitledTenants.has(tenantId);
      },
    },
  });
}

function createDefaultDevChannelBinding(): InMemoryChannelInstallationBinding {
  return new InMemoryChannelInstallationBinding({
    defaultInstallationByChannel: {
      web: DEFAULT_WEB_INSTALLATION_REF,
    },
  });
}

export function createNiopApiApp(options: NiopApiOptions = {}): NiopApiApp {
  const nodeEnv = (options.nodeEnv ?? process.env.NODE_ENV ?? "development").trim().toLowerCase();
  const isProduction = nodeEnv === "production";
  const authMode = (
    options.authMode ??
    process.env.AUTH_MODE ??
    (isProduction ? "oidc" : "development")
  )
    .trim()
    .toLowerCase();

  let identityProvider = options.identityProvider;
  if (!isProduction && !identityProvider && (authMode === "development" || authMode === "dev_simulator")) {
    identityProvider = new DevelopmentSimulatorIdentityProvider(undefined, () => nodeEnv);
  }

  // Fail closed at startup if production mode has dev simulator configured or lacks a provider.
  assertDevelopmentSimulatorAllowed({
    nodeEnv,
    authMode,
    provider: identityProvider,
  });

  if (!identityProvider) {
    throw new Error("identity_provider_not_configured");
  }

  // Production must never instantiate or fall back to development identity/tenant fixtures.
  if (isProduction) {
    if (!options.externalIdentityResolver) {
      throw new Error("external_identity_resolver_required_in_production");
    }
    if (!options.tenantContextResolver) {
      throw new Error("tenant_context_resolver_required_in_production");
    }
    if (!options.channelInstallationBinding) {
      throw new Error("channel_installation_binding_required_in_production");
    }
  }

  const serverChannel = options.channelId?.trim() || SERVER_CHANNEL_ID;
  const externalIdentityResolver =
    options.externalIdentityResolver ?? createDefaultDevExternalIdentities();
  const tenantContextResolver =
    options.tenantContextResolver ?? createDefaultDevTenantResolver();
  const channelInstallationBinding =
    options.channelInstallationBinding ?? createDefaultDevChannelBinding();
  const mfaStatusProvider = options.mfaStatusProvider ?? new InMemoryMfaStatusProvider();

  const identityPipeline = new IdentityAuthenticationPipeline({
    identityProvider,
    externalIdentityResolver,
    tenantContextResolver,
    channelInstallationBinding,
    mfaStatusProvider,
  });

  // Development-only demo registries and wiring.
  const modules = new InMemoryModuleRegistry();
  modules.register({
    id: "knowledge-assistant",
    version: "0.1.0",
    name: "Knowledge Assistant",
    description: "Tenant-scoped knowledge Q&A",
    capabilities: ["knowledge.query"],
    requiredPermissions: ["knowledge.read"],
    requiredIntegrations: [],
    status: "approved",
  });
  const agents = new InMemoryAgentRegistry();
  agents.register({
    id: "knowledge-agent",
    version: "0.1.0",
    name: "Knowledge Agent",
    capabilities: ["knowledge.query"],
    requiredPermissions: ["knowledge.read"],
    allowedToolIds: [],
    inputSchemaId: "knowledge.query.input.v1",
    outputSchemaId: "knowledge.query.output.v1",
    maxExecutionMs: 10000,
  });

  const grants =
    options.grants ??
    (isProduction ? new Map() : new Map([["org_demo:user_demo", new Set(["knowledge.read"])]]));
  const entitledTenants =
    options.entitledTenants ?? (isProduction ? new Set() : new Set(["org_demo"]));
  const authorizationService =
    options.authorizationService ?? buildDefaultAuthorizationService(grants, entitledTenants);
  const workflowState = options.workflowState ?? new InMemoryWorkflowState();
  const demoBrand: OrganizationBrand = {
    organizationName: "Demo Organization",
    assistantName: "Demo Organization Assistant",
  };
  const identityMode = identityProvider.isDevelopmentSimulator
    ? "dev-simulator"
    : identityProvider.providerId;

  const handleRequest = async (req: IncomingMessage, res: ServerResponse): Promise<void> => {
    const requestId = crypto.randomUUID();

    if (req.method === "GET" && req.url === "/health") {
      return json(res, 200, {
        status: "ok",
        mode: nodeEnv,
        persistence: "in-memory",
        identity: identityMode,
      });
    }

    if (req.method !== "POST" || req.url !== "/v1/requests") {
      return json(
        res,
        404,
        createApiErrorEnvelope("resource_not_found", "Route not found.", requestId)
      );
    }

    let rawBody: unknown;
    try {
      rawBody = await readBody(req);
    } catch (error) {
      const issue = error instanceof Error ? error.message : "invalid_json";
      return json(
        res,
        400,
        createApiErrorEnvelope("validation_failed", "Invalid request body.", requestId, [{ issue }])
      );
    }

    if (typeof rawBody !== "object" || rawBody === null || Array.isArray(rawBody)) {
      return json(
        res,
        400,
        createApiErrorEnvelope("validation_failed", "Request body must be a JSON object.", requestId)
      );
    }

    const bodyRecord = rawBody as Record<string, unknown>;

    // 1. Reject caller-supplied security/identity fields before any authentication or execution.
    const forbiddenFields = [
      ...findForbiddenSecurityFields(bodyRecord),
      ...DEMO_FORBIDDEN_FIELDS.filter((field) => field in bodyRecord),
    ];
    if (forbiddenFields.length > 0) {
      return json(
        res,
        400,
        createApiErrorEnvelope(
          "validation_failed",
          "Caller-supplied identity or security fields are not permitted.",
          requestId,
          forbiddenFields.map((field) => ({ field, issue: "forbidden_security_field" }))
        )
      );
    }

    const text = typeof bodyRecord.text === "string" ? bodyRecord.text : "";
    if (!text.trim()) {
      return json(
        res,
        400,
        createApiErrorEnvelope("validation_failed", "Request text is required.", requestId, [
          { field: "text", issue: "message_required" },
        ])
      );
    }

    // Authoritative channel identity comes strictly from the server-side channel adapter context,
    // never from untrusted request body fields.
    const channel = serverChannel;

    // 2-7. Verify credential, resolve principal, validate trusted channel/installation binding,
    // verify external identity & active membership, and construct trusted TenantContext.
    const credential = extractBearerCredential(req, identityProvider.isDevelopmentSimulator);
    const requestedInstallationRef = readUntrustedInstallationSelection(req);

    const authResult = await identityPipeline.authenticate({
      credential,
      requestedInstallationRef,
      channel,
      correlationId: requestId,
    });

    if (!authResult.authenticated) {
      const apiCode = mapIdentityReasonToApiErrorCode(authResult.reasonCode);
      const status =
        apiCode === "provider_unavailable"
          ? 503
          : apiCode === "authentication_required"
            ? 401
            : 403;
      return json(
        res,
        status,
        createApiErrorEnvelope(
          apiCode,
          "Authentication or tenant context verification failed.",
          requestId,
          [{ issue: authResult.reasonCode }]
        )
      );
    }

    const context = authResult.tenantContext;
    const incoming: IncomingRequest = {
      requestId,
      channel: context.channel,
      externalActorRef: authResult.externalIdentity.providerSubject,
      installationRef: authResult.externalIdentity.tenantInstallationId,
      text,
      receivedAt: new Date().toISOString(),
    };

    // Continue existing demonstration request path using strictly server-derived TenantContext.
    const intent =
      incoming.text.toLowerCase().includes("knowledge") ||
      incoming.text.toLowerCase().includes("policy")
        ? "knowledge.query"
        : "unknown";
    const module = modules.get("knowledge-assistant");

    if (intent === "unknown" || !module?.capabilities.includes(intent)) {
      return json(res, 200, {
        status: "needs_clarification",
        requestId: incoming.requestId,
        message: `${demoBrand.assistantName}: Please clarify what you would like help with.`,
      });
    }

    const decision = await authorizationService.authorize({
      tenantContext: context,
      action: "knowledge.read",
      resourceType: "knowledge_base",
      resourceTenantId: context.tenantId,
      mfaAssurance: authResult.mfaStatus,
      attributes: {
        moduleId: "knowledge-assistant",
        capability: "knowledge.query",
      },
    });
    if (!decision.allowed) {
      if (decision.reasonCode === "capability_not_enabled") {
        return json(res, 403, {
          status: "denied",
          requestId: incoming.requestId,
          message: `${demoBrand.assistantName}: This capability is not enabled for your organization. Please contact your administrator.`,
        });
      }
      return json(res, 403, {
        status: "denied",
        requestId: incoming.requestId,
        message: `${demoBrand.assistantName}: You do not have permission to use this capability.`,
      });
    }

    const executionId = crypto.randomUUID();
    const now = new Date().toISOString();
    const execution: WorkflowExecution = {
      id: executionId,
      tenantId: context.tenantId,
      workflowId: "knowledge-readonly",
      status: "completed",
      currentStep: "demo-response",
      idempotencyKey: incoming.requestId,
      createdAt: now,
      updatedAt: now,
    };
    await workflowState.create(execution);
    if (options.onExecution) {
      await options.onExecution(context, execution);
    }

    return json(res, 200, {
      status: "accepted",
      requestId: incoming.requestId,
      executionId,
      message: `${demoBrand.assistantName}: Your request passed the demo entitlement and permission checks. Connect a knowledge retrieval adapter to provide grounded answers.`,
      agent: agents.get("knowledge-agent")?.id,
    });
  };

  const server = createServer(handleRequest);
  return { server, handleRequest, workflowState, identityMode };
}

function isExecutedDirectly(): boolean {
  const entry = process.argv[1];
  if (!entry) return false;
  return import.meta.url === pathToFileURL(path.resolve(entry)).href;
}

if (isExecutedDirectly()) {
  const { server, identityMode } = createNiopApiApp();
  server.listen(DEFAULT_PORT, () => {
    console.log(`NIOP API development server listening on ${DEFAULT_PORT} (identity=${identityMode})`);
  });
}
