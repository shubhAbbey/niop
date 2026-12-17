import crypto from "node:crypto";
import { createServer, type IncomingMessage, type Server, type ServerResponse } from "node:http";
import path from "node:path";
import { pathToFileURL } from "node:url";
import {
  assertDevelopmentSimulatorAllowed,
  ContextualPolicyEvaluator,
  deriveVerifiedTenantContext,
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
  HmacChannelBoundaryVerifier,
  InMemoryCapabilityDefinitionRegistry,
  RequestGateway,
  WebChannelAdapter,
  type CapabilityDefinitionRegistryPort,
  type CapabilityReadinessPort,
  type ChannelBoundaryVerifierPort,
  type GatewayExecutionInput,
  type GatewayExecutionOutput,
  type GatewayIdentityAuthenticatorPort,
  type IntentClassificationInput,
  type IntentClassifierPort,
  type MultiCapabilityClassifiedIntent,
  type RawWebChannelEvent,
  type TenantResourceResolverPort,
} from "@niop/platform-orchestrator";
import type {
  BackgroundTaskExecutorPort,
  ManagedStorageAdapter,
} from "@niop/storage-ports";
import {
  createNiopApiStorageComposition,
  type SystemWorkerCompositionOptions,
  type TaskExecutionAuthorizer,
  type TrustedServerStorageServices,
} from "./storage-composition.js";
import {
  createApiErrorEnvelope,
  type AuditSinkPort,
  type AuthorizationServicePort,
  type EntitlementServicePort,
  type ExternalIdentityResolverPort,
  type IdentityCredentialInput,
  type IdentityProviderPort,
  type MfaStatusProviderPort,
  type OrganizationBrand,
  type TenantContext,
} from "@niop/core-contracts";

const DEFAULT_PORT = Number(process.env.API_PORT ?? 8080);
const DEFAULT_WEB_INSTALLATION_REF = "web-demo-installation";
const SERVER_CHANNEL_ID = "web";

export interface IntegrationReadinessCheckPort {
  isIntegrationReady(tenantId: string, integrationId: string): boolean | Promise<boolean>;
}

export interface ModuleLifecycleReadinessPort {
  checkReadiness(
    tenantContext: TenantContext,
    moduleId: string
  ): Promise<{ readonly ready: boolean; readonly reasonCode?: string }>;
}

export interface NiopApiOptions {
  readonly nodeEnv?: string;
  readonly authMode?: string;
  readonly channelId?: string;
  readonly channelVerifier?: ChannelBoundaryVerifierPort;
  readonly channelSigningSecret?: string;
  readonly identityProvider?: IdentityProviderPort;
  readonly externalIdentityResolver?: ExternalIdentityResolverPort;
  readonly tenantContextResolver?: DetailedTenantContextResolverPort;
  readonly channelInstallationBinding?: ChannelInstallationBindingPort;
  readonly mfaStatusProvider?: MfaStatusProviderPort;
  readonly authorizationService?: AuthorizationServicePort;
  readonly entitlementService?: EntitlementServicePort;
  readonly capabilityRegistry?: CapabilityDefinitionRegistryPort;
  readonly capabilityReadiness?: CapabilityReadinessPort;
  readonly moduleLifecycleService?: ModuleLifecycleReadinessPort;
  readonly activeModulesByTenant?: ReadonlyMap<string, ReadonlySet<string>>;
  readonly integrationReadiness?: IntegrationReadinessCheckPort;
  readonly tenantResourceResolver?: TenantResourceResolverPort;
  readonly intentClassifier?: IntentClassifierPort;
  readonly confidenceThreshold?: number;
  readonly auditSink?: AuditSinkPort;
  readonly brandResolver?: (tenantId: string) => OrganizationBrand | undefined;
  readonly entitledTenants?: ReadonlySet<string>;
  readonly grants?: Map<string, Set<string>>;
  readonly workflowState?: WorkflowStatePort;
  readonly onExecution?: (context: TenantContext, execution: WorkflowExecution) => void | Promise<void>;
  readonly onGatewayExecute?: (input: GatewayExecutionInput) => Promise<GatewayExecutionOutput>;
  readonly storageCompositionOptions?: {
    readonly enforceProductionStorageGuard?: boolean;
    readonly systemWorkers?: SystemWorkerCompositionOptions;
    readonly authorizeBackgroundExecution?: TaskExecutionAuthorizer;
  };
}

export interface NiopApiApp {
  readonly server: Server;
  readonly handleRequest: (req: IncomingMessage, res: ServerResponse) => Promise<void>;
  readonly workflowState: WorkflowStatePort;
  readonly identityMode: string;
  readonly storage: ManagedStorageAdapter;
  readonly background: BackgroundTaskExecutorPort;
  readonly storageServices: TrustedServerStorageServices;
  readonly shutdown: () => Promise<void>;
}

function json(res: ServerResponse, status: number, body: unknown): void {
  res.writeHead(status, { "content-type": "application/json" });
  res.end(JSON.stringify(body));
}

async function readRawBodyText(req: IncomingMessage): Promise<string> {
  let body = "";
  for await (const chunk of req) {
    body += chunk;
    if (body.length > 64_000) {
      throw new Error("payload_too_large");
    }
  }
  return body || "{}";
}

function extractBearerCredential(
  authorizationHeader: unknown,
  isDevelopmentSimulator: boolean
): IdentityCredentialInput | undefined {
  if (typeof authorizationHeader !== "string") {
    return undefined;
  }
  const match = /^Bearer\s+(.+)$/i.exec(authorizationHeader.trim());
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
 * authorize any requested installation selection.
 */
function readUntrustedInstallationSelection(headerValue: unknown): string | undefined {
  if (typeof headerValue !== "string") {
    return undefined;
  }
  const trimmed = headerValue.trim();
  return trimmed.length > 0 ? trimmed : undefined;
}

function createDefaultDevExternalIdentities(): InMemoryExternalIdentityResolver {
  return new InMemoryExternalIdentityResolver([
    {
      id: "ext_dev_demo",
      provider: "dev-simulator",
      providerSubject: "sim-user-demo",
      actorId: "user_demo",
      tenantInstallationId: DEFAULT_WEB_INSTALLATION_REF,
      verifiedAt: "2026-12-01T00:00:00Z",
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

function createDefaultIntentClassifier(): IntentClassifierPort {
  return {
    async classify(input: IntentClassificationInput): Promise<MultiCapabilityClassifiedIntent | undefined> {
      const normalized = input.text.toLowerCase();
      if (normalized.includes("policy and helpdesk") || normalized.includes("travel policy and ticket")) {
        return {
          intentId: "knowledge_and_helpdesk",
          confidence: 0.9,
          capabilities: [
            { moduleId: "knowledge-assistant", capability: "knowledge.query" },
            { moduleId: "it-helpdesk", capability: "helpdesk.create" },
          ],
        };
      }
      if (normalized.includes("knowledge") || normalized.includes("policy")) {
        return {
          intentId: "knowledge_query",
          confidence: 0.92,
          capabilities: [{ moduleId: "knowledge-assistant", capability: "knowledge.query" }],
        };
      }
      return undefined;
    },
  };
}

function createDefaultCapabilityRegistry(): InMemoryCapabilityDefinitionRegistry {
  return new InMemoryCapabilityDefinitionRegistry([
    {
      capability: "knowledge.query",
      moduleId: "knowledge-assistant",
      requiredPermissions: ["knowledge.read"],
      requiredIntegrations: [],
      resourceType: "knowledge_base",
      riskLevel: "read",
      requiresApproval: false,
      workflowId: "knowledge-readonly",
      agentId: "knowledge-agent",
    },
    {
      capability: "helpdesk.create",
      moduleId: "it-helpdesk",
      requiredPermissions: ["helpdesk.ticket.create"],
      requiredIntegrations: ["helpdesk-connector"],
      resourceType: "helpdesk_ticket",
      riskLevel: "reversible_write",
      requiresApproval: false,
      workflowId: "helpdesk-intake",
    },
  ]);
}

function createFailClosedUnconfiguredChannelVerifier(): ChannelBoundaryVerifierPort {
  return {
    async verify(input) {
      return {
        verified: false,
        reasonCode: "channel_verifier_missing",
        eventId: input.requestId,
      };
    },
  };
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
  modules.register({
    id: "it-helpdesk",
    version: "0.1.0",
    name: "IT Helpdesk",
    description: "Tenant-scoped IT support intake",
    capabilities: ["helpdesk.create"],
    requiredPermissions: ["helpdesk.ticket.create"],
    requiredIntegrations: ["helpdesk-connector"],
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

  const useExplicitDevDemoFixtures =
    !isProduction && !options.authorizationService && !options.grants;
  const grants =
    options.grants ??
    (isProduction ? new Map() : new Map([["org_demo:user_demo", new Set(["knowledge.read"])]]));
  const entitledTenants =
    options.entitledTenants ??
    (useExplicitDevDemoFixtures ? new Set(["org_demo"]) : new Set<string>());
  const authorizationService =
    options.authorizationService ?? buildDefaultAuthorizationService(grants, entitledTenants);
  const storageComposition = createNiopApiStorageComposition({
    nodeEnv,
    enforceProductionStorageGuard: options.storageCompositionOptions?.enforceProductionStorageGuard,
    tenantContextResolver,
    authorizationService,
    auditSink: options.auditSink,
    authorizeBackgroundExecution: options.storageCompositionOptions?.authorizeBackgroundExecution,
    systemWorkers: options.storageCompositionOptions?.systemWorkers,
  });
  const workflowState = options.workflowState ?? new InMemoryWorkflowState();
  const demoBrand: OrganizationBrand = {
    organizationName: "Demo Organization",
    assistantName: "Demo Organization Assistant",
  };
  const identityMode = identityProvider.isDevelopmentSimulator
    ? "dev-simulator"
    : identityProvider.providerId;

  // Authoritative channel verifier must be explicitly configured (custom ChannelBoundaryVerifierPort
  // or server-side HMAC channelSigningSecret); unconfigured instances fail closed.
  const effectiveChannelVerifier: ChannelBoundaryVerifierPort =
    options.channelVerifier ??
    (options.channelSigningSecret?.trim()
      ? new HmacChannelBoundaryVerifier({
          secret: options.channelSigningSecret,
          channelId: serverChannel,
        })
      : createFailClosedUnconfiguredChannelVerifier());

  const channelAdapter = new WebChannelAdapter({
    channelId: serverChannel,
    verifier: effectiveChannelVerifier,
  });

  const authenticatedContexts = new WeakMap<object, TenantContext>();
  const gatewayAuthenticator: GatewayIdentityAuthenticatorPort = {
    async authenticate({ envelope, rawCredential }) {
      const credInput =
        typeof rawCredential === "object" && rawCredential !== null
          ? (rawCredential as {
              readonly credential?: IdentityCredentialInput;
              readonly requestedInstallationRef?: string;
            })
          : {};

      const authResult = await identityPipeline.authenticate({
        credential: credInput.credential,
        requestedInstallationRef: credInput.requestedInstallationRef,
        channel: envelope.channel,
        correlationId: envelope.correlationId,
      });

      if (!authResult.authenticated) {
        return {
          authenticated: false,
          reasonCode: mapIdentityReasonToApiErrorCode(authResult.reasonCode),
          reason: authResult.reasonCode,
        };
      }

      // Enforce M1-02 WeakMap provenance sealing before constructing gateway context.
      const verifiedRuntime = deriveVerifiedTenantContext(authResult);
      const proofToken = Object.freeze({ correlationId: verifiedRuntime.tenantContext.correlationId });
      authenticatedContexts.set(proofToken, verifiedRuntime.tenantContext);

      return {
        authenticated: true,
        tenantContext: verifiedRuntime.tenantContext,
        externalActorRef: verifiedRuntime.subject,
        tenantInstallationId: verifiedRuntime.tenantInstallationId,
        mfaStatus: verifiedRuntime.mfaStatus,
        verifiedProof: proofToken,
      };
    },
    verifyProvenance(proof, context) {
      if (typeof proof !== "object" || proof === null) {
        return false;
      }
      const expected = authenticatedContexts.get(proof);
      if (!expected) {
        return false;
      }
      return (
        expected.tenantId === context.tenantId &&
        expected.actorId === context.actorId &&
        expected.channel === context.channel &&
        expected.correlationId === context.correlationId &&
        expected.roles.length === context.roles.length &&
        expected.roles.every((role, idx) => role === context.roles[idx])
      );
    },
  };

  const readiness: CapabilityReadinessPort = options.capabilityReadiness ?? {
    async isModuleEnabled(tenantId, moduleId, capability) {
      if (options.moduleLifecycleService) {
        try {
          const result = await options.moduleLifecycleService.checkReadiness(
            {
              tenantId,
              actorId: "gateway_preflight",
              roles: [],
              channel: serverChannel,
              correlationId: tenantId,
            },
            moduleId
          );
          if (!result || result.ready !== true) {
            return false;
          }
          const registered = modules.get(moduleId);
          if (registered) {
            if (registered.status === "deprecated" || registered.lifecycleStatus === "suspended") {
              return false;
            }
            if (capability && !registered.capabilities.includes(capability)) {
              return false;
            }
          }
          return true;
        } catch {
          return false;
        }
      }
      if (options.activeModulesByTenant) {
        const mod = modules.get(moduleId);
        if (!mod || mod.status === "deprecated" || mod.lifecycleStatus === "suspended") {
          return false;
        }
        if (capability && !mod.capabilities.includes(capability)) {
          return false;
        }
        return options.activeModulesByTenant.get(tenantId)?.has(moduleId) === true;
      }
      // Explicit development-only demo fixture restricted strictly to org_demo + knowledge-assistant.
      if (
        !isProduction &&
        tenantId === "org_demo" &&
        moduleId === "knowledge-assistant"
      ) {
        const mod = modules.get(moduleId);
        return Boolean(
          mod &&
            mod.status !== "deprecated" &&
            mod.lifecycleStatus !== "suspended" &&
            (!capability || mod.capabilities.includes(capability))
        );
      }
      return false;
    },
    async isEntitled(tenantId, moduleId, capability) {
      if (options.entitlementService) {
        try {
          return (await options.entitlementService.isEntitled(tenantId, moduleId, capability)) === true;
        } catch {
          return false;
        }
      }
      if (options.entitledTenants) {
        return options.entitledTenants.has(tenantId);
      }
      if (useExplicitDevDemoFixtures) {
        return entitledTenants.has(tenantId);
      }
      return false;
    },
    async isIntegrationReady(tenantId, integrationId) {
      if (options.integrationReadiness) {
        try {
          return (await options.integrationReadiness.isIntegrationReady(tenantId, integrationId)) === true;
        } catch {
          return false;
        }
      }
      return false;
    },
  };

  const gateway = new RequestGateway<RawWebChannelEvent>({
    channelAdapter,
    channelVerifier: effectiveChannelVerifier,
    expectedChannel: serverChannel,
    identityAuthenticator: gatewayAuthenticator,
    classifier: options.intentClassifier ?? createDefaultIntentClassifier(),
    capabilityRegistry: options.capabilityRegistry ?? createDefaultCapabilityRegistry(),
    tenantResourceResolver: options.tenantResourceResolver,
    readiness,
    authorizationService,
    confidenceThreshold: options.confidenceThreshold,
    auditSink: options.auditSink,
    resolveBrand: options.brandResolver ?? (() => demoBrand),
    executionPort: {
      async execute(input: GatewayExecutionInput): Promise<GatewayExecutionOutput> {
        // Defense-in-depth: approval-required requests are non-executable in M1-06.
        if (input.preflight.requiresApproval) {
          throw new Error("approval_required_non_executable");
        }
        if (!input.preflight.routing?.workflowId) {
          throw new Error("routing_unavailable");
        }
        if (options.onGatewayExecute) {
          return options.onGatewayExecute(input);
        }
        const executionId = crypto.randomUUID();
        const now = new Date().toISOString();
        const execution: WorkflowExecution = {
          id: executionId,
          tenantId: input.tenantContext.tenantId,
          workflowId: input.preflight.routing.workflowId,
          status: "completed",
          currentStep: "demo-response",
          idempotencyKey: input.envelope.requestId,
          createdAt: now,
          updatedAt: now,
        };
        await workflowState.create(execution);
        if (options.onExecution) {
          await options.onExecution(input.tenantContext, execution);
        }
        const resolvedBrand = options.brandResolver?.(input.tenantContext.tenantId) ?? demoBrand;
        return {
          executionId,
          status: "accepted",
          message: `${resolvedBrand.assistantName}: Your request passed the demo entitlement and permission checks. Connect a knowledge retrieval adapter to provide grounded answers.`,
        };
      },
    },
  });

  const handleRequest = async (req: IncomingMessage, res: ServerResponse): Promise<void> => {
    const requestId = crypto.randomUUID();

    try {
      if (req.method === "GET" && req.url === "/health") {
        return json(res, 200, {
          status: "ok",
          mode: nodeEnv,
          persistence: "in-memory",
          identity: identityMode,
        });
      }

      if (req.method === "GET" && req.url === "/v1/health") {
        return json(res, 200, {
          status: "ok",
          mode: nodeEnv,
          persistence: "in-memory",
          durability: "ephemeral",
          identity: identityMode,
          channel: serverChannel,
        });
      }

      if (req.method !== "POST" || req.url !== "/v1/requests") {
        return json(
          res,
          404,
          createApiErrorEnvelope("resource_not_found", "Route not found.", requestId)
        );
      }

      let rawBodyText: string;
      try {
        rawBodyText = await readRawBodyText(req);
      } catch (error) {
        const issue =
          error instanceof Error && error.message === "request_body_too_large"
            ? "request_body_too_large"
            : "invalid_body";
        return json(
          res,
          400,
          createApiErrorEnvelope("validation_failed", "Invalid request body.", requestId, [{ issue }])
        );
      }

      const credential = extractBearerCredential(
        req.headers.authorization,
        identityProvider.isDevelopmentSimulator
      );
      const requestedInstallationRef = readUntrustedInstallationSelection(
        req.headers["x-niop-installation"]
      );

      const normalizedHeaders: Record<string, string | readonly string[] | undefined> = {};
      for (const [k, v] of Object.entries(req.headers)) {
        normalizedHeaders[k.toLowerCase()] = v;
      }

      // Pass exact signed wire bytes and headers only; WebChannelAdapter verifies HMAC BEFORE parsing
      // JSON and derives server-authoritative requestId, correlationId, and receivedAt.
      const outcome = await gateway.processRawEvent(
        {
          rawBodyText,
          headers: normalizedHeaders,
        },
        { credential, requestedInstallationRef }
      );

      if (outcome.status === "accepted") {
        const agentId = outcome.preflight.routing.agentId
          ? agents.get(outcome.preflight.routing.agentId)?.id
          : undefined;
        return json(res, outcome.httpStatus, {
          status: "accepted",
          requestId: outcome.requestId,
          correlationId: outcome.correlationId,
          executionId: outcome.executionId,
          auditRecorded: outcome.auditRecorded,
          message: outcome.response.message,
          ...(agentId ? { agent: agentId } : {}),
          checkedCapabilities: outcome.preflight.checkedCapabilities.map((c) => c.capability),
          checkedPermissions: outcome.preflight.checkedPermissions,
        });
      }

      if (outcome.status === "needs_clarification") {
        return json(res, outcome.httpStatus, {
          status: "needs_clarification",
          requestId: outcome.requestId,
          correlationId: outcome.correlationId,
          message: outcome.message,
        });
      }

      if (outcome.status === "approval_required") {
        return json(res, outcome.httpStatus, {
          status: "approval_required",
          requestId: outcome.requestId,
          correlationId: outcome.correlationId,
          reasonCode: outcome.reasonCode,
          requiresApproval: outcome.requiresApproval,
          policyIds: outcome.policyIds,
          obligations: outcome.obligations,
          checkedCapabilities: outcome.preflight.checkedCapabilities.map((c) => c.capability),
          checkedPermissions: outcome.preflight.checkedPermissions,
          message: outcome.message,
          error: outcome.errorEnvelope.error,
        });
      }

      // Post-auth authorization/preflight denials return branded denied status + error envelope.
      if (outcome.tenantId && outcome.httpStatus !== 500) {
        return json(res, outcome.httpStatus, {
          status: "denied",
          requestId: outcome.requestId,
          correlationId: outcome.correlationId,
          reasonCode: outcome.reasonCode,
          message: outcome.message,
          error: outcome.errorEnvelope.error,
        });
      }

      return json(res, outcome.httpStatus, outcome.errorEnvelope);
    } catch {
      return json(
        res,
        500,
        createApiErrorEnvelope("internal_error", "Internal request processing error.", requestId, [
          { issue: "internal_error" },
        ])
      );
    }
  };

  const server = createServer(handleRequest);
  const shutdown = async (): Promise<void> => {
    await storageComposition.shutdown();
    await new Promise<void>((resolve) => {
      if (!server.listening) {
        resolve();
        return;
      }
      server.close(() => resolve());
    });
  };
  return {
    server,
    handleRequest,
    workflowState,
    identityMode,
    storage: storageComposition.services.storage,
    background: storageComposition.services.background,
    storageServices: storageComposition.services,
    shutdown,
  };
}

function isExecutedDirectly(): boolean {
  const entry = process.argv[1];
  if (!entry) return false;
  return import.meta.url === pathToFileURL(path.resolve(entry)).href;
}

if (isExecutedDirectly()) {
  const { server, identityMode } = createNiopApiApp({
    channelSigningSecret: process.env.NIOP_WEB_CHANNEL_SECRET,
  });
  server.listen(DEFAULT_PORT, () => {
    console.log(`NIOP API development server listening on ${DEFAULT_PORT} (identity=${identityMode})`);
  });
}
