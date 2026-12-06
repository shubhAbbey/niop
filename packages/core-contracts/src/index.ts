export type Identifier = string;
export type RiskLevel = "read" | "reversible_write" | "high_impact";

export interface TenantContext {
  tenantId: Identifier;
  actorId: Identifier;
  roles: string[];
  channel: string;
  correlationId: Identifier;
}

export interface IncomingRequest {
  requestId: Identifier;
  channel: string;
  externalActorRef: string;
  installationRef: string;
  text: string;
  receivedAt: string;
  replyRef?: string;
}

export interface CapabilityRequirement {
  moduleId: string;
  capability: string;
}

export interface AuthorizationDecision {
  allowed: boolean;
  reason: string;
  policyIds: string[];
}

export interface ModuleManifest {
  id: string;
  version: string;
  name: string;
  description: string;
  capabilities: string[];
  requiredPermissions: string[];
  requiredIntegrations: string[];
  status: "draft" | "approved" | "deprecated";
}

export interface AgentManifest {
  id: string;
  version: string;
  name: string;
  capabilities: string[];
  requiredPermissions: string[];
  allowedToolIds: string[];
  inputSchemaId: string;
  outputSchemaId: string;
  maxExecutionMs: number;
}

export interface ToolDefinition {
  id: string;
  version: string;
  permission: string;
  risk: RiskLevel;
  requiresApproval: boolean;
}

export interface WorkflowDefinition<TInput = unknown> {
  id: string;
  version: string;
  requiredCapabilities: CapabilityRequirement[];
  input: TInput;
}

export interface OrganizationBrand {
  organizationName: string;
  assistantName: string;
  logoUrl?: string;
}

export interface PlatformResult {
  requestId: string;
  status: "completed" | "denied" | "accepted";
  message: string;
  organizationName: string;
}
