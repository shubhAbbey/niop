/**
 * Product-agnostic core domain, identity, authorization, extension, workflow,
 * API, and observability contracts for the reusable NAVOSYS platform foundation.
 *
 * Foundation packages must remain free of product-specific business entities.
 */

export type Identifier = string;
export type IsoTimestamp = string;
export type VersionToken = number;
export type RiskLevel = "read" | "reversible_write" | "high_impact";

export interface CommonEntityFields {
  readonly id: Identifier;
  readonly tenantId?: Identifier;
  readonly createdAt: IsoTimestamp;
  readonly updatedAt: IsoTimestamp;
  readonly version?: VersionToken;
  readonly createdBy?: Identifier;
  readonly metadata?: Readonly<Record<string, unknown>>;
}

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
  receivedAt: IsoTimestamp;
  replyRef?: string;
}

/**
 * Channel-neutral normalized inbound envelope produced after channel verification.
 * Caller-supplied security claims (tenantId, actorId, roles, permissions,
 * entitlements, approval flags) are never trusted here.
 */
export interface RequestEnvelope {
  readonly requestId: Identifier;
  readonly channel: string;
  readonly externalActorRef: string;
  readonly installationRef: string;
  readonly text: string;
  readonly attachmentRefs: readonly Identifier[];
  readonly locale?: string;
  readonly replyRef?: string;
  readonly clientRequestId?: string;
  readonly receivedAt: IsoTimestamp;
  readonly correlationId: Identifier;
}

export interface ChannelVerificationResult {
  readonly verified: boolean;
  readonly reasonCode?: string;
  readonly eventId?: string;
}

export interface ChannelAdapterPort<TRawEvent = unknown> {
  readonly channelId: string;
  verifyAndNormalize(rawEvent: TRawEvent): Promise<{
    verification: ChannelVerificationResult;
    envelope?: RequestEnvelope;
  }>;
}

export const FORBIDDEN_REQUEST_SECURITY_FIELDS = [
  "tenantId",
  "actorId",
  "roles",
  "permissions",
  "entitlements",
  "isApproved",
  "authorizationDecision",
] as const;

/**
 * Returns any forbidden trust-boundary fields present on an untrusted caller payload.
 */
export function findForbiddenSecurityFields(payload: unknown): string[] {
  if (typeof payload !== "object" || payload === null || Array.isArray(payload)) {
    return [];
  }
  const record = payload as Record<string, unknown>;
  return FORBIDDEN_REQUEST_SECURITY_FIELDS.filter((field) => field in record);
}

// ---------------------------------------------------------------------------
// Identity, session, membership, and tenant resolution ports (provider-neutral)
// ---------------------------------------------------------------------------

export type IdentityStatus = "invited" | "active" | "suspended" | "deactivated";
export type TenantMembershipStatus = "invited" | "active" | "suspended" | "removed";
export type MfaAssuranceStatus = "none" | "verified" | "required_unverified";

export interface Principal {
  readonly actorId: Identifier;
  readonly subject: string;
  readonly provider: string;
  readonly status: IdentityStatus;
  readonly displayName?: string;
  readonly email?: string;
  readonly mfaStatus: MfaAssuranceStatus;
}

export interface ExternalIdentity {
  readonly id: Identifier;
  readonly provider: string;
  readonly providerSubject: string;
  readonly actorId: Identifier;
  readonly tenantInstallationId: Identifier;
  readonly verifiedAt: IsoTimestamp;
  readonly status: "active" | "revoked";
}

export interface TenantMembership {
  readonly tenantId: Identifier;
  readonly userId: Identifier;
  readonly status: TenantMembershipStatus;
  readonly joinedAt: IsoTimestamp;
  readonly leftAt?: IsoTimestamp;
}

export interface SessionRecord {
  readonly sessionId: Identifier;
  readonly actorId: Identifier;
  readonly tenantId?: Identifier;
  readonly issuedAt: IsoTimestamp;
  readonly expiresAt: IsoTimestamp;
  readonly revokedAt?: IsoTimestamp;
}

export interface IdentityCredentialInput {
  readonly mode: "bearer_token" | "session_id" | "channel_assertion" | "dev_simulator";
  readonly tokenOrRef: string;
  readonly installationRef?: string;
}

export interface IdentityProviderPort {
  readonly providerId: string;
  readonly isDevelopmentSimulator: boolean;
  verifyCredential(input: IdentityCredentialInput): Promise<{ verified: boolean; reasonCode?: string }>;
  resolvePrincipal(input: IdentityCredentialInput): Promise<Principal | undefined>;
}

export interface SessionManagerPort {
  create(principal: Principal, tenantId?: Identifier): Promise<SessionRecord>;
  refresh(sessionId: Identifier): Promise<SessionRecord | undefined>;
  revoke(sessionId: Identifier, reason: string): Promise<void>;
}

export interface ExternalIdentityResolverPort {
  resolve(provider: string, providerSubject: string, installationRef: string): Promise<ExternalIdentity | undefined>;
}

export interface TenantContextResolverPort {
  resolve(principal: Principal, installationRef: string, correlationId: Identifier): Promise<TenantContext | undefined>;
}

export interface MfaStatusProviderPort {
  getAssurance(principal: Principal): Promise<MfaAssuranceStatus>;
}

// ---------------------------------------------------------------------------
// Authorization, policy, and entitlement contracts
// ---------------------------------------------------------------------------

export interface CapabilityRequirement {
  moduleId: string;
  capability: string;
}

export interface AuthorizationDecision {
  allowed: boolean;
  reason: string;
  policyIds: string[];
  reasonCode?: string;
  obligations?: string[];
  requiresApproval?: boolean;
}

export interface RevisionFencedAuthorizationDecision extends AuthorizationDecision {
  readonly authRevision?: number;
}

export interface SyncAuthorizationFencingOracle {
  getAuthRevisionSync(): number;
  hasPendingAuthMutationsSync(): boolean;
  isDecisionCurrentSync(input: {
    readonly context: PolicyEvaluationContext;
    readonly decisionRevision: number;
  }): { readonly valid: true } | { readonly valid: false; readonly reasonCode: string };
}

export interface SyncIdentityFencingOracle {
  getIdentityRevisionSync(actorId?: Identifier): number;
  getDeactivationGenerationSync(actorId: Identifier): number;
  hasPendingIdentityMutationsSync(actorId?: Identifier): boolean;
  verifyAuthoritativeDirectoryBindingSync?(directory: object, resolveLivePrincipalFn: unknown): boolean;
  verifyLiveIdentitySync(input: {
    readonly actorId: Identifier;
    readonly tenantId: Identifier;
    readonly provisionedSubject?: string;
    readonly provisionedProvider?: string;
    readonly provisionedEpoch: number;
    readonly expectedIdentityRevision: number;
  }):
    | { readonly valid: true; readonly principal: Principal; readonly membershipStatus: TenantMembershipStatus }
    | { readonly valid: false; readonly reasonCode: string };
}

export interface PolicyEvaluationContext {
  readonly tenantContext: TenantContext;
  readonly action: string;
  readonly resourceType?: string;
  readonly resourceId?: Identifier;
  readonly resourceTenantId: Identifier;
  readonly riskLevel?: RiskLevel;
  readonly mfaAssurance?: MfaAssuranceStatus;
  readonly requestedBy?: Identifier;
  readonly targetScopeType?: RoleAssignmentScopeType;
  readonly targetScopeId?: Identifier;
  readonly attributes?: Readonly<Record<string, unknown>>;
}

export type RoleScope = "platform" | "tenant" | "module";
export type RoleStatus = "active" | "deprecated";
export type RoleAssignmentScopeType = "platform" | "tenant" | "module" | "resource";

export interface RoleDefinition {
  readonly id: Identifier;
  readonly scope: RoleScope;
  readonly tenantId?: Identifier;
  readonly name: string;
  readonly description: string;
  readonly isSystem: boolean;
  readonly status: RoleStatus;
}

export interface PermissionDefinition {
  readonly id: string;
  readonly resource: string;
  readonly action: string;
  readonly description: string;
  readonly scopeRules?: readonly RoleAssignmentScopeType[];
}

export interface RolePermission {
  readonly roleId: Identifier;
  readonly permissionId: string;
  readonly resourceTypeScope?: string;
}

export interface RoleAssignment {
  readonly id: Identifier;
  readonly tenantId?: Identifier;
  readonly userId: Identifier;
  readonly roleId: Identifier;
  readonly scopeType: RoleAssignmentScopeType;
  readonly scopeId?: Identifier;
  readonly assignedBy: Identifier;
  readonly assignedAt: IsoTimestamp;
  readonly expiresAt?: IsoTimestamp;
  readonly revokedAt?: IsoTimestamp;
}

export interface PolicyRule {
  readonly id: string;
  readonly effect: "allow" | "deny" | "require_approval";
  readonly actions?: readonly string[];
  readonly resourceTypes?: readonly string[];
  readonly riskLevels?: readonly RiskLevel[];
  readonly channels?: readonly string[];
  readonly requireMfaForRoles?: readonly string[];
  readonly obligations?: readonly string[];
  readonly reason?: string;
}

export interface PolicyEvaluatorPort {
  evaluate(input: PolicyEvaluationContext): Promise<AuthorizationDecision>;
}

export interface AuthorizationServicePort {
  authorize(input: PolicyEvaluationContext): Promise<AuthorizationDecision>;
}

export interface FencedAuthorizationServicePort extends AuthorizationServicePort {
  authorizeWithRevision?(input: PolicyEvaluationContext): Promise<RevisionFencedAuthorizationDecision>;
  getSyncFencingOracle?(): SyncAuthorizationFencingOracle;
}

export type EntitlementStatus =
  | "requested"
  | "under_review"
  | "approved"
  | "provisioning"
  | "enabled"
  | "suspended"
  | "rejected"
  | "revoked"
  | "expired"
  | "cancelled";

export interface TenantModuleEntitlement {
  readonly id: Identifier;
  readonly tenantId: Identifier;
  readonly moduleId: string;
  readonly moduleVersionConstraint?: string;
  readonly status: EntitlementStatus;
  readonly grantedCapabilities: readonly string[];
  readonly approvedBy?: Identifier;
  readonly validFrom?: IsoTimestamp;
  readonly validUntil?: IsoTimestamp;
}

export interface EntitlementServicePort {
  isEntitled(tenantId: Identifier, moduleId: string, capability: string): Promise<boolean>;
  getEntitlement(tenantId: Identifier, moduleId: string): Promise<TenantModuleEntitlement | undefined>;
}

// ---------------------------------------------------------------------------
// Extension, module, agent, tool, workflow, and approval contracts
// ---------------------------------------------------------------------------

export type ExtensionLifecycleStatus = "draft" | "pending_review" | "approved" | "enabled" | "suspended" | "deprecated";
export type ModuleLifecycleStatus = "draft" | "pending_review" | "approved" | "enabled" | "suspended" | "deprecated";
export type AgentLifecycleStatus = "draft" | "approved" | "deprecated";
export type WorkflowLifecycleStatus = "design" | "draft" | "approved" | "deprecated";

export interface PackageDependency {
  readonly id: string;
  readonly range: string;
}

export interface ModuleManifest {
  id: string;
  version: string;
  name: string;
  displayName?: string;
  description: string;
  capabilities: string[];
  requiredPermissions: string[];
  requiredIntegrations: string[];
  requiredPackages?: PackageDependency[];
  requiredAgents?: string[];
  requiredWorkflows?: string[];
  configSchemaRef?: string;
  healthCheckRef?: string;
  status: "draft" | "approved" | "deprecated";
  lifecycleStatus?: ModuleLifecycleStatus;
  manifestDigest?: string;
}

export interface AgentManifest {
  id: string;
  version: string;
  name: string;
  purpose?: string;
  description?: string;
  capabilities: string[];
  requiredPermissions: string[];
  allowedToolIds: string[];
  inputSchemaId: string;
  outputSchemaId: string;
  modelProfileRef?: string;
  promptId?: string;
  promptVersion?: string;
  maxExecutionMs: number;
  maxInputBytes?: number;
  maxOutputBytes?: number;
  maxTokens?: number;
  concurrencyBudget?: number;
  evaluationSuiteRef?: string;
  status?: AgentLifecycleStatus;
}

export type ToolSideEffectClass = "none" | "reversible" | "irreversible";
export type ToolIdempotencyMode = "none" | "key_required" | "reconciled";

export interface ToolApprovalPolicy {
  readonly required: boolean;
  readonly allowSelfApproval: boolean;
  readonly approverRoles?: readonly string[];
  readonly maxApprovalAgeSeconds?: number;
}

export interface ToolDefinition {
  id: string;
  version: string;
  permission: string;
  risk: RiskLevel;
  requiresApproval: boolean;
  inputSchemaRef?: string;
  outputSchemaRef?: string;
  requiredCapability?: string;
  sideEffectClass?: ToolSideEffectClass;
  approvalPolicy?: ToolApprovalPolicy;
  timeoutMs?: number;
  idempotencyMode?: ToolIdempotencyMode;
  adapterRef?: string;
  lifecycleStatus?: ExtensionLifecycleStatus;
}

export type WorkflowStepType =
  | "condition"
  | "transform"
  | "agent"
  | "tool"
  | "approval"
  | "wait"
  | "notification"
  | "human_task"
  | "end";

export interface WorkflowStepDefinition {
  readonly id: string;
  readonly type: WorkflowStepType;
  readonly name?: string;
  readonly targetRef?: string;
}

export interface WorkflowTransitionDefinition {
  readonly from: string;
  readonly to: string;
  readonly condition?: string;
}

export interface WorkflowDefinition<TInput = unknown> {
  id: string;
  version: string;
  requiredCapabilities: CapabilityRequirement[];
  input: TInput;
  inputSchemaRef?: string;
  outputSchemaRef?: string;
  steps?: Array<string | WorkflowStepDefinition>;
  transitions?: WorkflowTransitionDefinition[];
  requiredPermissions?: string[];
  highImpactActionsRequireApproval?: boolean;
  status?: WorkflowLifecycleStatus;
  definitionDigest?: string;
}

export type ApprovalStatus = "pending" | "approved" | "rejected" | "expired" | "cancelled";
export type ApprovalDecisionAction = "approve" | "reject";

export interface ApprovalRequest {
  readonly id: Identifier;
  readonly tenantId: Identifier;
  readonly executionId: Identifier;
  readonly actionRef: string;
  readonly actionDigest: string;
  readonly requestedBy: Identifier;
  readonly assignedApproverIds: readonly Identifier[];
  readonly status: ApprovalStatus;
  readonly expiresAt: IsoTimestamp;
  readonly version: VersionToken;
  readonly reason?: string;
  readonly decidedBy?: Identifier;
  readonly decidedAt?: IsoTimestamp;
  readonly decisionComment?: string;
}

export interface ApprovalDecisionRequest {
  readonly approvalId: Identifier;
  readonly decision: ApprovalDecisionAction;
  readonly comment?: string;
  readonly expectedVersion: VersionToken;
}

export interface ApprovalPolicyPort {
  requiresHumanApproval(tool: ToolDefinition, context: TenantContext): Promise<boolean>;
}

export interface ApprovalServicePort {
  createRequest(input: Omit<ApprovalRequest, "status" | "version" | "decidedBy" | "decidedAt" | "decisionComment">): Promise<ApprovalRequest>;
  decide(tenantContext: TenantContext, decision: ApprovalDecisionRequest): Promise<ApprovalRequest>;
  verifyForExecution(tenantId: Identifier, approvalId: Identifier, expectedActionDigest: string): Promise<{ valid: boolean; reasonCode?: string }>;
}

export interface ToolRegistryPort {
  register(tool: ToolDefinition): void;
  get(toolId: string): ToolDefinition | undefined;
}

export interface ToolExecutionRequest {
  readonly tenantContext: TenantContext;
  readonly executionId: Identifier;
  readonly toolId: string;
  readonly input: unknown;
  readonly idempotencyKey: string;
  readonly approvalRequestId?: Identifier;
}

export interface ToolExecutionResult {
  readonly status: "succeeded" | "denied" | "approval_required" | "failed";
  readonly mode?: "live" | "mock";
  readonly output?: unknown;
  readonly reasonCode?: string;
}

export interface ToolExecutionBrokerPort {
  execute(request: ToolExecutionRequest): Promise<ToolExecutionResult>;
}

// ---------------------------------------------------------------------------
// API envelope, pagination, branding, audit, usage, and notifications
// ---------------------------------------------------------------------------

export type ApiErrorCode =
  | "authentication_required"
  | "tenant_context_missing"
  | "membership_inactive"
  | "permission_denied"
  | "capability_not_enabled"
  | "module_suspended"
  | "dependency_unavailable"
  | "approval_required"
  | "approval_expired"
  | "approval_invalidated"
  | "idempotency_conflict"
  | "rate_limited"
  | "validation_failed"
  | "resource_not_found"
  | "version_conflict"
  | "provider_unavailable"
  | "internal_error";

export interface ApiErrorDetail {
  readonly field?: string;
  readonly issue: string;
}

export interface ApiErrorEnvelope {
  readonly error: {
    readonly code: ApiErrorCode;
    readonly message: string;
    readonly correlationId: Identifier;
    readonly details: readonly ApiErrorDetail[];
  };
}

export function createApiErrorEnvelope(
  code: ApiErrorCode,
  message: string,
  correlationId: Identifier,
  details: readonly ApiErrorDetail[] = []
): ApiErrorEnvelope {
  return {
    error: {
      code,
      message,
      correlationId,
      details: [...details],
    },
  };
}

export interface CursorPageQuery {
  readonly cursor?: string;
  readonly limit?: number;
}

export interface CursorPageResult<T> {
  readonly items: readonly T[];
  readonly nextCursor?: string;
}

export const DEFAULT_PAGE_LIMIT = 25;
export const MAX_PAGE_LIMIT = 100;

/**
 * Clamps cursor pagination page size to specification bounds (default 25, max 100).
 */
export function normalizeCursorLimit(limit?: number): number {
  if (limit === undefined || !Number.isFinite(limit)) {
    return DEFAULT_PAGE_LIMIT;
  }
  const integer = Math.trunc(limit);
  if (integer < 1) {
    return 1;
  }
  return Math.min(integer, MAX_PAGE_LIMIT);
}

export interface BrandTemplates {
  readonly accepted?: string;
  readonly completed?: string;
  readonly denied?: string;
  readonly disabled?: string;
  readonly approvalRequested?: string;
  readonly approved?: string;
  readonly rejected?: string;
  readonly expired?: string;
  readonly failed?: string;
}

export interface OrganizationBrand {
  organizationName: string;
  assistantName: string;
  logoUrl?: string;
  templates?: BrandTemplates;
}

export interface PlatformResult {
  requestId: string;
  status: "completed" | "denied" | "accepted";
  message: string;
  organizationName: string;
}

export type AuditOutcome = "allowed" | "denied" | "succeeded" | "failed";

export interface AuditEvent {
  readonly id: Identifier;
  readonly tenantId?: Identifier;
  readonly actorId?: Identifier;
  readonly action: string;
  readonly resourceType: string;
  readonly resourceId?: Identifier;
  readonly outcome: AuditOutcome;
  readonly reasonCode?: string;
  readonly correlationId: Identifier;
  readonly occurredAt: IsoTimestamp;
  readonly metadataAllowlist: Readonly<Record<string, string | number | boolean>>;
}

export interface AuditSinkPort {
  record(event: AuditEvent): Promise<void>;
}

export interface UsageEvent {
  readonly id: Identifier;
  readonly tenantId: Identifier;
  readonly actorId?: Identifier;
  readonly category: string;
  readonly provider?: string;
  readonly model?: string;
  readonly units: number;
  readonly estimatedCost?: number;
  readonly currency?: string;
  readonly executionId?: Identifier;
  readonly occurredAt: IsoTimestamp;
  readonly dimensionsAllowlist: Readonly<Record<string, string | number | boolean>>;
}

export interface UsageMeterPort {
  record(event: UsageEvent): Promise<void>;
}

export interface NotificationPayload {
  readonly tenantId: Identifier;
  readonly recipientRef: string;
  readonly channel: string;
  readonly templateKey: keyof BrandTemplates;
  readonly subject?: string;
  readonly body: string;
  readonly correlationId: Identifier;
}

export interface NotificationDeliveryResult {
  readonly accepted: boolean;
  readonly mode: "live" | "mock";
  readonly deliveryId?: Identifier;
  readonly reason?: string;
}

export interface NotificationProviderPort {
  readonly providerId: string;
  readonly mode: "live" | "mock";
  send(payload: NotificationPayload): Promise<NotificationDeliveryResult>;
}
