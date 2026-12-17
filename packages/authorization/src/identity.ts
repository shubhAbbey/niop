import crypto from "node:crypto";
import type {
  ApiErrorCode,
  ExternalIdentity,
  ExternalIdentityResolverPort,
  Identifier,
  IdentityCredentialInput,
  IdentityProviderPort,
  IdentityStatus,
  IsoTimestamp,
  MfaAssuranceStatus,
  MfaStatusProviderPort,
  Principal,
  SessionManagerPort,
  SessionRecord,
  SyncIdentityFencingOracle,
  TenantContext,
  TenantContextResolverPort,
  TenantMembership,
  TenantMembershipStatus,
} from "@niop/core-contracts";
import {
  claimVerifiedAssignRoleActorRegistrar,
  type AssignRoleActorContext,
} from "./trusted-context.js";

interface VerifiedAuthenticationSnapshot {
  readonly actorId: Identifier;
  readonly tenantId: Identifier;
  readonly roles: readonly string[];
  readonly channel: string;
  readonly correlationId: Identifier;
  readonly provider: string;
  readonly subject: string;
  readonly externalIdentityId: Identifier;
  readonly tenantInstallationId: Identifier;
  readonly mfaStatus: MfaAssuranceStatus;
}

export interface VerifiedRuntimeTenantContext {
  readonly tenantContext: TenantContext;
  readonly provider: string;
  readonly subject: string;
  readonly externalIdentityId: Identifier;
  readonly tenantInstallationId: Identifier;
  readonly mfaStatus: MfaAssuranceStatus;
}

const verifiedAuthenticationResults = new WeakMap<object, VerifiedAuthenticationSnapshot>();
const mintAssignRoleActorContext = claimVerifiedAssignRoleActorRegistrar();

function isNonEmptyTrimmedString(value: unknown): value is string {
  return typeof value === "string" && value.trim().length > 0;
}

function sealVerifiedAuthenticationResult(
  result: Extract<IdentityAuthenticationResult, { authenticated: true }>
): void {
  if (
    result.principal.status !== "active" ||
    result.externalIdentity.status !== "active" ||
    !isNonEmptyTrimmedString(result.principal.actorId) ||
    !isNonEmptyTrimmedString(result.principal.provider) ||
    !isNonEmptyTrimmedString(result.principal.subject) ||
    !isNonEmptyTrimmedString(result.externalIdentity.id) ||
    result.externalIdentity.actorId !== result.principal.actorId ||
    result.externalIdentity.provider !== result.principal.provider ||
    result.externalIdentity.providerSubject !== result.principal.subject ||
    !isNonEmptyTrimmedString(result.externalIdentity.tenantInstallationId) ||
    !isNonEmptyTrimmedString(result.tenantContext.actorId) ||
    result.tenantContext.actorId !== result.principal.actorId ||
    !isNonEmptyTrimmedString(result.tenantContext.tenantId) ||
    !isNonEmptyTrimmedString(result.tenantContext.channel) ||
    !isNonEmptyTrimmedString(result.tenantContext.correlationId) ||
    !Array.isArray(result.tenantContext.roles) ||
    result.tenantContext.roles.some((r) => !isNonEmptyTrimmedString(r) || r !== r.trim())
  ) {
    throw new Error("untrusted_authentication_context");
  }

  verifiedAuthenticationResults.set(
    result,
    Object.freeze({
      actorId: result.tenantContext.actorId,
      tenantId: result.tenantContext.tenantId,
      roles: Object.freeze([...result.tenantContext.roles]),
      channel: result.tenantContext.channel,
      correlationId: result.tenantContext.correlationId,
      provider: result.principal.provider,
      subject: result.principal.subject,
      externalIdentityId: result.externalIdentity.id,
      tenantInstallationId: result.externalIdentity.tenantInstallationId,
      mfaStatus: result.mfaStatus,
    })
  );
}

export type IdentityResolutionReasonCode =
  | "authentication_required"
  | "invalid_credential"
  | "principal_not_found"
  | "principal_inactive"
  | "external_identity_not_found"
  | "external_identity_revoked"
  | "external_identity_actor_mismatch"
  | "installation_mapping_missing"
  | "untrusted_installation_selection"
  | "tenant_mapping_ambiguous"
  | "membership_missing"
  | "membership_inactive"
  | "dev_simulator_blocked_in_production"
  | "provider_unavailable";

export function mapIdentityReasonToApiErrorCode(reason: IdentityResolutionReasonCode): ApiErrorCode {
  switch (reason) {
    case "authentication_required":
    case "invalid_credential":
    case "principal_not_found":
    case "principal_inactive":
    case "dev_simulator_blocked_in_production":
      return "authentication_required";
    case "membership_missing":
    case "membership_inactive":
      return "membership_inactive";
    case "external_identity_not_found":
    case "external_identity_revoked":
    case "external_identity_actor_mismatch":
    case "installation_mapping_missing":
    case "untrusted_installation_selection":
    case "tenant_mapping_ambiguous":
      return "tenant_context_missing";
    case "provider_unavailable":
      return "provider_unavailable";
  }
}

export interface SimulatorGuardOptions {
  readonly nodeEnv?: string;
  readonly authMode?: string;
  readonly provider?: Pick<IdentityProviderPort, "isDevelopmentSimulator">;
}

/**
 * Fails closed at startup if a development identity simulator is configured or
 * active when NODE_ENV=production.
 */
export function assertDevelopmentSimulatorAllowed(options: SimulatorGuardOptions): void {
  const env = (options.nodeEnv ?? process.env.NODE_ENV ?? "development").trim().toLowerCase();
  const mode = (options.authMode ?? "").trim().toLowerCase();
  if (env !== "production") {
    return;
  }
  if (mode === "development" || mode === "dev_simulator" || options.provider?.isDevelopmentSimulator) {
    throw new Error("dev_simulator_blocked_in_production");
  }
  if (!options.provider) {
    throw new Error("identity_provider_required_in_production");
  }
}

export interface DevSimulatorFixtureEntry {
  readonly token: string;
  readonly principal: Principal;
}

const DEFAULT_DEV_FIXTURES: readonly DevSimulatorFixtureEntry[] = [
  {
    token: "dev-sim-user-demo",
    principal: {
      actorId: "user_demo",
      subject: "sim-user-demo",
      provider: "dev-simulator",
      status: "active",
      displayName: "Demo User",
      mfaStatus: "none",
    },
  },
];

/**
 * Controlled local-development-only identity simulator.
 * Uses fixed fixtures, never allows caller-chosen actors/tenants, and refuses
 * to verify or resolve principals when NODE_ENV=production.
 */
export class DevelopmentSimulatorIdentityProvider implements IdentityProviderPort {
  readonly providerId = "dev-simulator";
  readonly isDevelopmentSimulator = true;
  private readonly fixturesByToken = new Map<string, Principal>();
  private readonly getNodeEnv: () => string | undefined;

  constructor(
    fixtures: readonly DevSimulatorFixtureEntry[] = DEFAULT_DEV_FIXTURES,
    getNodeEnv: () => string | undefined = () => process.env.NODE_ENV
  ) {
    this.getNodeEnv = getNodeEnv;
    for (const entry of fixtures) {
      if (!entry.token.trim() || !entry.principal.actorId.trim() || !entry.principal.subject.trim()) {
        throw new Error("invalid_dev_simulator_fixture");
      }
      this.fixturesByToken.set(entry.token, structuredClone(entry.principal));
    }
  }

  private isProductionMode(): boolean {
    return (this.getNodeEnv() ?? "development").trim().toLowerCase() === "production";
  }

  async verifyCredential(input: IdentityCredentialInput): Promise<{ verified: boolean; reasonCode?: string }> {
    if (this.isProductionMode()) {
      return { verified: false, reasonCode: "dev_simulator_blocked_in_production" };
    }
    if (!input || (input.mode !== "dev_simulator" && input.mode !== "bearer_token")) {
      return { verified: false, reasonCode: "invalid_credential" };
    }
    if (!input.tokenOrRef.trim() || !this.fixturesByToken.has(input.tokenOrRef)) {
      return { verified: false, reasonCode: "invalid_credential" };
    }
    return { verified: true };
  }

  async resolvePrincipal(input: IdentityCredentialInput): Promise<Principal | undefined> {
    const check = await this.verifyCredential(input);
    if (!check.verified) {
      return undefined;
    }
    const principal = this.fixturesByToken.get(input.tokenOrRef);
    return principal ? structuredClone(principal) : undefined;
  }
}

export interface TokenVerificationResult {
  readonly verified: boolean;
  readonly subject?: string;
  readonly reasonCode?: string;
}

export interface CredentialVerifierPort {
  verify(input: IdentityCredentialInput): Promise<TokenVerificationResult>;
}

/**
 * Provider-neutral identity adapter separating credential verification from
 * principal resolution without coupling to a specific IdP vendor.
 */
export class ProviderNeutralIdentityProvider implements IdentityProviderPort {
  readonly isDevelopmentSimulator = false;

  constructor(
    readonly providerId: string,
    private readonly verifier: CredentialVerifierPort,
    private readonly lookupPrincipalBySubject: (providerId: string, subject: string) => Promise<Principal | undefined>
  ) {
    if (!providerId.trim()) {
      throw new Error("identity_provider_id_required");
    }
  }

  async verifyCredential(input: IdentityCredentialInput): Promise<{ verified: boolean; reasonCode?: string }> {
    if (!input || !input.tokenOrRef.trim()) {
      return { verified: false, reasonCode: "authentication_required" };
    }
    const result = await this.verifier.verify(input);
    if (!result.verified || !result.subject?.trim()) {
      return { verified: false, reasonCode: result.reasonCode ?? "invalid_credential" };
    }
    return { verified: true };
  }

  async resolvePrincipal(input: IdentityCredentialInput): Promise<Principal | undefined> {
    if (!input || !input.tokenOrRef.trim()) {
      return undefined;
    }
    const verification = await this.verifier.verify(input);
    if (!verification.verified || !verification.subject?.trim()) {
      return undefined;
    }
    const principal = await this.lookupPrincipalBySubject(this.providerId, verification.subject);
    return principal ? structuredClone(principal) : undefined;
  }
}

export class InMemoryExternalIdentityResolver implements ExternalIdentityResolverPort {
  private readonly records = new Map<string, ExternalIdentity>();

  constructor(initialRecords: readonly ExternalIdentity[] = []) {
    for (const record of initialRecords) {
      this.register(record);
    }
  }

  private compositeKey(provider: string, providerSubject: string, installationRef: string): string {
    return `${provider}::${providerSubject}::${installationRef}`;
  }

  register(record: ExternalIdentity): void {
    if (
      !record.id.trim() ||
      !record.provider.trim() ||
      !record.providerSubject.trim() ||
      !record.actorId.trim() ||
      !record.tenantInstallationId.trim()
    ) {
      throw new Error("invalid_external_identity");
    }
    const key = this.compositeKey(record.provider, record.providerSubject, record.tenantInstallationId);
    if (this.records.has(key)) {
      throw new Error("duplicate_external_identity");
    }
    this.records.set(key, structuredClone(record));
  }

  async resolve(
    provider: string,
    providerSubject: string,
    installationRef: string
  ): Promise<ExternalIdentity | undefined> {
    if (!provider.trim() || !providerSubject.trim() || !installationRef.trim()) {
      return undefined;
    }
    const record = this.records.get(this.compositeKey(provider, providerSubject, installationRef));
    return record ? structuredClone(record) : undefined;
  }
}

export interface InstallationTenantMapping {
  readonly installationRef: string;
  readonly tenantId: Identifier;
  readonly status: "active" | "suspended";
}

export type TenantResolutionOutcome =
  | { readonly ok: true; readonly context: TenantContext }
  | { readonly ok: false; readonly reasonCode: IdentityResolutionReasonCode };

export interface DetailedTenantContextResolverPort extends TenantContextResolverPort {
  resolveDetailed(
    principal: Principal,
    installationRef: string,
    correlationId: Identifier,
    channel: string
  ): Promise<TenantResolutionOutcome>;
}

export interface TenantContextResolverConfig {
  readonly installations: readonly InstallationTenantMapping[];
  readonly memberships: readonly TenantMembership[];
  readonly serverAssignedRoles?: readonly string[];
}

/**
 * Resolves a trusted, server-derived TenantContext from verified principal,
 * installation mapping, and active tenant membership. Fails closed on missing,
 * inactive, or ambiguous mappings.
 */
export class TrustedTenantContextResolver implements DetailedTenantContextResolverPort {
  private readonly installations: readonly InstallationTenantMapping[];
  private readonly memberships: readonly TenantMembership[];
  private readonly serverAssignedRoles: readonly string[];

  constructor(config: TenantContextResolverConfig) {
    this.installations = config.installations.map((item) => structuredClone(item));
    this.memberships = config.memberships.map((item) => structuredClone(item));
    this.serverAssignedRoles = [...(config.serverAssignedRoles ?? [])];
  }

  async resolve(
    principal: Principal,
    installationRef: string,
    correlationId: Identifier
  ): Promise<TenantContext | undefined> {
    const outcome = await this.resolveDetailed(principal, installationRef, correlationId, "web");
    return outcome.ok ? outcome.context : undefined;
  }

  async resolveDetailed(
    principal: Principal,
    installationRef: string,
    correlationId: Identifier,
    channel: string
  ): Promise<TenantResolutionOutcome> {
    if (!principal || principal.status !== "active") {
      return { ok: false, reasonCode: "principal_inactive" };
    }
    if (!installationRef.trim()) {
      return { ok: false, reasonCode: "installation_mapping_missing" };
    }

    const matchingInstallations = this.installations.filter(
      (item) => item.installationRef === installationRef
    );
    if (matchingInstallations.length === 0) {
      return { ok: false, reasonCode: "installation_mapping_missing" };
    }
    if (matchingInstallations.length > 1) {
      return { ok: false, reasonCode: "tenant_mapping_ambiguous" };
    }

    const installation = matchingInstallations[0];
    if (installation.status !== "active") {
      return { ok: false, reasonCode: "installation_mapping_missing" };
    }

    const matchingMemberships = this.memberships.filter(
      (item) => item.tenantId === installation.tenantId && item.userId === principal.actorId
    );
    if (matchingMemberships.length === 0) {
      return { ok: false, reasonCode: "membership_missing" };
    }
    if (matchingMemberships.length > 1) {
      return { ok: false, reasonCode: "tenant_mapping_ambiguous" };
    }

    const membership = matchingMemberships[0];
    if (membership.status !== "active") {
      return { ok: false, reasonCode: "membership_inactive" };
    }

    return {
      ok: true,
      context: {
        tenantId: installation.tenantId,
        actorId: principal.actorId,
        roles: [...this.serverAssignedRoles],
        channel: channel.trim() || "web",
        correlationId,
      },
    };
  }
}

/**
 * Ephemeral in-memory session manager for local development and tests (ADR-008).
 */
export class InMemorySessionManager implements SessionManagerPort {
  readonly durability = "ephemeral" as const;
  private readonly sessions = new Map<string, SessionRecord>();

  constructor(private readonly ttlMs: number = 3_600_000) {}

  async create(principal: Principal, tenantId?: Identifier): Promise<SessionRecord> {
    if (principal.status !== "active") {
      throw new Error("principal_inactive");
    }
    const now = Date.now();
    const record: SessionRecord = {
      sessionId: `sess_${crypto.randomUUID()}`,
      actorId: principal.actorId,
      tenantId,
      issuedAt: new Date(now).toISOString() as IsoTimestamp,
      expiresAt: new Date(now + this.ttlMs).toISOString() as IsoTimestamp,
    };
    this.sessions.set(record.sessionId, structuredClone(record));
    return structuredClone(record);
  }

  async getActive(sessionId: Identifier): Promise<SessionRecord | undefined> {
    const existing = this.sessions.get(sessionId);
    if (!existing || existing.revokedAt) {
      return undefined;
    }
    if (Date.parse(existing.expiresAt) <= Date.now()) {
      return undefined;
    }
    return structuredClone(existing);
  }

  async refresh(sessionId: Identifier): Promise<SessionRecord | undefined> {
    const active = await this.getActive(sessionId);
    if (!active) {
      return undefined;
    }
    const now = Date.now();
    const updated: SessionRecord = {
      ...active,
      expiresAt: new Date(now + this.ttlMs).toISOString() as IsoTimestamp,
    };
    this.sessions.set(sessionId, structuredClone(updated));
    return structuredClone(updated);
  }

  async revoke(sessionId: Identifier, _reason: string): Promise<void> {
    const existing = this.sessions.get(sessionId);
    if (!existing || existing.revokedAt) {
      return;
    }
    this.sessions.set(sessionId, {
      ...existing,
      revokedAt: new Date().toISOString(),
    });
  }
}

export class InMemoryMfaStatusProvider implements MfaStatusProviderPort {
  private readonly overrides = new Map<Identifier, MfaAssuranceStatus>();

  setAssurance(actorId: Identifier, status: MfaAssuranceStatus): void {
    this.overrides.set(actorId, status);
  }

  async getAssurance(principal: Principal): Promise<MfaAssuranceStatus> {
    return this.overrides.get(principal.actorId) ?? principal.mfaStatus ?? "none";
  }
}

export interface TrustedChannelBinding {
  readonly channel: string;
  readonly installationRef: Identifier;
}

export interface ChannelInstallationContextInput {
  readonly channel: string;
  readonly credential: IdentityCredentialInput;
  readonly principal: Principal;
  readonly requestedInstallationRef?: string;
}

export type ChannelInstallationBindingResult =
  | { readonly ok: true; readonly binding: TrustedChannelBinding }
  | { readonly ok: false; readonly reasonCode: IdentityResolutionReasonCode };

export interface ChannelInstallationBindingPort {
  resolveTrustedInstallation(input: ChannelInstallationContextInput): Promise<ChannelInstallationBindingResult>;
}

export interface InMemoryChannelBindingConfig {
  readonly defaultInstallationByChannel: Readonly<Record<string, Identifier>>;
  readonly sessionInstallationBindings?: Readonly<Record<string, Identifier>>;
  readonly authorizedSelectionsByActor?: Readonly<Record<string, readonly Identifier[]>>;
}

/**
 * Resolves installation context from server-side channel/session bindings.
 * Caller-supplied installation selection headers are denied by default unless
 * explicitly authorized server-side for the authenticated principal (and
 * subsequently validated against active tenant memberships).
 */
export class InMemoryChannelInstallationBinding implements ChannelInstallationBindingPort {
  constructor(private readonly config: InMemoryChannelBindingConfig) {}

  async resolveTrustedInstallation(
    input: ChannelInstallationContextInput
  ): Promise<ChannelInstallationBindingResult> {
    const channel = input.channel.trim() || "web";
    const boundBySession = this.config.sessionInstallationBindings?.[input.credential.tokenOrRef];
    const primaryInstallation = boundBySession ?? this.config.defaultInstallationByChannel[channel];

    if (!primaryInstallation || !primaryInstallation.trim()) {
      return { ok: false, reasonCode: "installation_mapping_missing" };
    }

    const requested = input.requestedInstallationRef?.trim();
    if (!requested || requested === primaryInstallation) {
      return {
        ok: true,
        binding: { channel, installationRef: primaryInstallation },
      };
    }

    // Explicit tenant/installation selection requires explicit server-side authorization.
    const allowedSelections = this.config.authorizedSelectionsByActor?.[input.principal.actorId];
    if (!allowedSelections || !allowedSelections.includes(requested)) {
      return { ok: false, reasonCode: "untrusted_installation_selection" };
    }

    return {
      ok: true,
      binding: { channel, installationRef: requested },
    };
  }
}

export interface IdentityPipelinePorts {
  readonly identityProvider: IdentityProviderPort;
  readonly externalIdentityResolver: ExternalIdentityResolverPort;
  readonly tenantContextResolver: DetailedTenantContextResolverPort;
  readonly channelInstallationBinding: ChannelInstallationBindingPort;
  readonly mfaStatusProvider?: MfaStatusProviderPort;
}

export type IdentityAuthenticationResult =
  | {
      readonly authenticated: true;
      readonly principal: Principal;
      readonly externalIdentity: ExternalIdentity;
      readonly tenantContext: TenantContext;
      readonly mfaStatus: MfaAssuranceStatus;
    }
  | {
      readonly authenticated: false;
      readonly reasonCode: IdentityResolutionReasonCode;
    };

/**
 * Executes the M1-02 fail-closed identity, external-identity, and tenant-context
 * resolution sequence without falling back to unverified or dev credentials.
 */
export class IdentityAuthenticationPipeline {
  constructor(private readonly ports: IdentityPipelinePorts) {}

  async authenticate(input: {
    readonly credential?: IdentityCredentialInput;
    readonly requestedInstallationRef?: string;
    readonly channel: string;
    readonly correlationId: Identifier;
  }): Promise<IdentityAuthenticationResult> {
    if (!input.credential || !input.credential.tokenOrRef.trim()) {
      return { authenticated: false, reasonCode: "authentication_required" };
    }

    try {
      const verification = await this.ports.identityProvider.verifyCredential(input.credential);
      if (!verification.verified) {
        const code = verification.reasonCode as IdentityResolutionReasonCode | undefined;
        return { authenticated: false, reasonCode: code ?? "invalid_credential" };
      }

      const principal = await this.ports.identityProvider.resolvePrincipal(input.credential);
      if (!principal) {
        return { authenticated: false, reasonCode: "principal_not_found" };
      }
      if (principal.status !== "active") {
        return { authenticated: false, reasonCode: "principal_inactive" };
      }

      if (!this.ports.channelInstallationBinding) {
        return { authenticated: false, reasonCode: "installation_mapping_missing" };
      }

      const bindingResult = await this.ports.channelInstallationBinding.resolveTrustedInstallation({
        channel: input.channel,
        credential: input.credential,
        principal,
        requestedInstallationRef: input.requestedInstallationRef,
      });
      if (!bindingResult.ok) {
        return { authenticated: false, reasonCode: bindingResult.reasonCode };
      }

      const trustedInstallationRef = bindingResult.binding.installationRef.trim();
      if (!trustedInstallationRef) {
        return { authenticated: false, reasonCode: "installation_mapping_missing" };
      }

      const externalIdentity = await this.ports.externalIdentityResolver.resolve(
        principal.provider,
        principal.subject,
        trustedInstallationRef
      );
      if (!externalIdentity) {
        return { authenticated: false, reasonCode: "external_identity_not_found" };
      }
      if (externalIdentity.status !== "active") {
        return { authenticated: false, reasonCode: "external_identity_revoked" };
      }
      if (externalIdentity.actorId !== principal.actorId) {
        return { authenticated: false, reasonCode: "external_identity_actor_mismatch" };
      }
      if (externalIdentity.tenantInstallationId !== trustedInstallationRef) {
        return { authenticated: false, reasonCode: "installation_mapping_missing" };
      }

      const tenantOutcome = await this.ports.tenantContextResolver.resolveDetailed(
        principal,
        trustedInstallationRef,
        input.correlationId,
        input.channel
      );
      if (!tenantOutcome.ok) {
        return { authenticated: false, reasonCode: tenantOutcome.reasonCode };
      }

      const resolvedContext = tenantOutcome.context;
      if (
        typeof resolvedContext.tenantId !== "string" ||
        !resolvedContext.tenantId.trim() ||
        typeof resolvedContext.actorId !== "string" ||
        !resolvedContext.actorId.trim() ||
        resolvedContext.actorId !== principal.actorId
      ) {
        return { authenticated: false, reasonCode: "tenant_mapping_ambiguous" };
      }

      const mfaStatus = this.ports.mfaStatusProvider
        ? await this.ports.mfaStatusProvider.getAssurance(principal)
        : principal.mfaStatus;

      const authResult: Extract<IdentityAuthenticationResult, { authenticated: true }> = {
        authenticated: true,
        principal,
        externalIdentity,
        tenantContext: resolvedContext,
        mfaStatus,
      };
      sealVerifiedAuthenticationResult(authResult);
      return authResult;
    } catch {
      return { authenticated: false, reasonCode: "provider_unavailable" };
    }
  }
}

/**
 * Derives an unforgeable, frozen AssignRoleActorContext strictly from a
 * verified IdentityAuthenticationPipeline result.
 */
export function deriveAssignRoleActorContext(
  authResult: IdentityAuthenticationResult
): AssignRoleActorContext {
  if (
    typeof authResult !== "object" ||
    authResult === null ||
    !verifiedAuthenticationResults.has(authResult) ||
    authResult.authenticated !== true
  ) {
    throw new Error("untrusted_authentication_context");
  }

  const snapshot = verifiedAuthenticationResults.get(authResult);
  if (!snapshot) {
    throw new Error("untrusted_authentication_context");
  }

  return mintAssignRoleActorContext({
    actorId: snapshot.actorId,
    tenantId: snapshot.tenantId,
    channel: snapshot.channel,
    correlationId: snapshot.correlationId,
  });
}

/**
 * Derives an immutable, complete runtime TenantContext strictly from the sealed
 * M1-02 authentication snapshot stored in the module-private WeakMap. Fails closed
 * if the result is unsealed or if any caller-visible authentication, principal,
 * external-identity, or tenant-context field was mutated post-authentication.
 */
export function deriveVerifiedTenantContext(
  authResult: IdentityAuthenticationResult
): VerifiedRuntimeTenantContext {
  if (
    typeof authResult !== "object" ||
    authResult === null ||
    !verifiedAuthenticationResults.has(authResult) ||
    authResult.authenticated !== true
  ) {
    throw new Error("untrusted_authentication_context");
  }

  const snapshot = verifiedAuthenticationResults.get(authResult);
  if (!snapshot) {
    throw new Error("untrusted_authentication_context");
  }

  const { principal, externalIdentity, tenantContext, mfaStatus } = authResult;
  if (
    typeof principal !== "object" ||
    principal === null ||
    principal.status !== "active" ||
    principal.actorId !== snapshot.actorId ||
    principal.provider !== snapshot.provider ||
    principal.subject !== snapshot.subject ||
    typeof externalIdentity !== "object" ||
    externalIdentity === null ||
    externalIdentity.status !== "active" ||
    externalIdentity.id !== snapshot.externalIdentityId ||
    externalIdentity.actorId !== snapshot.actorId ||
    externalIdentity.provider !== snapshot.provider ||
    externalIdentity.providerSubject !== snapshot.subject ||
    externalIdentity.tenantInstallationId !== snapshot.tenantInstallationId ||
    typeof tenantContext !== "object" ||
    tenantContext === null ||
    tenantContext.tenantId !== snapshot.tenantId ||
    tenantContext.actorId !== snapshot.actorId ||
    tenantContext.channel !== snapshot.channel ||
    tenantContext.correlationId !== snapshot.correlationId ||
    !Array.isArray(tenantContext.roles) ||
    tenantContext.roles.length !== snapshot.roles.length ||
    tenantContext.roles.some((role, idx) => role !== snapshot.roles[idx]) ||
    mfaStatus !== snapshot.mfaStatus
  ) {
    throw new Error("untrusted_authentication_context");
  }

  const immutableContext: TenantContext = Object.freeze({
    tenantId: snapshot.tenantId,
    actorId: snapshot.actorId,
    roles: Object.freeze([...snapshot.roles]) as string[],
    channel: snapshot.channel,
    correlationId: snapshot.correlationId,
  });

  return Object.freeze({
    tenantContext: immutableContext,
    provider: snapshot.provider,
    subject: snapshot.subject,
    externalIdentityId: snapshot.externalIdentityId,
    tenantInstallationId: snapshot.tenantInstallationId,
    mfaStatus: snapshot.mfaStatus,
  });
}

export interface AuthoritativeIdentityDirectorySeed {
  readonly providerId?: string;
  readonly principals?: readonly (Principal & { readonly credentialToken?: string })[];
  readonly externalIdentities?: readonly ExternalIdentity[];
  readonly installations?: readonly InstallationTenantMapping[];
  readonly memberships?: readonly TenantMembership[];
  readonly defaultInstallationByChannel?: Readonly<Record<string, Identifier>>;
  readonly sessionInstallationBindings?: Readonly<Record<string, Identifier>>;
  readonly serverAssignedRoles?: readonly string[];
}

const AUTHORITATIVE_IDENTITY_STATUSES = new Set<string>(["invited", "active", "suspended", "deactivated"]);

/**
 * Authoritative in-process M1-02 identity, external-identity, and tenant-membership directory
 * exposing lifecycle mutation APIs, monotonic identity/actor revisions, deactivation-epoch
 * tracking (reactivation never silently revives stale handles), and a synchronous M1-09 commit
 * fencing oracle (`SyncIdentityFencingOracle`).
 */
export class InMemoryAuthoritativeIdentityDirectory
  implements
    IdentityProviderPort,
    ExternalIdentityResolverPort,
    DetailedTenantContextResolverPort,
    ChannelInstallationBindingPort
{
  readonly providerId: string;
  readonly isDevelopmentSimulator = false;

  #revision = 0;
  #pendingGlobal = 0;
  readonly #actorRevisions = new Map<string, number>();
  readonly #deactivationGenerations = new Map<string, number>();
  readonly #pendingByActor = new Map<string, number>();
  readonly #principals = new Map<string, Principal>();
  readonly #tokensToSubject = new Map<string, string>();
  readonly #externalIdentities = new Map<string, ExternalIdentity>();
  readonly #installations = new Map<string, InstallationTenantMapping>();
  readonly #memberships = new Map<string, TenantMembershipStatus>();
  readonly #deletedPrincipals = new Set<string>();
  readonly #defaultInstallationByChannel = new Map<string, string>();
  readonly #sessionInstallationBindings = new Map<string, string>();
  readonly #serverAssignedRoles: readonly string[];
  #unavailable = false;
  readonly #boundResolveLivePrincipal: (actorId: Identifier) => Promise<Principal>;
  declare readonly resolveLivePrincipal: (actorId: Identifier) => Promise<Principal>;

  constructor(seed: AuthoritativeIdentityDirectorySeed = {}) {
    this.providerId = seed.providerId?.trim() || "oidc-niop-authoritative";
    this.#serverAssignedRoles = [...(seed.serverAssignedRoles ?? ["operator"])];
    this.#boundResolveLivePrincipal = this.#resolveLivePrincipalInternal.bind(this);
    Object.defineProperty(this, "resolveLivePrincipal", {
      value: this.#boundResolveLivePrincipal,
      writable: false,
      configurable: false,
      enumerable: false,
    });

    for (const p of seed.principals ?? []) {
      const { credentialToken, ...rest } = p;
      this.upsertPrincipal(rest, credentialToken);
    }
    for (const ext of seed.externalIdentities ?? []) {
      this.registerExternalIdentity(ext);
    }
    for (const inst of seed.installations ?? []) {
      this.registerInstallation(inst);
    }
    for (const mem of seed.memberships ?? []) {
      this.setMembershipStatus(mem.tenantId, mem.userId, mem.status);
    }
    for (const [ch, ref] of Object.entries(seed.defaultInstallationByChannel ?? {})) {
      this.#defaultInstallationByChannel.set(ch, ref);
    }
    for (const [tok, ref] of Object.entries(seed.sessionInstallationBindings ?? {})) {
      this.#sessionInstallationBindings.set(tok, ref);
    }
  }

  get revision(): number {
    return this.#revision;
  }

  getActorRevision(actorId: Identifier): number {
    return this.#actorRevisions.get(actorId) ?? 0;
  }

  getDeactivationGeneration(actorId: Identifier): number {
    return this.#deactivationGenerations.get(actorId) ?? 0;
  }

  setUnavailable(unavailable: boolean): number {
    this.#unavailable = unavailable;
    this.#revision += 1;
    return this.#revision;
  }

  /**
   * Unfenced external asynchronous resolver overrides are prohibited for authoritative
   * M1-02 directories bound to M1-09 commit fencing. Always fails closed.
   */
  setLivePrincipalResolverOverride(
    _fn: ((actorId: Identifier) => Promise<Principal | readonly Principal[] | null | undefined>) | undefined
  ): never {
    throw new Error("authoritative_identity_fencing_required");
  }

  #advanceLifecycleGeneration(actorId: Identifier): number {
    const next = (this.#deactivationGenerations.get(actorId) ?? 0) + 1;
    this.#deactivationGenerations.set(actorId, next);
    return next;
  }

  #bumpActorRevision(actorId?: Identifier): number {
    this.#revision += 1;
    if (actorId !== undefined) {
      this.#actorRevisions.set(actorId, (this.#actorRevisions.get(actorId) ?? 0) + 1);
    }
    return this.#revision;
  }

  upsertPrincipal(principal: Principal, credentialToken?: string): number {
    if (
      !principal ||
      typeof principal !== "object" ||
      typeof principal.actorId !== "string" ||
      !principal.actorId.trim() ||
      typeof principal.subject !== "string" ||
      !principal.subject.trim() ||
      typeof principal.provider !== "string" ||
      !principal.provider.trim() ||
      typeof principal.status !== "string"
    ) {
      throw new Error("invalid_principal");
    }

    // Handle terminal "deleted" transitions monotonically via deletePrincipal.
    if ((principal.status as string) === "deleted") {
      return this.deletePrincipal(principal.actorId);
    }

    if (!AUTHORITATIVE_IDENTITY_STATUSES.has(principal.status)) {
      throw new Error("invalid_principal");
    }

    const existing = this.#principals.get(principal.actorId);
    const wasDeleted = this.#deletedPrincipals.has(principal.actorId);
    this.#deletedPrincipals.delete(principal.actorId);

    const invalidatesOrReactivatesHandle =
      principal.status !== "active" ||
      wasDeleted ||
      (existing !== undefined && existing.status !== "active") ||
      (existing !== undefined &&
        (existing.subject !== principal.subject || existing.provider !== principal.provider));

    if (invalidatesOrReactivatesHandle) {
      this.#advanceLifecycleGeneration(principal.actorId);
    }

    this.#principals.set(principal.actorId, structuredClone(principal));
    if (credentialToken && credentialToken.trim()) {
      this.#tokensToSubject.set(credentialToken, principal.subject);
    }
    return this.#bumpActorRevision(principal.actorId);
  }

  activatePrincipal(actorId: Identifier): number {
    const existing = this.#principals.get(actorId);
    if (!existing) {
      throw new Error("principal_not_found");
    }
    // Always preserves or monotonically advances `#deactivationGenerations` on reactivation.
    if (existing.status !== "active") {
      this.#advanceLifecycleGeneration(actorId);
    }
    this.#principals.set(actorId, { ...existing, status: "active" });
    return this.#bumpActorRevision(actorId);
  }

  deactivatePrincipal(actorId: Identifier): number {
    const existing = this.#principals.get(actorId);
    if (!existing) {
      throw new Error("principal_not_found");
    }
    this.#principals.set(actorId, { ...existing, status: "deactivated" });
    this.#advanceLifecycleGeneration(actorId);
    return this.#bumpActorRevision(actorId);
  }

  suspendPrincipal(actorId: Identifier): number {
    const existing = this.#principals.get(actorId);
    if (!existing) {
      throw new Error("principal_not_found");
    }
    this.#principals.set(actorId, { ...existing, status: "suspended" });
    this.#advanceLifecycleGeneration(actorId);
    return this.#bumpActorRevision(actorId);
  }

  deletePrincipal(actorId: Identifier): number {
    this.#principals.delete(actorId);
    this.#deletedPrincipals.add(actorId);
    this.#advanceLifecycleGeneration(actorId);
    return this.#bumpActorRevision(actorId);
  }

  substitutePrincipal(actorId: Identifier, replacement: Principal): number {
    if (
      typeof actorId !== "string" ||
      !actorId.trim() ||
      !replacement ||
      typeof replacement !== "object" ||
      typeof replacement.actorId !== "string" ||
      !replacement.actorId.trim() ||
      typeof replacement.subject !== "string" ||
      !replacement.subject.trim() ||
      typeof replacement.provider !== "string" ||
      !replacement.provider.trim() ||
      typeof replacement.status !== "string" ||
      !AUTHORITATIVE_IDENTITY_STATUSES.has(replacement.status)
    ) {
      throw new Error("invalid_principal");
    }
    if (replacement.actorId !== actorId) {
      throw new Error("worker_identity_mismatch");
    }
    if (!this.#principals.has(actorId)) {
      throw new Error("principal_not_found");
    }
    this.#principals.set(actorId, structuredClone(replacement));
    this.#advanceLifecycleGeneration(actorId);
    return this.#bumpActorRevision(actorId);
  }

  registerExternalIdentity(record: ExternalIdentity): number {
    if (
      !record.id.trim() ||
      !record.provider.trim() ||
      !record.providerSubject.trim() ||
      !record.actorId.trim() ||
      !record.tenantInstallationId.trim()
    ) {
      throw new Error("invalid_external_identity");
    }
    const key = `${record.provider}::${record.providerSubject}::${record.tenantInstallationId}`;
    this.#externalIdentities.set(key, structuredClone(record));
    return this.#bumpActorRevision(record.actorId);
  }

  revokeExternalIdentity(provider: string, providerSubject: string, installationRef: string): number {
    const key = `${provider}::${providerSubject}::${installationRef}`;
    const existing = this.#externalIdentities.get(key);
    if (existing) {
      this.#externalIdentities.set(key, { ...existing, status: "revoked" });
      return this.#bumpActorRevision(existing.actorId);
    }
    this.#revision += 1;
    return this.#revision;
  }

  registerInstallation(mapping: InstallationTenantMapping): number {
    this.#installations.set(mapping.installationRef, structuredClone(mapping));
    this.#revision += 1;
    return this.#revision;
  }

  setInstallationStatus(installationRef: string, status: "active" | "suspended"): number {
    const existing = this.#installations.get(installationRef);
    if (!existing) {
      throw new Error("installation_mapping_missing");
    }
    this.#installations.set(installationRef, { ...existing, status });
    this.#revision += 1;
    return this.#revision;
  }

  setMembershipStatus(tenantId: Identifier, actorId: Identifier, status: TenantMembershipStatus): number {
    this.#memberships.set(`${tenantId}::${actorId}`, status);
    return this.#bumpActorRevision(actorId);
  }

  revokeMembership(tenantId: Identifier, actorId: Identifier): number {
    return this.setMembershipStatus(tenantId, actorId, "removed");
  }

  async #resolveLivePrincipalInternal(actorId: Identifier): Promise<Principal> {
    if (this.#unavailable) {
      throw new Error("authoritative_identity_unavailable");
    }
    const found = this.#principals.get(actorId);
    if (!found) {
      throw new Error("principal_not_found");
    }
    if (found.actorId !== actorId) {
      throw new Error("worker_identity_mismatch");
    }
    return structuredClone(found);
  }

  getSyncFencingOracle(): SyncIdentityFencingOracle {
    return {
      getIdentityRevisionSync: (actorId) =>
        actorId !== undefined ? this.#revision + (this.#actorRevisions.get(actorId) ?? 0) : this.#revision,
      getDeactivationGenerationSync: (actorId) => this.#deactivationGenerations.get(actorId) ?? 0,
      hasPendingIdentityMutationsSync: (actorId) =>
        this.#pendingGlobal > 0 || (actorId !== undefined && (this.#pendingByActor.get(actorId) ?? 0) > 0),
      verifyAuthoritativeDirectoryBindingSync: (directory, resolveFn) =>
        directory === this && resolveFn === this.#boundResolveLivePrincipal,
      verifyLiveIdentitySync: ({
        actorId,
        tenantId,
        provisionedSubject,
        provisionedProvider,
        provisionedEpoch,
        expectedIdentityRevision,
      }) => {
        if (this.#unavailable) {
          return { valid: false, reasonCode: "authoritative_identity_unavailable" };
        }
        if (this.#pendingGlobal > 0 || (this.#pendingByActor.get(actorId) ?? 0) > 0) {
          return { valid: false, reasonCode: "stale_worker_authorization_revoked" };
        }
        const currentRev = this.#revision + (this.#actorRevisions.get(actorId) ?? 0);
        if (currentRev !== expectedIdentityRevision) {
          return { valid: false, reasonCode: "stale_worker_authorization_revoked" };
        }
        const currentGen = this.#deactivationGenerations.get(actorId) ?? 0;
        if (currentGen !== provisionedEpoch) {
          return { valid: false, reasonCode: "stale_worker_handle_after_deactivation" };
        }
        const principal = this.#principals.get(actorId);
        if (!principal) {
          return { valid: false, reasonCode: "principal_not_found" };
        }
        if (principal.actorId !== actorId) {
          return { valid: false, reasonCode: "worker_identity_mismatch" };
        }
        if (
          (provisionedSubject !== undefined && principal.subject !== provisionedSubject) ||
          (provisionedProvider !== undefined && principal.provider !== provisionedProvider)
        ) {
          return { valid: false, reasonCode: "worker_identity_mismatch" };
        }
        if (principal.status !== "active") {
          return {
            valid: false,
            reasonCode:
              principal.status === "deactivated"
                ? "principal_deactivated"
                : principal.status === "suspended"
                  ? "principal_suspended"
                  : "principal_inactive",
          };
        }
        const memStatus = this.#memberships.get(`${tenantId}::${actorId}`);
        if (memStatus !== "active") {
          return {
            valid: false,
            reasonCode: memStatus ? "membership_inactive" : "membership_missing",
          };
        }
        return {
          valid: true,
          principal: Object.freeze(structuredClone(principal)),
          membershipStatus: memStatus,
        };
      },
    };
  }

  async verifyCredential(input: IdentityCredentialInput): Promise<{ verified: boolean; reasonCode?: string }> {
    if (this.#unavailable) {
      return { verified: false, reasonCode: "provider_unavailable" };
    }
    if (!input || !input.tokenOrRef.trim()) {
      return { verified: false, reasonCode: "authentication_required" };
    }
    const subject = this.#tokensToSubject.get(input.tokenOrRef);
    if (!subject) {
      return { verified: false, reasonCode: "invalid_credential" };
    }
    return { verified: true };
  }

  async resolvePrincipal(input: IdentityCredentialInput): Promise<Principal | undefined> {
    if (this.#unavailable) {
      throw new Error("authoritative_identity_unavailable");
    }
    const subject = this.#tokensToSubject.get(input.tokenOrRef);
    if (!subject) {
      return undefined;
    }
    for (const p of this.#principals.values()) {
      if (p.subject === subject) {
        return structuredClone(p);
      }
    }
    return undefined;
  }

  resolve(provider: string, providerSubject: string, installationRef: string): Promise<ExternalIdentity | undefined>;
  resolve(principal: Principal, installationRef: string, correlationId: Identifier): Promise<TenantContext | undefined>;
  async resolve(
    arg1: string | Principal,
    arg2: string,
    arg3: string
  ): Promise<ExternalIdentity | TenantContext | undefined> {
    if (typeof arg1 === "string") {
      if (this.#unavailable) {
        throw new Error("authoritative_identity_unavailable");
      }
      const found = this.#externalIdentities.get(`${arg1}::${arg2}::${arg3}`);
      return found ? structuredClone(found) : undefined;
    }
    const outcome = await this.resolveDetailed(arg1, arg2, arg3, "web");
    return outcome.ok ? outcome.context : undefined;
  }

  async resolveDetailed(
    principal: Principal,
    installationRef: string,
    correlationId: Identifier,
    channel: string
  ): Promise<TenantResolutionOutcome> {
    if (this.#unavailable) {
      return { ok: false, reasonCode: "provider_unavailable" };
    }
    if (!principal) {
      return { ok: false, reasonCode: "principal_not_found" };
    }
    const authoritativePrincipal = this.#principals.get(principal.actorId);
    if (!authoritativePrincipal || authoritativePrincipal.status !== "active" || principal.status !== "active") {
      return { ok: false, reasonCode: "principal_inactive" };
    }
    const inst = this.#installations.get(installationRef);
    if (!inst || inst.status !== "active") {
      return { ok: false, reasonCode: "installation_mapping_missing" };
    }
    const mem = this.#memberships.get(`${inst.tenantId}::${principal.actorId}`);
    if (!mem) {
      return { ok: false, reasonCode: "membership_missing" };
    }
    if (mem !== "active") {
      return { ok: false, reasonCode: "membership_inactive" };
    }
    return {
      ok: true,
      context: {
        tenantId: inst.tenantId,
        actorId: principal.actorId,
        roles: [...this.#serverAssignedRoles],
        channel: channel.trim() || "web",
        correlationId,
      },
    };
  }

  async resolveTrustedInstallation(
    input: ChannelInstallationContextInput
  ): Promise<ChannelInstallationBindingResult> {
    const channel = input.channel.trim() || "web";
    const bound = this.#sessionInstallationBindings.get(input.credential.tokenOrRef);
    const primary = bound ?? this.#defaultInstallationByChannel.get(channel);
    if (!primary || !primary.trim()) {
      return { ok: false, reasonCode: "installation_mapping_missing" };
    }
    const requested = input.requestedInstallationRef?.trim();
    if (!requested || requested === primary) {
      return { ok: true, binding: { channel, installationRef: primary } };
    }
    return { ok: false, reasonCode: "untrusted_installation_selection" };
  }
}
