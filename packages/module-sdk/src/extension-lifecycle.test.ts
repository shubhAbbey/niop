import { describe, it, expect, vi } from "vitest";
import type {
  AuditEvent,
  AuditSinkPort,
  AuthorizationServicePort,
  ModuleManifest,
  TenantContext,
} from "@niop/core-contracts";
import {
  ExtensionCatalogRegistry,
  ExtensionLifecycleService,
  InMemoryConfigSchemaRegistry,
  TenantEntitlementManager,
  compareSemver,
  computeManifestDigest,
  isValidSemver,
  parseSemver,
  satisfiesSemverRange,
  validateExtensionManifest,
  validateManifestStructure,
  type AgentReferenceResolverPort,
  type CapabilityCatalogPort,
  type IntegrationReadinessPort,
  type ManifestValidationPorts,
  type PackageVersionCatalogPort,
  type PermissionCatalogPort,
  type WorkflowReferenceResolverPort,
} from "./index.js";

function makeValidManifest(overrides: Partial<ModuleManifest> = {}): ModuleManifest {
  return {
    id: "ext-alpha",
    version: "1.2.0",
    name: "Extension Alpha",
    description: "Product-agnostic sample extension",
    capabilities: ["alpha.read", "alpha.run"],
    requiredPermissions: ["alpha.read"],
    requiredIntegrations: [],
    requiredPackages: [{ id: "@niop/core-contracts", range: "^0.1.0" }],
    requiredAgents: ["agent-alpha"],
    requiredWorkflows: ["wf-alpha"],
    configSchemaRef: "ext-alpha.config.v1",
    healthCheckRef: "ext-alpha.health.v1",
    status: "draft",
    ...overrides,
  };
}

function makeActor(
  actorId: string,
  tenantId: string,
  correlationId = "corr-mod-1"
): TenantContext {
  return {
    tenantId,
    actorId,
    roles: [],
    channel: "web",
    correlationId,
  };
}

function makePolicyAuth(options: {
  allowedActors?: ReadonlyMap<string, ReadonlySet<string>>;
  enforceSod?: boolean;
  delayMs?: number;
} = {}): AuthorizationServicePort {
  const grants = options.allowedActors;
  return {
    async authorize(input) {
      if (options.delayMs) {
        await new Promise((resolve) => setTimeout(resolve, options.delayMs));
      }
      if (!input.tenantContext.tenantId.trim() || !input.tenantContext.actorId.trim()) {
        return { allowed: false, reason: "invalid_security_context", policyIds: [] };
      }
      if (input.tenantContext.tenantId !== input.resourceTenantId) {
        return { allowed: false, reason: "tenant_scope_mismatch", policyIds: ["builtin:tenant_isolation"] };
      }
      if (
        options.enforceSod !== false &&
        input.requestedBy !== undefined &&
        input.requestedBy === input.tenantContext.actorId
      ) {
        return { allowed: false, reason: "self_approval_forbidden", policyIds: ["builtin:separation_of_duties"] };
      }
      if (grants) {
        const actorActions = grants.get(`${input.tenantContext.tenantId}:${input.tenantContext.actorId}`);
        if (!actorActions || (!actorActions.has("*") && !actorActions.has(input.action))) {
          return { allowed: false, reason: "missing_permission", policyIds: [] };
        }
      }
      return { allowed: true, reason: "authorized", policyIds: ["test_policy"] };
    },
  };
}

function makeHealthyPorts(overrides: Partial<ManifestValidationPorts> = {}): ManifestValidationPorts {
  return {
    capabilityCatalog: {
      hasCapability: (cap) => ["alpha.read", "alpha.run", "alpha.beta_feature", "beta.read"].includes(cap),
    },
    permissionCatalog: {
      hasPermission: (perm) => ["alpha.read", "beta.read"].includes(perm),
    },
    packageCatalog: {
      getPackageVersion: (pkgId) => (pkgId === "@niop/core-contracts" ? "0.1.5" : undefined),
    },
    agentResolver: {
      hasApprovedAgent: (agentId) => agentId === "agent-alpha",
    },
    workflowResolver: {
      hasApprovedWorkflow: (wfId) => wfId === "wf-alpha",
    },
    ...overrides,
  };
}

describe("M1-04 Extension registry, SemVer, entitlement, lifecycle & readiness", () => {
  const platformAdmin = makeActor("u_platform_admin", "org_platform", "corr-plat-1");
  const platformReviewer = makeActor("u_platform_reviewer", "org_platform", "corr-plat-2");
  const tenantARequester = makeActor("u_tenant_a_req", "tenant_a", "corr-a-1");
  const tenantAReviewer = makeActor("u_tenant_a_owner", "tenant_a", "corr-a-2");
  const tenantBAdmin = makeActor("u_tenant_b_owner", "tenant_b", "corr-b-1");

  it("validates exact-precision SemVer, complete canonical digest & rejects unknown/nested/secret/self-grant fields (Blocker 3 & Finding A)", async () => {
    expect(isValidSemver("1.0.0")).toBe(true);
    expect(isValidSemver("0.1.0-alpha.1")).toBe(true);
    expect(isValidSemver("1")).toBe(false);
    expect(isValidSemver("v1.0.0")).toBe(false);
    expect(isValidSemver("01.0.0")).toBe(false);
    expect(isValidSemver("1.2")).toBe(false);
    expect(isValidSemver("")).toBe(false);

    // SemVer BigInt precision > Number.MAX_SAFE_INTEGER (9007199254740991).
    const bigA = parseSemver("9007199254740992.0.0")!;
    const bigB = parseSemver("9007199254740993.0.0")!;
    expect(compareSemver(bigA, bigB)).toBe(-1);
    expect(compareSemver(bigB, bigA)).toBe(1);
    const bigPreA = parseSemver("1.0.0-9007199254740992")!;
    const bigPreB = parseSemver("1.0.0-9007199254740993")!;
    expect(compareSemver(bigPreA, bigPreB)).toBe(-1);
    expect(satisfiesSemverRange("9007199254740992.1.0", "^9007199254740992.0.0")).toBe(true);
    expect(satisfiesSemverRange("9007199254740993.0.0", "^9007199254740992.0.0")).toBe(false);
    expect(satisfiesSemverRange("9007199254740993.0.0", "9007199254740992.0.0")).toBe(false);

    expect(satisfiesSemverRange("0.1.5", "^0.1.0")).toBe(true);
    expect(satisfiesSemverRange("0.2.0", "^0.1.0")).toBe(false);
    expect(satisfiesSemverRange("1.4.0", "^1.0.0")).toBe(true);
    expect(satisfiesSemverRange("2.0.0", "^1.0.0")).toBe(false);
    expect(satisfiesSemverRange("1.0.0", "invalid-range")).toBe(false);

    // Finding 2: Whole-comparator-set SemVer prerelease range admission rules.
    // 1. ^1.2.3-alpha
    expect(satisfiesSemverRange("1.2.3-alpha", "^1.2.3-alpha")).toBe(true);
    expect(satisfiesSemverRange("1.2.3-alpha.1", "^1.2.3-alpha")).toBe(true);
    expect(satisfiesSemverRange("1.2.3-beta", "^1.2.3-alpha")).toBe(true);
    expect(satisfiesSemverRange("1.2.3", "^1.2.3-alpha")).toBe(true);
    expect(satisfiesSemverRange("1.4.0", "^1.2.3-alpha")).toBe(true);
    expect(satisfiesSemverRange("1.2.3-0", "^1.2.3-alpha")).toBe(false);
    expect(satisfiesSemverRange("1.2.2", "^1.2.3-alpha")).toBe(false);
    expect(satisfiesSemverRange("1.3.0-alpha.1", "^1.2.3-alpha")).toBe(false);
    expect(satisfiesSemverRange("2.0.0-alpha.1", "^1.2.3-alpha")).toBe(false);
    expect(satisfiesSemverRange("2.0.0", "^1.2.3-alpha")).toBe(false);

    // 2. ~1.2.3-alpha
    expect(satisfiesSemverRange("1.2.3-alpha", "~1.2.3-alpha")).toBe(true);
    expect(satisfiesSemverRange("1.2.3-beta", "~1.2.3-alpha")).toBe(true);
    expect(satisfiesSemverRange("1.2.3", "~1.2.3-alpha")).toBe(true);
    expect(satisfiesSemverRange("1.2.4", "~1.2.3-alpha")).toBe(true);
    expect(satisfiesSemverRange("1.2.3-0", "~1.2.3-alpha")).toBe(false);
    expect(satisfiesSemverRange("1.2.4-alpha", "~1.2.3-alpha")).toBe(false);
    expect(satisfiesSemverRange("1.3.0", "~1.2.3-alpha")).toBe(false);
    expect(satisfiesSemverRange("1.3.0-alpha", "~1.2.3-alpha")).toBe(false);

    // 3. Explicit prerelease comparator ranges & branch-level evaluation
    expect(satisfiesSemverRange("1.2.3-beta.1", ">=1.2.3-alpha <1.2.3-rc.1")).toBe(true);
    expect(satisfiesSemverRange("1.2.3-rc.1", ">=1.2.3-alpha <1.2.3-rc.1")).toBe(false);
    expect(satisfiesSemverRange("1.2.3", ">=1.2.3-alpha <1.2.3-rc.1")).toBe(false);
    expect(satisfiesSemverRange("1.2.3-beta", ">=1.2.3-alpha <2.0.0")).toBe(true);
    expect(satisfiesSemverRange("1.2.4-alpha", ">=1.2.3-alpha <2.0.0")).toBe(false);
    expect(satisfiesSemverRange("1.3.0-rc.1", ">=1.2.3-alpha <2.0.0")).toBe(false);
    expect(satisfiesSemverRange("1.0.0-beta", ">=1.0.0-alpha <1.0.0")).toBe(true);
    expect(satisfiesSemverRange("1.0.0", ">=1.0.0-alpha <1.0.0")).toBe(false);
    expect(satisfiesSemverRange("1.2.3-alpha", "1.2.3-alpha || ^2.0.0")).toBe(true);
    expect(satisfiesSemverRange("2.0.0-alpha", "1.2.3-alpha || ^2.0.0")).toBe(false);
    expect(satisfiesSemverRange("1.2.3-beta", "1.2.3-alpha || ^2.0.0")).toBe(false);
    expect(satisfiesSemverRange("2.1.0", "1.2.3-alpha || ^2.0.0")).toBe(true);

    // 4. Stable versions vs prerelease ranges and prereleases vs stable-only ranges
    expect(satisfiesSemverRange("1.5.0", ">=1.2.3-alpha <2.0.0")).toBe(true);
    expect(satisfiesSemverRange("1.5.0-alpha", "^1.0.0")).toBe(false);
    expect(satisfiesSemverRange("2.0.0-alpha.1", ">=1.0.0 <2.0.0")).toBe(false);

    // 5. BigInt prerelease boundary comparisons
    expect(satisfiesSemverRange("9007199254740992.0.0-alpha.2", "^9007199254740992.0.0-alpha.1")).toBe(true);
    expect(satisfiesSemverRange("9007199254740992.0.0", "^9007199254740992.0.0-alpha.1")).toBe(true);
    expect(satisfiesSemverRange("9007199254740992.1.0-alpha.1", "^9007199254740992.0.0-alpha.1")).toBe(false);
    expect(satisfiesSemverRange("9007199254740992.0.0-9007199254740993", ">=9007199254740992.0.0-9007199254740992")).toBe(
      true
    );
    expect(satisfiesSemverRange("9007199254740992.0.0-9007199254740991", ">=9007199254740992.0.0-9007199254740992")).toBe(
      false
    );

    // Complete digest stability under different object key ordering + sensitivity to every field.
    const mOrdered = makeValidManifest();
    const mReordered: ModuleManifest = {
      status: "draft",
      healthCheckRef: mOrdered.healthCheckRef,
      configSchemaRef: mOrdered.configSchemaRef,
      requiredWorkflows: [...(mOrdered.requiredWorkflows ?? [])],
      requiredAgents: [...(mOrdered.requiredAgents ?? [])],
      requiredPackages: mOrdered.requiredPackages?.map((p) => ({ range: p.range, id: p.id })),
      requiredIntegrations: [...mOrdered.requiredIntegrations],
      requiredPermissions: [...mOrdered.requiredPermissions],
      capabilities: [...mOrdered.capabilities],
      description: mOrdered.description,
      name: mOrdered.name,
      version: mOrdered.version,
      id: mOrdered.id,
    };
    const baseDigest = computeManifestDigest(mOrdered);
    expect(computeManifestDigest(mReordered)).toBe(baseDigest);
    expect(computeManifestDigest(makeValidManifest({ version: "1.2.1" }))).not.toBe(baseDigest);
    expect(computeManifestDigest(makeValidManifest({ capabilities: ["alpha.read"] }))).not.toBe(baseDigest);
    expect(computeManifestDigest(makeValidManifest({ requiredPermissions: ["beta.read"] }))).not.toBe(baseDigest);
    expect(
      computeManifestDigest(makeValidManifest({ requiredPackages: [{ id: "@niop/core-contracts", range: "^0.2.0" }] }))
    ).not.toBe(baseDigest);
    expect(computeManifestDigest(makeValidManifest({ requiredAgents: ["agent-beta"] }))).not.toBe(baseDigest);
    expect(computeManifestDigest(makeValidManifest({ requiredWorkflows: ["wf-beta"] }))).not.toBe(baseDigest);

    // Unsupported top-level and nested properties rejected.
    const unknownTop = validateManifestStructure({
      ...makeValidManifest(),
      ...({ extraHandler: "evil.js" } as Record<string, unknown>),
    } as ModuleManifest);
    expect(unknownTop.valid).toBe(false);
    expect(unknownTop.errors).toContain("unknown_manifest_field:extraHandler");

    const unknownNested = validateManifestStructure(
      makeValidManifest({
        requiredPackages: [
          {
            id: "@niop/core-contracts",
            range: "^0.1.0",
            ...({ postinstall: "curl evil" } as Record<string, unknown>),
          } as { id: string; range: string },
        ],
      })
    );
    expect(unknownNested.valid).toBe(false);
    expect(unknownNested.errors).toContain("unknown_package_dependency_field:postinstall");

    // Invalid ID, invalid SemVer, empty capabilities, secret key, self-grant field.
    const badManifest = makeValidManifest({
      id: "Bad Module ID",
      version: "v1.0",
      capabilities: [],
      ...({
        apiKey: "plain-secret-key",
        autoApprove: true,
      } as Record<string, unknown>),
    });
    const invalidRes = validateManifestStructure(badManifest);
    expect(invalidRes.valid).toBe(false);
    expect(invalidRes.errors).toContain("invalid_module_id");
    expect(invalidRes.errors).toContain("invalid_semver_version");
    expect(invalidRes.errors).toContain("empty_capabilities");
    expect(invalidRes.errors).toContain("forbidden_self_grant_field:autoApprove");
    expect(invalidRes.errors.some((e) => e.startsWith("forbidden_sensitive_field:"))).toBe(true);
  });

  it("enforces mandatory capability and permission registries across validation, registration, and publication (Blocker 2)", async () => {
    // Missing mandatory capabilityCatalog fails closed.
    const noCapRes = await validateExtensionManifest(makeValidManifest(), {
      permissionCatalog: makeHealthyPorts().permissionCatalog,
      packageCatalog: makeHealthyPorts().packageCatalog,
      agentResolver: makeHealthyPorts().agentResolver,
      workflowResolver: makeHealthyPorts().workflowResolver,
    } as unknown as ManifestValidationPorts);
    expect(noCapRes.valid).toBe(false);
    expect(noCapRes.errors).toContain("dependency_resolver_unavailable:capabilityCatalog");

    // Missing mandatory permissionCatalog fails closed.
    const noPermRes = await validateExtensionManifest(makeValidManifest(), {
      capabilityCatalog: makeHealthyPorts().capabilityCatalog,
      packageCatalog: makeHealthyPorts().packageCatalog,
      agentResolver: makeHealthyPorts().agentResolver,
      workflowResolver: makeHealthyPorts().workflowResolver,
    } as unknown as ManifestValidationPorts);
    expect(noPermRes.valid).toBe(false);
    expect(noPermRes.errors).toContain("dependency_resolver_unavailable:permissionCatalog");

    // Unknown capabilities, unknown permissions, incompatible packages, unknown agents & workflows rejected.
    const badDeps = await validateExtensionManifest(
      makeValidManifest({
        capabilities: ["unknown.cap"],
        requiredPermissions: ["unknown.perm"],
        requiredPackages: [{ id: "@niop/core-contracts", range: "^2.0.0" }],
        requiredAgents: ["missing-agent"],
        requiredWorkflows: ["missing-workflow"],
      }),
      makeHealthyPorts()
    );
    expect(badDeps.valid).toBe(false);
    expect(badDeps.errors).toContain("unknown_capability:unknown.cap");
    expect(badDeps.errors).toContain("unknown_permission:unknown.perm");
    expect(badDeps.errors.some((e) => e.startsWith("incompatible_package_version:@niop/core-contracts@0.1.5"))).toBe(true);
    expect(badDeps.errors).toContain("unknown_agent_reference:missing-agent");
    expect(badDeps.errors).toContain("unknown_workflow_reference:missing-workflow");

    // Registration cannot bypass missing capabilityCatalog or permissionCatalog.
    const authService = makePolicyAuth();
    const unconfiguredCapCatalog = new ExtensionCatalogRegistry({
      authorizationService: authService,
      validationPorts: {
        permissionCatalog: makeHealthyPorts().permissionCatalog,
      } as unknown as ManifestValidationPorts,
    });
    await expect(unconfiguredCapCatalog.registerVersion(platformAdmin, makeValidManifest())).rejects.toThrow(
      "dependency_resolver_unavailable:capabilityCatalog"
    );

    const unconfiguredPermCatalog = new ExtensionCatalogRegistry({
      authorizationService: authService,
      validationPorts: {
        capabilityCatalog: makeHealthyPorts().capabilityCatalog,
      } as unknown as ManifestValidationPorts,
    });
    await expect(unconfiguredPermCatalog.registerVersion(platformAdmin, makeValidManifest())).rejects.toThrow(
      "dependency_resolver_unavailable:permissionCatalog"
    );

    // Registration rejects unknown capability or permission.
    const healthyCatalog = new ExtensionCatalogRegistry({
      authorizationService: authService,
      validationPorts: makeHealthyPorts(),
    });
    await expect(
      healthyCatalog.registerVersion(platformAdmin, makeValidManifest({ capabilities: ["unregistered.cap"] }))
    ).rejects.toThrow("unknown_capability:unregistered.cap");
    await expect(
      healthyCatalog.registerVersion(platformAdmin, makeValidManifest({ requiredPermissions: ["unregistered.perm"] }))
    ).rejects.toThrow("unknown_permission:unregistered.perm");

    // Publication revalidates consistently: if a registered capability is revoked prior to publication, publication fails closed.
    let allowAlphaRun = true;
    const revokingCatalog = new ExtensionCatalogRegistry({
      authorizationService: authService,
      validationPorts: makeHealthyPorts({
        capabilityCatalog: {
          hasCapability: (cap) => cap === "alpha.read" || (cap === "alpha.run" && allowAlphaRun),
        },
      }),
    });
    await revokingCatalog.registerVersion(platformAdmin, makeValidManifest());
    await revokingCatalog.transitionLifecycle(platformAdmin, "ext-alpha", "1.2.0", "pending_review", "submit");
    allowAlphaRun = false;
    await expect(
      revokingCatalog.transitionLifecycle(platformReviewer, "ext-alpha", "1.2.0", "approved", "approve")
    ).rejects.toThrow("unknown_capability:alpha.run");
  });

  it("enforces duplicate version rejection, immutable published versions, strict lifecycle, anti self-approval, concurrency & fail-closed audit (Findings C & D)", async () => {
    const catalog = new ExtensionCatalogRegistry({
      authorizationService: makePolicyAuth({
        allowedActors: new Map([
          [
            "org_platform:u_platform_admin",
            new Set([
              "module.catalog.register",
              "module.catalog.manage",
              "module.catalog.submit",
              "module.catalog.enable",
              "module.catalog.suspend",
              "module.catalog.deprecate",
            ]),
          ],
          ["org_platform:u_platform_reviewer", new Set(["module.catalog.approve"])],
        ]),
        delayMs: 10,
      }),
      validationPorts: makeHealthyPorts(),
      nowProvider: () => Date.parse("2026-12-10T05:00:00Z"),
    });

    // Concurrent registration of identical (id, version): exactly one succeeds, one fails duplicate_module_version.
    const regResults = await Promise.allSettled([
      catalog.registerVersion(platformAdmin, makeValidManifest()),
      catalog.registerVersion(platformAdmin, makeValidManifest()),
    ]);
    expect(regResults.filter((r) => r.status === "fulfilled")).toHaveLength(1);
    expect(regResults.filter((r) => r.status === "rejected")).toHaveLength(1);
    expect(catalog.getAuditEvents()).toHaveLength(1);

    const draft = catalog.getVersion("ext-alpha", "1.2.0")!;
    expect(draft.lifecycleStatus).toBe("draft");
    expect(Object.isFrozen(draft)).toBe(true);
    expect(Object.isFrozen(draft.manifest)).toBe(true);

    // Invalid lifecycle jumps blocked.
    await expect(
      catalog.transitionLifecycle(platformReviewer, "ext-alpha", "1.2.0", "approved", "skip review")
    ).rejects.toThrow("invalid_lifecycle_transition");
    await expect(
      catalog.transitionLifecycle(platformAdmin, "ext-alpha", "1.2.0", "enabled", "skip to enabled")
    ).rejects.toThrow("invalid_lifecycle_transition");

    // Module self-governance & unauthorized actor forbidden.
    await expect(
      catalog.transitionLifecycle(
        makeActor("ext-alpha", "org_platform"),
        "ext-alpha",
        "1.2.0",
        "pending_review",
        "self submit"
      )
    ).rejects.toThrow("module_self_governance_forbidden");
    await expect(
      catalog.transitionLifecycle(
        makeActor("u_stranger", "org_platform"),
        "ext-alpha",
        "1.2.0",
        "pending_review",
        "unauth"
      )
    ).rejects.toThrow("authorization_denied:missing_permission");

    await catalog.transitionLifecycle(platformAdmin, "ext-alpha", "1.2.0", "pending_review", "submit");
    await expect(
      catalog.updateDraftVersion(platformAdmin, makeValidManifest({ description: "tamper" }))
    ).rejects.toThrow("immutable_published_version");

    // Concurrent conflicting lifecycle transitions (approve vs return to draft) serialize cleanly: exactly 1 succeeds!
    const [approveRes, revertRes] = await Promise.allSettled([
      catalog.transitionLifecycle(platformReviewer, "ext-alpha", "1.2.0", "approved", "approve"),
      catalog.transitionLifecycle(platformAdmin, "ext-alpha", "1.2.0", "draft", "revert"),
    ]);
    expect([approveRes.status, revertRes.status].sort()).toEqual(["fulfilled", "rejected"]);

    // Publish new version cleanly alongside immutable 1.2.0.
    const v130 = await catalog.registerVersion(
      platformAdmin,
      makeValidManifest({ version: "1.3.0", description: "New version" })
    );
    expect(v130.manifest.version).toBe("1.3.0");

    // Audit failure leaves catalog state completely unchanged.
    const failingAuditCatalog = new ExtensionCatalogRegistry({
      authorizationService: makePolicyAuth(),
      validationPorts: makeHealthyPorts(),
      auditSink: {
        async record() {
          throw new Error("audit_store_down");
        },
      },
    });
    await expect(failingAuditCatalog.registerVersion(platformAdmin, makeValidManifest())).rejects.toThrow(
      "audit_record_failed"
    );
    expect(failingAuditCatalog.getVersion("ext-alpha", "1.2.0")).toBeUndefined();
  });

  it("enforces entitlement SoD across under_review/approve/reject, concurrency locks, expiry, suspension & revocation (Findings B, C, D)", async () => {
    let nowMs = Date.parse("2026-12-10T05:00:00Z");
    const authService = makePolicyAuth({
      allowedActors: new Map([
        ["org_platform:u_platform_admin", new Set(["module.catalog.register", "module.catalog.submit", "module.catalog.enable"])],
        ["org_platform:u_platform_reviewer", new Set(["module.catalog.approve"])],
        ["tenant_a:u_tenant_a_req", new Set(["module.entitlement.request", "module.entitlement.review"])],
        [
          "tenant_a:u_tenant_a_owner",
          new Set([
            "module.entitlement.read",
            "module.entitlement.review",
            "module.entitlement.provision",
            "module.entitlement.enable",
            "module.entitlement.suspend",
            "module.entitlement.revoke",
          ]),
        ],
        ["tenant_b:u_tenant_b_owner", new Set(["*"])],
      ]),
      delayMs: 10,
    });

    const catalog = new ExtensionCatalogRegistry({
      authorizationService: authService,
      validationPorts: makeHealthyPorts(),
      nowProvider: () => nowMs,
    });
    await catalog.registerVersion(platformAdmin, makeValidManifest());
    await catalog.transitionLifecycle(platformAdmin, "ext-alpha", "1.2.0", "pending_review", "submit");
    await catalog.transitionLifecycle(platformReviewer, "ext-alpha", "1.2.0", "approved", "approve");

    const entitlements = new TenantEntitlementManager({
      catalog,
      authorizationService: authService,
      nowProvider: () => nowMs,
    });

    // Even when an authorization service omits SoD (enforceSod: false), explicit entitlement SoD blocks self under_review/approve/reject!
    const permissiveSodAuth = makePolicyAuth({ enforceSod: false });
    const strictEntitlements = new TenantEntitlementManager({
      catalog,
      authorizationService: permissiveSodAuth,
      nowProvider: () => nowMs,
    });
    const sodReq = await strictEntitlements.requestEntitlement(tenantARequester, {
      targetTenantId: "tenant_a",
      moduleId: "ext-alpha",
      grantedCapabilities: ["alpha.read"],
      reason: "test self review",
    });
    await expect(
      strictEntitlements.transitionEntitlement(tenantARequester, "tenant_a", sodReq.id, "under_review", "self review")
    ).rejects.toThrow("self_review_forbidden");
    await strictEntitlements.transitionEntitlement(tenantAReviewer, "tenant_a", sodReq.id, "under_review", "valid review");
    await expect(
      strictEntitlements.transitionEntitlement(tenantARequester, "tenant_a", sodReq.id, "approved", "self approve")
    ).rejects.toThrow("self_approval_forbidden");
    await expect(
      strictEntitlements.transitionEntitlement(tenantARequester, "tenant_a", sodReq.id, "rejected", "self reject")
    ).rejects.toThrow("self_approval_forbidden");

    // Concurrent entitlement requests for same (tenant, module): exactly one succeeds.
    const [cReq1, cReq2] = await Promise.allSettled([
      entitlements.requestEntitlement(tenantARequester, {
        targetTenantId: "tenant_a",
        moduleId: "ext-alpha",
        grantedCapabilities: ["alpha.read"],
        reason: "need alpha 1",
      }),
      entitlements.requestEntitlement(tenantARequester, {
        targetTenantId: "tenant_a",
        moduleId: "ext-alpha",
        grantedCapabilities: ["alpha.read"],
        reason: "need alpha 2",
      }),
    ]);
    expect([cReq1.status, cReq2.status].sort()).toEqual(["fulfilled", "rejected"]);
    const activeReq = (cReq1.status === "fulfilled" ? cReq1.value : (cReq2 as PromiseFulfilledResult<typeof sodReq>).value);

    await entitlements.transitionEntitlement(tenantAReviewer, "tenant_a", activeReq.id, "under_review", "reviewing");

    // Concurrent approve vs reject: strictly serialized, only one wins!
    const [appRes, rejRes] = await Promise.allSettled([
      entitlements.transitionEntitlement(tenantAReviewer, "tenant_a", activeReq.id, "approved", "approve"),
      entitlements.transitionEntitlement(tenantAReviewer, "tenant_a", activeReq.id, "rejected", "reject"),
    ]);
    expect([appRes.status, rejRes.status].sort()).toEqual(["fulfilled", "rejected"]);

    // If approve won, revoke it before requesting req2; if reject won, terminal state already allows req2.
    const postRace = (await entitlements.getEntitlement("tenant_a", "ext-alpha"))!;
    expect(["approved", "rejected"]).toContain(postRace.status);
    if (postRace.status === "approved") {
      await entitlements.transitionEntitlement(tenantAReviewer, "tenant_a", postRace.id, "revoked", "reset");
    }
    const req2 = await entitlements.requestEntitlement(tenantARequester, {
      targetTenantId: "tenant_a",
      moduleId: "ext-alpha",
      grantedCapabilities: ["alpha.read"],
      validUntil: "2026-12-12T00:00:00Z",
      reason: "approved budget",
    });
    await entitlements.transitionEntitlement(tenantAReviewer, "tenant_a", req2.id, "under_review", "reviewing");
    await entitlements.transitionEntitlement(tenantAReviewer, "tenant_a", req2.id, "approved", "approved");
    await entitlements.transitionEntitlement(tenantAReviewer, "tenant_a", req2.id, "provisioning", "provisioning");
    await entitlements.transitionEntitlement(tenantAReviewer, "tenant_a", req2.id, "enabled", "enabled");

    // Finding 1: Without exact installed version (neither argument nor installedVersionProvider), isEntitled fails closed.
    expect(await entitlements.isEntitled("tenant_a", "ext-alpha", "alpha.read")).toBe(false);
    // Grant-only check is explicitly separate and verifies active entitlement grant without installation.
    expect(await entitlements.hasActiveCapabilityGrant("tenant_a", "ext-alpha", "alpha.read")).toBe(true);
    expect(await entitlements.hasActiveCapabilityGrant("tenant_b", "ext-alpha", "alpha.read")).toBe(false);
    // Exact installed version provided and matching catalog & entitlement is allowed.
    expect(await entitlements.isEntitled("tenant_a", "ext-alpha", "alpha.read", "1.2.0")).toBe(true);
    expect(await entitlements.isEntitled("tenant_b", "ext-alpha", "alpha.read", "1.2.0")).toBe(false);
    expect(entitlements.getAuditEvents().length).toBeGreaterThanOrEqual(8);

    // Expiry blocks immediately for both grant check and exact-version check.
    nowMs = Date.parse("2026-12-12T00:00:01Z");
    expect(await entitlements.hasActiveCapabilityGrant("tenant_a", "ext-alpha", "alpha.read")).toBe(false);
    expect(await entitlements.isEntitled("tenant_a", "ext-alpha", "alpha.read", "1.2.0")).toBe(false);
    expect((await entitlements.getEntitlement("tenant_a", "ext-alpha"))?.status).toBe("expired");

    // Audit sink failure rolls back entitlement transition without altering state.
    const failAuditEntitlements = new TenantEntitlementManager({
      catalog,
      authorizationService: permissiveSodAuth,
      auditSink: {
        async record() {
          throw new Error("audit_disk_full");
        },
      },
      nowProvider: () => nowMs,
    });
    await expect(
      failAuditEntitlements.requestEntitlement(tenantARequester, {
        targetTenantId: "tenant_a",
        moduleId: "ext-alpha",
        grantedCapabilities: ["alpha.read"],
        reason: "audit fail",
      })
    ).rejects.toThrow("audit_record_failed");
    expect(await failAuditEntitlements.getEntitlement("tenant_a", "ext-alpha")).toBeUndefined();
  });

  it("enforces Blocker 1 installed version constraints & exact-version capabilities, tenant config & suspension", async () => {
    const authService = makePolicyAuth({
      allowedActors: new Map([
        ["org_platform:u_platform_admin", new Set(["*"])],
        ["org_platform:u_platform_reviewer", new Set(["*"])],
        ["tenant_a:u_tenant_a_req", new Set(["module.entitlement.request"])],
        ["tenant_a:u_tenant_a_owner", new Set(["*"])],
        ["tenant_b:u_tenant_b_owner", new Set(["*"])],
      ]),
    });

    const catalog = new ExtensionCatalogRegistry({
      authorizationService: authService,
      validationPorts: makeHealthyPorts(),
    });

    // Publish 1.2.0 (capabilities: alpha.read, alpha.run) AND 2.0.0 (adds alpha.beta_feature).
    await catalog.registerVersion(
      platformAdmin,
      makeValidManifest({
        version: "1.2.0",
        capabilities: ["alpha.read", "alpha.run"],
        requiredIntegrations: ["ticketing-conn"],
      })
    );
    await catalog.transitionLifecycle(platformAdmin, "ext-alpha", "1.2.0", "pending_review", "submit 1.2.0");
    await catalog.transitionLifecycle(platformReviewer, "ext-alpha", "1.2.0", "approved", "approve 1.2.0");

    await catalog.registerVersion(
      platformAdmin,
      makeValidManifest({
        version: "2.0.0",
        capabilities: ["alpha.read", "alpha.run", "alpha.beta_feature"],
        requiredIntegrations: ["ticketing-conn"],
      })
    );
    await catalog.transitionLifecycle(platformAdmin, "ext-alpha", "2.0.0", "pending_review", "submit 2.0.0");
    await catalog.transitionLifecycle(platformReviewer, "ext-alpha", "2.0.0", "approved", "approve 2.0.0");

    const entitlements = new TenantEntitlementManager({
      catalog,
      authorizationService: authService,
    });
    const schemas = new InMemoryConfigSchemaRegistry([
      {
        schemaRef: "ext-alpha.config.v1",
        allowAdditionalFields: false,
        fields: {
          mode: { type: "string", required: true, allowedValues: ["readonly", "standard"] },
          maxResults: { type: "number", required: true },
        },
      },
    ]);
    const lifecycle = new ExtensionLifecycleService({
      catalog,
      entitlementService: entitlements,
      authorizationService: authService,
      validationPorts: makeHealthyPorts(),
      configSchemaRegistry: schemas,
      integrationReadiness: {
        isIntegrationReady: (t, i) => t === "tenant_a" && i === "ticketing-conn",
      },
    });
    entitlements.setInstalledVersionProvider((t, m) => lifecycle.getInstalledVersion(t, m));

    // Grant tenant_a entitlement constrained to ^1.0.0, granting alpha.read + alpha.beta_feature (missing alpha.run!).
    const ent = await entitlements.requestEntitlement(tenantARequester, {
      targetTenantId: "tenant_a",
      moduleId: "ext-alpha",
      moduleVersionConstraint: "^1.0.0",
      grantedCapabilities: ["alpha.read"],
      reason: "scoped v1 entitlement",
    });
    await entitlements.transitionEntitlement(tenantAReviewer, "tenant_a", ent.id, "under_review", "r");
    await entitlements.transitionEntitlement(tenantAReviewer, "tenant_a", ent.id, "approved", "a");
    await entitlements.transitionEntitlement(tenantAReviewer, "tenant_a", ent.id, "provisioning", "p");
    await entitlements.transitionEntitlement(tenantAReviewer, "tenant_a", ent.id, "enabled", "e");

    // Blocker 1 Test 1: Entitlement allows ^1.0.0; explicit installation request for 2.0.0 -> DENIED!
    await expect(
      lifecycle.installForTenant(tenantAReviewer, "tenant_a", "ext-alpha", "2.0.0")
    ).rejects.toThrow("entitlement_version_constraint_mismatch");

    // Blocker 1 Test 2: Explicit installation request for 1.2.0 -> ALLOWED!
    const installed = await lifecycle.installForTenant(tenantAReviewer, "tenant_a", "ext-alpha", "1.2.0");
    expect(installed.moduleVersion).toBe("1.2.0");

    // Invalid/secret config rejected; valid config succeeds.
    await expect(
      lifecycle.configureForTenant(tenantAReviewer, "tenant_a", "ext-alpha", {
        mode: "readonly",
        maxResults: 5,
        apiToken: "raw-secret",
      })
    ).rejects.toThrow("config_validation_failed:forbidden_sensitive_field:config.apiToken");
    await lifecycle.configureForTenant(tenantAReviewer, "tenant_a", "ext-alpha", {
      mode: "readonly",
      maxResults: 10,
    });
    await lifecycle.enableForTenant(tenantAReviewer, "tenant_a", "ext-alpha");

    // Installed 1.2.0 with granted alpha.read -> ready & entitled.
    expect(await lifecycle.checkReadiness(tenantAReviewer, "ext-alpha", "alpha.read")).toEqual({
      ready: true,
      reasonCode: "ready",
    });
    expect(await entitlements.isEntitled("tenant_a", "ext-alpha", "alpha.read")).toBe(true);

    // Blocker 1 Test 4: Capability exists in catalog 2.0.0 (alpha.beta_feature) but NOT in installed 1.2.0 -> DENIED!
    expect(await lifecycle.checkReadiness(tenantAReviewer, "ext-alpha", "alpha.beta_feature")).toEqual({
      ready: false,
      reasonCode: "capability_not_declared_in_installed_version",
    });
    expect(await entitlements.isEntitled("tenant_a", "ext-alpha", "alpha.beta_feature")).toBe(false);

    // Blocker 1 Test 5: Capability exists in installed 1.2.0 manifest (alpha.run) but NOT granted by tenant entitlement -> DENIED!
    expect(await lifecycle.checkReadiness(tenantAReviewer, "ext-alpha", "alpha.run")).toEqual({
      ready: false,
      reasonCode: "capability_not_entitled",
    });
    expect(await entitlements.isEntitled("tenant_a", "ext-alpha", "alpha.run")).toBe(false);

    // Blocker 1 Test 6: Cross-tenant entitlement / installation / capability remain denied.
    expect(await entitlements.isEntitled("tenant_b", "ext-alpha", "alpha.read")).toBe(false);
    await expect(lifecycle.getInstallationForActor(tenantBAdmin, "tenant_a", "ext-alpha")).rejects.toThrow(
      "tenant_scope_mismatch"
    );

    // Suspend & re-enable, plus audit failure on lifecycle mutation leaves state unchanged.
    await lifecycle.suspendForTenant(tenantAReviewer, "tenant_a", "ext-alpha", "maintenance");
    expect((await lifecycle.checkReadiness(tenantAReviewer, "ext-alpha")).reasonCode).toBe("tenant_module_suspended");
    await lifecycle.enableForTenant(tenantAReviewer, "tenant_a", "ext-alpha");
    expect((await lifecycle.checkReadiness(tenantAReviewer, "ext-alpha")).ready).toBe(true);

    // Blocker 1 Test 3: Tenant installs 2.0.0 under an approved 2.x entitlement, then entitlement changes to ^1.0.0 -> readiness denied!
    await entitlements.transitionEntitlement(tenantAReviewer, "tenant_a", ent.id, "revoked", "upgrade cycle");
    const entV2 = await entitlements.requestEntitlement(tenantARequester, {
      targetTenantId: "tenant_a",
      moduleId: "ext-alpha",
      moduleVersionConstraint: "^2.0.0",
      grantedCapabilities: ["alpha.read", "alpha.beta_feature"],
      reason: "install 2.0.0",
    });
    await entitlements.transitionEntitlement(tenantAReviewer, "tenant_a", entV2.id, "under_review", "r");
    await entitlements.transitionEntitlement(tenantAReviewer, "tenant_a", entV2.id, "approved", "a");
    await entitlements.transitionEntitlement(tenantAReviewer, "tenant_a", entV2.id, "provisioning", "p");
    await entitlements.transitionEntitlement(tenantAReviewer, "tenant_a", entV2.id, "enabled", "e");
    // Now tenant's active entitlement requires ^2.0.0 while tenant's installed version is STILL 1.2.0!
    // Grant-only check sees active grant for alpha.beta_feature, while installed-extension checks MUST fail closed.
    expect(await entitlements.hasActiveCapabilityGrant("tenant_a", "ext-alpha", "alpha.beta_feature")).toBe(true);
    expect(await entitlements.isEntitled("tenant_a", "ext-alpha", "alpha.beta_feature")).toBe(false);
    expect(await lifecycle.checkReadiness(tenantAReviewer, "ext-alpha", "alpha.read")).toEqual({
      ready: false,
      reasonCode: "entitlement_version_constraint_mismatch",
    });
    expect(await entitlements.isEntitled("tenant_a", "ext-alpha", "alpha.read")).toBe(false);
  });

  it("reaches actual dependency-resolution path on installed modules and fails closed when resolvers throw or are omitted (Finding E)", async () => {
    const authService = makePolicyAuth();
    const healthyPorts = makeHealthyPorts();
    const catalog = new ExtensionCatalogRegistry({
      authorizationService: authService,
      validationPorts: healthyPorts,
    });
    await catalog.registerVersion(
      platformAdmin,
      makeValidManifest({ requiredIntegrations: ["crm"] })
    );
    await catalog.transitionLifecycle(platformAdmin, "ext-alpha", "1.2.0", "pending_review", "submit");
    await catalog.transitionLifecycle(platformReviewer, "ext-alpha", "1.2.0", "approved", "approve");

    const entitlements = new TenantEntitlementManager({
      catalog,
      authorizationService: authService,
    });
    const ent = await entitlements.requestEntitlement(tenantARequester, {
      targetTenantId: "tenant_a",
      moduleId: "ext-alpha",
      grantedCapabilities: ["alpha.read"],
      reason: "test resolver availability",
    });
    await entitlements.transitionEntitlement(tenantAReviewer, "tenant_a", ent.id, "under_review", "r");
    await entitlements.transitionEntitlement(tenantAReviewer, "tenant_a", ent.id, "approved", "a");
    await entitlements.transitionEntitlement(tenantAReviewer, "tenant_a", ent.id, "provisioning", "p");
    await entitlements.transitionEntitlement(tenantAReviewer, "tenant_a", ent.id, "enabled", "e");

    const schemas = new InMemoryConfigSchemaRegistry([
      {
        schemaRef: "ext-alpha.config.v1",
        fields: { mode: { type: "string", required: true } },
      },
    ]);

    let failTarget: "none" | "cap" | "perm" | "pkg" | "agent" | "wf" | "integration" = "none";
    const togglePorts: ManifestValidationPorts = {
      capabilityCatalog: {
        hasCapability(cap) {
          if (failTarget === "cap") throw new Error("cap_down");
          return healthyPorts.capabilityCatalog.hasCapability(cap);
        },
      },
      permissionCatalog: {
        hasPermission(perm) {
          if (failTarget === "perm") throw new Error("perm_down");
          return healthyPorts.permissionCatalog.hasPermission(perm);
        },
      },
      packageCatalog: {
        getPackageVersion(id) {
          if (failTarget === "pkg") throw new Error("pkg_down");
          return healthyPorts.packageCatalog!.getPackageVersion(id);
        },
      },
      agentResolver: {
        hasApprovedAgent(id) {
          if (failTarget === "agent") throw new Error("agent_down");
          return healthyPorts.agentResolver!.hasApprovedAgent(id);
        },
      },
      workflowResolver: {
        hasApprovedWorkflow(id) {
          if (failTarget === "wf") throw new Error("wf_down");
          return healthyPorts.workflowResolver!.hasApprovedWorkflow(id);
        },
      },
    };

    const toggleLifecycle = new ExtensionLifecycleService({
      catalog,
      entitlementService: entitlements,
      authorizationService: authService,
      validationPorts: togglePorts,
      configSchemaRegistry: schemas,
      integrationReadiness: {
        isIntegrationReady() {
          if (failTarget === "integration") throw new Error("integration_probe_down");
          return true;
        },
      },
    });

    await toggleLifecycle.installForTenant(tenantAReviewer, "tenant_a", "ext-alpha");
    await toggleLifecycle.configureForTenant(tenantAReviewer, "tenant_a", "ext-alpha", { mode: "safe" });
    await toggleLifecycle.enableForTenant(tenantAReviewer, "tenant_a", "ext-alpha");

    const executeSpy = vi.fn();
    const healthyCheck = await toggleLifecycle.checkReadiness(tenantAReviewer, "ext-alpha");
    expect(healthyCheck).toEqual({ ready: true, reasonCode: "ready" });
    if (healthyCheck.ready) executeSpy();
    expect(executeSpy).toHaveBeenCalledTimes(1);

    // Every single throwing resolver now runs AFTER installation/entitlement/config checks pass and fails closed!
    for (const target of ["cap", "perm", "pkg", "agent", "wf", "integration"] as const) {
      failTarget = target;
      const check = await toggleLifecycle.checkReadiness(tenantAReviewer, "ext-alpha");
      expect(check.ready).toBe(false);
      expect(check.reasonCode).toBe("dependency_resolver_unavailable");
      if (check.ready) executeSpy();
    }
    expect(executeSpy).toHaveBeenCalledTimes(1);

    // Audit sink failure on lifecycle action leaves installation state intact.
    const auditFailLifecycle = new ExtensionLifecycleService({
      catalog,
      entitlementService: entitlements,
      authorizationService: authService,
      validationPorts: healthyPorts,
      configSchemaRegistry: schemas,
      auditSink: {
        async record() {
          throw new Error("audit_unavailable");
        },
      },
    });
    await expect(
      auditFailLifecycle.installForTenant(tenantAReviewer, "tenant_a", "ext-alpha")
    ).rejects.toThrow("audit_record_failed");
    expect(auditFailLifecycle.getInstalledVersion("tenant_a", "ext-alpha")).toBeUndefined();
  });

  it("protects registerVersion and updateDraftVersion from async mid-flight and post-call manifest mutations (Finding 3)", async () => {
    const authService = makePolicyAuth();
    let releaseRegisterGate!: () => void;
    let registerGateReached!: () => void;
    const registerGate = new Promise<void>((resolve) => {
      releaseRegisterGate = resolve;
    });
    const gateEntered = new Promise<void>((resolve) => {
      registerGateReached = resolve;
    });

    let pauseHook: (() => Promise<void>) | undefined;
    const basePorts = makeHealthyPorts();
    const pausedPorts: ManifestValidationPorts = {
      ...basePorts,
      capabilityCatalog: {
        async hasCapability(cap: string): Promise<boolean> {
          if (pauseHook) {
            const hook = pauseHook;
            pauseHook = undefined;
            await hook();
          }
          return basePorts.capabilityCatalog.hasCapability(cap);
        },
      },
    };

    pauseHook = async () => {
      registerGateReached();
      await registerGate;
    };

    const catalog = new ExtensionCatalogRegistry({
      authorizationService: authService,
      validationPorts: pausedPorts,
    });

    const inputManifest = makeValidManifest({
      version: "1.0.0",
      description: "Immutable initial snapshot",
      capabilities: ["alpha.read"],
      requiredPackages: [{ id: "@niop/core-contracts", range: "^0.1.0" }],
      requiredAgents: ["agent-alpha"],
    });
    const expectedDigest = computeManifestDigest(inputManifest);

    // Start async registration; validation yields while checking capabilities.
    const registerPromise = catalog.registerVersion(platformAdmin, inputManifest);
    await gateEntered;

    // Attacker mutates top-level fields and nested arrays/objects while async validation awaits.
    inputManifest.description = "Tampered mid-flight";
    inputManifest.capabilities.push("alpha.run");
    inputManifest.requiredPackages[0]!.range = "*";
    inputManifest.requiredAgents!.push("agent-rogue");

    releaseRegisterGate();
    const registered = await registerPromise;

    expect(registered.manifest.description).toBe("Immutable initial snapshot");
    expect(registered.manifest.capabilities).toEqual(["alpha.read"]);
    expect(registered.manifest.requiredPackages).toEqual([{ id: "@niop/core-contracts", range: "^0.1.0" }]);
    expect(registered.manifest.requiredAgents).toEqual(["agent-alpha"]);
    expect(registered.manifestDigest).toBe(expectedDigest);

    // Returned manifest and stored snapshot are deeply frozen and cannot be mutated post-call.
    expect(Object.isFrozen(registered.manifest)).toBe(true);
    expect(Object.isFrozen(registered.manifest.capabilities)).toBe(true);
    expect(Object.isFrozen(registered.manifest.requiredPackages[0])).toBe(true);
    expect(() => {
      (registered.manifest.capabilities as string[]).push("alpha.hack");
    }).toThrow();

    // Now test updateDraftVersion against async mid-flight mutation.
    let releaseUpdateGate!: () => void;
    let updateGateReached!: () => void;
    const updateGate = new Promise<void>((resolve) => {
      releaseUpdateGate = resolve;
    });
    const updateEntered = new Promise<void>((resolve) => {
      updateGateReached = resolve;
    });
    pauseHook = async () => {
      updateGateReached();
      await updateGate;
    };

    const draftUpdate = makeValidManifest({
      version: "1.0.0",
      description: "Clean draft update",
      capabilities: ["alpha.read", "alpha.run"],
      requiredPackages: [{ id: "@niop/core-contracts", range: "^0.1.0" }],
      requiredAgents: ["agent-alpha"],
    });
    const expectedUpdatedDigest = computeManifestDigest(draftUpdate);

    const updatePromise = catalog.updateDraftVersion(platformAdmin, draftUpdate);
    await updateEntered;

    // Mutate update payload mid-flight after entry.
    draftUpdate.description = "Tampered update mid-flight";
    draftUpdate.capabilities.push("alpha.beta_feature");
    draftUpdate.requiredPackages[0]!.range = "^9.0.0";

    releaseUpdateGate();
    const updated = await updatePromise;

    expect(updated.manifest.description).toBe("Clean draft update");
    expect(updated.manifest.capabilities).toEqual(["alpha.read", "alpha.run"]);
    expect(updated.manifest.requiredPackages).toEqual([{ id: "@niop/core-contracts", range: "^0.1.0" }]);
    expect(updated.manifestDigest).toBe(expectedUpdatedDigest);
    expect(catalog.getVersion("ext-alpha", "1.0.0")?.manifestDigest).toBe(expectedUpdatedDigest);
  });

  it("uses a single consistent entitlement snapshot in isEntitled() without TOCTOU re-reads and enforces validity/lifecycle states", async () => {
    const authService = makePolicyAuth({ enforceSod: true });
    const catalog = new ExtensionCatalogRegistry({
      authorizationService: authService,
      validationPorts: makeHealthyPorts(),
    });
    await catalog.registerVersion(
      platformAdmin,
      makeValidManifest({ version: "1.2.0", capabilities: ["alpha.read", "alpha.run"] })
    );
    await catalog.transitionLifecycle(platformAdmin, "ext-alpha", "1.2.0", "pending_review", "submit");
    await catalog.transitionLifecycle(platformReviewer, "ext-alpha", "1.2.0", "approved", "approve");

    let nowMs = Date.parse("2026-12-09T12:00:00Z");
    const entitlements = new TenantEntitlementManager({
      catalog,
      authorizationService: authService,
      nowProvider: () => nowMs,
    });

    // Provision entitlement whose validity starts in the future (2026-12-10T00:00:00Z) and expires at 2026-12-20T00:00:00Z.
    const ent = await entitlements.requestEntitlement(tenantARequester, {
      targetTenantId: "tenant_a",
      moduleId: "ext-alpha",
      moduleVersionConstraint: "^1.0.0",
      grantedCapabilities: ["alpha.read"],
      validFrom: "2026-12-10T00:00:00Z",
      validUntil: "2026-12-20T00:00:00Z",
      reason: "time-bounded snapshot check",
    });
    await entitlements.transitionEntitlement(tenantAReviewer, "tenant_a", ent.id, "under_review", "review");
    await entitlements.transitionEntitlement(tenantAReviewer, "tenant_a", ent.id, "approved", "approve");
    await entitlements.transitionEntitlement(tenantAReviewer, "tenant_a", ent.id, "provisioning", "provision");
    const enabledRecord = await entitlements.transitionEntitlement(tenantAReviewer, "tenant_a", ent.id, "enabled", "enable");

    // 1. Not-yet-valid entitlement (validFrom > now) is denied for both isEntitled and hasActiveCapabilityGrant.
    expect(await entitlements.isEntitled("tenant_a", "ext-alpha", "alpha.read", "1.2.0")).toBe(false);
    expect(await entitlements.hasActiveCapabilityGrant("tenant_a", "ext-alpha", "alpha.read")).toBe(false);

    // Move clock into active validity window.
    nowMs = Date.parse("2026-12-10T12:00:00Z");

    // 2. Missing exact installed version is denied even when grant is active.
    expect(await entitlements.hasActiveCapabilityGrant("tenant_a", "ext-alpha", "alpha.read")).toBe(true);
    expect(await entitlements.isEntitled("tenant_a", "ext-alpha", "alpha.read")).toBe(false);

    // 3. Enabled entitlement with valid exact installed version is allowed and queries getEntitlement only once.
    const getEntitlementSpy = vi.spyOn(entitlements, "getEntitlement");
    expect(await entitlements.isEntitled("tenant_a", "ext-alpha", "alpha.read", "1.2.0")).toBe(true);
    expect(getEntitlementSpy).toHaveBeenCalledTimes(1);

    // 4. Cross-tenant & capability/version mismatch remain denied.
    expect(await entitlements.isEntitled("tenant_b", "ext-alpha", "alpha.read", "1.2.0")).toBe(false);
    expect(await entitlements.isEntitled("tenant_a", "ext-alpha", "alpha.run", "1.2.0")).toBe(false);
    expect(await entitlements.isEntitled("tenant_a", "ext-alpha", "alpha.read", "2.0.0")).toBe(false);
    getEntitlementSpy.mockRestore();

    // 5. Simulate TOCTOU race where consecutive reads return enabled then revoked (or revoked then enabled):
    // isEntitled() must perform exactly one entitlement read per call and never mix two snapshots.
    const revokedSnapshot = { ...enabledRecord, status: "revoked" as const };
    const raceSpy = vi
      .spyOn(entitlements, "getEntitlement")
      .mockResolvedValueOnce(enabledRecord)
      .mockResolvedValueOnce(revokedSnapshot)
      .mockResolvedValueOnce(revokedSnapshot)
      .mockResolvedValueOnce(enabledRecord);

    // Decision 1 reads snapshot #1 cleanly (enabled) -> only 1 read made (snapshot #2 never consumed mid-call).
    expect(await entitlements.isEntitled("tenant_a", "ext-alpha", "alpha.read", "1.2.0")).toBe(true);
    expect(raceSpy).toHaveBeenCalledTimes(1);

    // Decision 2 reads snapshot #2 (revoked) -> denied with exactly 1 additional read.
    expect(await entitlements.isEntitled("tenant_a", "ext-alpha", "alpha.read", "1.2.0")).toBe(false);
    expect(raceSpy).toHaveBeenCalledTimes(2);

    // Decision 3 reads revoked first while a subsequent read would have been enabled -> denied on 1 read without retrying.
    expect(await entitlements.isEntitled("tenant_a", "ext-alpha", "alpha.read", "1.2.0")).toBe(false);
    expect(raceSpy).toHaveBeenCalledTimes(3);
    raceSpy.mockRestore();

    // 6. Real lifecycle suspension -> denied; re-enable -> allowed; revocation -> denied; expiry -> denied.
    await entitlements.transitionEntitlement(tenantAReviewer, "tenant_a", ent.id, "suspended", "incident pause");
    expect(await entitlements.isEntitled("tenant_a", "ext-alpha", "alpha.read", "1.2.0")).toBe(false);
    await entitlements.transitionEntitlement(tenantAReviewer, "tenant_a", ent.id, "enabled", "resume");
    expect(await entitlements.isEntitled("tenant_a", "ext-alpha", "alpha.read", "1.2.0")).toBe(true);
    await entitlements.transitionEntitlement(tenantAReviewer, "tenant_a", ent.id, "revoked", "terminated");
    expect(await entitlements.isEntitled("tenant_a", "ext-alpha", "alpha.read", "1.2.0")).toBe(false);

    // Expired entitlement check (validUntil <= now).
    const ent2 = await entitlements.requestEntitlement(tenantARequester, {
      targetTenantId: "tenant_a",
      moduleId: "ext-alpha",
      moduleVersionConstraint: "^1.0.0",
      grantedCapabilities: ["alpha.read"],
      validUntil: "2026-12-15T00:00:00Z",
      reason: "expiry check",
    });
    await entitlements.transitionEntitlement(tenantAReviewer, "tenant_a", ent2.id, "under_review", "review");
    await entitlements.transitionEntitlement(tenantAReviewer, "tenant_a", ent2.id, "approved", "approve");
    await entitlements.transitionEntitlement(tenantAReviewer, "tenant_a", ent2.id, "provisioning", "provision");
    await entitlements.transitionEntitlement(tenantAReviewer, "tenant_a", ent2.id, "enabled", "enable");
    expect(await entitlements.isEntitled("tenant_a", "ext-alpha", "alpha.read", "1.2.0")).toBe(true);
    nowMs = Date.parse("2026-12-15T00:00:00Z");
    expect(await entitlements.isEntitled("tenant_a", "ext-alpha", "alpha.read", "1.2.0")).toBe(false);
  });

  it("enforces global entitlement ID uniqueness across concurrent cross-tenant and multi-module requests without partial audit state", async () => {
    const delayedAuth = makePolicyAuth({ delayMs: 25, enforceSod: true });
    const catalog = new ExtensionCatalogRegistry({
      authorizationService: delayedAuth,
      validationPorts: makeHealthyPorts(),
    });
    await catalog.registerVersion(
      platformAdmin,
      makeValidManifest({ id: "ext-alpha", version: "1.2.0", capabilities: ["alpha.read"] })
    );
    await catalog.transitionLifecycle(platformAdmin, "ext-alpha", "1.2.0", "pending_review", "submit alpha");
    await catalog.transitionLifecycle(platformReviewer, "ext-alpha", "1.2.0", "approved", "approve alpha");

    await catalog.registerVersion(
      platformAdmin,
      makeValidManifest({
        id: "ext-beta",
        version: "1.0.0",
        capabilities: ["beta.read"],
        requiredPermissions: ["beta.read"],
      })
    );
    await catalog.transitionLifecycle(platformAdmin, "ext-beta", "1.0.0", "pending_review", "submit beta");
    await catalog.transitionLifecycle(platformReviewer, "ext-beta", "1.0.0", "approved", "approve beta");

    // 1. Concurrent cross-tenant, different-module requests using the exact same explicit ID.
    const crossTenantMgr = new TenantEntitlementManager({
      catalog,
      authorizationService: delayedAuth,
    });
    const crossResults = await Promise.allSettled([
      crossTenantMgr.requestEntitlement(tenantARequester, {
        id: "ent_shared_global_1",
        targetTenantId: "tenant_a",
        moduleId: "ext-alpha",
        moduleVersionConstraint: "^1.0.0",
        grantedCapabilities: ["alpha.read"],
        reason: "tenant A concurrent request",
      }),
      crossTenantMgr.requestEntitlement(tenantBAdmin, {
        id: "ent_shared_global_1",
        targetTenantId: "tenant_b",
        moduleId: "ext-beta",
        moduleVersionConstraint: "^1.0.0",
        grantedCapabilities: ["beta.read"],
        reason: "tenant B concurrent duplicate ID",
      }),
    ]);

    expect(crossResults[0]!.status).toBe("fulfilled");
    expect(crossResults[1]!.status).toBe("rejected");
    if (crossResults[1]!.status === "rejected") {
      expect(String(crossResults[1]!.reason)).toContain("duplicate_entitlement_id");
    }

    // Successful tenant retrieves its untouched record; losing tenant cannot retrieve or access it.
    const tenantARecord = await crossTenantMgr.getEntitlementForActor(tenantAReviewer, "tenant_a", "ext-alpha");
    expect(tenantARecord?.id).toBe("ent_shared_global_1");
    expect(tenantARecord?.tenantId).toBe("tenant_a");
    expect(tenantARecord?.moduleId).toBe("ext-alpha");
    expect(await crossTenantMgr.getEntitlement("tenant_b", "ext-beta")).toBeUndefined();
    expect(await crossTenantMgr.getEntitlementForActor(tenantBAdmin, "tenant_b", "ext-beta")).toBeUndefined();
    await expect(
      crossTenantMgr.getEntitlementForActor(tenantBAdmin, "tenant_a", "ext-alpha")
    ).rejects.toThrow("tenant_scope_mismatch");

    // Only the successful request emitted an audit event.
    expect(crossTenantMgr.getAuditEvents()).toHaveLength(1);
    expect(crossTenantMgr.getAuditEvents()[0]!.tenantId).toBe("tenant_a");
    expect(crossTenantMgr.getAuditEvents()[0]!.resourceId).toBe("ent_shared_global_1");

    // Losing tenant can still create its own entitlement with a distinct ID while both pair mappings stay consistent.
    const tenantBRecord = await crossTenantMgr.requestEntitlement(tenantBAdmin, {
      id: "ent_tenant_b_unique",
      targetTenantId: "tenant_b",
      moduleId: "ext-beta",
      moduleVersionConstraint: "^1.0.0",
      grantedCapabilities: ["beta.read"],
      reason: "tenant B valid unique ID",
    });
    expect(tenantBRecord.id).toBe("ent_tenant_b_unique");
    expect((await crossTenantMgr.getEntitlement("tenant_a", "ext-alpha"))?.id).toBe("ent_shared_global_1");
    expect((await crossTenantMgr.getEntitlement("tenant_b", "ext-beta"))?.id).toBe("ent_tenant_b_unique");

    // 2. Concurrent duplicate explicit ID across DIFFERENT modules within the SAME tenant.
    const sameTenantMgr = new TenantEntitlementManager({
      catalog,
      authorizationService: delayedAuth,
    });
    const sameTenantResults = await Promise.allSettled([
      sameTenantMgr.requestEntitlement(tenantARequester, {
        id: "ent_same_tenant_dup",
        targetTenantId: "tenant_a",
        moduleId: "ext-alpha",
        grantedCapabilities: ["alpha.read"],
        reason: "tenant A alpha",
      }),
      sameTenantMgr.requestEntitlement(tenantARequester, {
        id: "ent_same_tenant_dup",
        targetTenantId: "tenant_a",
        moduleId: "ext-beta",
        grantedCapabilities: ["beta.read"],
        reason: "tenant A beta duplicate",
      }),
    ]);

    expect(sameTenantResults[0]!.status).toBe("fulfilled");
    expect(sameTenantResults[1]!.status).toBe("rejected");
    if (sameTenantResults[1]!.status === "rejected") {
      expect(String(sameTenantResults[1]!.reason)).toContain("duplicate_entitlement_id");
    }
    expect((await sameTenantMgr.getEntitlement("tenant_a", "ext-alpha"))?.id).toBe("ent_same_tenant_dup");
    expect(await sameTenantMgr.getEntitlement("tenant_a", "ext-beta")).toBeUndefined();
    expect(sameTenantMgr.getAuditEvents()).toHaveLength(1);

    // Generated ID retains existing behavior for another module on the same tenant.
    const generatedBeta = await sameTenantMgr.requestEntitlement(tenantARequester, {
      targetTenantId: "tenant_a",
      moduleId: "ext-beta",
      grantedCapabilities: ["beta.read"],
      reason: "generated ID after duplicate failure",
    });
    expect(generatedBeta.id.startsWith("ent_")).toBe(true);
    expect((await sameTenantMgr.getEntitlement("tenant_a", "ext-alpha"))?.id).toBe("ent_same_tenant_dup");
    expect((await sameTenantMgr.getEntitlement("tenant_a", "ext-beta"))?.id).toBe(generatedBeta.id);

    // 3. Failed audit recording neither leaves a partial entitlement nor reserves the explicit ID.
    let shouldFailAudit = true;
    const recordedEvents: AuditEvent[] = [];
    const rollbackMgr = new TenantEntitlementManager({
      catalog,
      authorizationService: delayedAuth,
      auditSink: {
        async record(event) {
          if (shouldFailAudit) {
            throw new Error("audit_write_error");
          }
          recordedEvents.push(event);
        },
      },
    });
    await expect(
      rollbackMgr.requestEntitlement(tenantARequester, {
        id: "ent_retryable_after_audit_fail",
        targetTenantId: "tenant_a",
        moduleId: "ext-alpha",
        grantedCapabilities: ["alpha.read"],
        reason: "audit failure test",
      })
    ).rejects.toThrow("audit_record_failed");
    expect(await rollbackMgr.getEntitlement("tenant_a", "ext-alpha")).toBeUndefined();
    expect(recordedEvents).toHaveLength(0);

    shouldFailAudit = false;
    const recovered = await rollbackMgr.requestEntitlement(tenantBAdmin, {
      id: "ent_retryable_after_audit_fail",
      targetTenantId: "tenant_b",
      moduleId: "ext-beta",
      grantedCapabilities: ["beta.read"],
      reason: "reuse ID after failed audit",
    });
    expect(recovered.id).toBe("ent_retryable_after_audit_fail");
    expect((await rollbackMgr.getEntitlement("tenant_b", "ext-beta"))?.id).toBe("ent_retryable_after_audit_fail");
    expect(recordedEvents).toHaveLength(1);
  });
});
