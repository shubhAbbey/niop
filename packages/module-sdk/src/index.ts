import type { ModuleManifest, TenantContext } from "@niop/core-contracts";

export * from "./semver.js";
export * from "./manifest-validator.js";
export * from "./catalog.js";
export * from "./entitlement.js";
export * from "./lifecycle.js";

export interface ModuleRegistryPort {
  register(manifest: ModuleManifest): void;
  get(moduleId: string): ModuleManifest | undefined;
}

export interface ModuleReadinessResult {
  readonly ready: boolean;
  readonly reasonCode?: string;
  readonly missingIntegrations?: readonly string[];
  readonly missingPackages?: readonly string[];
}

export interface ModuleCompatibilityValidatorPort {
  validate(manifest: ModuleManifest): { valid: boolean; errors: string[] };
  checkReadiness(tenantContext: TenantContext, moduleId: string): Promise<ModuleReadinessResult>;
}

/**
 * In-memory module manifest registry preserved for foundation tests and local demos.
 * Full M1-04 governance, versioning, lifecycle, and readiness use ExtensionCatalogRegistry,
 * TenantEntitlementManager, and ExtensionLifecycleService.
 */
export class InMemoryModuleRegistry implements ModuleRegistryPort {
  private readonly modules = new Map<string, ModuleManifest>();

  register(manifest: ModuleManifest): void {
    if (!manifest.id || !manifest.version || manifest.capabilities.length === 0) {
      throw new Error("invalid_module_manifest");
    }
    if (this.modules.has(manifest.id)) throw new Error("module_already_registered");
    this.modules.set(manifest.id, structuredClone(manifest));
  }

  get(moduleId: string): ModuleManifest | undefined {
    const value = this.modules.get(moduleId);
    return value ? structuredClone(value) : undefined;
  }
}
