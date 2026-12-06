import type { ModuleManifest } from "@niop/core-contracts";

export interface ModuleRegistryPort {
  register(manifest: ModuleManifest): void;
  get(moduleId: string): ModuleManifest | undefined;
}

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
