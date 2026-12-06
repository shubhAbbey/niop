import type { AgentManifest } from "@niop/core-contracts";

export interface AgentRegistryPort {
  register(manifest: AgentManifest): void;
  get(agentId: string): AgentManifest | undefined;
}

export class InMemoryAgentRegistry implements AgentRegistryPort {
  private readonly agents = new Map<string, AgentManifest>();
  register(manifest: AgentManifest): void {
    if (!manifest.id || !manifest.version || !manifest.inputSchemaId || !manifest.outputSchemaId) {
      throw new Error("invalid_agent_manifest");
    }
    if (manifest.allowedToolIds.some((id) => !id.trim())) throw new Error("invalid_tool_allowlist");
    if (this.agents.has(manifest.id)) throw new Error("agent_already_registered");
    this.agents.set(manifest.id, structuredClone(manifest));
  }
  get(agentId: string): AgentManifest | undefined {
    const value = this.agents.get(agentId);
    return value ? structuredClone(value) : undefined;
  }
}
