import type { AgentManifest, TenantContext } from "@niop/core-contracts";

export interface AgentRegistryPort {
  register(manifest: AgentManifest): void;
  get(agentId: string): AgentManifest | undefined;
}

export interface ModelCompletionRequest {
  readonly tenantId: string;
  readonly modelProfileRef: string;
  readonly promptId: string;
  readonly promptVersion: string;
  readonly systemInstruction: string;
  readonly userContent: string;
  readonly outputSchemaId: string;
  readonly maxTokens: number;
  readonly timeoutMs: number;
  readonly correlationId: string;
}

export interface ModelCompletionResponse {
  readonly providerId: string;
  readonly modelVersion: string;
  readonly mode: "live" | "mock";
  readonly structuredOutput: unknown;
  readonly inputTokens?: number;
  readonly outputTokens?: number;
}

export interface ModelAdapterPort {
  readonly providerId: string;
  readonly mode: "live" | "mock";
  complete(request: ModelCompletionRequest): Promise<ModelCompletionResponse>;
}

export interface AgentInvocationRequest {
  readonly tenantContext: TenantContext;
  readonly agentId: string;
  readonly input: unknown;
  readonly allowedToolIds: readonly string[];
}

export interface AgentInvocationResult {
  readonly status: "completed" | "refused" | "failed";
  readonly output?: unknown;
  readonly proposedToolCalls?: ReadonlyArray<{ readonly toolId: string; readonly input: unknown }>;
  readonly reasonCode?: string;
}

export interface AgentRuntimePort {
  invoke(request: AgentInvocationRequest): Promise<AgentInvocationResult>;
}

/**
 * In-memory agent manifest registry for foundation tests and local demos.
 * Bounded agent execution, prompt/budget controls, and evaluation belong in M1-05 and M1-11.
 */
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
