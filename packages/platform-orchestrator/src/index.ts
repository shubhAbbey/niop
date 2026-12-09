import type { AuthorizationDecision, RequestEnvelope, TenantContext } from "@niop/core-contracts";

export interface ClassifiedIntent {
  capability: string;
  moduleId: string;
  confidence: number;
}

export interface OrchestratorPorts {
  classify(text: string): Promise<ClassifiedIntent | undefined>;
  isEntitled(tenantId: string, moduleId: string, capability: string): Promise<boolean>;
  isModuleEnabled(tenantId: string, moduleId: string): Promise<boolean>;
  isIntegrationReady(tenantId: string, capability: string): Promise<boolean>;
  authorize(context: TenantContext, permission: string): Promise<AuthorizationDecision>;
  execute(context: TenantContext, intent: ClassifiedIntent): Promise<{ executionId: string }>;
  recordDenied(context: TenantContext, reason: string): Promise<void>;
}

export type OrchestrationResult =
  | { status: "denied"; reason: string }
  | { status: "needs_clarification" }
  | { status: "accepted"; executionId: string };

export interface RequestGatewayPort {
  accept(envelope: RequestEnvelope, rawCredential: unknown): Promise<OrchestrationResult>;
}

/**
 * Platform-controlled request orchestration. The classifier has no action tools.
 * No execution port is called until entitlement, module, dependency and authorization checks pass.
 */
export class PlatformOrchestrator {
  constructor(private readonly ports: OrchestratorPorts) {}

  async handle(context: TenantContext, text: string, permission: string): Promise<OrchestrationResult> {
    const intent = await this.ports.classify(text);
    if (!intent || intent.confidence < 0.65) return { status: "needs_clarification" };

    if (!(await this.ports.isEntitled(context.tenantId, intent.moduleId, intent.capability))) {
      await this.ports.recordDenied(context, "organization_entitlement_missing");
      return { status: "denied", reason: "organization_entitlement_missing" };
    }
    if (!(await this.ports.isModuleEnabled(context.tenantId, intent.moduleId))) {
      await this.ports.recordDenied(context, "module_disabled");
      return { status: "denied", reason: "module_disabled" };
    }
    if (!(await this.ports.isIntegrationReady(context.tenantId, intent.capability))) {
      await this.ports.recordDenied(context, "integration_unavailable");
      return { status: "denied", reason: "integration_unavailable" };
    }
    const decision = await this.ports.authorize(context, permission);
    if (!decision.allowed) {
      await this.ports.recordDenied(context, decision.reason);
      return { status: "denied", reason: decision.reason };
    }
    const result = await this.ports.execute(context, intent);
    return { status: "accepted", executionId: result.executionId };
  }
}
