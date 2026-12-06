export interface IntegrationContext {
  tenantId: string;
  credentialRef: string;
  correlationId: string;
}
export interface IntegrationCapability {
  id: string;
  description: string;
  requiredScopes: string[];
  supportsIdempotency: boolean;
}
export interface IntegrationAdapter {
  readonly providerId: string;
  readonly capabilities: IntegrationCapability[];
  health(context: IntegrationContext): Promise<{ healthy: boolean; reason?: string }>;
  execute<TInput, TOutput>(capabilityId: string, input: TInput, context: IntegrationContext, idempotencyKey: string): Promise<TOutput>;
}
