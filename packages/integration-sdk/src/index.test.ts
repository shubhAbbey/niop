import { describe, it, expect } from "vitest";
import {
  assertOpaqueSecretRef,
  isOpaqueSecretRef,
  redactIntegrationContext,
  type IntegrationAdapter,
  type IntegrationConnection,
  type SecretProviderPort,
  type WebhookVerifierPort,
} from "./index.js";

describe("integration adapter contract", () => {
  it("requires provider identity and capability declaration", () => {
    const adapter: Pick<IntegrationAdapter, "providerId" | "capabilities" | "mode"> = {
      providerId: "mock",
      mode: "mock",
      capabilities: [],
    };
    expect(adapter.providerId).toBe("mock");
    expect(adapter.mode).toBe("mock");
  });

  it("enforces opaque secret references and prevents plaintext credential leakage", () => {
    expect(isOpaqueSecretRef("sec_tenant1_itsm_01")).toBe(true);
    expect(isOpaqueSecretRef("vault://tenants/t1/crm-key")).toBe(true);
    expect(assertOpaqueSecretRef("sec_tenant1_itsm_01")).toBe("sec_tenant1_itsm_01");

    expect(isOpaqueSecretRef("")).toBe(false);
    expect(isOpaqueSecretRef("Bearer eyJhbGciOiJIUzI1NiJ9.payload.sig")).toBe(false);
    expect(isOpaqueSecretRef("sk-live1234567890abcdef")).toBe(false);
    expect(isOpaqueSecretRef("xoxb-12345-67890-abcdef")).toBe(false);
    expect(isOpaqueSecretRef('{"apiKey":"raw-secret"}')).toBe(false);
    expect(() => assertOpaqueSecretRef("secret=myrawpass")).toThrow("invalid_secret_reference");

    const leakedContext = {
      tenantId: "t1",
      credentialRef: "sk-live1234567890abcdef",
      correlationId: "corr-1",
    };
    const safe = redactIntegrationContext(leakedContext);
    expect(safe.credentialRef).toBe("[REDACTED_SECRET]");
    expect(JSON.stringify(safe)).not.toContain("sk-live");

    const opaqueSafe = redactIntegrationContext({
      tenantId: "t1",
      credentialRef: "sec_tenant1_itsm_01",
      correlationId: "corr-2",
    });
    expect(opaqueSafe.credentialRef).toBe("sec_tenant1_itsm_01");
  });

  it("defines connection, secret provider, and webhook verifier contracts", () => {
    const conn: IntegrationConnection = {
      id: "conn-1",
      tenantId: "t1",
      provider: "mock-ticketing",
      displayName: "Mock Ticketing",
      status: "connected",
      grantedScopes: ["tickets.write"],
      secretRef: "sec_t1_ticketing",
      connectedBy: "admin-1",
    };
    const secretProvider: SecretProviderPort | undefined = undefined;
    const webhookVerifier: Pick<WebhookVerifierPort, "providerId"> = { providerId: "webhook-v1" };

    expect(isOpaqueSecretRef(conn.secretRef)).toBe(true);
    expect(secretProvider).toBeUndefined();
    expect(webhookVerifier.providerId).toBe("webhook-v1");
  });
});
