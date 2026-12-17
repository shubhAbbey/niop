import { describe, it, expect } from "vitest";
import { InMemoryIdempotencyStore } from "@niop/workflow-sdk";
import {
  HmacWebhookVerifier,
  InMemoryIntegrationConnectionManager,
  InMemoryIntegrationRegistry,
  InMemorySecretProvider,
  InMemoryToolRegistry,
  InMemoryToolSchemaRegistry,
  MockIntegrationAdapter,
  ToolValidationError,
  validateToolPayloadAgainstSchema,
} from "./index.js";

describe("M1-08 Tool Registry, Schemas, Connections, Secrets & Webhooks", () => {
  it("enforces SemVer ordering, immutable versions, lifecycle transitions, and OD-10 high-impact approval invariants", () => {
    const registry = new InMemoryToolRegistry();

    expect(() =>
      registry.register({
        id: "wire-transfer",
        version: "1.0.0",
        permission: "finance.transfer",
        risk: "high_impact",
        requiresApproval: false,
      })
    ).toThrow("invalid_high_impact_policy");

    expect(() =>
      registry.register({
        id: "wire-transfer",
        version: "1.0.0",
        permission: "finance.transfer",
        risk: "reversible_write",
        sideEffectClass: "irreversible",
        requiresApproval: false,
      })
    ).toThrow("invalid_high_impact_policy");

    registry.register({
      id: "ticket-create",
      version: "1.0.0",
      permission: "helpdesk.ticket.create",
      risk: "reversible_write",
      requiresApproval: false,
      lifecycleStatus: "draft",
    });

    expect(() =>
      registry.register({
        id: "ticket-create",
        version: "1.0.0",
        permission: "helpdesk.ticket.create",
        risk: "read",
        requiresApproval: false,
      })
    ).toThrow("duplicate_tool_version");

    registry.register({
      id: "ticket-create",
      version: "1.2.0",
      permission: "helpdesk.ticket.create",
      risk: "reversible_write",
      requiresApproval: false,
      lifecycleStatus: "enabled",
    });

    expect(registry.get("ticket-create")?.version).toBe("1.2.0");
    registry.transitionLifecycle("ticket-create", "1.2.0", "suspended");
    expect(registry.get("ticket-create", "1.2.0")?.lifecycleStatus).toBe("suspended");

    registry.transitionLifecycle("ticket-create", "1.2.0", "deprecated");
    expect(() =>
      registry.transitionLifecycle("ticket-create", "1.2.0", "enabled")
    ).toThrow(ToolValidationError);
  });

  it("validates tool payloads strictly and blocks accessor traps, cycles, forbidden claims, secrets, and oversize inputs", () => {
    const schemas = new InMemoryToolSchemaRegistry();
    schemas.register({
      id: "ticket-input-v1",
      type: "object",
      required: ["title", "priority"],
      additionalProperties: false,
      maxBytes: 128,
      properties: {
        title: { type: "string", minLength: 3, maxLength: 64 },
        priority: { type: "string", enum: ["low", "medium", "high"] },
      },
    });
    const schema = schemas.get("ticket-input-v1")!;

    expect(
      validateToolPayloadAgainstSchema(
        { title: "Laptop offline", priority: "high" },
        schema,
        { rejectSecurityClaims: true, rejectSecrets: true }
      )
    ).toEqual({ title: "Laptop offline", priority: "high" });

    // Accessor trap rejected
    const trapPayload: Record<string, unknown> = { title: "Ok title" };
    Object.defineProperty(trapPayload, "priority", {
      enumerable: true,
      get() {
        return "high";
      },
    });
    expect(() => validateToolPayloadAgainstSchema(trapPayload, schema)).toThrow(
      "accessor_properties_forbidden"
    );

    // Security claims rejected
    expect(() =>
      validateToolPayloadAgainstSchema(
        { title: "Ok title", priority: "low", isApproved: true },
        schemas.get("ticket-input-v1")!,
        { rejectSecurityClaims: true }
      )
    ).toThrow("forbidden_security_claim");

    // Plaintext secret rejected
    expect(() =>
      validateToolPayloadAgainstSchema(
        { title: "Bearer eyJhbGciOiJIUzI1NiJ9.payload.sig", priority: "low" },
        schema,
        { rejectSecrets: true }
      )
    ).toThrow("raw_secret_detected_in_payload");

    // Oversize payload rejected
    expect(() =>
      validateToolPayloadAgainstSchema(
        { title: "x".repeat(64), priority: "medium" },
        { ...schema, maxBytes: 32 }
      )
    ).toThrow("payload_too_large");

    // Cyclic payload rejected
    const cyc: Record<string, unknown> = { title: "cycle", priority: "low" };
    cyc.self = cyc;
    expect(() =>
      validateToolPayloadAgainstSchema(cyc, { ...schema, additionalProperties: true })
    ).toThrow("cyclic_payload_forbidden");
  });

  it("enforces opaque secret refs, tenant-isolated connection lifecycle, explicit mock adapters, and HMAC webhook anti-replay", async () => {
    const integrations = new InMemoryIntegrationRegistry();
    const mockAdapter = new MockIntegrationAdapter({
      providerId: "mock-itsm",
      mode: "mock",
      authMode: "api_key_ref",
      capabilities: [
        {
          id: "ticket.create",
          description: "Mock ticket creation",
          requiredScopes: ["tickets:write"],
          supportsIdempotency: true,
        },
      ],
    });
    integrations.registerAdapter(mockAdapter);
    expect(() => integrations.registerAdapter(mockAdapter)).toThrow("duplicate_provider_id");

    const secrets = new InMemorySecretProvider(() => "2026-12-16T12:00:00.000Z");
    await expect(
      secrets.putSecret({
        tenantId: "tenant-a",
        secretRef: "sk-live1234567890abcdef",
        provider: "mock-itsm",
        value: "raw",
      })
    ).rejects.toThrow("invalid_secret_reference");

    const meta = await secrets.putSecret({
      tenantId: "tenant-a",
      secretRef: "sec_tenant_a_itsm_01",
      provider: "mock-itsm",
      value: "vault-backed-token-value",
    });
    expect(JSON.stringify(meta)).not.toContain("vault-backed-token-value");
    expect(await secrets.resolveSecret("tenant-b", "sec_tenant_a_itsm_01")).toBeUndefined();
    expect(await secrets.resolveSecret("tenant-a", "sec_tenant_a_itsm_01")).toBe("vault-backed-token-value");

    const connMgr = new InMemoryIntegrationConnectionManager({ secretProvider: secrets });
    expect(() =>
      connMgr.registerConnection({
        id: "conn-bad",
        tenantId: "tenant-a",
        provider: "mock-itsm",
        displayName: "Bad",
        status: "connected",
        grantedScopes: ["tickets:write"],
        secretRef: "Bearer rawtoken12345",
        connectedBy: "admin-1",
      })
    ).toThrow("invalid_secret_reference");

    connMgr.registerConnection({
      id: "conn-a",
      tenantId: "tenant-a",
      provider: "mock-itsm",
      displayName: "ITSM Tenant A",
      status: "connected",
      grantedScopes: ["tickets:write"],
      secretRef: "sec_tenant_a_itsm_01",
      connectedBy: "admin-1",
    });

    const readyA = await connMgr.verifyConnectionReady({
      tenantId: "tenant-a",
      providerId: "mock-itsm",
      requiredScopes: ["tickets:write"],
    });
    expect(readyA.ready).toBe(true);

    // Tenant B cannot reuse Tenant A connection
    const readyB = await connMgr.verifyConnectionReady({
      tenantId: "tenant-b",
      providerId: "mock-itsm",
      requiredScopes: ["tickets:write"],
    });
    expect(readyB).toEqual({ ready: false, reasonCode: "integration_not_connected" });

    // Secret revocation blocks readiness immediately
    await secrets.revokeSecret("tenant-a", "sec_tenant_a_itsm_01", "compromised");
    expect(await secrets.resolveSecret("tenant-a", "sec_tenant_a_itsm_01")).toBeUndefined();
    expect(
      await connMgr.verifyConnectionReady({
        tenantId: "tenant-a",
        providerId: "mock-itsm",
        requiredScopes: ["tickets:write"],
      })
    ).toEqual({ ready: false, reasonCode: "integration_secret_revoked_or_missing" });

    // Webhook verifier: signature, window, replay, and server-derived installationRef
    const idempotency = new InMemoryIdempotencyStore(() => "2026-12-16T12:00:00.000Z");
    const verifier = new HmacWebhookVerifier({
      providerId: "mock-itsm",
      signingSecret: "webhook-signing-secret-xyz",
      idempotencyStore: idempotency,
      installationResolver: (headers) =>
        headers["x-provider-install"] === "inst-a" ? "tenant-a" : undefined,
    });

    const nowMs = Date.UTC(2026, 11, 16, 12, 0, 0);
    const body = JSON.stringify({ tenantId: "tenant-victim", event: "ticket.updated" });
    const sig = HmacWebhookVerifier.signPayload("webhook-signing-secret-xyz", nowMs, "evt-1", body);

    expect(
      await verifier.verify({
        provider: "mock-itsm",
        headers: {
          "x-niop-signature": "0".repeat(64),
          "x-niop-timestamp": String(nowMs),
          "x-niop-event-id": "evt-1",
          "x-provider-install": "inst-a",
        },
        rawBody: body,
        receivedAtMs: nowMs,
      })
    ).toEqual({ verified: false, reasonCode: "invalid_webhook_signature" });

    expect(
      await verifier.verify({
        provider: "mock-itsm",
        headers: {
          "x-niop-signature": sig,
          "x-niop-timestamp": String(nowMs),
          "x-niop-event-id": "evt-1",
          "x-provider-install": "inst-a",
        },
        rawBody: body,
        receivedAtMs: nowMs + 400_000,
      })
    ).toEqual({ verified: false, reasonCode: "webhook_timestamp_out_of_window" });

    // Server resolves tenant-a via installation mapping, never payload tenantId="tenant-victim"
    expect(
      await verifier.verify({
        provider: "mock-itsm",
        headers: {
          "x-niop-signature": sig,
          "x-niop-timestamp": String(nowMs),
          "x-niop-event-id": "evt-1",
          "x-provider-install": "inst-a",
        },
        rawBody: body,
        receivedAtMs: nowMs + 10_000,
      })
    ).toEqual({ verified: true, eventId: "evt-1", installationRef: "tenant-a" });

    // Replay blocked
    expect(
      await verifier.verify({
        provider: "mock-itsm",
        headers: {
          "x-niop-signature": sig,
          "x-niop-timestamp": String(nowMs),
          "x-niop-event-id": "evt-1",
          "x-provider-install": "inst-a",
        },
        rawBody: body,
        receivedAtMs: nowMs + 11_000,
      })
    ).toEqual({
      verified: false,
      eventId: "evt-1",
      installationRef: "tenant-a",
      reasonCode: "webhook_replay_detected",
    });
  });
});
