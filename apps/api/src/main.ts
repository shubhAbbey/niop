import { createServer } from "node:http";
import { DenyByDefaultAuthorization } from "@niop/authorization";
import { InMemoryModuleRegistry } from "@niop/module-sdk";
import { InMemoryAgentRegistry } from "@niop/agent-sdk";
import { InMemoryWorkflowState } from "@niop/workflow-sdk";
import type { IncomingRequest, TenantContext, OrganizationBrand } from "@niop/core-contracts";

const PORT = Number(process.env.API_PORT ?? 8080);

// Development-only demo wiring. Replace identity resolution and adapters before production.
const modules = new InMemoryModuleRegistry();
modules.register({
  id: "knowledge-assistant", version: "0.1.0", name: "Knowledge Assistant",
  description: "Tenant-scoped knowledge Q&A", capabilities: ["knowledge.query"],
  requiredPermissions: ["knowledge.read"], requiredIntegrations: [], status: "approved"
});
const agents = new InMemoryAgentRegistry();
agents.register({
  id: "knowledge-agent", version: "0.1.0", name: "Knowledge Agent",
  capabilities: ["knowledge.query"], requiredPermissions: ["knowledge.read"],
  allowedToolIds: [], inputSchemaId: "knowledge.query.input.v1",
  outputSchemaId: "knowledge.query.output.v1", maxExecutionMs: 10000
});
const grants = new Map([["org_demo:user_demo", new Set(["knowledge.read"])]]);
const auth = new DenyByDefaultAuthorization(grants);
const workflowState = new InMemoryWorkflowState();
const demoBrand: OrganizationBrand = { organizationName: "Demo Organization", assistantName: "Demo Organization Assistant" };

function json(res: any, status: number, body: unknown) {
  res.writeHead(status, { "content-type": "application/json" });
  res.end(JSON.stringify(body));
}
async function readBody(req: any): Promise<any> {
  let body = "";
  for await (const chunk of req) body += chunk;
  if (body.length > 64_000) throw new Error("payload_too_large");
  return JSON.parse(body || "{}");
}

const server = createServer(async (req, res) => {
  if (req.method === "GET" && req.url === "/health") return json(res, 200, { status: "ok", mode: "development", persistence: "in-memory" });
  if (req.method !== "POST" || req.url !== "/v1/requests") return json(res, 404, { error: "not_found" });

  try {
    const body = await readBody(req);
    // DEMO ONLY: production must resolve these from verified channel identity and installation mapping.
    const tenantId = String(body.demoTenantId ?? "org_demo");
    const actorId = String(body.demoActorId ?? "user_demo");
    const incoming: IncomingRequest = {
      requestId: crypto.randomUUID(), channel: String(body.channel ?? "web"),
      externalActorRef: actorId, installationRef: "demo-installation",
      text: String(body.text ?? ""), receivedAt: new Date().toISOString()
    };
    if (!incoming.text.trim()) return json(res, 400, { error: "message_required" });

    const context: TenantContext = { tenantId, actorId, roles: ["employee"], channel: incoming.channel, correlationId: incoming.requestId };
    const intent = incoming.text.toLowerCase().includes("knowledge") || incoming.text.toLowerCase().includes("policy")
      ? "knowledge.query" : "unknown";
    const module = modules.get("knowledge-assistant");

    if (intent === "unknown" || !module?.capabilities.includes(intent)) {
      return json(res, 200, { status: "needs_clarification", requestId: incoming.requestId, message: `${demoBrand.assistantName}: Please clarify what you would like help with.` });
    }

    const organizationEntitled = tenantId === "org_demo"; // Demonstration only; use an entitlement service in production.
    if (!organizationEntitled) {
      return json(res, 403, { status: "denied", requestId: incoming.requestId, message: `${demoBrand.assistantName}: This capability is not enabled for your organization. Please contact your administrator.` });
    }
    const decision = await auth.can(context, "knowledge.read", tenantId);
    if (!decision.allowed) {
      return json(res, 403, { status: "denied", requestId: incoming.requestId, message: `${demoBrand.assistantName}: You do not have permission to use this capability.` });
    }

    // Reference execution record. The demo does not yet call an LLM or external knowledge source.
    const executionId = crypto.randomUUID();
    await workflowState.create({
      id: executionId, tenantId, workflowId: "knowledge-readonly",
      status: "completed", currentStep: "demo-response", idempotencyKey: incoming.requestId,
      createdAt: new Date().toISOString(), updatedAt: new Date().toISOString()
    });
    return json(res, 200, {
      status: "accepted", requestId: incoming.requestId, executionId,
      message: `${demoBrand.assistantName}: Your request passed the demo entitlement and permission checks. Connect a knowledge retrieval adapter to provide grounded answers.`,
      agent: agents.get("knowledge-agent")?.id
    });
  } catch (error) {
    return json(res, 400, { error: error instanceof Error ? error.message : "invalid_request" });
  }
});
server.listen(PORT, () => console.log(`NIOP API development server listening on ${PORT}`));
