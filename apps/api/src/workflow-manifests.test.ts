import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { describe, it, expect } from "vitest";
import {
  InMemoryWorkflowDefinitionRegistry,
  validateWorkflowDefinition,
  WorkflowValidationError,
  type WorkflowDefinitionSpec,
} from "@niop/workflow-sdk";
import { createM10VerticalRuntimeComposition } from "./m10-composition.js";

const THIS_DIR = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(THIS_DIR, "../../..");

function readWorkflow(name: string): WorkflowDefinitionSpec<Record<string, unknown>> {
  const fullPath = path.join(REPO_ROOT, "workflows", name, "workflow.json");
  return JSON.parse(fs.readFileSync(fullPath, "utf8")) as WorkflowDefinitionSpec<Record<string, unknown>>;
}

describe("M1-10.1 repository workflow definition conformance (WF-001, C-01, B3, G5)", () => {
  it("validates invoice-processing, it-ticket-resolution, knowledge-query, and purchase-approval as immutable SemVer M1-07 specs", async () => {
    const workflowDirs = fs
      .readdirSync(path.join(REPO_ROOT, "workflows"), { withFileTypes: true })
      .filter((d) => d.isDirectory())
      .map((d) => d.name)
      .sort();
    expect(workflowDirs).toEqual([
      "invoice-processing",
      "it-ticket-resolution",
      "knowledge-query",
      "purchase-approval",
    ]);

    const registry = new InMemoryWorkflowDefinitionRegistry();

    for (const wfName of workflowDirs) {
      const raw = readWorkflow(wfName);
      expect(raw.status).toBe("approved");
      // C-01: vertical workflows must not rely on unimplemented human_task or notification steps.
      for (const step of raw.steps) {
        expect(step.type).not.toBe("human_task");
        expect(step.type).not.toBe("notification");
      }

      const validated = validateWorkflowDefinition(raw);
      expect(validated.id).toBe(wfName);
      expect(validated.version).toBe("0.1.0");
      expect(validated.definitionDigest).toMatch(/^[0-9a-f]{64}$/);
      expect(Object.isFrozen(validated)).toBe(true);

      const registered = registry.register(raw);
      expect(registered.definitionDigest).toBe(validated.definitionDigest);
    }

    // Invoice processing preserves human wait vs formal high-impact approval separation.
    const invoice = readWorkflow("invoice-processing");
    expect(invoice.steps.some((s) => s.id === "human_verification" && s.type === "wait")).toBe(true);
    expect(invoice.steps.some((s) => s.id === "approve_export" && s.type === "approval" && s.requiresApproval === true)).toBe(true);
    expect(invoice.steps.some((s) => s.id === "export_invoice" && s.type === "tool" && s.targetRef === "document.export")).toBe(true);

    // Helpdesk uses wait escalation and explicit approval step on privileged path.
    const helpdesk = readWorkflow("it-ticket-resolution");
    expect(helpdesk.steps.some((s) => s.id === "human_triage_wait" && s.type === "wait")).toBe(true);
    expect(helpdesk.steps.some((s) => s.id === "privileged_approval" && s.type === "approval" && s.requiresApproval === true)).toBe(true);

    // Knowledge query uses bounded knowledge-agent synthesis.
    const knowledgeWf = readWorkflow("knowledge-query");
    expect(knowledgeWf.steps.some((s) => s.id === "synthesize_answer" && s.type === "agent" && s.targetRef === "knowledge-agent")).toBe(true);

    // Purchase approval models multi-approver separation cleanly via explicit approval steps.
    const purchase = readWorkflow("purchase-approval");
    expect(purchase.steps.filter((s) => s.type === "approval").map((s) => s.id)).toEqual([
      "manager_approval",
      "finance_approval",
    ]);

    // G5: Every declared compensationHook resolves to a registered executable compensation handler in M1-10 composition.
    const m10 = await createM10VerticalRuntimeComposition();
    const resolvedHooks = m10.compensationCoordinator.validateRegisteredCompensationHooks();
    expect(resolvedHooks).toEqual([
      "invoice-processing:export_invoice->revert_invoice_export",
      "it-ticket-resolution:create_ticket->close_mock_ticket",
      "purchase-approval:submit_purchase_request->cancel_purchase_request",
    ]);
    expect(m10.compensationCoordinator.hasHandler("revert_invoice_export")).toBe(true);
    expect(m10.compensationCoordinator.hasHandler("close_mock_ticket")).toBe(true);
    expect(m10.compensationCoordinator.hasHandler("cancel_purchase_request")).toBe(true);

    // Unresolved compensation hook rejects fail-closed at startup.
    await expect(
      createM10VerticalRuntimeComposition({
        additionalWorkflowSpecs: [
          {
            ...purchase,
            id: "broken-compensation-wf",
            definitionDigest: undefined,
            steps: purchase.steps.map((s) =>
              s.id === "submit_purchase_request"
                ? {
                    ...s,
                    compensationHook: {
                      compensationStepRef: "missing_compensation_handler",
                      reversible: true,
                    },
                  }
                : s
            ),
          } as WorkflowDefinitionSpec<Record<string, unknown>>,
        ],
      })
    ).rejects.toThrow("unresolved_compensation_hook");
  });

  it("rejects malformed, cyclic, dead-end, and digest-tampered workflow definitions", () => {
    const valid = readWorkflow("purchase-approval");

    expect(() =>
      validateWorkflowDefinition({
        ...valid,
        transitions: [...valid.transitions, { from: "finance_approval", to: "validate_request" }],
      })
    ).toThrow(WorkflowValidationError);

    expect(() =>
      validateWorkflowDefinition({
        ...valid,
        steps: [...valid.steps, { id: "orphan_step", type: "transform" }],
      })
    ).toThrow("dead_end_step:orphan_step");

    expect(() =>
      validateWorkflowDefinition({
        ...valid,
        steps: [...valid.steps, { id: "orphan_step", type: "transform" }],
        transitions: [...valid.transitions, { from: "orphan_step", to: "completed" }],
      })
    ).toThrow("unreachable_step:orphan_step");

    expect(() =>
      validateWorkflowDefinition({
        ...valid,
        definitionDigest: "0".repeat(64),
      } as WorkflowDefinitionSpec<Record<string, unknown>>)
    ).toThrow("definition_digest_mismatch");
  });
});
