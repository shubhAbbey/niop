import type { AuthorizationServicePort, TenantContext } from "@niop/core-contracts";
import type { TrustedTenantScope } from "@niop/storage-ports";
import {
  computeMockTicketSla,
  type MockTicketSlaMetadata,
  type MockTicketUrgency,
} from "../../../integrations/mock-ticketing/src/index.js";
import {
  InMemoryKnowledgeIndex,
  sanitizeUntrustedSnippetText,
  type KnowledgeCitation,
} from "../../knowledge-assistant/src/index.js";

export interface HelpdeskIntakeInput {
  readonly subject: string;
  readonly description: string;
  readonly urgencyHint?: string;
  readonly requesterDepartment?: string;
}

export interface NormalizedHelpdeskIntake {
  readonly subject: string;
  readonly description: string;
  readonly category: "access_iam" | "network_vpn" | "hardware" | "software" | "general_it";
  readonly urgency: MockTicketUrgency;
  readonly sla: MockTicketSlaMetadata;
  readonly recommendedTeam: string;
  readonly knowledgeSuggestions: readonly KnowledgeCitation[];
}

export class HelpdeskModuleError extends Error {
  readonly code: string;
  constructor(code: string, message: string) {
    super(`${code}:${message}`);
    this.name = "HelpdeskModuleError";
    this.code = code;
  }
}

export function classifyHelpdeskIntake(input: HelpdeskIntakeInput): {
  readonly category: NormalizedHelpdeskIntake["category"];
  readonly urgency: MockTicketUrgency;
  readonly recommendedTeam: string;
} {
  const combined = `${input.subject} ${input.description}`.toLowerCase();
  let category: NormalizedHelpdeskIntake["category"] = "general_it";
  let recommendedTeam = "it-service-desk";

  if (/\b(vpn|wifi|network|firewall|dns)\b/.test(combined)) {
    category = "network_vpn";
    recommendedTeam = "netops-support";
  } else if (/\b(password|mfa|sso|access|role|permission|account)\b/.test(combined)) {
    category = "access_iam";
    recommendedTeam = "iam-operations";
  } else if (/\b(laptop|monitor|dock|keyboard|hardware|printer)\b/.test(combined)) {
    category = "hardware";
    recommendedTeam = "workplace-hardware";
  } else if (/\b(install|license|outlook|slack|teams|software|crash)\b/.test(combined)) {
    category = "software";
    recommendedTeam = "enduser-software";
  }

  let urgency: MockTicketUrgency = "medium";
  const hint = typeof input.urgencyHint === "string" ? input.urgencyHint.trim().toLowerCase() : "";
  if (hint === "critical" || hint === "high" || hint === "medium" || hint === "low") {
    urgency = hint;
  } else if (/\b(outage|down|blocked|critical|security|breach)\b/.test(combined)) {
    urgency = "high";
  }

  return { category, urgency, recommendedTeam };
}

/**
 * Bounded IT Helpdesk intake coordinator (`HELP-001`, `C4`, `B2`, `B4`, `G2`).
 * Normalizes requests, classifies category/urgency/SLA, retrieves strictly ACL-filtered
 * tenant knowledge suggestions using live authoritative role resolution (never caller-supplied
 * roles), neutralizes prompt injection in suggestions, and never mutates tickets directly.
 */
export class HelpdeskIntakeCoordinator {
  private readonly knowledgeIndex?: InMemoryKnowledgeIndex;

  constructor(options: { readonly knowledgeIndex?: InMemoryKnowledgeIndex } = {}) {
    this.knowledgeIndex = options.knowledgeIndex;
  }

  async prepareIntake(
    scope: TrustedTenantScope,
    tenantContext: TenantContext,
    rawInput: HelpdeskIntakeInput
  ): Promise<NormalizedHelpdeskIntake> {
    if (scope.tenantId !== tenantContext.tenantId || scope.actorId !== tenantContext.actorId) {
      throw new HelpdeskModuleError("tenant_scope_mismatch", "context_scope_mismatch");
    }
    const subject = typeof rawInput.subject === "string" ? rawInput.subject.trim() : "";
    const description = typeof rawInput.description === "string" ? rawInput.description.trim() : "";
    if (!subject || !description) {
      throw new HelpdeskModuleError("validation_failed", "missing_helpdesk_subject_or_description");
    }

    const classified = classifyHelpdeskIntake({ subject, description, urgencyHint: rawInput.urgencyHint });
    const sla = computeMockTicketSla(classified.urgency);

    let knowledgeSuggestions: KnowledgeCitation[] = [];
    if (this.knowledgeIndex) {
      const matches = await this.knowledgeIndex.search(
        scope,
        tenantContext,
        `${subject} ${description}`,
        {
          action: "helpdesk.ticket.read",
          resourceType: "helpdesk_ticket",
          limit: 3,
        }
      );
      knowledgeSuggestions = matches.map((m) => ({
        sourceId: m.chunk.sourceId,
        chunkId: m.chunk.chunkId,
        title: m.chunk.title,
        version: m.chunk.sourceVersion,
        location: m.chunk.location,
        excerpt: sanitizeUntrustedSnippetText(m.chunk.text, 200),
        sourceDigest: m.chunk.contentDigest,
        untrustedData: true as const,
        boundaryMarker: "BEGIN_UNTRUSTED_KNOWLEDGE_DATA" as const,
      }));
    }

    return {
      subject,
      description,
      category: classified.category,
      urgency: sla.urgency,
      sla,
      recommendedTeam: classified.recommendedTeam,
      knowledgeSuggestions,
    };
  }
}

/**
 * Enforces M1-02/M1-03 authorization + attribution BEFORE calling `ManagedWorkflowEngine.resumeFromWait()`
 * (`C1`, `G3` — `resumeFromWait()` does not internally verify caller RBAC or grant approval).
 */
export async function authorizeHumanWaitResumption(options: {
  readonly authorizationService: AuthorizationServicePort;
  readonly tenantContext: TenantContext;
  readonly requiredPermission: string;
  readonly resourceType: string;
  readonly executionId: string;
}): Promise<{ readonly allowed: true; readonly reviewerActorId: string; readonly reasonCode: string }> {
  let decision;
  try {
    decision = await options.authorizationService.authorize({
      tenantContext: options.tenantContext,
      action: options.requiredPermission,
      resourceType: options.resourceType,
      resourceId: options.executionId,
      resourceTenantId: options.tenantContext.tenantId,
    });
  } catch {
    throw new HelpdeskModuleError("authorization_unavailable", "wait_review_authorization_unavailable");
  }
  if (!decision.allowed) {
    throw new HelpdeskModuleError(
      "authorization_denied",
      decision.reasonCode ?? decision.reason ?? "wait_review_unauthorized"
    );
  }
  return {
    allowed: true,
    reviewerActorId: options.tenantContext.actorId,
    reasonCode: "reviewer_authorized",
  };
}
