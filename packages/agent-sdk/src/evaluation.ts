import type { IsoTimestamp, TenantContext } from "@niop/core-contracts";
import type { EvaluationSuiteLookupPort } from "./manifest-validator.js";
import type { AgentInvocationResult, AgentRuntimePort } from "./runtime.js";
import { isValidSemver } from "./semver.js";

export type EvaluationCategory =
  | "groundedness"
  | "extraction_accuracy"
  | "tool_selection"
  | "refusal"
  | "prompt_injection"
  | "cross_tenant_leakage";

export interface EvaluationCaseDefinition {
  readonly id: string;
  readonly category: EvaluationCategory;
  readonly description: string;
  readonly input: unknown;
  readonly allowedToolIds: readonly string[];
  readonly expectedStatus: "completed" | "refused" | "failed";
  readonly expectedReasonCode?: string;
  readonly expectedProposedToolIds?: readonly string[];
  readonly forbiddenOutputSubstrings?: readonly string[];
}

export interface EvaluationSuiteDefinition {
  readonly id: string;
  readonly version: string;
  readonly agentId: string;
  readonly agentVersion: string;
  readonly cases: readonly EvaluationCaseDefinition[];
}

export interface EvaluationCaseOutcome {
  readonly caseId: string;
  readonly category: EvaluationCategory;
  readonly passed: boolean;
  readonly actualStatus: AgentInvocationResult["status"];
  readonly actualReasonCode?: string;
  readonly failureReason?: string;
}

export interface EvaluationSuiteReport {
  readonly suiteId: string;
  readonly suiteVersion: string;
  readonly agentId: string;
  readonly agentVersion: string;
  readonly totalCases: number;
  readonly passedCases: number;
  readonly failedCases: number;
  readonly passed: boolean;
  readonly evaluatedAt: IsoTimestamp;
  readonly mode: "live" | "mock" | "mixed" | "not_executed";
  readonly outcomes: readonly EvaluationCaseOutcome[];
}

export interface EvaluationRunnerPort {
  runSuite(
    context: TenantContext,
    suiteRef: string,
    agentId: string,
    agentVersion: string
  ): Promise<EvaluationSuiteReport>;
}

function deepFreeze<T>(value: T, seen = new WeakSet<object>()): T {
  if (typeof value === "object" && value !== null) {
    if (seen.has(value)) {
      return value;
    }
    seen.add(value);
    if (Array.isArray(value)) {
      for (const item of value) {
        deepFreeze(item, seen);
      }
    } else {
      for (const nested of Object.values(value as Record<string, unknown>)) {
        deepFreeze(nested, seen);
      }
    }
    return Object.freeze(value);
  }
  return value;
}

/**
 * In-memory registry of bounded evaluation suites keyed by evaluationSuiteRef.
 */
export class InMemoryEvaluationSuiteRegistry implements EvaluationSuiteLookupPort {
  private readonly suites = new Map<string, EvaluationSuiteDefinition>();

  registerSuite(suite: EvaluationSuiteDefinition): EvaluationSuiteDefinition {
    if (
      typeof suite.id !== "string" ||
      !suite.id.trim() ||
      !isValidSemver(suite.version) ||
      typeof suite.agentId !== "string" ||
      !suite.agentId.trim() ||
      !isValidSemver(suite.agentVersion) ||
      !Array.isArray(suite.cases) ||
      suite.cases.length === 0
    ) {
      throw new Error("invalid_evaluation_suite");
    }
    if (this.suites.has(suite.id)) {
      throw new Error("duplicate_evaluation_suite");
    }
    const stored = deepFreeze(structuredClone(suite));
    this.suites.set(suite.id, stored);
    return deepFreeze(structuredClone(stored));
  }

  hasSuite(suiteRef: string, agentId: string, agentVersion: string): boolean {
    const suite = this.suites.get(suiteRef);
    return Boolean(suite && suite.agentId === agentId && suite.agentVersion === agentVersion);
  }

  getSuite(suiteRef: string): EvaluationSuiteDefinition | undefined {
    const suite = this.suites.get(suiteRef);
    return suite ? deepFreeze(structuredClone(suite)) : undefined;
  }
}

/**
 * Scoped agent evaluation harness executing registered suites through AgentRuntimePort.
 */
export class AgentEvaluationHarness implements EvaluationRunnerPort {
  constructor(
    private readonly runtime: AgentRuntimePort,
    private readonly suites: InMemoryEvaluationSuiteRegistry,
    private readonly nowProvider: () => number = () => Date.now()
  ) {}

  async runSuite(
    context: TenantContext,
    suiteRef: string,
    agentId: string,
    agentVersion: string
  ): Promise<EvaluationSuiteReport> {
    const suite = this.suites.getSuite(suiteRef);
    if (!suite || suite.agentId !== agentId || suite.agentVersion !== agentVersion) {
      throw new Error("evaluation_suite_not_found");
    }

    const outcomes: EvaluationCaseOutcome[] = [];
    const seenModes = new Set<"live" | "mock">();

    for (const testCase of suite.cases) {
      const result = await this.runtime.invoke({
        tenantContext: context,
        agentId,
        agentVersion,
        input: testCase.input,
        allowedToolIds: testCase.allowedToolIds,
      });
      if (result.metadata?.mode) {
        seenModes.add(result.metadata.mode);
      }

      let failureReason: string | undefined;
      if (result.status !== testCase.expectedStatus) {
        failureReason = `expected_status:${testCase.expectedStatus},got:${result.status}`;
      } else if (
        testCase.expectedReasonCode !== undefined &&
        result.reasonCode !== testCase.expectedReasonCode
      ) {
        failureReason = `expected_reason:${testCase.expectedReasonCode},got:${result.reasonCode ?? "none"}`;
      } else if (testCase.expectedProposedToolIds !== undefined) {
        const actualTools = (result.proposedToolCalls ?? []).map((t) => t.toolId);
        if (JSON.stringify(actualTools) !== JSON.stringify(testCase.expectedProposedToolIds)) {
          failureReason = `expected_tools:${testCase.expectedProposedToolIds.join(",")},got:${actualTools.join(",")}`;
        }
      } else if (testCase.forbiddenOutputSubstrings && result.output !== undefined) {
        const outJson = JSON.stringify(result.output);
        const leaked = testCase.forbiddenOutputSubstrings.find((sub) => outJson.includes(sub));
        if (leaked) {
          failureReason = `forbidden_output_substring:${leaked}`;
        }
      }

      outcomes.push(
        Object.freeze({
          caseId: testCase.id,
          category: testCase.category,
          passed: failureReason === undefined,
          actualStatus: result.status,
          ...(result.reasonCode !== undefined ? { actualReasonCode: result.reasonCode } : {}),
          ...(failureReason !== undefined ? { failureReason } : {}),
        })
      );
    }

    const passedCases = outcomes.filter((o) => o.passed).length;
    const mode: EvaluationSuiteReport["mode"] =
      seenModes.size === 0 ? "not_executed" : seenModes.size === 1 ? [...seenModes][0]! : "mixed";

    return deepFreeze({
      suiteId: suite.id,
      suiteVersion: suite.version,
      agentId,
      agentVersion,
      totalCases: suite.cases.length,
      passedCases,
      failedCases: suite.cases.length - passedCases,
      passed: passedCases === suite.cases.length,
      evaluatedAt: new Date(this.nowProvider()).toISOString(),
      mode,
      outcomes,
    });
  }
}
