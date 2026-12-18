import type { TrustedTenantScope } from "@niop/storage-ports";
import {
  KnowledgeIngestionService,
  type KnowledgeChunkRecord,
  type KnowledgeSourceIngestInput,
} from "./knowledge-service.js";

/**
 * Strictly a **demonstration ingestion-seed fixture** (`C2`) providing mock tenant
 * knowledge documents into `KnowledgeIngestionService`. Not a vector DB, external
 * integration adapter, or security/ACL decision boundary.
 */
export class MockKnowledgeSourceAdapter {
  readonly isDemoFixture = true as const;
  readonly mode = "mock" as const;

  async seedTenantSources(
    ingestion: KnowledgeIngestionService,
    scope: TrustedTenantScope,
    sources: readonly KnowledgeSourceIngestInput[]
  ): Promise<readonly KnowledgeChunkRecord[]> {
    const ingested: KnowledgeChunkRecord[] = [];
    for (const source of sources) {
      const records = await ingestion.ingest(scope, source);
      ingested.push(...records);
    }
    return ingested;
  }
}
