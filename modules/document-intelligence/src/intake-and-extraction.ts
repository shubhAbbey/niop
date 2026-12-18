import crypto from "node:crypto";
import {
  findForbiddenSecurityFields,
  type AuthorizationServicePort,
  type TenantContext,
} from "@niop/core-contracts";
import type {
  ManagedObjectStoragePort,
  ManagedTenantRepository,
  TenantBoundRecord,
  TrustedTenantScope,
} from "@niop/storage-ports";

export type AllowedDocumentExtension = "pdf" | "txt" | "json";
export type DocumentScanVerdictStatus = "clean" | "infected" | "pending" | "unknown";

export type DocumentLifecycleStage =
  | "intake_registered"
  | "scan_pending"
  | "scan_clean"
  | "scan_rejected"
  | "extraction_pending"
  | "extracted"
  | "verification_pending"
  | "verified"
  | "rejected"
  | "export_eligible"
  | "exported"
  | "export_failed";

export interface DocumentScanVerdict {
  readonly status: DocumentScanVerdictStatus;
  readonly scannerId: string;
  readonly isDemonstrationFixture?: boolean;
  readonly reason?: string;
}

/**
 * Server-side boundary for pre-parser upload scanning (`DOC-001`, `C3`).
 */
export interface DocumentMalwareScannerPort {
  scan(input: {
    readonly tenantId: string;
    readonly filename: string;
    readonly mimeType: string;
    readonly bytes: Uint8Array;
  }): Promise<DocumentScanVerdict>;
}

/**
 * Deterministic demonstration/test malware scanner fixture (`C3`).
 * Provides NO real external antivirus or binary malware protection.
 */
export class DemonstrationDocumentMalwareScanner implements DocumentMalwareScannerPort {
  readonly isDemonstrationFixture = true as const;
  readonly scannerId = "demo-deterministic-scanner";

  async scan(input: {
    readonly tenantId: string;
    readonly filename: string;
    readonly mimeType: string;
    readonly bytes: Uint8Array;
  }): Promise<DocumentScanVerdict> {
    const decoded = Buffer.from(input.bytes).toString("utf8");
    if (decoded.includes("EICAR-TEST-SIGNATURE") || input.filename.toLowerCase().includes(".infected.")) {
      return {
        status: "infected",
        scannerId: this.scannerId,
        isDemonstrationFixture: true,
        reason: "demonstration_signature_detected",
      };
    }
    if (decoded.includes("SCAN-PENDING-FIXTURE")) {
      return {
        status: "pending",
        scannerId: this.scannerId,
        isDemonstrationFixture: true,
        reason: "scan_pending",
      };
    }
    return {
      status: "clean",
      scannerId: this.scannerId,
      isDemonstrationFixture: true,
    };
  }
}

export interface DocumentIntakeUploadInput {
  readonly filename: string;
  readonly mimeType: string;
  readonly bytes: Uint8Array;
  readonly untrustedMetadata?: Readonly<Record<string, unknown>>;
}

export interface ExtractedSourceSpan {
  readonly startOffset: number;
  readonly endOffset: number;
  readonly text: string;
}

export interface ExtractedFieldDetail<T = unknown> {
  readonly value: T | null;
  readonly confidence: number;
  readonly present: boolean;
  readonly sourceSpan?: ExtractedSourceSpan;
}

export interface DocumentStructuredFields {
  readonly vendorName: string | null;
  readonly invoiceNumber: string | null;
  readonly poNumber: string | null;
  readonly amount: number | null;
  readonly currency: string | null;
}

export interface DocumentExtractionResult {
  readonly documentId: string;
  readonly contentDigest: string;
  readonly mode: "deterministic" | "mock";
  readonly extractorVersion: string;
  readonly fields: DocumentStructuredFields;
  readonly fieldDetails: Readonly<Record<string, ExtractedFieldDetail>>;
  readonly minConfidence: number;
  readonly missingRequiredFields: readonly string[];
  readonly needsHumanVerification: boolean;
  readonly exportAllowed: boolean;
  readonly routeCondition: "high_confidence" | "needs_verification";
}

export interface StoredDocumentExtraction extends DocumentExtractionResult {
  readonly extractionVersion: number;
  readonly extractedAt: string;
}

export interface StoredDocumentVerification {
  readonly decision: "verified" | "rejected";
  readonly verifiedBy: string;
  readonly verifiedAt: string;
  readonly extractionVersion: number;
  readonly documentDigest: string;
  readonly verifiedFields: DocumentStructuredFields;
  readonly notes?: string;
}

export interface UploadedDocumentRecord extends TenantBoundRecord {
  readonly documentId: string;
  readonly filename: string;
  readonly extension: AllowedDocumentExtension;
  readonly mimeType: string;
  readonly contentDigest: string;
  readonly objectKey: string;
  readonly sizeBytes: number;
  readonly scanStatus: "pending" | "clean" | "rejected";
  readonly scanReason?: string;
  readonly scannerId: string;
  readonly isDemonstrationScanner: boolean;
  readonly uploadedBy: string;
  readonly lifecycleStage: DocumentLifecycleStage;
  readonly extractionStatus: "not_started" | "pending" | "extracted" | "failed";
  readonly verificationStatus: "not_required" | "pending" | "verified" | "rejected";
  readonly exportEligibility: "not_eligible" | "eligible";
  readonly exportStatus: "not_exported" | "exported" | "failed" | "reverted";
  readonly extraction?: StoredDocumentExtraction;
  readonly verification?: StoredDocumentVerification;
  readonly exportId?: string;
  readonly exportedAt?: string;
  readonly exportFailureReason?: string;
}

export interface DocumentIntakeResult {
  readonly status: "accepted" | "rejected";
  readonly reasonCode: string;
  readonly duplicate: boolean;
  readonly record?: UploadedDocumentRecord;
}

export class DocumentLifecycleError extends Error {
  readonly code: string;
  constructor(code: string, message: string) {
    super(`${code}:${message}`);
    this.name = "DocumentLifecycleError";
    this.code = code;
  }
}

const EXTENSION_TO_MIME: Readonly<Record<AllowedDocumentExtension, readonly string[]>> = {
  pdf: ["application/pdf"],
  txt: ["text/plain"],
  json: ["application/json"],
};

const PDF_MAGIC = Buffer.from("%PDF-", "ascii");

function validateMagicBytes(ext: AllowedDocumentExtension, bytes: Uint8Array): boolean {
  const buf = Buffer.from(bytes);
  if (ext === "pdf") {
    return buf.byteLength >= PDF_MAGIC.byteLength && buf.subarray(0, PDF_MAGIC.byteLength).equals(PDF_MAGIC);
  }
  if (buf.includes(0)) {
    return false;
  }
  if (buf.subarray(0, 2).toString("ascii") === "MZ" || buf.subarray(0, 4).toString("hex") === "7f454c46") {
    return false;
  }
  if (buf.subarray(0, PDF_MAGIC.byteLength).equals(PDF_MAGIC)) {
    return false;
  }
  const text = buf.toString("utf8");
  if (text.includes("\ufffd")) {
    return false;
  }
  if (ext === "json") {
    const trimmed = text.trimStart();
    if (!trimmed.startsWith("{") && !trimmed.startsWith("[")) {
      return false;
    }
    try {
      JSON.parse(text);
      return true;
    } catch {
      return false;
    }
  }
  return text.trim().length > 0;
}

function sha256Hex(bytes: Uint8Array): string {
  return crypto.createHash("sha256").update(bytes).digest("hex");
}

/**
 * Enforces strict pre-parser security validation (`DOC-001`, `C3`),
 * tenant-scoped SHA-256 deduplication, explicit intake/scan lifecycle state,
 * and `ManagedObjectStoragePort` persistence. Never marks documents `extracted`.
 */
export class DocumentIntakeService {
  private readonly repository: ManagedTenantRepository<UploadedDocumentRecord>;
  private readonly objectStore: ManagedObjectStoragePort;
  private readonly scanner: DocumentMalwareScannerPort;
  private readonly maxUploadBytes: number;
  private readonly nowIsoProvider: () => string;

  constructor(options: {
    readonly repository: ManagedTenantRepository<UploadedDocumentRecord>;
    readonly objectStore: ManagedObjectStoragePort;
    readonly scanner: DocumentMalwareScannerPort;
    readonly maxUploadBytes?: number;
    readonly nowIsoProvider?: () => string;
  }) {
    this.repository = options.repository;
    this.objectStore = options.objectStore;
    this.scanner = options.scanner;
    this.maxUploadBytes = options.maxUploadBytes ?? 262_144;
    this.nowIsoProvider = options.nowIsoProvider ?? (() => new Date().toISOString());
  }

  async intake(
    scope: TrustedTenantScope,
    input: DocumentIntakeUploadInput
  ): Promise<DocumentIntakeResult> {
    if (!input || typeof input !== "object") {
      return { status: "rejected", reasonCode: "invalid_upload_request", duplicate: false };
    }

    if (input.untrustedMetadata && typeof input.untrustedMetadata === "object") {
      if (
        Object.prototype.hasOwnProperty.call(input.untrustedMetadata, "malwareScanStatus") ||
        Object.prototype.hasOwnProperty.call(input.untrustedMetadata, "exportEligible") ||
        Object.prototype.hasOwnProperty.call(input.untrustedMetadata, "verified") ||
        findForbiddenSecurityFields(input.untrustedMetadata).length > 0
      ) {
        return { status: "rejected", reasonCode: "untrusted_security_claim_rejected", duplicate: false };
      }
    }

    const filename = typeof input.filename === "string" ? input.filename.trim() : "";
    const dotIdx = filename.lastIndexOf(".");
    const rawExt = dotIdx > 0 ? filename.slice(dotIdx + 1).toLowerCase() : "";
    if (rawExt !== "pdf" && rawExt !== "txt" && rawExt !== "json") {
      return { status: "rejected", reasonCode: "disallowed_file_extension", duplicate: false };
    }
    const ext: AllowedDocumentExtension = rawExt;

    const mimeType = typeof input.mimeType === "string" ? input.mimeType.trim().toLowerCase() : "";
    if (!EXTENSION_TO_MIME[ext].includes(mimeType)) {
      return { status: "rejected", reasonCode: "mime_extension_mismatch", duplicate: false };
    }

    if (!(input.bytes instanceof Uint8Array) || input.bytes.byteLength === 0) {
      return { status: "rejected", reasonCode: "empty_upload_payload", duplicate: false };
    }
    if (input.bytes.byteLength > this.maxUploadBytes) {
      return { status: "rejected", reasonCode: "file_size_limit_exceeded", duplicate: false };
    }
    if (!validateMagicBytes(ext, input.bytes)) {
      return { status: "rejected", reasonCode: "magic_bytes_mismatch", duplicate: false };
    }

    const contentDigest = sha256Hex(input.bytes);
    const documentId = `doc-${contentDigest.slice(0, 16)}`;
    const nowIso = this.nowIsoProvider();

    let verdict: DocumentScanVerdict;
    try {
      verdict = await this.scanner.scan({
        tenantId: scope.tenantId,
        filename,
        mimeType,
        bytes: input.bytes,
      });
    } catch {
      return { status: "rejected", reasonCode: "malware_scanner_unavailable", duplicate: false };
    }

    if (!verdict || verdict.status !== "clean") {
      const suffix = verdict?.status ?? "unknown";
      const scanStatus: "pending" | "rejected" = suffix === "pending" ? "pending" : "rejected";
      const lifecycleStage: DocumentLifecycleStage =
        scanStatus === "pending" ? "scan_pending" : "scan_rejected";
      const existing = await this.repository.get(scope, documentId);
      const blockedRecord: UploadedDocumentRecord = {
        id: documentId,
        documentId,
        tenantId: scope.tenantId,
        version: existing ? existing.version + 1 : 1,
        createdAt: existing?.createdAt ?? nowIso,
        updatedAt: nowIso,
        filename,
        extension: ext,
        mimeType,
        contentDigest,
        objectKey: "",
        sizeBytes: input.bytes.byteLength,
        scanStatus,
        scanReason: `malware_scan_blocked:${suffix}`,
        scannerId: verdict?.scannerId ?? "unknown",
        isDemonstrationScanner: verdict?.isDemonstrationFixture === true,
        uploadedBy: scope.actorId,
        lifecycleStage,
        extractionStatus: "not_started",
        verificationStatus: "pending",
        exportEligibility: "not_eligible",
        exportStatus: "not_exported",
      };
      if (existing) {
        await this.repository.update(scope, blockedRecord, existing.version);
      } else {
        await this.repository.create(scope, blockedRecord);
      }
      return {
        status: "rejected",
        reasonCode: `malware_scan_blocked:${suffix}`,
        duplicate: false,
        record: blockedRecord,
      };
    }

    const existing = await this.repository.get(scope, documentId);
    if (existing && existing.scanStatus === "clean" && existing.contentDigest === contentDigest) {
      return {
        status: "accepted",
        reasonCode: "duplicate_document_detected",
        duplicate: true,
        record: existing,
      };
    }

    const objectKey = `documents/${documentId}.${ext}`;
    await this.objectStore.put(scope, objectKey, {
      contentType: mimeType,
      contentSha256: contentDigest,
      body: new Uint8Array(input.bytes),
    });

    const record: UploadedDocumentRecord = {
      id: documentId,
      documentId,
      tenantId: scope.tenantId,
      version: existing ? existing.version + 1 : 1,
      createdAt: existing?.createdAt ?? nowIso,
      updatedAt: nowIso,
      filename,
      extension: ext,
      mimeType,
      contentDigest,
      objectKey,
      sizeBytes: input.bytes.byteLength,
      scanStatus: "clean",
      scannerId: verdict.scannerId,
      isDemonstrationScanner: verdict.isDemonstrationFixture === true,
      uploadedBy: scope.actorId,
      lifecycleStage: "scan_clean",
      extractionStatus: "not_started",
      verificationStatus: "pending",
      exportEligibility: "not_eligible",
      exportStatus: "not_exported",
    };
    if (existing) {
      await this.repository.update(scope, record, existing.version);
    } else {
      await this.repository.create(scope, record);
    }

    return {
      status: "accepted",
      reasonCode: "accepted",
      duplicate: false,
      record,
    };
  }
}

/**
 * Deterministic local invoice/document field extractor (`DOC-002`, `C5`).
 * Verifies digest binding on the supplied bytes, never fabricates missing fields,
 * and marks incomplete or low-confidence extractions as needing human verification.
 */
export class DeterministicDocumentExtractor {
  readonly extractorVersion = "deterministic-v1";
  private readonly confidenceThreshold: number;

  constructor(options: { readonly confidenceThreshold?: number } = {}) {
    this.confidenceThreshold = options.confidenceThreshold ?? 0.85;
  }

  extract(record: UploadedDocumentRecord, rawBytes: Uint8Array): DocumentExtractionResult {
    if (record.scanStatus !== "clean" || !record.objectKey) {
      throw new DocumentLifecycleError("unscanned_document_extraction_forbidden", record.scanStatus);
    }
    if (sha256Hex(rawBytes) !== record.contentDigest) {
      throw new DocumentLifecycleError("supplied_bytes_digest_mismatch", record.documentId);
    }

    const text = Buffer.from(rawBytes).toString("utf8");
    const details: Record<string, ExtractedFieldDetail> = {};

    if (record.extension === "json") {
      const parsed = JSON.parse(text) as Record<string, unknown>;
      if (findForbiddenSecurityFields(parsed).length > 0) {
        throw new DocumentLifecycleError("forbidden_security_fields_in_document", record.documentId);
      }
      const pickString = (key: string): ExtractedFieldDetail<string> => {
        const val = typeof parsed[key] === "string" ? (parsed[key] as string).trim() : "";
        const confRaw =
          parsed.confidence && typeof parsed.confidence === "object"
            ? (parsed.confidence as Record<string, unknown>)[key]
            : undefined;
        const confidence =
          typeof confRaw === "number" && Number.isFinite(confRaw)
            ? Math.max(0, Math.min(1, confRaw))
            : val
              ? 0.96
              : 0;
        const idx = val ? text.indexOf(val) : -1;
        return {
          value: val || null,
          confidence,
          present: Boolean(val),
          ...(idx >= 0 ? { sourceSpan: { startOffset: idx, endOffset: idx + val.length, text: val } } : {}),
        };
      };
      const pickNumber = (key: string): ExtractedFieldDetail<number> => {
        const raw = parsed[key];
        const valid = typeof raw === "number" && Number.isFinite(raw) && raw >= 0;
        const confRaw =
          parsed.confidence && typeof parsed.confidence === "object"
            ? (parsed.confidence as Record<string, unknown>)[key]
            : undefined;
        const confidence =
          typeof confRaw === "number" && Number.isFinite(confRaw)
            ? Math.max(0, Math.min(1, confRaw))
            : valid
              ? 0.96
              : 0;
        const strVal = valid ? String(raw) : "";
        const idx = strVal ? text.indexOf(strVal) : -1;
        return {
          value: valid ? raw : null,
          confidence,
          present: valid,
          ...(idx >= 0 ? { sourceSpan: { startOffset: idx, endOffset: idx + strVal.length, text: strVal } } : {}),
        };
      };

      details.vendorName = pickString("vendorName");
      details.invoiceNumber = pickString("invoiceNumber");
      details.poNumber = pickString("poNumber");
      details.amount = pickNumber("amount");
      details.currency = pickString("currency");
    } else {
      const matchLabeled = (labelRegex: RegExp): ExtractedFieldDetail<string> => {
        const m = labelRegex.exec(text);
        if (!m || !m[1] || !m[1].trim()) {
          return { value: null, confidence: 0, present: false };
        }
        const value = m[1].trim();
        const startOffset = m.index + m[0].indexOf(m[1]);
        const endOffset = startOffset + value.length;
        const isUncertain = /\?\s*$/.test(value) || text.toLowerCase().includes("[low_confidence]");
        const cleanVal = value.replace(/\?+$/, "").trim();
        return {
          value: cleanVal || null,
          confidence: !cleanVal ? 0 : isUncertain ? 0.55 : 0.94,
          present: Boolean(cleanVal),
          ...(cleanVal ? { sourceSpan: { startOffset, endOffset, text: value } } : {}),
        };
      };

      details.vendorName = matchLabeled(/^Vendor:\s*(.+)$/im);
      details.invoiceNumber = matchLabeled(/^Invoice(?:\s+Number)?:\s*(.+)$/im);
      details.poNumber = matchLabeled(/^PO(?:\s+Number)?:\s*(.+)$/im);
      const amtStr = matchLabeled(/^Amount:\s*(.+)$/im);
      const parsedAmt = amtStr.value !== null ? Number(amtStr.value) : Number.NaN;
      details.amount =
        amtStr.present && Number.isFinite(parsedAmt) && parsedAmt >= 0
          ? {
              value: parsedAmt,
              confidence: amtStr.confidence,
              present: true,
              sourceSpan: amtStr.sourceSpan,
            }
          : { value: null, confidence: 0, present: false };
      details.currency = matchLabeled(/^Currency:\s*(.+)$/im);
    }

    const requiredKeys = ["vendorName", "invoiceNumber", "amount", "currency"] as const;
    const missingRequiredFields = requiredKeys.filter((k) => !details[k]?.present);
    const minConfidence = Math.min(...requiredKeys.map((k) => details[k]?.confidence ?? 0));
    const needsHumanVerification =
      missingRequiredFields.length > 0 || minConfidence < this.confidenceThreshold;

    return {
      documentId: record.documentId,
      contentDigest: record.contentDigest,
      mode: "deterministic",
      extractorVersion: this.extractorVersion,
      fields: {
        vendorName: details.vendorName!.value as string | null,
        invoiceNumber: details.invoiceNumber!.value as string | null,
        poNumber: details.poNumber!.value as string | null,
        amount: details.amount!.value as number | null,
        currency: details.currency!.value as string | null,
      },
      fieldDetails: details,
      minConfidence,
      missingRequiredFields,
      needsHumanVerification,
      exportAllowed: !needsHumanVerification,
      routeCondition: needsHumanVerification ? "needs_verification" : "high_confidence",
    };
  }
}

export interface DocumentVerifyInput {
  readonly documentId: string;
  readonly extractionVersion: number;
  readonly decision: "verified" | "rejected";
  readonly verifiedFields?: Partial<DocumentStructuredFields>;
  readonly notes?: string;
}

export interface AuthoritativeExportValidationResult {
  readonly record: UploadedDocumentRecord;
  readonly authoritativeFields: DocumentStructuredFields;
}

function normalizeOptionalString(val: unknown): string | null {
  if (typeof val !== "string") return null;
  const trimmed = val.trim();
  return trimmed.length > 0 ? trimmed : null;
}

function areFieldsEqual(a: unknown, b: unknown): boolean {
  return JSON.stringify(a) === JSON.stringify(b);
}

/**
 * Authoritative tenant-scoped document lifecycle coordinator (`DOC-001`, `DOC-002`, `B1`).
 * Ensures extraction reads strictly from verified stored bytes with SHA-256 verification,
 * persists explicit lifecycle transitions in M1-09 storage, requires authorized actor RBAC
 * for human verification, and derives export eligibility purely from authoritative state.
 */
export class DocumentLifecycleService {
  private readonly repository: ManagedTenantRepository<UploadedDocumentRecord>;
  private readonly objectStore: ManagedObjectStoragePort;
  private readonly extractor: DeterministicDocumentExtractor;
  private readonly authorizationService: AuthorizationServicePort;
  private readonly nowIsoProvider: () => string;

  constructor(options: {
    readonly repository: ManagedTenantRepository<UploadedDocumentRecord>;
    readonly objectStore: ManagedObjectStoragePort;
    readonly extractor: DeterministicDocumentExtractor;
    readonly authorizationService: AuthorizationServicePort;
    readonly nowIsoProvider?: () => string;
  }) {
    this.repository = options.repository;
    this.objectStore = options.objectStore;
    this.extractor = options.extractor;
    this.authorizationService = options.authorizationService;
    this.nowIsoProvider = options.nowIsoProvider ?? (() => new Date().toISOString());
  }

  async getDocument(scope: TrustedTenantScope, documentId: string): Promise<UploadedDocumentRecord | undefined> {
    const rec = await this.repository.get(scope, documentId);
    if (!rec) return undefined;
    if (rec.tenantId !== scope.tenantId) {
      throw new DocumentLifecycleError("tenant_scope_mismatch", documentId);
    }
    return structuredClone(rec);
  }

  async extractDocument(
    scope: TrustedTenantScope,
    input: { readonly documentId: string; readonly suppliedBytes?: Uint8Array }
  ): Promise<{ readonly record: UploadedDocumentRecord; readonly extraction: StoredDocumentExtraction }> {
    const current = await this.repository.get(scope, input.documentId);
    if (!current) {
      throw new DocumentLifecycleError("document_not_found", input.documentId);
    }
    if (current.tenantId !== scope.tenantId) {
      throw new DocumentLifecycleError("tenant_scope_mismatch", input.documentId);
    }
    if (current.scanStatus !== "clean" || !current.objectKey) {
      throw new DocumentLifecycleError("scan_not_clean", `${input.documentId}:${current.scanStatus}`);
    }
    if (current.lifecycleStage !== "scan_clean" && current.lifecycleStage !== "extraction_pending") {
      throw new DocumentLifecycleError("invalid_lifecycle_state", current.lifecycleStage);
    }
    if (input.suppliedBytes !== undefined) {
      if (!(input.suppliedBytes instanceof Uint8Array) || sha256Hex(input.suppliedBytes) !== current.contentDigest) {
        throw new DocumentLifecycleError("supplied_bytes_digest_mismatch", input.documentId);
      }
    }

    const stored = await this.objectStore.get(scope, current.objectKey);
    if (!stored) {
      throw new DocumentLifecycleError("stored_document_bytes_missing", current.objectKey);
    }
    const recomputedDigest = sha256Hex(stored.body);
    if (recomputedDigest !== current.contentDigest || stored.metadata.contentSha256 !== current.contentDigest) {
      throw new DocumentLifecycleError("stored_digest_mismatch", current.documentId);
    }

    const pendingRecord: UploadedDocumentRecord = {
      ...current,
      version: current.version + 1,
      updatedAt: this.nowIsoProvider(),
      lifecycleStage: "extraction_pending",
      extractionStatus: "pending",
    };
    const committedPending = await this.repository.update(scope, pendingRecord, current.version);

    const rawExtraction = this.extractor.extract(committedPending, stored.body);
    const nowIso = this.nowIsoProvider();
    const storedExtraction: StoredDocumentExtraction = {
      ...rawExtraction,
      extractionVersion: (committedPending.extraction?.extractionVersion ?? 0) + 1,
      extractedAt: nowIso,
    };

    const nextStage: DocumentLifecycleStage = rawExtraction.needsHumanVerification
      ? "verification_pending"
      : "export_eligible";
    const finalized: UploadedDocumentRecord = {
      ...committedPending,
      version: committedPending.version + 1,
      updatedAt: nowIso,
      lifecycleStage: nextStage,
      extractionStatus: "extracted",
      verificationStatus: rawExtraction.needsHumanVerification ? "pending" : "not_required",
      exportEligibility: rawExtraction.needsHumanVerification ? "not_eligible" : "eligible",
      extraction: storedExtraction,
    };
    const committed = await this.repository.update(scope, finalized, committedPending.version);
    return {
      record: structuredClone(committed),
      extraction: structuredClone(storedExtraction),
    };
  }

  async verifyExtraction(
    scope: TrustedTenantScope,
    tenantContext: TenantContext,
    input: DocumentVerifyInput
  ): Promise<UploadedDocumentRecord> {
    if (scope.tenantId !== tenantContext.tenantId || scope.actorId !== tenantContext.actorId) {
      throw new DocumentLifecycleError("tenant_scope_mismatch", "context_scope_mismatch");
    }
    let authDecision;
    try {
      authDecision = await this.authorizationService.authorize({
        tenantContext,
        action: "documents.review",
        resourceType: "document",
        resourceId: input.documentId,
        resourceTenantId: tenantContext.tenantId,
      });
    } catch {
      throw new DocumentLifecycleError("authorization_unavailable", input.documentId);
    }
    if (!authDecision.allowed) {
      throw new DocumentLifecycleError(
        "authorization_denied",
        authDecision.reasonCode ?? authDecision.reason ?? "documents_review_denied"
      );
    }

    const current = await this.repository.get(scope, input.documentId);
    if (!current) {
      throw new DocumentLifecycleError("document_not_found", input.documentId);
    }
    if (current.tenantId !== scope.tenantId) {
      throw new DocumentLifecycleError("tenant_scope_mismatch", input.documentId);
    }
    if (current.scanStatus !== "clean" || current.extractionStatus !== "extracted" || !current.extraction) {
      throw new DocumentLifecycleError("invalid_lifecycle_state", current.lifecycleStage);
    }
    if (current.extraction.contentDigest !== current.contentDigest) {
      throw new DocumentLifecycleError("extraction_digest_mismatch", input.documentId);
    }
    if (current.extraction.extractionVersion !== input.extractionVersion) {
      throw new DocumentLifecycleError("extraction_version_mismatch", String(input.extractionVersion));
    }
    if (
      current.lifecycleStage !== "verification_pending" &&
      current.lifecycleStage !== "extracted" &&
      current.lifecycleStage !== "export_eligible"
    ) {
      throw new DocumentLifecycleError("invalid_lifecycle_state", current.lifecycleStage);
    }

    const nowIso = this.nowIsoProvider();
    if (input.decision === "rejected") {
      const rejectedRec: UploadedDocumentRecord = {
        ...current,
        version: current.version + 1,
        updatedAt: nowIso,
        lifecycleStage: "rejected",
        verificationStatus: "rejected",
        exportEligibility: "not_eligible",
        verification: {
          decision: "rejected",
          verifiedBy: tenantContext.actorId,
          verifiedAt: nowIso,
          extractionVersion: current.extraction.extractionVersion,
          documentDigest: current.contentDigest,
          verifiedFields: current.extraction.fields,
          ...(input.notes ? { notes: input.notes } : {}),
        },
      };
      return structuredClone(await this.repository.update(scope, rejectedRec, current.version));
    }

    const vf = input.verifiedFields ?? {};
    const mergedFields: DocumentStructuredFields = {
      vendorName: normalizeOptionalString(vf.vendorName) ?? current.extraction.fields.vendorName,
      invoiceNumber: normalizeOptionalString(vf.invoiceNumber) ?? current.extraction.fields.invoiceNumber,
      poNumber:
        vf.poNumber !== undefined
          ? normalizeOptionalString(vf.poNumber)
          : current.extraction.fields.poNumber,
      amount:
        typeof vf.amount === "number" && Number.isFinite(vf.amount) && vf.amount >= 0
          ? vf.amount
          : current.extraction.fields.amount,
      currency: normalizeOptionalString(vf.currency) ?? current.extraction.fields.currency,
    };

    if (
      !mergedFields.vendorName ||
      !mergedFields.invoiceNumber ||
      mergedFields.amount === null ||
      !mergedFields.currency
    ) {
      throw new DocumentLifecycleError("verified_fields_incomplete", current.documentId);
    }

    const verifiedRec: UploadedDocumentRecord = {
      ...current,
      version: current.version + 1,
      updatedAt: nowIso,
      lifecycleStage: "export_eligible",
      verificationStatus: "verified",
      exportEligibility: "eligible",
      verification: {
        decision: "verified",
        verifiedBy: tenantContext.actorId,
        verifiedAt: nowIso,
        extractionVersion: current.extraction.extractionVersion,
        documentDigest: current.contentDigest,
        verifiedFields: mergedFields,
        ...(input.notes ? { notes: input.notes } : {}),
      },
    };
    return structuredClone(await this.repository.update(scope, verifiedRec, current.version));
  }

  async validateExportAuthorization(
    scope: TrustedTenantScope,
    input: {
      readonly documentId: string;
      readonly contentDigest?: string;
      readonly fields?: Readonly<Record<string, unknown>>;
    }
  ): Promise<AuthoritativeExportValidationResult> {
    const current = await this.repository.get(scope, input.documentId);
    if (!current) {
      throw new DocumentLifecycleError("document_not_found", input.documentId);
    }
    if (current.tenantId !== scope.tenantId) {
      throw new DocumentLifecycleError("tenant_scope_mismatch", input.documentId);
    }
    if (current.scanStatus !== "clean" || !current.objectKey) {
      throw new DocumentLifecycleError("scan_not_clean", current.scanStatus);
    }
    if (current.extractionStatus !== "extracted" || !current.extraction) {
      throw new DocumentLifecycleError("document_not_extracted", current.lifecycleStage);
    }
    if (current.extraction.contentDigest !== current.contentDigest) {
      throw new DocumentLifecycleError("extraction_digest_mismatch", current.documentId);
    }
    if (input.contentDigest !== undefined && input.contentDigest !== current.contentDigest) {
      throw new DocumentLifecycleError("supplied_digest_mismatch", current.documentId);
    }

    const stored = await this.objectStore.get(scope, current.objectKey);
    if (!stored || sha256Hex(stored.body) !== current.contentDigest) {
      throw new DocumentLifecycleError("stored_digest_mismatch", current.documentId);
    }

    if (current.extraction.needsHumanVerification) {
      if (
        current.verificationStatus !== "verified" ||
        !current.verification ||
        current.verification.decision !== "verified" ||
        current.verification.documentDigest !== current.contentDigest ||
        current.verification.extractionVersion !== current.extraction.extractionVersion
      ) {
        throw new DocumentLifecycleError("human_verification_required", current.verificationStatus);
      }
    } else if (
      current.verificationStatus !== "not_required" &&
      current.verificationStatus !== "verified"
    ) {
      throw new DocumentLifecycleError("verification_blocked_export", current.verificationStatus);
    }

    if (current.exportEligibility !== "eligible" || current.lifecycleStage !== "export_eligible") {
      throw new DocumentLifecycleError("document_not_export_eligible", current.lifecycleStage);
    }

    const authoritativeFields = current.verification?.verifiedFields ?? current.extraction.fields;
    if (
      !authoritativeFields.vendorName ||
      !authoritativeFields.invoiceNumber ||
      authoritativeFields.amount === null ||
      !authoritativeFields.currency
    ) {
      throw new DocumentLifecycleError("authoritative_fields_incomplete", current.documentId);
    }

    if (input.fields) {
      for (const key of ["vendorName", "invoiceNumber", "poNumber", "amount", "currency"] as const) {
        if (Object.prototype.hasOwnProperty.call(input.fields, key)) {
          if (!areFieldsEqual(input.fields[key], authoritativeFields[key])) {
            throw new DocumentLifecycleError("export_fields_mismatch", key);
          }
        }
      }
    }

    return {
      record: structuredClone(current),
      authoritativeFields: structuredClone(authoritativeFields),
    };
  }

  async markExported(
    scope: TrustedTenantScope,
    documentId: string,
    expectedVersion: number,
    exportId: string
  ): Promise<UploadedDocumentRecord> {
    const current = await this.repository.get(scope, documentId);
    if (!current || current.tenantId !== scope.tenantId) {
      throw new DocumentLifecycleError("document_not_found", documentId);
    }
    const updated: UploadedDocumentRecord = {
      ...current,
      version: expectedVersion + 1,
      updatedAt: this.nowIsoProvider(),
      lifecycleStage: "exported",
      exportStatus: "exported",
      exportId,
      exportedAt: this.nowIsoProvider(),
    };
    return structuredClone(await this.repository.update(scope, updated, expectedVersion));
  }

  async markExportFailed(
    scope: TrustedTenantScope,
    documentId: string,
    expectedVersion: number,
    reason: string
  ): Promise<UploadedDocumentRecord> {
    const current = await this.repository.get(scope, documentId);
    if (!current || current.tenantId !== scope.tenantId) {
      throw new DocumentLifecycleError("document_not_found", documentId);
    }
    const updated: UploadedDocumentRecord = {
      ...current,
      version: expectedVersion + 1,
      updatedAt: this.nowIsoProvider(),
      lifecycleStage: "export_failed",
      exportStatus: "failed",
      exportFailureReason: reason,
    };
    return structuredClone(await this.repository.update(scope, updated, expectedVersion));
  }

  async revertExport(
    scope: TrustedTenantScope,
    documentId: string,
    reason: string
  ): Promise<UploadedDocumentRecord> {
    const current = await this.repository.get(scope, documentId);
    if (!current || current.tenantId !== scope.tenantId) {
      throw new DocumentLifecycleError("document_not_found", documentId);
    }
    if (current.exportStatus !== "exported") {
      throw new DocumentLifecycleError("export_not_in_exported_state", current.exportStatus);
    }
    const updated: UploadedDocumentRecord = {
      ...current,
      version: current.version + 1,
      updatedAt: this.nowIsoProvider(),
      lifecycleStage: "export_eligible",
      exportStatus: "reverted",
      exportFailureReason: reason,
    };
    return structuredClone(await this.repository.update(scope, updated, current.version));
  }
}
