import crypto from "node:crypto";
import {
  FORBIDDEN_REQUEST_SECURITY_FIELDS,
  type ChannelAdapterPort,
  type ChannelVerificationResult,
  type Identifier,
  type RequestEnvelope,
} from "@niop/core-contracts";

export const EXTENDED_FORBIDDEN_SECURITY_FIELDS = [
  ...FORBIDDEN_REQUEST_SECURITY_FIELDS,
  "demoTenantId",
  "demoActorId",
  "assignedBy",
  "decidedBy",
  "approvalStatus",
  "authorizationContext",
  "trustedContext",
] as const;

export const DEFAULT_MAX_TEXT_LENGTH = 16_000;
export const DEFAULT_MAX_ATTACHMENT_REFS = 32;
export const DEFAULT_MAX_REF_LENGTH = 256;
export const DEFAULT_MAX_CHANNEL_CLOCK_SKEW_MS = 300_000;
export const DEFAULT_MAX_REPLAY_ENTRIES = 10_000;

export interface ChannelBoundaryVerificationInput {
  readonly channelId: string;
  readonly rawEvent: unknown;
  readonly requestId: Identifier;
  readonly correlationId: Identifier;
  readonly evidence?: unknown;
}

export interface ChannelBoundaryVerifierPort {
  verify(input: ChannelBoundaryVerificationInput): Promise<ChannelVerificationResult>;
}

export interface RawWebChannelEvent {
  readonly body: unknown;
  readonly rawBodyText?: string;
  readonly headers?: Readonly<Record<string, string | readonly string[] | undefined>>;
  readonly externalActorRef?: string;
  readonly installationRef?: string;
  readonly requestId?: Identifier;
  readonly correlationId?: Identifier;
  readonly receivedAt?: string;
}

export interface WebChannelAdapterOptions {
  readonly channelId?: string;
  readonly verifier: ChannelBoundaryVerifierPort;
  readonly maxTextLength?: number;
  readonly maxAttachmentRefs?: number;
  readonly nowProvider?: () => string;
  readonly idGenerator?: () => Identifier;
}

export interface HmacChannelBoundaryVerifierOptions {
  readonly secret: string;
  readonly channelId?: string;
  readonly maxClockSkewMs?: number;
  readonly nowMsProvider?: () => number;
  readonly preventReplay?: boolean;
  readonly maxReplayEntries?: number;
}

export function createWebChannelSignatureHeaders(input: {
  readonly secret: string;
  readonly channelId?: string;
  readonly rawBodyText: string;
  readonly timestampMs?: number;
  readonly nonce?: string;
}): Readonly<Record<string, string>> {
  const secret = input.secret.trim();
  if (!secret) {
    throw new Error("channel_signing_secret_required");
  }
  const channelId = (input.channelId ?? "web").trim() || "web";
  const timestamp = String(input.timestampMs ?? Date.now());
  const nonce = (input.nonce ?? crypto.randomUUID()).trim();
  const payload = `${channelId}:${timestamp}:${nonce}:${input.rawBodyText}`;
  const signature = crypto.createHmac("sha256", secret).update(payload, "utf8").digest("hex");
  return Object.freeze({
    "x-niop-channel-timestamp": timestamp,
    "x-niop-channel-nonce": nonce,
    "x-niop-channel-signature": signature,
  });
}

function readSingleHeaderValue(
  headers: Readonly<Record<string, unknown>>,
  headerName: string
): string | undefined {
  const val = headers[headerName];
  if (typeof val === "string") {
    const trimmed = val.trim();
    return trimmed.length > 0 ? trimmed : undefined;
  }
  return undefined;
}

/**
 * Cryptographic HMAC-SHA256 channel-boundary verifier for web edge/BFF requests or
 * signed normalized evidence. Validates shared secret HMAC, channel binding,
 * bounded timestamp freshness, and process-local ephemeral nonce replay protection
 * (ADR-008 Option A). Does not perform M1-02 user authentication.
 */
export class HmacChannelBoundaryVerifier implements ChannelBoundaryVerifierPort {
  private readonly secret: string;
  private readonly channelId: string;
  private readonly maxClockSkewMs: number;
  private readonly nowMsProvider: () => number;
  private readonly preventReplay: boolean;
  private readonly maxReplayEntries: number;
  private readonly seenNonces = new Map<string, number>();

  constructor(options: HmacChannelBoundaryVerifierOptions) {
    const secret = options?.secret?.trim() ?? "";
    if (!secret) {
      throw new Error("channel_signing_secret_required");
    }
    this.secret = secret;
    this.channelId = (options.channelId ?? "web").trim() || "web";
    this.maxClockSkewMs = options.maxClockSkewMs ?? DEFAULT_MAX_CHANNEL_CLOCK_SKEW_MS;
    this.nowMsProvider = options.nowMsProvider ?? (() => Date.now());
    this.preventReplay = options.preventReplay ?? true;
    this.maxReplayEntries = options.maxReplayEntries ?? DEFAULT_MAX_REPLAY_ENTRIES;
  }

  async verify(input: ChannelBoundaryVerificationInput): Promise<ChannelVerificationResult> {
    if (input.channelId !== this.channelId) {
      return Object.freeze({
        verified: false,
        reasonCode: "channel_mismatch",
        eventId: input.requestId,
      });
    }

    let headersRecord: Readonly<Record<string, unknown>> | undefined;
    let payloadText: string | undefined;

    if (input.evidence !== undefined) {
      const evInspect = inspectPlainOwnRecord(input.evidence);
      if (!evInspect.ok) {
        return Object.freeze({
          verified: false,
          reasonCode: "invalid_channel_evidence",
          eventId: input.requestId,
        });
      }
      if (evInspect.values.headers !== undefined) {
        const hdrInspect = inspectPlainOwnRecord(evInspect.values.headers);
        if (!hdrInspect.ok) {
          return Object.freeze({
            verified: false,
            reasonCode: "invalid_channel_headers",
            eventId: input.requestId,
          });
        }
        headersRecord = hdrInspect.values;
      } else {
        headersRecord = evInspect.values;
      }
      if (typeof evInspect.values.rawBodyText === "string") {
        payloadText = evInspect.values.rawBodyText;
      } else {
        const rawInspect = inspectPlainOwnRecord(input.rawEvent);
        if (rawInspect.ok) {
          payloadText = JSON.stringify(rawInspect.values);
        }
      }
    } else {
      const rawInspect = inspectPlainOwnRecord(input.rawEvent);
      if (!rawInspect.ok) {
        return Object.freeze({
          verified: false,
          reasonCode: rawInspect.reasonCode,
          eventId: input.requestId,
        });
      }
      if (rawInspect.values.headers !== undefined) {
        const hdrInspect = inspectPlainOwnRecord(rawInspect.values.headers);
        if (!hdrInspect.ok) {
          return Object.freeze({
            verified: false,
            reasonCode: "invalid_channel_headers",
            eventId: input.requestId,
          });
        }
        headersRecord = hdrInspect.values;
      }
      if (typeof rawInspect.values.rawBodyText === "string") {
        payloadText = rawInspect.values.rawBodyText;
      } else if (rawInspect.values.body !== undefined) {
        payloadText = JSON.stringify(rawInspect.values.body);
      }
    }

    if (!headersRecord || payloadText === undefined) {
      return Object.freeze({
        verified: false,
        reasonCode: "missing_channel_verification_evidence",
        eventId: input.requestId,
      });
    }

    const timestampRaw = readSingleHeaderValue(headersRecord, "x-niop-channel-timestamp");
    const signatureRaw = readSingleHeaderValue(headersRecord, "x-niop-channel-signature");
    const nonceRaw = readSingleHeaderValue(headersRecord, "x-niop-channel-nonce");

    if (!timestampRaw || !signatureRaw || !nonceRaw) {
      return Object.freeze({
        verified: false,
        reasonCode: "missing_channel_signature",
        eventId: input.requestId,
      });
    }

    const timestampMs = Number(timestampRaw);
    if (!Number.isFinite(timestampMs)) {
      return Object.freeze({
        verified: false,
        reasonCode: "channel_timestamp_invalid",
        eventId: input.requestId,
      });
    }

    const nowMs = this.nowMsProvider();
    if (Math.abs(nowMs - timestampMs) > this.maxClockSkewMs) {
      return Object.freeze({
        verified: false,
        reasonCode: "channel_timestamp_expired",
        eventId: input.requestId,
      });
    }

    if (!/^[a-f0-9]{64}$/i.test(signatureRaw)) {
      return Object.freeze({
        verified: false,
        reasonCode: "invalid_channel_signature",
        eventId: input.requestId,
      });
    }

    const signedPayload = `${this.channelId}:${timestampRaw}:${nonceRaw}:${payloadText}`;
    const expectedHex = crypto
      .createHmac("sha256", this.secret)
      .update(signedPayload, "utf8")
      .digest("hex");

    const providedBuf = Buffer.from(signatureRaw.toLowerCase(), "utf8");
    const expectedBuf = Buffer.from(expectedHex, "utf8");
    if (
      providedBuf.length !== expectedBuf.length ||
      !crypto.timingSafeEqual(providedBuf, expectedBuf)
    ) {
      return Object.freeze({
        verified: false,
        reasonCode: "invalid_channel_signature",
        eventId: input.requestId,
      });
    }

    if (this.preventReplay) {
      for (const [key, expiresAt] of this.seenNonces.entries()) {
        if (expiresAt <= nowMs) {
          this.seenNonces.delete(key);
        }
      }
      const replayKey = `${timestampRaw}:${nonceRaw}`;
      if (this.seenNonces.has(replayKey)) {
        return Object.freeze({
          verified: false,
          reasonCode: "channel_replay_detected",
          eventId: input.requestId,
        });
      }
      if (this.seenNonces.size >= this.maxReplayEntries) {
        const oldestKey = this.seenNonces.keys().next().value;
        if (oldestKey !== undefined) {
          this.seenNonces.delete(oldestKey);
        }
      }
      this.seenNonces.set(replayKey, timestampMs + this.maxClockSkewMs);
    }

    return Object.freeze({
      verified: true,
      eventId: input.requestId,
    });
  }
}

export type OwnPropertyReadResult =
  | { readonly kind: "absent" }
  | { readonly kind: "data"; readonly value: unknown }
  | { readonly kind: "accessor" }
  | { readonly kind: "uninspectable" };

export function readOwnDataProperty(target: object, key: string | symbol): OwnPropertyReadResult {
  try {
    const desc = Object.getOwnPropertyDescriptor(target, key);
    if (!desc) {
      return { kind: "absent" };
    }
    if ("get" in desc || "set" in desc || !("value" in desc)) {
      return { kind: "accessor" };
    }
    return { kind: "data", value: desc.value };
  } catch {
    return { kind: "uninspectable" };
  }
}

export type SafeRecordInspectResult =
  | {
      readonly ok: true;
      readonly keys: readonly string[];
      readonly values: Readonly<Record<string, unknown>>;
    }
  | { readonly ok: false; readonly reasonCode: string };

/**
 * Inspects a candidate object safely using own-property descriptors only,
 * rejecting arrays, non-plain prototypes, symbol keys, accessors, and hostile Proxies
 * without triggering getters or coercion hooks.
 */
export function inspectPlainOwnRecord(candidate: unknown): SafeRecordInspectResult {
  try {
    if (typeof candidate !== "object" || candidate === null || Array.isArray(candidate)) {
      return { ok: false, reasonCode: "invalid_payload_object" };
    }
    const proto = Object.getPrototypeOf(candidate);
    if (proto !== Object.prototype && proto !== null) {
      return { ok: false, reasonCode: "unsupported_payload_prototype" };
    }
    const ownKeys = Reflect.ownKeys(candidate);
    const keys: string[] = [];
    const values: Record<string, unknown> = Object.create(null) as Record<string, unknown>;
    for (const key of ownKeys) {
      if (typeof key === "symbol") {
        return { ok: false, reasonCode: "symbol_property_forbidden" };
      }
      const prop = readOwnDataProperty(candidate, key);
      if (prop.kind === "accessor") {
        return { ok: false, reasonCode: "accessor_property_forbidden" };
      }
      if (prop.kind === "uninspectable") {
        return { ok: false, reasonCode: "uninspectable_payload" };
      }
      if (prop.kind === "data") {
        keys.push(key);
        Object.defineProperty(values, key, {
          value: prop.value,
          enumerable: true,
          writable: true,
          configurable: true,
        });
      }
    }
    return { ok: true, keys, values };
  } catch {
    return { ok: false, reasonCode: "uninspectable_payload" };
  }
}

export function collectForbiddenSecurityFields(record: Readonly<Record<string, unknown>>): string[] {
  const found: string[] = [];
  for (const field of EXTENDED_FORBIDDEN_SECURITY_FIELDS) {
    if (Object.prototype.hasOwnProperty.call(record, field)) {
      found.push(field);
    }
  }
  return found;
}

export function isNonEmptyTrimmedString(value: unknown, maxLength = 4096): value is string {
  return (
    typeof value === "string" &&
    value.trim().length > 0 &&
    value.length <= maxLength
  );
}

export interface EnvelopeValidationResult {
  readonly valid: boolean;
  readonly reasonCode?: string;
  readonly forbiddenFields?: readonly string[];
  readonly envelope?: RequestEnvelope;
}

/**
 * Validates and freezes an inbound normalized `RequestEnvelope` defensively
 * using own-property descriptor inspection and strict primitive checks.
 */
export function validateAndFreezeRequestEnvelope(
  candidate: unknown,
  options?: { readonly maxTextLength?: number; readonly maxAttachmentRefs?: number }
): EnvelopeValidationResult {
  const maxTextLength = options?.maxTextLength ?? DEFAULT_MAX_TEXT_LENGTH;
  const maxAttachmentRefs = options?.maxAttachmentRefs ?? DEFAULT_MAX_ATTACHMENT_REFS;

  const inspected = inspectPlainOwnRecord(candidate);
  if (!inspected.ok) {
    return { valid: false, reasonCode: inspected.reasonCode };
  }

  const record = inspected.values;
  const forbiddenFields = collectForbiddenSecurityFields(record);
  if (forbiddenFields.length > 0) {
    return { valid: false, reasonCode: "forbidden_security_fields", forbiddenFields };
  }

  const requestId = record.requestId;
  const channel = record.channel;
  const externalActorRef = record.externalActorRef;
  const installationRef = record.installationRef;
  const text = record.text;
  const receivedAt = record.receivedAt;
  const correlationId = record.correlationId;

  if (
    !isNonEmptyTrimmedString(requestId, DEFAULT_MAX_REF_LENGTH) ||
    !isNonEmptyTrimmedString(channel, 64) ||
    !isNonEmptyTrimmedString(externalActorRef, DEFAULT_MAX_REF_LENGTH) ||
    !isNonEmptyTrimmedString(installationRef, DEFAULT_MAX_REF_LENGTH) ||
    !isNonEmptyTrimmedString(correlationId, DEFAULT_MAX_REF_LENGTH) ||
    !isNonEmptyTrimmedString(receivedAt, 128)
  ) {
    return { valid: false, reasonCode: "invalid_request_envelope" };
  }

  if (typeof text !== "string" || text.trim().length === 0) {
    return { valid: false, reasonCode: "message_required" };
  }
  if (text.length > maxTextLength) {
    return { valid: false, reasonCode: "message_too_long" };
  }

  const rawAttachments = record.attachmentRefs;
  let attachmentRefs: string[] = [];
  if (rawAttachments !== undefined) {
    try {
      if (!Array.isArray(rawAttachments) || rawAttachments.length > maxAttachmentRefs) {
        return { valid: false, reasonCode: "invalid_attachment_refs" };
      }
      attachmentRefs = [];
      for (let i = 0; i < rawAttachments.length; i++) {
        const elemProp = readOwnDataProperty(rawAttachments, String(i));
        if (elemProp.kind !== "data" || !isNonEmptyTrimmedString(elemProp.value, DEFAULT_MAX_REF_LENGTH)) {
          return { valid: false, reasonCode: "invalid_attachment_refs" };
        }
        attachmentRefs.push(elemProp.value.trim());
      }
    } catch {
      return { valid: false, reasonCode: "uninspectable_payload" };
    }
  }

  const locale = record.locale;
  if (locale !== undefined && !isNonEmptyTrimmedString(locale, 32)) {
    return { valid: false, reasonCode: "invalid_locale" };
  }
  const replyRef = record.replyRef;
  if (replyRef !== undefined && !isNonEmptyTrimmedString(replyRef, DEFAULT_MAX_REF_LENGTH)) {
    return { valid: false, reasonCode: "invalid_reply_ref" };
  }
  const clientRequestId = record.clientRequestId;
  if (clientRequestId !== undefined && !isNonEmptyTrimmedString(clientRequestId, DEFAULT_MAX_REF_LENGTH)) {
    return { valid: false, reasonCode: "invalid_client_request_id" };
  }

  const frozenEnvelope: RequestEnvelope = Object.freeze({
    requestId: requestId.trim(),
    channel: channel.trim(),
    externalActorRef: externalActorRef.trim(),
    installationRef: installationRef.trim(),
    text,
    attachmentRefs: Object.freeze(attachmentRefs),
    ...(locale !== undefined ? { locale: locale.trim() } : {}),
    ...(replyRef !== undefined ? { replyRef: replyRef.trim() } : {}),
    ...(clientRequestId !== undefined ? { clientRequestId: clientRequestId.trim() } : {}),
    receivedAt: receivedAt.trim(),
    correlationId: correlationId.trim(),
  });

  return { valid: true, envelope: frozenEnvelope };
}

interface VerifiedChannelEnvelopeSeal {
  readonly adapter: WebChannelAdapter;
  readonly verifier: ChannelBoundaryVerifierPort;
  readonly channelId: string;
  readonly requestId: Identifier;
  readonly correlationId: Identifier;
  readonly verification: ChannelVerificationResult;
}

const verifiedChannelEnvelopes = new WeakMap<object, VerifiedChannelEnvelopeSeal>();

/**
 * Verifies that `envelope` was produced by the expected verified `WebChannelAdapter`
 * instance using own-private WeakMap provenance (not exportable from package root).
 */
export function readVerifiedChannelEnvelopeSeal(
  envelope: RequestEnvelope,
  expectedAdapter: unknown,
  expectedVerifier: ChannelBoundaryVerifierPort,
  expectedChannelId: string
): ChannelVerificationResult | undefined {
  if (typeof envelope !== "object" || envelope === null) {
    return undefined;
  }
  const seal = verifiedChannelEnvelopes.get(envelope);
  if (!seal) {
    return undefined;
  }
  if (
    seal.adapter !== expectedAdapter ||
    seal.verifier !== expectedVerifier ||
    seal.channelId !== expectedChannelId ||
    envelope.channel !== expectedChannelId ||
    seal.requestId !== envelope.requestId ||
    seal.correlationId !== envelope.correlationId ||
    seal.verification.verified !== true
  ) {
    return undefined;
  }
  return seal.verification;
}

export function validateChannelVerificationResult(
  candidate: unknown,
  fallbackEventId: Identifier
): ChannelVerificationResult {
  const inspected = inspectPlainOwnRecord(candidate);
  if (!inspected.ok) {
    return Object.freeze({
      verified: false,
      reasonCode: "channel_verification_malformed",
      eventId: fallbackEventId,
    });
  }
  const verifiedProp = inspected.values.verified;
  if (verifiedProp !== true) {
    const rawReason = inspected.values.reasonCode;
    return Object.freeze({
      verified: false,
      reasonCode: isNonEmptyTrimmedString(rawReason, 128)
        ? rawReason.trim()
        : "channel_verification_failed",
      eventId: isNonEmptyTrimmedString(inspected.values.eventId, DEFAULT_MAX_REF_LENGTH)
        ? inspected.values.eventId.trim()
        : fallbackEventId,
    });
  }
  const eventId = isNonEmptyTrimmedString(inspected.values.eventId, DEFAULT_MAX_REF_LENGTH)
    ? inspected.values.eventId.trim()
    : fallbackEventId;
  const reasonCode = isNonEmptyTrimmedString(inspected.values.reasonCode, 128)
    ? inspected.values.reasonCode.trim()
    : undefined;
  return Object.freeze({
    verified: true,
    ...(reasonCode ? { reasonCode } : {}),
    eventId,
  });
}

/**
 * Web-first channel adapter boundary implementing `ChannelAdapterPort`.
 * Enforces mandatory inbound `ChannelBoundaryVerifierPort` verification before body parsing,
 * descriptor-safe inspection without triggering getters/Proxies, forbidden security-field
 * rejection, and server-derived `channel` identity (never trusting `body.channel`).
 */
export class WebChannelAdapter implements ChannelAdapterPort<RawWebChannelEvent> {
  readonly channelId: string;
  private readonly verifier?: ChannelBoundaryVerifierPort;
  private readonly maxTextLength: number;
  private readonly maxAttachmentRefs: number;
  private readonly nowProvider: () => string;
  private readonly idGenerator: () => Identifier;

  constructor(options: WebChannelAdapterOptions) {
    const channelId = (options?.channelId ?? "web").trim();
    if (!channelId) {
      throw new Error("channel_id_required");
    }
    this.channelId = channelId;
    this.verifier = options?.verifier;
    this.maxTextLength = options?.maxTextLength ?? DEFAULT_MAX_TEXT_LENGTH;
    this.maxAttachmentRefs = options?.maxAttachmentRefs ?? DEFAULT_MAX_ATTACHMENT_REFS;
    this.nowProvider = options?.nowProvider ?? (() => new Date().toISOString());
    this.idGenerator = options?.idGenerator ?? (() => crypto.randomUUID());
  }

  getConfiguredVerifier(): ChannelBoundaryVerifierPort | undefined {
    return this.verifier && typeof this.verifier.verify === "function" ? this.verifier : undefined;
  }

  async verifyAndNormalize(rawEvent: RawWebChannelEvent): Promise<{
    verification: ChannelVerificationResult;
    envelope?: RequestEnvelope;
  }> {
    const eventInspect = inspectPlainOwnRecord(rawEvent);
    const fallbackId = this.idGenerator();
    if (!eventInspect.ok) {
      return {
        verification: Object.freeze({
          verified: false,
          reasonCode: eventInspect.reasonCode,
          eventId: fallbackId,
        }),
      };
    }

    const ev = eventInspect.values;
    const requestId = isNonEmptyTrimmedString(ev.requestId, DEFAULT_MAX_REF_LENGTH)
      ? ev.requestId.trim()
      : fallbackId;
    const correlationId = isNonEmptyTrimmedString(ev.correlationId, DEFAULT_MAX_REF_LENGTH)
      ? ev.correlationId.trim()
      : requestId;
    const receivedAt = isNonEmptyTrimmedString(ev.receivedAt, 128)
      ? ev.receivedAt.trim()
      : this.nowProvider();

    // Fail closed if a real channel boundary verifier is not configured.
    if (!this.verifier || typeof this.verifier.verify !== "function") {
      return {
        verification: Object.freeze({
          verified: false,
          reasonCode: "channel_verifier_missing",
          eventId: requestId,
        }),
      };
    }

    let verificationResult: ChannelVerificationResult;
    try {
      const rawResult = await this.verifier.verify({
        channelId: this.channelId,
        rawEvent,
        requestId,
        correlationId,
      });
      verificationResult = validateChannelVerificationResult(rawResult, requestId);
      if (!verificationResult.verified) {
        return { verification: verificationResult };
      }
    } catch {
      return {
        verification: Object.freeze({
          verified: false,
          reasonCode: "channel_verification_error",
          eventId: requestId,
        }),
      };
    }

    const bodyInspect = inspectPlainOwnRecord(ev.body);
    if (!bodyInspect.ok) {
      return {
        verification: Object.freeze({
          verified: false,
          reasonCode: bodyInspect.reasonCode,
          eventId: requestId,
        }),
      };
    }

    const body = bodyInspect.values;
    const forbiddenFields = collectForbiddenSecurityFields(body);
    if (forbiddenFields.length > 0) {
      return {
        verification: Object.freeze({
          verified: false,
          reasonCode: `forbidden_security_fields:${forbiddenFields.join(",")}`,
          eventId: requestId,
        }),
      };
    }

    // Authoritative channel identity comes strictly from the server-configured adapter.
    // Caller-supplied `body.channel` is never authoritative and cannot switch tenant/installation.
    const candidateEnvelope: Record<string, unknown> = {
      requestId,
      channel: this.channelId,
      externalActorRef: isNonEmptyTrimmedString(ev.externalActorRef, DEFAULT_MAX_REF_LENGTH)
        ? ev.externalActorRef.trim()
        : "unauthenticated",
      installationRef: isNonEmptyTrimmedString(ev.installationRef, DEFAULT_MAX_REF_LENGTH)
        ? ev.installationRef.trim()
        : "unassigned",
      text: body.text,
      receivedAt,
      correlationId,
    };

    if (body.attachmentRefs !== undefined) {
      candidateEnvelope.attachmentRefs = body.attachmentRefs;
    }
    if (body.locale !== undefined) {
      candidateEnvelope.locale = body.locale;
    }
    if (body.replyRef !== undefined && body.replyRef !== null) {
      candidateEnvelope.replyRef = body.replyRef;
    }
    if (body.clientRequestId !== undefined && body.clientRequestId !== null) {
      candidateEnvelope.clientRequestId = body.clientRequestId;
    }

    const validated = validateAndFreezeRequestEnvelope(candidateEnvelope, {
      maxTextLength: this.maxTextLength,
      maxAttachmentRefs: this.maxAttachmentRefs,
    });
    if (!validated.valid || !validated.envelope) {
      return {
        verification: Object.freeze({
          verified: false,
          reasonCode: validated.reasonCode ?? "invalid_request_envelope",
          eventId: requestId,
        }),
      };
    }

    verifiedChannelEnvelopes.set(
      validated.envelope,
      Object.freeze({
        adapter: this,
        verifier: this.verifier,
        channelId: this.channelId,
        requestId: validated.envelope.requestId,
        correlationId: validated.envelope.correlationId,
        verification: verificationResult,
      })
    );

    return {
      verification: verificationResult,
      envelope: validated.envelope,
    };
  }
}
