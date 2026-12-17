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
export const MAX_ALLOWED_CLOCK_SKEW_MS = 86_400_000;
export const DEFAULT_MAX_REPLAY_ENTRIES = 10_000;
export const MAX_ALLOWED_REPLAY_ENTRIES = 1_000_000;
export const MAX_CANONICAL_JSON_DEPTH = 32;

export interface ChannelBoundaryVerificationInput {
  readonly channelId: string;
  readonly rawEvent: unknown;
  readonly requestId: Identifier;
  readonly correlationId: Identifier;
  readonly evidence?: unknown;
  readonly isEnvelopeVerification?: boolean;
}

export interface ChannelBoundaryVerifierPort {
  verify(input: ChannelBoundaryVerificationInput): Promise<ChannelVerificationResult>;
}

export interface RawWebChannelEvent {
  readonly channel?: string;
  readonly body?: unknown;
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
  readonly requireIdentityMetadata?: boolean;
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

/**
 * Produces a deterministic JSON representation using descriptor-safe own-property
 * reads and lexicographically sorted object keys so signed-body comparisons and
 * canonical payload signatures are independent of key insertion order.
 */
export function canonicalJsonStringify(
  value: unknown,
  depth = 0,
  seen?: Set<object>
): string | undefined {
  if (depth > MAX_CANONICAL_JSON_DEPTH) {
    return undefined;
  }
  if (value === null || typeof value === "boolean" || typeof value === "string") {
    return JSON.stringify(value);
  }
  if (typeof value === "number") {
    return Number.isFinite(value) ? JSON.stringify(value) : undefined;
  }
  if (typeof value !== "object") {
    return undefined;
  }

  const visited = seen ?? new Set<object>();
  if (visited.has(value)) {
    return undefined;
  }
  visited.add(value);

  try {
    if (Array.isArray(value)) {
      const items: string[] = [];
      for (let i = 0; i < value.length; i++) {
        const elemProp = readOwnDataProperty(value, String(i));
        if (elemProp.kind !== "data") {
          return undefined;
        }
        const serialized = canonicalJsonStringify(elemProp.value, depth + 1, visited);
        if (serialized === undefined) {
          return undefined;
        }
        items.push(serialized);
      }
      return `[${items.join(",")}]`;
    }

    const inspected = inspectPlainOwnRecord(value);
    if (!inspected.ok) {
      return undefined;
    }
    const sortedKeys = [...inspected.keys].sort();
    const parts: string[] = [];
    for (const key of sortedKeys) {
      const propVal = inspected.values[key];
      if (propVal === undefined) {
        continue;
      }
      const serialized = canonicalJsonStringify(propVal, depth + 1, visited);
      if (serialized === undefined) {
        return undefined;
      }
      parts.push(`${JSON.stringify(key)}:${serialized}`);
    }
    return `{${parts.join(",")}}`;
  } catch {
    return undefined;
  } finally {
    visited.delete(value);
  }
}

/**
 * Produces a canonical serialization binding all security-relevant fields of a
 * normalized `RequestEnvelope` (`requestId`, `channel`, `externalActorRef`,
 * `installationRef`, `text`, `attachmentRefs`, `locale`, `replyRef`,
 * `clientRequestId`, `receivedAt`, `correlationId`).
 */
export function canonicalizeRequestEnvelope(envelope: RequestEnvelope): string {
  return JSON.stringify([
    "niop-envelope-v1",
    envelope.requestId,
    envelope.channel,
    envelope.externalActorRef,
    envelope.installationRef,
    envelope.text,
    [...envelope.attachmentRefs],
    envelope.locale ?? null,
    envelope.replyRef ?? null,
    envelope.clientRequestId ?? null,
    envelope.receivedAt,
    envelope.correlationId,
  ]);
}

export function canonicalizeRawWebEventPayload(input: {
  readonly channelId: string;
  readonly rawBodyText: string;
  readonly requestId?: string;
  readonly correlationId?: string;
  readonly externalActorRef?: string;
  readonly installationRef?: string;
  readonly receivedAt?: string;
}): string {
  return JSON.stringify([
    "niop-raw-v2",
    input.channelId,
    input.requestId ?? null,
    input.correlationId ?? null,
    input.externalActorRef ?? null,
    input.installationRef ?? null,
    input.receivedAt ?? null,
    input.rawBodyText,
  ]);
}

export function createWebChannelSignatureHeaders(input: {
  readonly secret: string;
  readonly channelId?: string;
  readonly rawBodyText: string;
  readonly timestampMs?: number;
  readonly nonce?: string;
  readonly requestId?: string;
  readonly correlationId?: string;
  readonly externalActorRef?: string;
  readonly installationRef?: string;
  readonly receivedAt?: string;
}): Readonly<Record<string, string>> {
  const secret = input.secret.trim();
  if (!secret) {
    throw new Error("channel_signing_secret_required");
  }
  const channelId = (input.channelId ?? "web").trim() || "web";
  const timestamp = String(input.timestampMs ?? Date.now());
  const nonce = (input.nonce ?? crypto.randomUUID()).trim();
  const hasMetadata =
    input.requestId !== undefined ||
    input.correlationId !== undefined ||
    input.externalActorRef !== undefined ||
    input.installationRef !== undefined ||
    input.receivedAt !== undefined;
  const boundPayload = hasMetadata
    ? canonicalizeRawWebEventPayload({
        channelId,
        rawBodyText: input.rawBodyText,
        ...(input.requestId !== undefined ? { requestId: input.requestId.trim() } : {}),
        ...(input.correlationId !== undefined ? { correlationId: input.correlationId.trim() } : {}),
        ...(input.externalActorRef !== undefined
          ? { externalActorRef: input.externalActorRef.trim() }
          : {}),
        ...(input.installationRef !== undefined
          ? { installationRef: input.installationRef.trim() }
          : {}),
        ...(input.receivedAt !== undefined ? { receivedAt: input.receivedAt.trim() } : {}),
      })
    : input.rawBodyText;
  const payload = `${channelId}:${timestamp}:${nonce}:${boundPayload}`;
  const signature = crypto.createHmac("sha256", secret).update(payload, "utf8").digest("hex");
  return Object.freeze({
    "x-niop-channel-timestamp": timestamp,
    "x-niop-channel-nonce": nonce,
    "x-niop-channel-signature": signature,
  });
}

export function createNormalizedEnvelopeSignatureHeaders(input: {
  readonly secret: string;
  readonly envelope: RequestEnvelope;
  readonly timestampMs?: number;
  readonly nonce?: string;
}): Readonly<Record<string, string>> {
  const secret = input.secret.trim();
  if (!secret) {
    throw new Error("channel_signing_secret_required");
  }
  const timestamp = String(input.timestampMs ?? Date.now());
  const nonce = (input.nonce ?? crypto.randomUUID()).trim();
  const canonicalEnvelope = canonicalizeRequestEnvelope(input.envelope);
  const payload = `${input.envelope.channel}:${timestamp}:${nonce}:${canonicalEnvelope}`;
  const signature = crypto.createHmac("sha256", secret).update(payload, "utf8").digest("hex");
  return Object.freeze({
    "x-niop-channel-timestamp": timestamp,
    "x-niop-channel-nonce": nonce,
    "x-niop-channel-signature": signature,
    "x-niop-request-id": input.envelope.requestId,
    "x-niop-correlation-id": input.envelope.correlationId,
  });
}

type HeaderReadResult =
  | { readonly kind: "absent" }
  | { readonly kind: "present"; readonly value: string }
  | { readonly kind: "invalid" };

function readStrictHeaderValue(
  headers: Readonly<Record<string, unknown>>,
  headerName: string
): HeaderReadResult {
  if (!Object.prototype.hasOwnProperty.call(headers, headerName)) {
    return { kind: "absent" };
  }
  const val = headers[headerName];
  if (val === undefined) {
    return { kind: "absent" };
  }
  if (typeof val !== "string") {
    return { kind: "invalid" };
  }
  const trimmed = val.trim();
  return trimmed.length > 0 ? { kind: "present", value: trimmed } : { kind: "invalid" };
}

function resolveBoundMetadataField(
  eventRecord: Readonly<Record<string, unknown>> | undefined,
  headersRecord: Readonly<Record<string, unknown>>,
  eventField: string,
  headerName: string,
  maxLength = DEFAULT_MAX_REF_LENGTH
): { readonly ok: true; readonly value?: string } | { readonly ok: false; readonly reasonCode: string } {
  let evValue: string | undefined;
  if (eventRecord && Object.prototype.hasOwnProperty.call(eventRecord, eventField)) {
    const raw = eventRecord[eventField];
    if (raw !== undefined) {
      if (!isNonEmptyTrimmedString(raw, maxLength)) {
        return { ok: false, reasonCode: "invalid_channel_metadata" };
      }
      evValue = raw.trim();
    }
  }
  const hdrRes = readStrictHeaderValue(headersRecord, headerName);
  if (hdrRes.kind === "invalid") {
    return { ok: false, reasonCode: "invalid_channel_headers" };
  }
  const hdrValue = hdrRes.kind === "present" ? hdrRes.value : undefined;
  if (hdrValue !== undefined && hdrValue.length > maxLength) {
    return { ok: false, reasonCode: "invalid_channel_metadata" };
  }
  if (evValue !== undefined && hdrValue !== undefined && evValue !== hdrValue) {
    return { ok: false, reasonCode: "channel_evidence_identity_mismatch" };
  }
  return { ok: true, value: evValue ?? hdrValue };
}

/**
 * Cryptographic HMAC-SHA256 channel-boundary verifier for web edge/BFF requests and
 * signed normalized envelopes. Validates shared secret HMAC over the exact verified
 * bytes or canonical envelope, channel binding, request/correlation identity binding,
 * bounded timestamp freshness, and fail-closed process-local ephemeral nonce replay
 * protection (ADR-008 Option A). Does not perform M1-02 user authentication.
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
    const maxClockSkewMs = options.maxClockSkewMs ?? DEFAULT_MAX_CHANNEL_CLOCK_SKEW_MS;
    if (
      typeof maxClockSkewMs !== "number" ||
      !Number.isSafeInteger(maxClockSkewMs) ||
      maxClockSkewMs <= 0 ||
      maxClockSkewMs > MAX_ALLOWED_CLOCK_SKEW_MS
    ) {
      throw new Error("invalid_max_clock_skew_ms");
    }
    const maxReplayEntries = options.maxReplayEntries ?? DEFAULT_MAX_REPLAY_ENTRIES;
    if (
      typeof maxReplayEntries !== "number" ||
      !Number.isSafeInteger(maxReplayEntries) ||
      maxReplayEntries <= 0 ||
      maxReplayEntries > MAX_ALLOWED_REPLAY_ENTRIES
    ) {
      throw new Error("invalid_max_replay_entries");
    }

    this.secret = secret;
    this.channelId = (options.channelId ?? "web").trim() || "web";
    this.maxClockSkewMs = maxClockSkewMs;
    this.nowMsProvider = options.nowMsProvider ?? (() => Date.now());
    this.preventReplay = options.preventReplay ?? true;
    this.maxReplayEntries = maxReplayEntries;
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

    if (input.isEnvelopeVerification) {
      if (input.evidence === undefined || input.evidence === null) {
        return Object.freeze({
          verified: false,
          reasonCode: "missing_channel_verification_evidence",
          eventId: input.requestId,
        });
      }
      const evInspect = inspectPlainOwnRecord(input.evidence);
      if (!evInspect.ok) {
        return Object.freeze({
          verified: false,
          reasonCode: evInspect.reasonCode,
          eventId: input.requestId,
        });
      }
      if (evInspect.values.rawBodyText !== undefined) {
        // Explicit normalized-envelope verification must sign the canonical envelope itself,
        // not an unverified/unrelated rawBodyText string.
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
            reasonCode: hdrInspect.reasonCode,
            eventId: input.requestId,
          });
        }
        headersRecord = hdrInspect.values;
      } else {
        headersRecord = evInspect.values;
      }

      const envValidated = validateAndFreezeRequestEnvelope(input.rawEvent);
      if (!envValidated.valid || !envValidated.envelope) {
        return Object.freeze({
          verified: false,
          reasonCode: envValidated.reasonCode ?? "invalid_request_envelope",
          eventId: input.requestId,
        });
      }
      const env = envValidated.envelope;
      if (env.requestId !== input.requestId || env.correlationId !== input.correlationId) {
        return Object.freeze({
          verified: false,
          reasonCode: "channel_evidence_identity_mismatch",
          eventId: input.requestId,
        });
      }
      const envHeaderChecks: Array<[string, string | undefined]> = [
        ["x-niop-request-id", env.requestId],
        ["x-niop-correlation-id", env.correlationId],
        ["x-niop-external-actor-ref", env.externalActorRef],
        ["x-niop-installation-ref", env.installationRef],
        ["x-niop-received-at", env.receivedAt],
      ];
      for (const [hdrName, expectedVal] of envHeaderChecks) {
        const hdrRes = readStrictHeaderValue(headersRecord, hdrName);
        if (hdrRes.kind === "invalid") {
          return Object.freeze({
            verified: false,
            reasonCode: "invalid_channel_headers",
            eventId: input.requestId,
          });
        }
        if (hdrRes.kind === "present" && hdrRes.value !== expectedVal) {
          return Object.freeze({
            verified: false,
            reasonCode: "channel_evidence_identity_mismatch",
            eventId: input.requestId,
          });
        }
      }

      payloadText = canonicalizeRequestEnvelope(env);
    } else {
      let rawEventRecord: Readonly<Record<string, unknown>> | undefined;
      if (input.rawEvent !== undefined) {
        const rawInspect = inspectPlainOwnRecord(input.rawEvent);
        if (!rawInspect.ok) {
          return Object.freeze({
            verified: false,
            reasonCode: rawInspect.reasonCode,
            eventId: input.requestId,
          });
        }
        rawEventRecord = rawInspect.values;
        if (
          rawEventRecord.channel !== undefined &&
          rawEventRecord.channel !== this.channelId
        ) {
          return Object.freeze({
            verified: false,
            reasonCode: "channel_mismatch",
            eventId: input.requestId,
          });
        }
      }

      let rawBodyText: string | undefined;
      if (input.evidence !== undefined) {
        const evInspect = inspectPlainOwnRecord(input.evidence);
        if (!evInspect.ok) {
          return Object.freeze({
            verified: false,
            reasonCode: evInspect.reasonCode,
            eventId: input.requestId,
          });
        }
        if (evInspect.values.headers !== undefined) {
          const hdrInspect = inspectPlainOwnRecord(evInspect.values.headers);
          if (!hdrInspect.ok) {
            return Object.freeze({
              verified: false,
              reasonCode: hdrInspect.reasonCode,
              eventId: input.requestId,
            });
          }
          headersRecord = hdrInspect.values;
        } else {
          headersRecord = evInspect.values;
        }
        if (typeof evInspect.values.rawBodyText === "string") {
          rawBodyText = evInspect.values.rawBodyText;
        } else if (evInspect.values.rawBodyText !== undefined) {
          return Object.freeze({
            verified: false,
            reasonCode: "invalid_raw_body",
            eventId: input.requestId,
          });
        }
      }

      if (rawEventRecord) {
        if (!headersRecord && rawEventRecord.headers !== undefined) {
          const hdrInspect = inspectPlainOwnRecord(rawEventRecord.headers);
          if (!hdrInspect.ok) {
            return Object.freeze({
              verified: false,
              reasonCode: hdrInspect.reasonCode,
              eventId: input.requestId,
            });
          }
          headersRecord = hdrInspect.values;
        }
        if (rawEventRecord.rawBodyText !== undefined) {
          if (typeof rawEventRecord.rawBodyText !== "string") {
            return Object.freeze({
              verified: false,
              reasonCode: "invalid_raw_body",
              eventId: input.requestId,
            });
          }
          if (rawBodyText !== undefined && rawBodyText !== rawEventRecord.rawBodyText) {
            return Object.freeze({
              verified: false,
              reasonCode: "signed_body_mismatch",
              eventId: input.requestId,
            });
          }
          rawBodyText = rawEventRecord.rawBodyText;
        } else if (rawEventRecord.body !== undefined) {
          const bodyCanon = canonicalJsonStringify(rawEventRecord.body);
          if (bodyCanon === undefined) {
            return Object.freeze({
              verified: false,
              reasonCode: "invalid_payload_object",
              eventId: input.requestId,
            });
          }
          if (rawBodyText !== undefined) {
            try {
              const parsedEvRaw = JSON.parse(rawBodyText || "{}");
              if (canonicalJsonStringify(parsedEvRaw) !== bodyCanon) {
                return Object.freeze({
                  verified: false,
                  reasonCode: "signed_body_mismatch",
                  eventId: input.requestId,
                });
              }
            } catch {
              return Object.freeze({
                verified: false,
                reasonCode: "signed_body_mismatch",
                eventId: input.requestId,
              });
            }
          } else {
            rawBodyText = bodyCanon;
          }
        }
      }

      if (headersRecord && rawBodyText !== undefined) {
        const reqMeta = resolveBoundMetadataField(rawEventRecord, headersRecord, "requestId", "x-niop-request-id");
        if (!reqMeta.ok) {
          return Object.freeze({ verified: false, reasonCode: reqMeta.reasonCode, eventId: input.requestId });
        }
        const corrMeta = resolveBoundMetadataField(
          rawEventRecord,
          headersRecord,
          "correlationId",
          "x-niop-correlation-id"
        );
        if (!corrMeta.ok) {
          return Object.freeze({ verified: false, reasonCode: corrMeta.reasonCode, eventId: input.requestId });
        }
        const actorMeta = resolveBoundMetadataField(
          rawEventRecord,
          headersRecord,
          "externalActorRef",
          "x-niop-external-actor-ref"
        );
        if (!actorMeta.ok) {
          return Object.freeze({ verified: false, reasonCode: actorMeta.reasonCode, eventId: input.requestId });
        }
        const instMeta = resolveBoundMetadataField(
          rawEventRecord,
          headersRecord,
          "installationRef",
          "x-niop-installation-ref"
        );
        if (!instMeta.ok) {
          return Object.freeze({ verified: false, reasonCode: instMeta.reasonCode, eventId: input.requestId });
        }
        const recvMeta = resolveBoundMetadataField(
          rawEventRecord,
          headersRecord,
          "receivedAt",
          "x-niop-received-at",
          128
        );
        if (!recvMeta.ok) {
          return Object.freeze({ verified: false, reasonCode: recvMeta.reasonCode, eventId: input.requestId });
        }

        if (
          (reqMeta.value !== undefined && reqMeta.value !== input.requestId) ||
          (corrMeta.value !== undefined && corrMeta.value !== input.correlationId)
        ) {
          return Object.freeze({
            verified: false,
            reasonCode: "channel_evidence_identity_mismatch",
            eventId: input.requestId,
          });
        }

        const hasAnyCallerMetadata =
          reqMeta.value !== undefined ||
          corrMeta.value !== undefined ||
          actorMeta.value !== undefined ||
          instMeta.value !== undefined ||
          recvMeta.value !== undefined;

        payloadText = hasAnyCallerMetadata
          ? canonicalizeRawWebEventPayload({
              channelId: this.channelId,
              rawBodyText,
              ...(reqMeta.value !== undefined ? { requestId: reqMeta.value } : {}),
              ...(corrMeta.value !== undefined ? { correlationId: corrMeta.value } : {}),
              ...(actorMeta.value !== undefined ? { externalActorRef: actorMeta.value } : {}),
              ...(instMeta.value !== undefined ? { installationRef: instMeta.value } : {}),
              ...(recvMeta.value !== undefined ? { receivedAt: recvMeta.value } : {}),
            })
          : rawBodyText;
      }
    }

    if (!headersRecord || payloadText === undefined) {
      return Object.freeze({
        verified: false,
        reasonCode: "missing_channel_verification_evidence",
        eventId: input.requestId,
      });
    }

    const timestampHdr = readStrictHeaderValue(headersRecord, "x-niop-channel-timestamp");
    const signatureHdr = readStrictHeaderValue(headersRecord, "x-niop-channel-signature");
    const nonceHdr = readStrictHeaderValue(headersRecord, "x-niop-channel-nonce");

    if (timestampHdr.kind === "invalid" || signatureHdr.kind === "invalid" || nonceHdr.kind === "invalid") {
      return Object.freeze({
        verified: false,
        reasonCode: "invalid_channel_headers",
        eventId: input.requestId,
      });
    }

    if (timestampHdr.kind !== "present" || signatureHdr.kind !== "present" || nonceHdr.kind !== "present") {
      return Object.freeze({
        verified: false,
        reasonCode: "missing_channel_signature",
        eventId: input.requestId,
      });
    }

    const timestampRaw = timestampHdr.value;
    const signatureRaw = signatureHdr.value;
    const nonceRaw = nonceHdr.value;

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
      if (this.seenNonces.has(nonceRaw)) {
        return Object.freeze({
          verified: false,
          reasonCode: "channel_replay_detected",
          eventId: input.requestId,
        });
      }
      if (this.seenNonces.size >= this.maxReplayEntries) {
        // Fail closed when unexpired replay entries exhaust capacity; never evict unexpired nonces.
        return Object.freeze({
          verified: false,
          reasonCode: "channel_replay_capacity_exceeded",
          eventId: input.requestId,
        });
      }
      this.seenNonces.set(nonceRaw, timestampMs + this.maxClockSkewMs);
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
 * Enforces mandatory inbound `ChannelBoundaryVerifierPort` verification,
 * binds signed `rawBodyText` deterministically to the normalized `RequestEnvelope`
 * (parsing JSON exclusively from verified wire bytes when supplied), rejects
 * accessor/Proxy traps and forbidden security fields, and sets authoritative
 * server `channel` identity (never trusting `body.channel`).
 */
export class WebChannelAdapter implements ChannelAdapterPort<RawWebChannelEvent> {
  readonly channelId: string;
  private readonly verifier?: ChannelBoundaryVerifierPort;
  private readonly requireIdentityMetadata: boolean;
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
    this.requireIdentityMetadata = options?.requireIdentityMetadata === true;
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
    if (ev.channel !== undefined && ev.channel !== this.channelId) {
      return {
        verification: Object.freeze({
          verified: false,
          reasonCode: "channel_mismatch",
          eventId: fallbackId,
        }),
      };
    }
    if (Object.prototype.hasOwnProperty.call(ev, "attachmentRefs") && ev.attachmentRefs !== undefined) {
      return {
        verification: Object.freeze({
          verified: false,
          reasonCode: "unsigned_raw_event_metadata",
          eventId: fallbackId,
        }),
      };
    }
    if (ev.requestId !== undefined && !isNonEmptyTrimmedString(ev.requestId, DEFAULT_MAX_REF_LENGTH)) {
      return {
        verification: Object.freeze({
          verified: false,
          reasonCode: "invalid_request_envelope",
          eventId: fallbackId,
        }),
      };
    }
    if (
      ev.correlationId !== undefined &&
      !isNonEmptyTrimmedString(ev.correlationId, DEFAULT_MAX_REF_LENGTH)
    ) {
      return {
        verification: Object.freeze({
          verified: false,
          reasonCode: "invalid_request_envelope",
          eventId: fallbackId,
        }),
      };
    }
    if (ev.receivedAt !== undefined && !isNonEmptyTrimmedString(ev.receivedAt, 128)) {
      return {
        verification: Object.freeze({
          verified: false,
          reasonCode: "invalid_request_envelope",
          eventId: fallbackId,
        }),
      };
    }

    const requestId =
      typeof ev.requestId === "string" ? ev.requestId.trim() : fallbackId;
    const correlationId =
      typeof ev.correlationId === "string" ? ev.correlationId.trim() : requestId;
    const receivedAt =
      typeof ev.receivedAt === "string" ? ev.receivedAt.trim() : this.nowProvider();

    if (
      ev.externalActorRef !== undefined &&
      !isNonEmptyTrimmedString(ev.externalActorRef, DEFAULT_MAX_REF_LENGTH)
    ) {
      return {
        verification: Object.freeze({
          verified: false,
          reasonCode: "invalid_channel_identity_metadata",
          eventId: requestId,
        }),
      };
    }
    if (
      ev.installationRef !== undefined &&
      !isNonEmptyTrimmedString(ev.installationRef, DEFAULT_MAX_REF_LENGTH)
    ) {
      return {
        verification: Object.freeze({
          verified: false,
          reasonCode: "invalid_channel_identity_metadata",
          eventId: requestId,
        }),
      };
    }

    let headerExternalActorRef: string | undefined;
    let headerInstallationRef: string | undefined;
    if (ev.headers !== undefined) {
      const hdrInspect = inspectPlainOwnRecord(ev.headers);
      if (!hdrInspect.ok) {
        return {
          verification: Object.freeze({
            verified: false,
            reasonCode: hdrInspect.reasonCode,
            eventId: requestId,
          }),
        };
      }
      const actorHdr = readStrictHeaderValue(hdrInspect.values, "x-niop-external-actor-ref");
      if (actorHdr.kind === "invalid") {
        return {
          verification: Object.freeze({
            verified: false,
            reasonCode: "invalid_channel_headers",
            eventId: requestId,
          }),
        };
      }
      headerExternalActorRef = actorHdr.kind === "present" ? actorHdr.value : undefined;
      const instHdr = readStrictHeaderValue(hdrInspect.values, "x-niop-installation-ref");
      if (instHdr.kind === "invalid") {
        return {
          verification: Object.freeze({
            verified: false,
            reasonCode: "invalid_channel_headers",
            eventId: requestId,
          }),
        };
      }
      headerInstallationRef = instHdr.kind === "present" ? instHdr.value : undefined;
    }

    const effectiveExternalActorRef =
      typeof ev.externalActorRef === "string" ? ev.externalActorRef.trim() : headerExternalActorRef;
    const effectiveInstallationRef =
      typeof ev.installationRef === "string" ? ev.installationRef.trim() : headerInstallationRef;

    if (
      this.requireIdentityMetadata &&
      (!effectiveExternalActorRef ||
        effectiveExternalActorRef === "unauthenticated" ||
        !effectiveInstallationRef ||
        effectiveInstallationRef === "unassigned")
    ) {
      return {
        verification: Object.freeze({
          verified: false,
          reasonCode: "missing_channel_identity_metadata",
          eventId: requestId,
        }),
      };
    }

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

    let body: Readonly<Record<string, unknown>>;
    if (ev.rawBodyText !== undefined) {
      if (typeof ev.rawBodyText !== "string") {
        return {
          verification: Object.freeze({
            verified: false,
            reasonCode: "invalid_raw_body",
            eventId: requestId,
          }),
        };
      }
      let parsedFromSignedBytes: unknown;
      try {
        parsedFromSignedBytes = JSON.parse(ev.rawBodyText || "{}");
      } catch {
        return {
          verification: Object.freeze({
            verified: false,
            reasonCode: "invalid_json",
            eventId: requestId,
          }),
        };
      }
      const signedInspect = inspectPlainOwnRecord(parsedFromSignedBytes);
      if (!signedInspect.ok) {
        return {
          verification: Object.freeze({
            verified: false,
            reasonCode: signedInspect.reasonCode,
            eventId: requestId,
          }),
        };
      }

      if (ev.body !== undefined) {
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
        const canonicalSigned = canonicalJsonStringify(signedInspect.values);
        const canonicalCallerBody = canonicalJsonStringify(bodyInspect.values);
        if (
          canonicalSigned === undefined ||
          canonicalCallerBody === undefined ||
          canonicalSigned !== canonicalCallerBody
        ) {
          return {
            verification: Object.freeze({
              verified: false,
              reasonCode: "signed_body_mismatch",
              eventId: requestId,
            }),
          };
        }
      }

      body = signedInspect.values;
    } else {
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
      body = bodyInspect.values;
    }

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
      externalActorRef: effectiveExternalActorRef ?? "unauthenticated",
      installationRef: effectiveInstallationRef ?? "unassigned",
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
