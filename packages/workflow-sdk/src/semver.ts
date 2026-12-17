export interface ParsedWorkflowSemver {
  readonly major: bigint;
  readonly minor: bigint;
  readonly patch: bigint;
  readonly prerelease: readonly string[];
  readonly build?: string;
}

const SEMVER_REGEX =
  /^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?(?:\+([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?$/;

const NUMERIC_IDENT_REGEX = /^(0|[1-9][0-9]*)$/;

/**
 * Parses a strict SemVer 2.0.0 version string using arbitrary-precision BigInt
 * integers for numeric version and numeric prerelease identifiers.
 */
export function parseWorkflowSemver(version: unknown): ParsedWorkflowSemver | undefined {
  if (typeof version !== "string") {
    return undefined;
  }
  const trimmed = version.trim();
  if (trimmed !== version || trimmed.length === 0 || trimmed.length > 128) {
    return undefined;
  }
  const match = SEMVER_REGEX.exec(trimmed);
  if (!match) {
    return undefined;
  }
  const major = BigInt(match[1]!);
  const minor = BigInt(match[2]!);
  const patch = BigInt(match[3]!);
  const prereleaseRaw = match[4];
  const build = match[5];

  let prerelease: string[] = [];
  if (prereleaseRaw !== undefined) {
    prerelease = prereleaseRaw.split(".");
    for (const ident of prerelease) {
      if (ident.length === 0) {
        return undefined;
      }
      if (/^[0-9]+$/.test(ident) && !NUMERIC_IDENT_REGEX.test(ident)) {
        return undefined;
      }
    }
  }

  return Object.freeze({
    major,
    minor,
    patch,
    prerelease: Object.freeze(prerelease),
    ...(build !== undefined ? { build } : {}),
  });
}

export function isValidWorkflowSemver(version: unknown): version is string {
  return parseWorkflowSemver(version) !== undefined;
}

/**
 * Compares two SemVer strings according to SemVer 2.0.0 precedence rules.
 */
export function compareWorkflowSemver(a: string, b: string): number {
  const pa = parseWorkflowSemver(a);
  const pb = parseWorkflowSemver(b);
  if (!pa || !pb) {
    throw new Error("invalid_workflow_version");
  }
  if (pa.major !== pb.major) return pa.major < pb.major ? -1 : 1;
  if (pa.minor !== pb.minor) return pa.minor < pb.minor ? -1 : 1;
  if (pa.patch !== pb.patch) return pa.patch < pb.patch ? -1 : 1;

  if (pa.prerelease.length === 0 && pb.prerelease.length === 0) return 0;
  if (pa.prerelease.length === 0) return 1;
  if (pb.prerelease.length === 0) return -1;

  const len = Math.max(pa.prerelease.length, pb.prerelease.length);
  for (let i = 0; i < len; i++) {
    const ia = pa.prerelease[i];
    const ib = pb.prerelease[i];
    if (ia === undefined) return -1;
    if (ib === undefined) return 1;
    const aNum = NUMERIC_IDENT_REGEX.test(ia);
    const bNum = NUMERIC_IDENT_REGEX.test(ib);
    if (aNum && bNum) {
      const ba = BigInt(ia);
      const bb = BigInt(ib);
      if (ba !== bb) return ba < bb ? -1 : 1;
    } else if (aNum !== bNum) {
      return aNum ? -1 : 1;
    } else if (ia !== ib) {
      return ia < ib ? -1 : 1;
    }
  }
  return 0;
}
