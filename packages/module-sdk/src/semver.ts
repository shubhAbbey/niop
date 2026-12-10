export interface ParsedSemver {
  readonly major: bigint;
  readonly minor: bigint;
  readonly patch: bigint;
  readonly prerelease: readonly string[];
  readonly raw: string;
}

const SEMVER_REGEX =
  /^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?(?:\+([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?$/;

const PRERELEASE_IDENT_REGEX = /^(?:0|[1-9]\d*|\d*[A-Za-z-][0-9A-Za-z-]*)$/;

export function parseSemver(version: string): ParsedSemver | undefined {
  if (typeof version !== "string") {
    return undefined;
  }
  const trimmed = version.trim();
  if (!trimmed || trimmed !== version) {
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
  const prerelease = prereleaseRaw ? prereleaseRaw.split(".") : [];
  for (const ident of prerelease) {
    if (!PRERELEASE_IDENT_REGEX.test(ident)) {
      return undefined;
    }
  }
  return Object.freeze({
    major,
    minor,
    patch,
    prerelease: Object.freeze(prerelease),
    raw: trimmed,
  });
}

export function isValidSemver(version: string): boolean {
  return parseSemver(version) !== undefined;
}

export function compareSemver(a: ParsedSemver, b: ParsedSemver): -1 | 0 | 1 {
  if (a.major !== b.major) return a.major < b.major ? -1 : 1;
  if (a.minor !== b.minor) return a.minor < b.minor ? -1 : 1;
  if (a.patch !== b.patch) return a.patch < b.patch ? -1 : 1;

  if (a.prerelease.length === 0 && b.prerelease.length === 0) return 0;
  if (a.prerelease.length === 0) return 1;
  if (b.prerelease.length === 0) return -1;

  const len = Math.max(a.prerelease.length, b.prerelease.length);
  for (let i = 0; i < len; i += 1) {
    const left = a.prerelease[i];
    const right = b.prerelease[i];
    if (left === undefined) return -1;
    if (right === undefined) return 1;
    if (left === right) continue;
    const leftNum = /^\d+$/.test(left);
    const rightNum = /^\d+$/.test(right);
    if (leftNum && rightNum) {
      const leftBig = BigInt(left);
      const rightBig = BigInt(right);
      return leftBig < rightBig ? -1 : 1;
    }
    if (leftNum !== rightNum) {
      return leftNum ? -1 : 1;
    }
    return left < right ? -1 : 1;
  }
  return 0;
}

interface Comparator {
  readonly op: "=" | "<" | "<=" | ">" | ">=";
  readonly version: ParsedSemver;
}

function makeParsed(major: bigint, minor: bigint, patch: bigint): ParsedSemver {
  return Object.freeze({
    major,
    minor,
    patch,
    prerelease: Object.freeze([]),
    raw: `${major}.${minor}.${patch}`,
  });
}

function expandTokenToComparators(token: string): Comparator[] | undefined {
  if (token === "*") {
    return [{ op: ">=", version: makeParsed(0n, 0n, 0n) }];
  }
  if (token.startsWith("^")) {
    const base = parseSemver(token.slice(1));
    if (!base) return undefined;
    let upper: ParsedSemver;
    if (base.major > 0n) {
      upper = makeParsed(base.major + 1n, 0n, 0n);
    } else if (base.minor > 0n) {
      upper = makeParsed(0n, base.minor + 1n, 0n);
    } else {
      upper = makeParsed(0n, 0n, base.patch + 1n);
    }
    return [
      { op: ">=", version: base },
      { op: "<", version: upper },
    ];
  }
  if (token.startsWith("~")) {
    const base = parseSemver(token.slice(1));
    if (!base) return undefined;
    return [
      { op: ">=", version: base },
      { op: "<", version: makeParsed(base.major, base.minor + 1n, 0n) },
    ];
  }
  const opMatch = /^(>=|<=|>|<|=)?(.+)$/.exec(token);
  if (!opMatch) return undefined;
  const op = (opMatch[1] ?? "=") as Comparator["op"];
  const base = parseSemver(opMatch[2] ?? "");
  if (!base) return undefined;
  return [{ op, version: base }];
}

function compareByOperator(version: ParsedSemver, comp: Comparator): boolean {
  const cmp = compareSemver(version, comp.version);
  switch (comp.op) {
    case "=":
      return cmp === 0;
    case ">":
      return cmp > 0;
    case ">=":
      return cmp >= 0;
    case "<":
      return cmp < 0;
    case "<=":
      return cmp <= 0;
  }
}

/**
 * Evaluates a comparator set (AND-joined comparators) against a SemVer version.
 * Applies the SemVer prerelease admission rule to the comparator set as a whole:
 * a prerelease version satisfies a branch only if at least one comparator in that
 * branch has a prerelease tag with an identical major.minor.patch tuple.
 */
function matchesBranch(version: ParsedSemver, branch: readonly Comparator[]): boolean {
  if (!branch.every((comp) => compareByOperator(version, comp))) {
    return false;
  }
  if (version.prerelease.length > 0) {
    return branch.some(
      (comp) =>
        comp.version.prerelease.length > 0 &&
        comp.version.major === version.major &&
        comp.version.minor === version.minor &&
        comp.version.patch === version.patch
    );
  }
  return true;
}

export function isValidSemverRange(range: string): boolean {
  return parseSemverRange(range) !== undefined;
}

export function parseSemverRange(range: string): readonly (readonly Comparator[])[] | undefined {
  if (typeof range !== "string" || !range.trim()) {
    return undefined;
  }
  const orParts = range.split("||").map((p) => p.trim());
  if (orParts.some((p) => !p)) {
    return undefined;
  }

  const parsedBranches: Comparator[][] = [];
  for (const part of orParts) {
    const tokens = part.split(/\s+/).filter(Boolean);
    if (tokens.length === 0) {
      return undefined;
    }
    const branchComps: Comparator[] = [];
    for (const token of tokens) {
      const comps = expandTokenToComparators(token);
      if (!comps) {
        return undefined;
      }
      branchComps.push(...comps);
    }
    parsedBranches.push(branchComps);
  }
  return parsedBranches;
}

/**
 * Evaluates a SemVer version against a range string (supports exact, ^, ~, >=, <=, >, <, =, ||).
 * Uses arbitrary-precision BigInt numeric comparison and returns false (fail closed) on invalid input.
 */
export function satisfiesSemverRange(version: string, range: string): boolean {
  const parsedVersion = parseSemver(version);
  const parsedRange = parseSemverRange(range);
  if (!parsedVersion || !parsedRange) {
    return false;
  }
  return parsedRange.some((branch) => matchesBranch(parsedVersion, branch));
}
