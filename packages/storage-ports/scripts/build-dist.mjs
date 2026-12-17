import { execFileSync } from "node:child_process";
import fs from "node:fs";
import { createRequire } from "node:module";
import path from "node:path";

const pkgRoot = path.resolve(import.meta.dirname, "..");
const repoRoot = path.resolve(pkgRoot, "../..");
const distDir = path.join(pkgRoot, "dist");

function resolveWorkspaceEsbuild() {
  const pnpmDir = path.join(repoRoot, "node_modules", ".pnpm");
  const candidates = fs
    .readdirSync(pnpmDir, { withFileTypes: true })
    .filter((d) => d.isDirectory() && d.name.startsWith("esbuild@"))
    .map((d) => path.join(pnpmDir, d.name, "node_modules", "esbuild", "lib", "main.js"))
    .filter((p) => fs.existsSync(p));
  if (candidates.length === 0) {
    throw new Error("esbuild_not_found_in_workspace");
  }
  return candidates[candidates.length - 1];
}

fs.rmSync(distDir, { recursive: true, force: true });

const tscPath = path.join(repoRoot, "node_modules", "typescript", "bin", "tsc");
execFileSync(process.execPath, [tscPath, "--emitDeclarationOnly", "-p", "tsconfig.json"], {
  cwd: pkgRoot,
  stdio: "inherit",
});

for (const internalDts of [
  "authority-internals.d.ts",
  "trusted-composition.d.ts",
]) {
  fs.rmSync(path.join(distDir, internalDts), { force: true });
}

// Emit standalone structural contract declarations so published consumers never
// require external workspace:* registry packages at npm install or tsc time.
const sharedContractsDts = `export type Identifier = string;
export type IsoTimestamp = string;
export type RiskLevel = "read" | "reversible_write" | "high_impact";
export type MfaAssuranceStatus = "none" | "verified" | "required_unverified";
export type RoleAssignmentScopeType = "platform" | "tenant" | "module" | "resource";
export type AuditOutcome = "allowed" | "denied" | "succeeded" | "failed";

export interface TenantContext {
  tenantId: Identifier;
  actorId: Identifier;
  roles: string[];
  channel: string;
  correlationId: Identifier;
}

export interface PolicyEvaluationContext {
  readonly tenantContext: TenantContext;
  readonly action: string;
  readonly resourceType?: string;
  readonly resourceId?: Identifier;
  readonly resourceTenantId: Identifier;
  readonly riskLevel?: RiskLevel;
  readonly mfaAssurance?: MfaAssuranceStatus;
  readonly requestedBy?: Identifier;
  readonly targetScopeType?: RoleAssignmentScopeType;
  readonly targetScopeId?: Identifier;
  readonly attributes?: Readonly<Record<string, unknown>>;
}

export interface AuthorizationDecision {
  allowed: boolean;
  reason: string;
  policyIds: string[];
  reasonCode?: string;
  obligations?: string[];
  requiresApproval?: boolean;
}

export interface AuthorizationServicePort {
  authorize(input: PolicyEvaluationContext): Promise<AuthorizationDecision>;
}

export interface AuditEvent {
  readonly id: Identifier;
  readonly tenantId?: Identifier;
  readonly actorId?: Identifier;
  readonly action: string;
  readonly resourceType: string;
  readonly resourceId?: Identifier;
  readonly outcome: AuditOutcome;
  readonly reasonCode?: string;
  readonly correlationId: Identifier;
  readonly occurredAt: IsoTimestamp;
  readonly metadataAllowlist: Readonly<Record<string, string | number | boolean>>;
}

export interface AuditSinkPort {
  record(event: AuditEvent): Promise<void>;
}
`;
fs.writeFileSync(path.join(distDir, "shared-contracts.d.ts"), sharedContractsDts, "utf8");

for (const entry of fs.readdirSync(distDir, { withFileTypes: true })) {
  if (!entry.isFile() || !entry.name.endsWith(".d.ts")) continue;
  const fullPath = path.join(distDir, entry.name);
  const content = fs.readFileSync(fullPath, "utf8");
  const rewritten = content.replace(/from\s+["']@niop\/core-contracts["']/g, 'from "./shared-contracts.js"');
  if (rewritten !== content) {
    fs.writeFileSync(fullPath, rewritten, "utf8");
  }
}

const require = createRequire(import.meta.url);
const esbuild = require(resolveWorkspaceEsbuild());

esbuild.buildSync({
  entryPoints: [path.join(pkgRoot, "src", "index.ts")],
  outfile: path.join(distDir, "index.js"),
  bundle: true,
  format: "esm",
  platform: "node",
  target: "node22",
  packages: "external",
  sourcemap: false,
});

for (const entry of fs.readdirSync(distDir, { withFileTypes: true })) {
  if (!entry.isFile()) continue;
  if (!entry.name.endsWith(".js") && !entry.name.endsWith(".d.ts")) continue;
  const content = fs.readFileSync(path.join(distDir, entry.name), "utf8");
  if (/["']@niop\/[^"']+["']/.test(content)) {
    throw new Error(`external_workspace_specifier_remaining:${entry.name}`);
  }
  const tokenSurface = entry.name.endsWith(".d.ts")
    ? content
    : content.replace(/^\s*\/\/.*$/gm, "");
  if (/AuthoritativeWorkerSecurityAuthority|createTenantScopeAuthority|createSystemWorkerAuthority|createTrustedServerStorageComposition|authority-internals|trusted-composition/.test(tokenSurface)) {
    throw new Error(`forbidden_privileged_symbol_in_dist:${entry.name}`);
  }
}

for (const forbidden of [
  "authority-internals.js",
  "trusted-composition.js",
  "authority-internals.d.ts",
  "trusted-composition.d.ts",
]) {
  if (fs.existsSync(path.join(distDir, forbidden))) {
    throw new Error(`forbidden_dist_artifact_emitted:${forbidden}`);
  }
}
