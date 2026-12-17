import { execFileSync } from "node:child_process";
import fs from "node:fs";
import { createRequire } from "node:module";
import path from "node:path";

const appRoot = path.resolve(import.meta.dirname, "..");
const repoRoot = path.resolve(appRoot, "../..");
const distDir = path.join(appRoot, "dist");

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

const tscPath = path.join(repoRoot, "node_modules", "typescript", "bin", "tsc");
execFileSync(process.execPath, [tscPath, "--noEmit", "-p", "tsconfig.json"], {
  cwd: appRoot,
  stdio: "inherit",
});

fs.rmSync(distDir, { recursive: true, force: true });
fs.mkdirSync(distDir, { recursive: true });

const require = createRequire(import.meta.url);
const esbuild = require(resolveWorkspaceEsbuild());

// Bundle apps/api strictly into dist/main.js without emitting standalone
// storage-composition.js, authority-internals.js, or trusted-composition.js modules.
esbuild.buildSync({
  entryPoints: [path.join(appRoot, "src", "main.ts")],
  outfile: path.join(distDir, "main.js"),
  bundle: true,
  format: "esm",
  platform: "node",
  target: "node22",
  external: [
    "node:*",
    "@niop/core-contracts",
    "@niop/authorization",
    "@niop/module-sdk",
    "@niop/agent-sdk",
    "@niop/workflow-sdk",
    "@niop/integration-sdk",
    "@niop/platform-orchestrator",
  ],
  sourcemap: false,
});

for (const forbidden of [
  "storage-composition.js",
  "authority-internals.js",
  "trusted-composition.js",
]) {
  if (fs.existsSync(path.join(distDir, forbidden))) {
    throw new Error(`forbidden_api_dist_artifact_emitted:${forbidden}`);
  }
}
