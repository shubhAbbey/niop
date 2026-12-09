import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { describe, it, expect } from "vitest";

const THIS_DIR = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(THIS_DIR, "..");

const ALLOWED_FOUNDATION_PACKAGES = new Set([
  "@niop/core-contracts",
  "@niop/authorization",
  "@niop/module-sdk",
  "@niop/agent-sdk",
  "@niop/workflow-sdk",
  "@niop/integration-sdk",
  "@niop/storage-ports",
  "@niop/platform-orchestrator",
]);

const FORBIDDEN_DEPENDENCIES = new Set([
  "@niop/api",
  "pg",
  "postgres",
  "prisma",
  "@prisma/client",
  "typeorm",
  "drizzle-orm",
  "mongoose",
  "mongodb",
  "mysql",
  "mysql2",
  "sqlite3",
  "better-sqlite3",
  "redis",
  "ioredis",
  "bullmq",
  "@nestjs/core",
  "@nestjs/common",
  "next",
  "langchain",
  "@langchain/core",
  "@langchain/langgraph",
  "openai",
  "@anthropic-ai/sdk",
]);

const FORBIDDEN_IMPORT_SEGMENTS = [
  "apps/",
  "modules/",
  "agents/",
  "workflows/",
  "integrations/",
  "@niop/api",
];

function stripComments(source: string): string {
  return source
    .replace(/\/\*[\s\S]*?\*\//g, "")
    .replace(/(^|[^:])\/\/.*$/gm, "$1");
}

export function extractModuleSpecifiers(source: string): string[] {
  const cleaned = stripComments(source);
  const specifiers: string[] = [];
  const patterns = [
    /(?:import|export)\s+(?:type\s+)?(?:[\s\S]*?\s+from\s+)?["']([^"']+)["']/g,
    /import\s*\(\s*["']([^"']+)["']\s*\)/g,
    /require\s*\(\s*["']([^"']+)["']\s*\)/g,
  ];
  for (const regex of patterns) {
    let match: RegExpExecArray | null;
    while ((match = regex.exec(cleaned)) !== null) {
      if (match[1]) {
        specifiers.push(match[1]);
      }
    }
  }
  return specifiers;
}

export function validateImportSpecifier(
  specifier: string,
  sourceFilePath: string,
  packageRootDir: string
): string | undefined {
  for (const forbidden of FORBIDDEN_IMPORT_SEGMENTS) {
    if (specifier.includes(forbidden)) {
      return `Forbidden product/app import "${specifier}" in ${sourceFilePath}`;
    }
  }
  if (FORBIDDEN_DEPENDENCIES.has(specifier)) {
    return `Forbidden runtime/DB/framework import "${specifier}" in ${sourceFilePath}`;
  }
  if (specifier.startsWith(".")) {
    const resolved = path.resolve(path.dirname(sourceFilePath), specifier);
    const rel = path.relative(packageRootDir, resolved);
    if (rel.startsWith("..") || path.isAbsolute(rel)) {
      return `Relative import "${specifier}" escapes package root in ${sourceFilePath}`;
    }
  }
  return undefined;
}

export function detectDependencyCycle(graph: ReadonlyMap<string, readonly string[]>): string[] | undefined {
  const state = new Map<string, "visiting" | "visited">();
  const stack: string[] = [];

  function dfs(node: string): string[] | undefined {
    state.set(node, "visiting");
    stack.push(node);
    for (const dep of graph.get(node) ?? []) {
      const depState = state.get(dep);
      if (depState === "visiting") {
        return [...stack.slice(stack.indexOf(dep)), dep];
      }
      if (!depState) {
        const cycle = dfs(dep);
        if (cycle) return cycle;
      }
    }
    stack.pop();
    state.set(node, "visited");
    return undefined;
  }

  for (const node of graph.keys()) {
    if (!state.has(node)) {
      const cycle = dfs(node);
      if (cycle) return cycle;
    }
  }
  return undefined;
}

function collectTsFiles(dir: string): string[] {
  const results: string[] = [];
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      results.push(...collectTsFiles(full));
    } else if (entry.isFile() && entry.name.endsWith(".ts")) {
      results.push(full);
    }
  }
  return results;
}

describe("Foundation architecture and dependency-direction enforcement (ARC-001 / STO-003)", () => {
  it("enforces allowed package set, strict tsconfig, scripts, acyclic graph, and zero forbidden DB/framework deps", () => {
    const packagesDir = path.join(REPO_ROOT, "packages");
    const packageDirs = fs
      .readdirSync(packagesDir, { withFileTypes: true })
      .filter((d) => d.isDirectory())
      .map((d) => d.name);

    expect(packageDirs.length).toBe(8);

    const depGraph = new Map<string, string[]>();

    for (const dirName of packageDirs) {
      const pkgDir = path.join(packagesDir, dirName);
      const manifest = JSON.parse(fs.readFileSync(path.join(pkgDir, "package.json"), "utf8")) as {
        name: string;
        scripts?: Record<string, string>;
        dependencies?: Record<string, string>;
        devDependencies?: Record<string, string>;
        peerDependencies?: Record<string, string>;
      };

      expect(ALLOWED_FOUNDATION_PACKAGES.has(manifest.name)).toBe(true);
      expect(manifest.scripts?.build).toBeTruthy();
      expect(manifest.scripts?.test).toBeTruthy();
      expect(manifest.scripts?.typecheck).toBeTruthy();

      const tsconfig = JSON.parse(fs.readFileSync(path.join(pkgDir, "tsconfig.json"), "utf8")) as {
        extends?: string;
      };
      expect(tsconfig.extends).toBe("../../tsconfig.base.json");

      const allDeps = {
        ...(manifest.dependencies ?? {}),
        ...(manifest.devDependencies ?? {}),
        ...(manifest.peerDependencies ?? {}),
      };

      const internalDeps: string[] = [];
      for (const depName of Object.keys(allDeps)) {
        expect(FORBIDDEN_DEPENDENCIES.has(depName)).toBe(false);
        if (depName.startsWith("@niop/")) {
          expect(ALLOWED_FOUNDATION_PACKAGES.has(depName)).toBe(true);
          internalDeps.push(depName);
        }
      }
      depGraph.set(manifest.name, internalDeps);
    }

    expect(detectDependencyCycle(depGraph)).toBeUndefined();
  });

  it("forbids foundation packages from importing apps, modules, agents, workflows, or escaping package boundaries", () => {
    const packagesDir = path.join(REPO_ROOT, "packages");
    const packageDirs = fs
      .readdirSync(packagesDir, { withFileTypes: true })
      .filter((d) => d.isDirectory())
      .map((d) => d.name);

    const violations: string[] = [];
    for (const dirName of packageDirs) {
      const pkgRoot = path.join(packagesDir, dirName);
      const srcDir = path.join(pkgRoot, "src");
      for (const file of collectTsFiles(srcDir)) {
        const content = fs.readFileSync(file, "utf8");
        for (const specifier of extractModuleSpecifiers(content)) {
          const error = validateImportSpecifier(specifier, file, pkgRoot);
          if (error) {
            violations.push(error);
          }
        }
      }
    }

    expect(violations).toEqual([]);
  });

  it("detects synthetic product imports, relative boundary escapes, banned DB imports, and dependency cycles", () => {
    const fakePkgRoot = path.join(REPO_ROOT, "packages", "core-contracts");
    const fakeFile = path.join(fakePkgRoot, "src", "index.ts");

    const badSource = `
      import { something } from "../../../modules/it-helpdesk/module.json";
      import { server } from "@niop/api";
      import { Pool } from "pg";
    `;
    const specs = extractModuleSpecifiers(badSource);
    const errors = specs
      .map((s) => validateImportSpecifier(s, fakeFile, fakePkgRoot))
      .filter((e): e is string => Boolean(e));

    expect(errors).toHaveLength(3);
    expect(errors[0]).toContain("modules/");
    expect(errors[1]).toContain("@niop/api");
    expect(errors[2]).toContain('"pg"');

    const cyclicGraph = new Map<string, string[]>([
      ["@niop/a", ["@niop/b"]],
      ["@niop/b", ["@niop/a"]],
    ]);
    expect(detectDependencyCycle(cyclicGraph)).toEqual(["@niop/a", "@niop/b", "@niop/a"]);
  });
});
