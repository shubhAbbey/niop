import { execFileSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { pathToFileURL } from "node:url";
import { describe, expect, it } from "vitest";

const EXPECTED_TARBALL_FILES = [
  "README.md",
  "dist/background-execution.d.ts",
  "dist/capabilities.d.ts",
  "dist/in-memory-idempotency.d.ts",
  "dist/in-memory-storage.d.ts",
  "dist/index.d.ts",
  "dist/index.js",
  "dist/repository-ports.d.ts",
  "dist/shared-contracts.d.ts",
  "dist/storage-contracts.d.ts",
  "dist/storage-errors.d.ts",
  "package.json",
].sort();

describe("M1-09 Corrective Cycle 7 — Workstream A: Hermetic npm Tarball & Published Distribution Security (A1-A13)", () => {
  it("packs and installs a real tarball excluding all src/, scripts/, tests, and privileged authority sources (A1-A13)", () => {
    const pkgDir = path.resolve(import.meta.dirname, "..");
    const repoRoot = path.resolve(pkgDir, "../..");

    // Clean temp workspace for pack + isolated extraction + subprocess consumption
    const tempBase = fs.mkdtempSync(path.join(repoRoot, "node_modules", ".niop-c7-pack-"));
    try {
      // A13: Inspect real npm pack --dry-run --json output directly from package directory
      const npmCmd = process.platform === "win32" ? "npm.cmd" : "npm";
      const dryRunStdout = execFileSync(npmCmd, ["pack", "--dry-run", "--json"], {
        cwd: pkgDir,
        encoding: "utf8",
        shell: process.platform === "win32",
      });
      const dryRunParsed = JSON.parse(dryRunStdout.trim()) as Array<{
        readonly filename: string;
        readonly files: ReadonlyArray<{ readonly path: string }>;
      }>;
      expect(dryRunParsed).toHaveLength(1);
      const dryRunPaths = dryRunParsed[0]!.files.map((f) => f.path).sort();
      expect(dryRunPaths).toEqual(EXPECTED_TARBALL_FILES);

      // Produce actual npm tarball into temp folder (keeps package dir clean)
      const packStdout = execFileSync(
        npmCmd,
        ["pack", "--pack-destination", tempBase],
        {
          cwd: pkgDir,
          encoding: "utf8",
          shell: process.platform === "win32",
        }
      ).trim();
      const tgzName = packStdout.split(/\r?\n/).pop()!.trim();
      const tgzPath = path.join(tempBase, tgzName);
      expect(fs.existsSync(tgzPath)).toBe(true);

      // List actual tarball members via tar
      const listedMembers = execFileSync("tar", ["-tzf", tgzPath], {
        encoding: "utf8",
      })
        .trim()
        .split(/\r?\n/)
        .map((line) => line.replace(/^package\//, "").trim())
        .filter((line) => line.length > 0)
        .sort();

      // A1, A2, A13: Exact match with allowlist
      expect(listedMembers).toEqual(EXPECTED_TARBALL_FILES);

      // A3, A4, A5, A6, A7: Excluded sources & build tooling absent from real tarball
      for (const member of listedMembers) {
        expect(member.startsWith("src/")).toBe(false);
        expect(member.startsWith("scripts/")).toBe(false);
        expect(member.endsWith(".test.ts")).toBe(false);
        expect(member).not.toContain("authority-internals");
        expect(member).not.toContain("trusted-composition");
        expect(member).not.toContain("tsconfig.json");
      }

      // Extract tarball cleanly into isolated consumer directory with workspace sibling deps linked
      const extractRoot = path.join(tempBase, "extracted");
      fs.mkdirSync(extractRoot, { recursive: true });
      execFileSync("tar", ["-xzf", tgzPath, "-C", extractRoot], { encoding: "utf8" });

      const consumerRoot = path.join(tempBase, "consumer");
      const consumerNodeModulesNiop = path.join(consumerRoot, "node_modules", "@niop");
      fs.mkdirSync(consumerNodeModulesNiop, { recursive: true });
      fs.writeFileSync(
        path.join(consumerRoot, "package.json"),
        JSON.stringify({ name: "isolated-tarball-consumer", private: true, type: "module" }),
        "utf8"
      );

      // Copy extracted tarball package into consumer/node_modules/@niop/storage-ports
      const installedPkgDir = path.join(consumerNodeModulesNiop, "storage-ports");
      fs.cpSync(path.join(extractRoot, "package"), installedPkgDir, { recursive: true });

      // Provide workspace peer packages required at ESM import resolution time cleanly
      for (const depName of ["core-contracts", "authorization"]) {
        const srcDep = path.join(repoRoot, "packages", depName);
        const dstDep = path.join(consumerNodeModulesNiop, depName);
        fs.mkdirSync(dstDep, { recursive: true });
        fs.copyFileSync(path.join(srcDep, "package.json"), path.join(dstDep, "package.json"));
        fs.cpSync(path.join(srcDep, "dist"), path.join(dstDep, "dist"), { recursive: true });
      }

      // Package manifest must not declare workspace:* dependencies for published tarball consumers (Cycle 8 C8-04)
      const extractedPkgJson = JSON.parse(
        fs.readFileSync(path.join(installedPkgDir, "package.json"), "utf8")
      ) as { dependencies?: Record<string, string> };
      expect(extractedPkgJson.dependencies).toBeUndefined();

      // A9 & C8-04: Declarations & JS inside extracted tarball contain zero privileged symbols and zero @niop/* imports
      const forbiddenDeclTokens = [
        "createTenantScopeAuthority",
        "createSystemWorkerAuthority",
        "createTrustedServerStorageComposition",
        "claimExclusiveApiStorageCompositionFactory",
        "AuthoritativeWorkerSecurityAuthority",
        "readTrustedStorageScope",
        "resolveAuthoritativeTenantScope",
        "resolveAuthoritativeSystemWorker",
        "SealedScopeSnapshot",
        "rawContextSnapshot",
        "authority-internals",
        "trusted-composition",
      ];
      const extractedDistDir = path.join(installedPkgDir, "dist");
      for (const rel of listedMembers.filter((m) => m.endsWith(".d.ts"))) {
        const content = fs.readFileSync(path.join(installedPkgDir, rel), "utf8");
        expect(content).not.toMatch(/["']@niop\/[^"']+["']/);
        for (const forbidden of forbiddenDeclTokens) {
          expect(content).not.toContain(forbidden);
        }
      }
      // Bundled runtime dist/index.js in tarball also omits unexported internal factory code and @niop/* imports
      const bundledJs = fs.readFileSync(path.join(extractedDistDir, "index.js"), "utf8");
      expect(bundledJs).not.toMatch(/["']@niop\/[^"']+["']/);
      expect(bundledJs).not.toContain("AuthoritativeWorkerSecurityAuthority");
      expect(bundledJs).not.toContain("createTenantScopeAuthority");
      expect(bundledJs).not.toContain("createSystemWorkerAuthority");

      // A8, A10, A11, A12: Fresh Node.js subprocess consuming ONLY the extracted tarball
      const missingSrcAuthUrl = pathToFileURL(
        path.join(installedPkgDir, "src", "authority-internals.ts")
      ).href;
      const missingSrcIndexUrl = pathToFileURL(path.join(installedPkgDir, "src", "index.ts")).href;
      const missingDistAuthUrl = pathToFileURL(
        path.join(installedPkgDir, "dist", "authority-internals.js")
      ).href;
      const missingBuildScriptUrl = pathToFileURL(
        path.join(installedPkgDir, "scripts", "build-dist.mjs")
      ).href;

      const consumerScript = `
        const pkg = await import("@niop/storage-ports");
        const exportedKeys = Object.keys(pkg).sort();
        const privilegedKeys = exportedKeys.filter((k) =>
          /Authority|Composition|readTrustedStorageScope|createTenantScope|createSystemWorker|resolveAuthoritative/i.test(k)
        );

        const subpathFailures = {};
        for (const spec of [
          "@niop/storage-ports/authority-internals",
          "@niop/storage-ports/trusted-composition",
          "@niop/storage-ports/src/authority-internals.ts",
          "@niop/storage-ports/src/index.ts",
          "@niop/storage-ports/dist/authority-internals.js",
        ]) {
          try {
            await import(spec);
            subpathFailures[spec] = "UNEXPECTED_SUCCESS";
          } catch (err) {
            subpathFailures[spec] = err?.code ?? String(err);
          }
        }

        const missingFileFailures = {};
        for (const [label, url] of [
          ["src/authority-internals.ts", ${JSON.stringify(missingSrcAuthUrl)}],
          ["src/index.ts", ${JSON.stringify(missingSrcIndexUrl)}],
          ["dist/authority-internals.js", ${JSON.stringify(missingDistAuthUrl)}],
          ["scripts/build-dist.mjs", ${JSON.stringify(missingBuildScriptUrl)}],
        ]) {
          try {
            await import(url);
            missingFileFailures[label] = "UNEXPECTED_SUCCESS";
          } catch (err) {
            missingFileFailures[label] = err?.code ?? String(err);
          }
        }

        // A12: Operational public storage APIs work & adapter fails closed without sealed authority
        const kv = new pkg.InMemoryKeyValueStore();
        await kv.put("ns", "k1", { ok: true });
        const kvValue = await kv.get("ns", "k1");

        const idem = new pkg.InMemoryManagedIdempotencyStore();
        const res = await idem.reserve({ tenantId: "t1", operationId: "op1", key: "k1", inputDigest: "d1" });

        let unsealedAdapterReason = "";
        try {
          new pkg.InMemoryStorageAdapter({ acceptedAuthority: { authorityName: "forged", issueScope: () => ({ tenantId: "t", actorId: "a", correlationId: "c" }) } });
        } catch (err) {
          unsealedAdapterReason = err?.reason ?? String(err);
        }

        const caps = pkg.createEphemeralStorageCapabilities();
        let prodRejected = false;
        try {
          pkg.assertRequiredStorageCapabilities(caps, { durability: "durable" });
        } catch {
          prodRejected = true;
        }

        console.log(JSON.stringify({
          exportedKeysCount: exportedKeys.length,
          privilegedKeys,
          subpathFailures,
          missingFileFailures,
          kvValue,
          idemStatus: res,
          unsealedAdapterReason,
          capsDurability: caps.durability,
          prodRejected,
        }));
      `;

      const stdout = execFileSync(process.execPath, ["--input-type=module", "-e", consumerScript], {
        cwd: consumerRoot,
        encoding: "utf8",
      });
      const out = JSON.parse(stdout.trim()) as {
        exportedKeysCount: number;
        privilegedKeys: string[];
        subpathFailures: Record<string, string>;
        missingFileFailures: Record<string, string>;
        kvValue: { ok: boolean } | undefined;
        idemStatus: string;
        unsealedAdapterReason: string;
        capsDurability: string;
        prodRejected: boolean;
      };

      expect(out.exportedKeysCount).toBeGreaterThan(5);
      expect(out.privilegedKeys).toEqual([]);
      for (const code of Object.values(out.subpathFailures)) {
        expect(code).toBe("ERR_PACKAGE_PATH_NOT_EXPORTED");
      }
      for (const code of Object.values(out.missingFileFailures)) {
        expect(code).toBe("ERR_MODULE_NOT_FOUND");
      }
      expect(out.kvValue).toEqual({ ok: true });
      expect(out.idemStatus).toBe("reserved");
      expect(out.unsealedAdapterReason).toBe("accepted_tenant_authority_required");
      expect(out.capsDurability).toBe("ephemeral");
      expect(out.prodRejected).toBe(true);
    } finally {
      fs.rmSync(tempBase, { recursive: true, force: true });
    }
  });
});
