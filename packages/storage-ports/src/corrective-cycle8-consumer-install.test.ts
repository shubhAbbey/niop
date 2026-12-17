import { execFileSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { pathToFileURL } from "node:url";
import { describe, expect, it } from "vitest";

describe("M1-09 Corrective Cycle 8 — Workstream D: Clean Independent npm Consumer Installation (D1-D10, C8-04-A)", () => {
  it("packs @niop/storage-ports without workspace:* deps, clean-installs via npm install outside monorepo, compiles TS consumer, and blocks forbidden subpaths", () => {
    const pkgDir = path.resolve(import.meta.dirname, "..");
    const repoRoot = path.resolve(pkgDir, "../..");
    const tscBin = path.join(repoRoot, "node_modules", "typescript", "bin", "tsc");
    const npmCmd = process.platform === "win32" ? "npm.cmd" : "npm";

    // Genuinely isolated directory completely OUTSIDE the NIOP workspace
    const packDir = fs.mkdtempSync(path.join(os.tmpdir(), "niop-c8-pack-"));
    const consumerDir = fs.mkdtempSync(path.join(os.tmpdir(), "niop-c8-consumer-"));
    const relocatedDir = fs.mkdtempSync(path.join(os.tmpdir(), "niop-c8-relocated-tgz-"));
    const consumerTwoDir = fs.mkdtempSync(path.join(os.tmpdir(), "niop-c8-consumer2-"));

    try {
      // 1. Pack actual tarball
      const packStdout = execFileSync(npmCmd, ["pack", "--pack-destination", packDir], {
        cwd: pkgDir,
        encoding: "utf8",
        shell: process.platform === "win32",
      }).trim();
      const tgzName = packStdout.split(/\r?\n/).pop()!.trim();
      const tgzPath = path.join(packDir, tgzName);
      expect(fs.existsSync(tgzPath)).toBe(true);

      // 2. D1, D5, D6: Empty clean npm consumer outside monorepo runs real `npm install <tgz>`
      fs.writeFileSync(
        path.join(consumerDir, "package.json"),
        JSON.stringify({ name: "clean-independent-consumer", version: "1.0.0", private: true, type: "module" }, null, 2),
        "utf8"
      );

      execFileSync(npmCmd, ["install", "--no-audit", "--no-fund", tgzPath], {
        cwd: consumerDir,
        encoding: "utf8",
        shell: process.platform === "win32",
      });

      // Verify no symlink to NIOP workspace and no @niop/core-contracts or @niop/authorization copied
      const installedPkg = path.join(consumerDir, "node_modules", "@niop", "storage-ports");
      expect(fs.existsSync(installedPkg)).toBe(true);
      expect(fs.lstatSync(installedPkg).isSymbolicLink()).toBe(false);
      expect(fs.existsSync(path.join(consumerDir, "node_modules", "@niop", "core-contracts"))).toBe(false);
      expect(fs.existsSync(path.join(consumerDir, "node_modules", "@niop", "authorization"))).toBe(false);

      // D8: Source files, build scripts, and tests are absent inside npm-installed package
      expect(fs.existsSync(path.join(installedPkg, "src"))).toBe(false);
      expect(fs.existsSync(path.join(installedPkg, "scripts"))).toBe(false);
      expect(fs.existsSync(path.join(installedPkg, "tsconfig.json"))).toBe(false);

      // 3. D2 & D7: Execute meaningful runtime ESM smoke test + forbidden subpath checks in Node
      const runtimeCheck = `
        import * as pkg from "@niop/storage-ports";

        const kv = new pkg.InMemoryKeyValueStore();
        await kv.put("tenant-a", "greeting", { hello: "world" });
        const got = await kv.get("tenant-a", "greeting");

        const idem = new pkg.InMemoryManagedIdempotencyStore();
        const res = await idem.reserve({ tenantId: "tenant-a", operationId: "send", key: "k1", inputDigest: "d1" });

        const caps = pkg.createEphemeralStorageCapabilities();
        let prodBlocked = false;
        try {
          pkg.assertRequiredStorageCapabilities(caps, { durability: "durable" });
        } catch {
          prodBlocked = true;
        }

        let forgedRejected = false;
        try {
          new pkg.InMemoryStorageAdapter({
            acceptedAuthority: {
              authorityName: "fake",
              issueScope: () => ({ tenantId: "t", actorId: "a", correlationId: "c" }),
            },
          });
        } catch {
          forgedRejected = true;
        }

        const subpathErrors = {};
        for (const spec of [
          "@niop/storage-ports/authority-internals",
          "@niop/storage-ports/trusted-composition",
          "@niop/storage-ports/src/authority-internals.ts",
          "@niop/storage-ports/dist/shared-contracts.d.ts",
          "@niop/storage-ports/dist/index.js",
        ]) {
          try {
            await import(spec);
            subpathErrors[spec] = "UNEXPECTED_SUCCESS";
          } catch (err) {
            subpathErrors[spec] = err?.code ?? String(err);
          }
        }

        console.log(JSON.stringify({ got, res, prodBlocked, forgedRejected, subpathErrors }));
      `;
      fs.writeFileSync(path.join(consumerDir, "verify-runtime.mjs"), runtimeCheck, "utf8");
      const runtimeStdout = execFileSync(process.execPath, [path.join(consumerDir, "verify-runtime.mjs")], {
        cwd: consumerDir,
        encoding: "utf8",
      }).trim();
      const runtimeOut = JSON.parse(runtimeStdout) as {
        got: { hello: string };
        res: string;
        prodBlocked: boolean;
        forgedRejected: boolean;
        subpathErrors: Record<string, string>;
      };
      expect(runtimeOut.got).toEqual({ hello: "world" });
      expect(runtimeOut.res).toBe("reserved");
      expect(runtimeOut.prodBlocked).toBe(true);
      expect(runtimeOut.forgedRejected).toBe(true);
      for (const code of Object.values(runtimeOut.subpathErrors)) {
        expect(code).toBe("ERR_PACKAGE_PATH_NOT_EXPORTED");
      }

      // 4. D3 & D4: Resolve TypeScript declarations & compile strict TypeScript consumer cleanly
      const consumerTs = `
        import {
          InMemoryKeyValueStore,
          InMemoryManagedIdempotencyStore,
          InMemoryStorageAdapter,
          createEphemeralBackgroundCapabilities,
          createEphemeralStorageCapabilities,
          assertRequiredStorageCapabilities,
          type StorageCapabilities,
          type TenantScope,
          type BackgroundExecutionCapabilities,
        } from "@niop/storage-ports";

        export async function smoke(): Promise<{ readonly caps: StorageCapabilities; readonly scope: TenantScope; readonly bgCaps: BackgroundExecutionCapabilities }> {
          const kv = new InMemoryKeyValueStore();
          await kv.put("ns", "k", { ok: true });
          const idem = new InMemoryManagedIdempotencyStore();
          await idem.reserve({ tenantId: "t1", operationId: "op1", key: "k1", inputDigest: "hash" });
          const caps = createEphemeralStorageCapabilities();
          assertRequiredStorageCapabilities(caps, { idempotency: true });
          const bgCaps = createEphemeralBackgroundCapabilities();
          void InMemoryStorageAdapter;
          return { caps, scope: { tenantId: "t1" }, bgCaps };
        }
      `;
      fs.writeFileSync(path.join(consumerDir, "consumer.ts"), consumerTs, "utf8");
      fs.writeFileSync(
        path.join(consumerDir, "tsconfig.json"),
        JSON.stringify(
          {
            compilerOptions: {
              target: "ES2022",
              module: "NodeNext",
              moduleResolution: "NodeNext",
              strict: true,
              skipLibCheck: false,
              noEmit: true,
            },
            include: ["consumer.ts"],
          },
          null,
          2
        ),
        "utf8"
      );

      const tscOut = execFileSync(process.execPath, [tscBin, "-p", path.join(consumerDir, "tsconfig.json")], {
        cwd: consumerDir,
        encoding: "utf8",
      });
      expect(tscOut).toBeDefined();

      // 5. D9: Relocate tarball to another completely separate temp directory and install cleanly
      const relocatedTgz = path.join(relocatedDir, tgzName);
      fs.copyFileSync(tgzPath, relocatedTgz);
      fs.writeFileSync(
        path.join(consumerTwoDir, "package.json"),
        JSON.stringify({ name: "clean-relocated-consumer", version: "1.0.0", private: true, type: "module" }),
        "utf8"
      );
      execFileSync(npmCmd, ["install", "--no-audit", "--no-fund", relocatedTgz], {
        cwd: consumerTwoDir,
        encoding: "utf8",
        shell: process.platform === "win32",
      });
      const relocatedImport = execFileSync(
        process.execPath,
        [
          "--input-type=module",
          "-e",
          `const p = await import(${JSON.stringify(
            pathToFileURL(path.join(consumerTwoDir, "node_modules", "@niop", "storage-ports", "dist", "index.js")).href
          )}); console.log(typeof p.InMemoryKeyValueStore);`,
        ],
        { cwd: consumerTwoDir, encoding: "utf8" }
      ).trim();
      expect(relocatedImport).toBe("function");
    } finally {
      fs.rmSync(packDir, { recursive: true, force: true });
      fs.rmSync(consumerDir, { recursive: true, force: true });
      fs.rmSync(relocatedDir, { recursive: true, force: true });
      fs.rmSync(consumerTwoDir, { recursive: true, force: true });
    }
  });
});
