import { describe, expect, it } from "bun:test";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { applyBumps } from "../src/lib/npm-editor.ts";

function withTempPackage(pkg: unknown, run: (filePath: string, dir: string) => void, extra?: Record<string, string>): void {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "auto-bumper-npm-"));
  const filePath = path.join(dir, "package.json");
  fs.writeFileSync(filePath, `${JSON.stringify(pkg, null, 2)}\n`);
  fs.writeFileSync(path.join(dir, "package-lock.json"), "{}");
  for (const [name, text] of Object.entries(extra ?? {})) fs.writeFileSync(path.join(dir, name), text);
  try {
    run(filePath, dir);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

describe("npm pins and catalogs", () => {
  it("raises an override pin when the direct range moves", () => {
    withTempPackage({
      dependencies: { foo: "^1.2.0" },
      overrides: { foo: "1.2.3" },
    }, filePath => {
      const result = applyBumps(filePath, [{ packageName: "foo", targetVersion: "1.2.4", because: ["GHSA-test"] }]);
      const pkg = JSON.parse(fs.readFileSync(filePath, "utf-8")) as { dependencies: { foo: string }; overrides: { foo: string } };
      expect(pkg.dependencies.foo).toBe("^1.2.4");
      expect(pkg.overrides.foo).toBe("1.2.4");
      expect(result.bumped.some(line => line.includes("foo"))).toBe(true);
    });
  });

  it("leaves a peer range that already admits the fix and adds an override", () => {
    withTempPackage({
      peerDependencies: { react: "^18.0.0" },
    }, filePath => {
      applyBumps(filePath, [{ packageName: "react", targetVersion: "18.3.1", because: ["GHSA-test"] }]);
      const pkg = JSON.parse(fs.readFileSync(filePath, "utf-8")) as { peerDependencies: { react: string }; overrides: { react: string } };
      expect(pkg.peerDependencies.react).toBe("^18.0.0");
      expect(pkg.overrides.react).toBe("18.3.1");
    });
  });

  it("edits the pnpm catalog and leaves the catalog: spec", () => {
    const yaml = [
      "packages:",
      "  - \"packages/*\"",
      "catalog:",
      "  foo: ^1.2.3",
      "catalogs:",
      "  react18:",
      "    react: ^18.2.0",
      "",
    ].join("\n");
    withTempPackage({
      dependencies: { foo: "catalog:", react: "catalog:react18" },
    }, (filePath, dir) => {
      const result = applyBumps(filePath, [
        { packageName: "foo", targetVersion: "1.2.4", because: ["GHSA-a"] },
        { packageName: "react", targetVersion: "18.3.1", because: ["GHSA-b"] },
      ]);
      const pkg = JSON.parse(fs.readFileSync(filePath, "utf-8")) as { dependencies: { foo: string; react: string } };
      expect(pkg.dependencies.foo).toBe("catalog:");
      expect(pkg.dependencies.react).toBe("catalog:react18");
      const next = fs.readFileSync(path.join(dir, "pnpm-workspace.yaml"), "utf-8");
      expect(next).toContain("foo: ^1.2.4");
      expect(next).toContain("react: ^18.3.1");
      expect(result.missed).toEqual([]);
    }, { "pnpm-workspace.yaml": yaml });
  });

  it("raises a yarn selector pin and an exact npm selector", () => {
    withTempPackage({
      dependencies: { foo: "^1.2.0" },
      resolutions: { "**/foo": "1.2.3" },
      overrides: { "foo@1.2.3": "1.2.3" },
    }, filePath => {
      applyBumps(filePath, [{ packageName: "foo", targetVersion: "1.2.4", because: ["GHSA-test"] }]);
      const pkg = JSON.parse(fs.readFileSync(filePath, "utf-8")) as {
        resolutions: { "**/foo": string };
        overrides: { "foo@1.2.3": string };
      };
      expect(pkg.resolutions["**/foo"]).toBe("1.2.4");
      expect(pkg.overrides["foo@1.2.3"]).toBe("1.2.4");
    });
  });
});
