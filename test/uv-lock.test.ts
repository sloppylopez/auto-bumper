import { describe, expect, it } from "bun:test";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { parseUvLock } from "../src/lib/parse-lockfile.ts";
import { lockRefreshCommands } from "../src/lib/lockfile-refresh.ts";

describe("uv.lock", () => {
  it("parses package name and version pairs", () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "auto-bumper-uv-"));
    const filePath = path.join(dir, "uv.lock");
    fs.writeFileSync(filePath, [
      "version = 1",
      "",
      "[[package]]",
      "name = \"requests\"",
      "version = \"2.32.3\"",
      "source = { registry = \"https://pypi.org/simple\" }",
      "",
      "[[package]]",
      "name = \"idna\"",
      "version = \"3.7\"",
      "",
    ].join("\n"));
    try {
      const parsed = parseUvLock(filePath);
      expect(parsed.packages.map(p => `${p.name}@${p.version}`).sort()).toEqual(["idna@3.7", "requests@2.32.3"]);
      expect(parsed.packages.every(p => p.ecosystem === "pypi")).toBe(true);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it("plans a uv lock refresh", () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "auto-bumper-uv-"));
    fs.writeFileSync(path.join(dir, "uv.lock"), "");
    try {
      expect(lockRefreshCommands(dir).map(c => c.label)).toEqual(["uv lock"]);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });
});
