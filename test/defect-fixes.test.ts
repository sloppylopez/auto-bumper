import childProcess from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { describe, expect, it } from "bun:test";
import { applyBumps as applyNpmBumps } from "../src/lib/npm-editor.ts";
import { applyBumps as applyCargoBumps, applyRenames as applyCargoRenames } from "../src/lib/cargo-editor.ts";
import { applyToPyprojectToml, applyToRequirementsTxt } from "../src/lib/python-editor.ts";
import { applyBumps as applyGradleBumps } from "../src/lib/gradle-editor.ts";
import {
  compareMavenVersion,
  comparePackageVersion,
  matchesMavenRange,
  matchesPEP440Range,
  matchesSemverRange,
  matchVulnerabilities,
} from "../src/lib/matcher.ts";
import { dedupeResolvedPackages, listNestedJavaManifests, listNestedManifests, parseLockfile, parseRequirementsTxt, windowsBatchArgs, windowsBatchEnv, windowsBatchLaunch, windowsBatchScript } from "../src/lib/parse-lockfile.ts";
import { assertNoZipSlip, zipEntryNames } from "../src/lib/osv-export.ts";
import { extractNextLink } from "../src/lib/github-repo-advisories.ts";
import { isInsideDir } from "../src/path.ts";
import { filterPackagesByEcosystem } from "../src/lib/ecosystem-filter.ts";
import { mapOsvVulnToAdvisory } from "../src/lib/osv-export.ts";

function tempDir(): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), "auto-bumper-fix-"));
}

describe("npm version rewrite", () => {
  it("keeps an exact pin exact and keeps the full >= operator", () => {
    const dir = tempDir();
    const file = path.join(dir, "package.json");
    fs.writeFileSync(file, JSON.stringify({
      dependencies: { lodash: "4.17.21", leftpad: ">=1.0.0" },
      optionalDependencies: { debug: "~4.3.0" },
    }, null, 2));
    try {
      const result = applyNpmBumps(file, [
        { packageName: "lodash", targetVersion: "4.17.22", because: [] },
        { packageName: "leftpad", targetVersion: "1.1.0", because: [] },
        { packageName: "debug", targetVersion: "4.3.4", because: [] },
        { packageName: "minimist", targetVersion: "1.2.8", because: [] },
      ]);
      const pkg = JSON.parse(fs.readFileSync(file, "utf-8"));
      expect(pkg.dependencies.lodash).toBe("4.17.22");
      expect(pkg.dependencies.leftpad).toBe(">=1.1.0");
      expect(pkg.optionalDependencies.debug).toBe("~4.3.4");
      expect(pkg.overrides.minimist).toBe("1.2.8");
      expect(result.missed).toEqual([]);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it("turns an upper bound into a floor and writes yarn or pnpm pins", () => {
    const dir = tempDir();
    const file = path.join(dir, "package.json");
    fs.writeFileSync(path.join(dir, "yarn.lock"), "");
    fs.writeFileSync(file, JSON.stringify({ dependencies: { leftpad: "<=1.0.0", once: ">1.0.0" } }));
    try {
      applyNpmBumps(file, [
        { packageName: "leftpad", targetVersion: "1.1.0", because: [] },
        { packageName: "once", targetVersion: "1.4.0", because: [] },
        { packageName: "minimist", targetVersion: "1.2.8", because: [] },
      ]);
      const pkg = JSON.parse(fs.readFileSync(file, "utf-8"));
      expect(pkg.dependencies.leftpad).toBe(">=1.1.0");
      expect(pkg.dependencies.once).toBe(">=1.4.0");
      expect(pkg.resolutions.minimist).toBe("1.2.8");
      expect(pkg.overrides).toBeUndefined();
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }

    const pnpmDir = tempDir();
    const pnpmFile = path.join(pnpmDir, "package.json");
    fs.writeFileSync(path.join(pnpmDir, "pnpm-lock.yaml"), "");
    fs.writeFileSync(pnpmFile, JSON.stringify({ dependencies: {} }));
    try {
      applyNpmBumps(pnpmFile, [{ packageName: "minimist", targetVersion: "1.2.8", because: [] }]);
      const pkg = JSON.parse(fs.readFileSync(pnpmFile, "utf-8"));
      expect(pkg.pnpm.overrides.minimist).toBe("1.2.8");
      expect(pkg.overrides).toBeUndefined();
    } finally {
      fs.rmSync(pnpmDir, { recursive: true, force: true });
    }
  });

  it("does not replace a workspace spec with a bare version", () => {
    const dir = tempDir();
    const file = path.join(dir, "package.json");
    fs.writeFileSync(file, JSON.stringify({ dependencies: { app: "workspace:*" } }));
    try {
      const result = applyNpmBumps(file, [{ packageName: "app", targetVersion: "1.2.3", because: [] }]);
      const pkg = JSON.parse(fs.readFileSync(file, "utf-8"));
      expect(pkg.dependencies.app).toBe("workspace:*");
      expect(result.missed).toContain("app");
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });
});

describe("python manifest rewrite", () => {
  it("bumps requirements.txt names that do not start with w", () => {
    const dir = tempDir();
    const file = path.join(dir, "requirements.txt");
    fs.writeFileSync(file, "requests==2.31.0\n  flask>=2.0.0\n");
    try {
      const result = applyToRequirementsTxt(file, [
        { packageName: "requests", targetVersion: "2.32.0", because: [] },
        { packageName: "Flask", targetVersion: "3.0.0", because: [] },
      ]);
      const text = fs.readFileSync(file, "utf-8");
      expect(text).toContain("requests==2.32.0");
      expect(text).toContain("flask>=3.0.0");
      expect(result.missed).toEqual([]);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it("does not turn an exclusion pin into an exclusion of the fix", () => {
    const dir = tempDir();
    const file = path.join(dir, "requirements.txt");
    fs.writeFileSync(file, "requests!=2.31.0\n");
    try {
      const result = applyToRequirementsTxt(file, [
        { packageName: "requests", targetVersion: "2.32.0", because: [] },
      ]);
      expect(fs.readFileSync(file, "utf-8")).toContain("requests!=2.31.0");
      expect(result.missed).toContain("requests");
      expect(result.warnings.some(w => w.includes("!="))).toBe(true);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it("bumps an indented poetry dependency", () => {
    const dir = tempDir();
    const file = path.join(dir, "pyproject.toml");
    fs.writeFileSync(file, "[tool.poetry.dependencies]\npython = \"^3.11\"\nrequests = \">=2.31.0\"\n");
    try {
      applyToPyprojectToml(file, [{ packageName: "requests", targetVersion: "2.32.0", because: [] }]);
      const text = fs.readFileSync(file, "utf-8");
      expect(text).toContain("requests = \">=2.32.0\"");
      expect(text).toContain("python = \"^3.11\"");
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it("raises uv constraints, dependency groups, and an included constraints file", () => {
    const dir = tempDir();
    const req = path.join(dir, "requirements.txt");
    const constraints = path.join(dir, "constraints.txt");
    const py = path.join(dir, "pyproject.toml");
    fs.writeFileSync(req, "-c constraints.txt\nrequests==2.31.0\n");
    fs.writeFileSync(constraints, "requests==2.31.0\n");
    fs.writeFileSync(py, [
      "[dependency-groups]",
      "dev = [\"pytest==8.0.0\"]",
      "",
      "[tool.uv]",
      "constraint-dependencies = [\"requests==2.31.0\"]",
      "override-dependencies = [\"pytest==8.0.0\"]",
      "",
      "[tool.poetry.dependencies]",
      "httpx = { version = \"0.26.0\", extras = [\"http2\"] }",
      "",
    ].join("\n"));
    try {
      applyToRequirementsTxt(req, [{ packageName: "requests", targetVersion: "2.32.3", because: [] }]);
      applyToPyprojectToml(py, [
        { packageName: "requests", targetVersion: "2.32.3", because: [] },
        { packageName: "pytest", targetVersion: "8.2.0", because: [] },
        { packageName: "httpx", targetVersion: "0.27.0", because: [] },
      ]);
      expect(fs.readFileSync(constraints, "utf-8")).toContain("requests==2.32.3");
      const text = fs.readFileSync(py, "utf-8");
      expect(text).toContain("pytest==8.2.0");
      expect(text).toContain("requests==2.32.3");
      expect(text).toContain("version = \"0.27.0\"");
      expect(text).toContain("http2");
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it("turns <= and < into a floor that includes the fix", () => {
    const dir = tempDir();
    const req = path.join(dir, "requirements.txt");
    const py = path.join(dir, "pyproject.toml");
    fs.writeFileSync(req, "requests<=2.31.0\nflask<2.32.0\nurllib3>1.26.0\n");
    fs.writeFileSync(py, "[project]\ndependencies = [\n  \"numpy<=1.26.0\",\n  \"click<8.1.0\",\n]\n\n[tool.poetry.dependencies]\nhttpx = \"<0.27.0\"\n");
    try {
      applyToRequirementsTxt(req, [
        { packageName: "requests", targetVersion: "2.32.0", because: [] },
        { packageName: "flask", targetVersion: "2.32.0", because: [] },
        { packageName: "urllib3", targetVersion: "2.2.2", because: [] },
      ]);
      applyToPyprojectToml(py, [
        { packageName: "numpy", targetVersion: "1.26.4", because: [] },
        { packageName: "click", targetVersion: "8.1.7", because: [] },
        { packageName: "httpx", targetVersion: "0.27.0", because: [] },
      ]);
      const reqText = fs.readFileSync(req, "utf-8");
      const pyText = fs.readFileSync(py, "utf-8");
      expect(reqText).toContain("requests>=2.32.0");
      expect(reqText).toContain("flask>=2.32.0");
      expect(reqText).toContain("urllib3>=2.2.2");
      expect(reqText).not.toContain("<");
      expect(pyText).toContain("numpy>=1.26.4");
      expect(pyText).toContain("click>=8.1.7");
      expect(pyText).toContain("httpx = \">=0.27.0\"");
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });
});

describe("cargo rewrite", () => {
  it("keeps an exact crate pin exact", () => {
    const dir = tempDir();
    const file = path.join(dir, "Cargo.toml");
    fs.writeFileSync(file, "[dependencies]\nserde = \"1.0.0\"\ntokio = { version = \"1.0.0\", features = [\"fs\"] }\n");
    try {
      applyCargoBumps(file, [
        { packageName: "serde", targetVersion: "1.0.210", because: [] },
        { packageName: "tokio", targetVersion: "1.40.0", because: [] },
      ]);
      const text = fs.readFileSync(file, "utf-8");
      expect(text).toContain("serde = \"1.0.210\"");
      expect(text).toContain("version = \"1.40.0\"");
      expect(text).toContain("features = [\"fs\"]");
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it("turns an upper bound into a floor that includes the fix", () => {
    const dir = tempDir();
    const file = path.join(dir, "Cargo.toml");
    fs.writeFileSync(file, "[dependencies]\ntokio = \"<1.40.0\"\nserde = \"<=1.0.200\"\nbytes = \">1.0.0\"\n");
    try {
      applyCargoBumps(file, [
        { packageName: "tokio", targetVersion: "1.40.0", because: [] },
        { packageName: "serde", targetVersion: "1.0.210", because: [] },
        { packageName: "bytes", targetVersion: "1.7.0", because: [] },
      ]);
      const text = fs.readFileSync(file, "utf-8");
      expect(text).toContain("tokio = \">=1.40.0\"");
      expect(text).toContain("serde = \">=1.0.210\"");
      expect(text).toContain("bytes = \">=1.7.0\"");
      expect(text).not.toContain("\"<");
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it("rename writes the target version", () => {
    const dir = tempDir();
    const file = path.join(dir, "Cargo.toml");
    fs.writeFileSync(file, "[dependencies]\nold_crate = \"1.0.0\"\n");
    try {
      applyCargoRenames(file, [{
        fromPackage: "old_crate",
        toPackage: "new_crate",
        targetVersion: "2.0.0",
        because: [],
      }]);
      const text = fs.readFileSync(file, "utf-8");
      expect(text).toContain("new_crate = \"2.0.0\"");
      expect(text).not.toContain("old_crate");
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it("bumps the workspace copy when a member inherits the version", () => {
    const dir = tempDir();
    const memberDir = path.join(dir, "crates", "core");
    fs.mkdirSync(memberDir, { recursive: true });
    fs.writeFileSync(path.join(dir, "Cargo.toml"), "[workspace]\nmembers = [\"crates/core\"]\n\n[workspace.dependencies]\nserde = \"1.0.0\"\n");
    const member = path.join(memberDir, "Cargo.toml");
    fs.writeFileSync(member, "[dependencies]\nserde = { workspace = true }\n");
    try {
      const result = applyCargoBumps(member, [{ packageName: "serde", targetVersion: "1.0.210", because: [] }]);
      expect(fs.readFileSync(path.join(dir, "Cargo.toml"), "utf-8")).toContain("serde = \"1.0.210\"");
      expect(fs.readFileSync(member, "utf-8")).toContain("workspace = true");
      expect(result.missed).not.toContain("serde");
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });
});

describe("nested manifests", () => {
  it("finds a module pom and skips build output and dependencies", () => {
    const dir = tempDir();
    fs.mkdirSync(path.join(dir, "module"), { recursive: true });
    fs.mkdirSync(path.join(dir, "target", "nested"), { recursive: true });
    fs.mkdirSync(path.join(dir, "node_modules", "lib"), { recursive: true });
    fs.writeFileSync(path.join(dir, "pom.xml"), "<project></project>");
    fs.writeFileSync(path.join(dir, "module", "pom.xml"), "<project></project>");
    fs.writeFileSync(path.join(dir, "target", "nested", "pom.xml"), "<project></project>");
    fs.writeFileSync(path.join(dir, "node_modules", "lib", "pom.xml"), "<project></project>");
    try {
      const found = listNestedJavaManifests(dir).map(m => path.basename(path.dirname(m.filePath)));
      expect(found).toEqual(["module"]);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it("finds nested package.json, Cargo.toml, and pyproject.toml", () => {
    const dir = tempDir();
    fs.mkdirSync(path.join(dir, "packages", "web"), { recursive: true });
    fs.mkdirSync(path.join(dir, "crates", "core"), { recursive: true });
    fs.mkdirSync(path.join(dir, "services", "api"), { recursive: true });
    fs.mkdirSync(path.join(dir, "node_modules", "lib"), { recursive: true });
    fs.writeFileSync(path.join(dir, "package.json"), "{}");
    fs.writeFileSync(path.join(dir, "packages", "web", "package.json"), "{\"dependencies\":{\"leftpad\":\"1.0.0\"}}");
    fs.writeFileSync(path.join(dir, "crates", "core", "Cargo.toml"), "[dependencies]\ntokio = \"1.0.0\"\n");
    fs.writeFileSync(path.join(dir, "services", "api", "pyproject.toml"), "[project]\ndependencies = [\"flask>=2.0.0\"]\n");
    fs.writeFileSync(path.join(dir, "node_modules", "lib", "package.json"), "{}");
    try {
      const found = listNestedManifests(dir).map(m => path.relative(dir, m.filePath).replaceAll("\\", "/")).sort();
      expect(found).toEqual([
        "crates/core/Cargo.toml",
        "packages/web/package.json",
        "services/api/pyproject.toml",
      ]);
      const parsed = parseLockfile(dir);
      const names = parsed.packages.map(p => p.name).sort();
      expect(names).toEqual(["flask", "leftpad", "tokio"]);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });
});

describe("requirements.txt installed versions", () => {
  it("records exact pins and floors, and skips ceilings and exclusions", () => {
    const dir = tempDir();
    const file = path.join(dir, "requirements.txt");
    fs.writeFileSync(file, "requests==2.31.0\nclick===8.1.7\nflask>=2.0.0\nnumpy<=1.26.0\nhttpx<0.27.0\nwerkzeug!=2.2.0\n");
    try {
      const parsed = parseRequirementsTxt(file);
      const byName = new Map(parsed.packages.map(p => [p.name, p.version]));
      expect(byName.get("requests")).toBe("2.31.0");
      expect(byName.get("click")).toBe("8.1.7");
      expect(byName.get("flask")).toBe("2.0.0");
      expect(byName.has("numpy")).toBe(false);
      expect(byName.has("httpx")).toBe(false);
      expect(byName.has("werkzeug")).toBe(false);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });
});

describe("version matching", () => {
  it("maven range does not match outside the interval", () => {
    expect(matchesMavenRange("1.5", "[1.0,2.0)")).toBe(true);
    expect(matchesMavenRange("2.0", "[1.0,2.0)")).toBe(false);
    expect(matchesMavenRange("0.9", "[1.0,2.0)")).toBe(false);
  });

  it("maven alpha and rc sort before the release", () => {
    expect(compareMavenVersion("1.0-alpha", "1.0")).toBeLessThan(0);
    expect(compareMavenVersion("1.0-rc1", "1.0")).toBeLessThan(0);
    expect(compareMavenVersion("1.0-SNAPSHOT", "1.0")).toBeLessThan(0);
    expect(compareMavenVersion("4.2.0.Final", "4.2.0")).toBe(0);
  });

  it("semver does not collapse minor 100 into the next major", () => {
    expect(matchesSemverRange("1.100.0", ">=2.0.0")).toBe(false);
    expect(matchesSemverRange("1.100.0", "<2.0.0")).toBe(true);
    expect(comparePackageVersion("1.2.3-beta", "1.2.3", "npm")).toBeLessThan(0);
    expect(comparePackageVersion("1.0.0-alpha.10", "1.0.0-alpha.2", "npm")).toBeGreaterThan(0);
  });

  it("reads a CVSS vector as a base score", () => {
    const adv = mapOsvVulnToAdvisory({
      id: "GHSA-test",
      summary: "remote code execution in lodash",
      severity: [{ type: "CVSS_V3", score: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H" }],
      affected: [{
        package: { ecosystem: "npm", name: "lodash" },
        ranges: [{ type: "ECOSYSTEM", events: [{ introduced: "0" }, { fixed: "4.17.21" }] }],
      }],
    });
    const findings = matchVulnerabilities(
      [{ ecosystem: "npm", name: "lodash", version: "4.17.20", manifestPath: "package-lock.json" }],
      [adv],
    );
    expect(findings[0]?.severity).toBe("CRITICAL");
  });

  it("unknown pep440 clause does not match every version", () => {
    expect(matchesPEP440Range("1.2.3", "??1.0")).toBe(false);
    expect(matchesPEP440Range("9.0.0", ">=1.0,<2.0")).toBe(false);
  });
});

describe("dependency discovery", () => {
  it("keeps both versions of the same coordinate", () => {
    const pkgs = dedupeResolvedPackages([
      { ecosystem: "maven", name: "org.foo:bar", version: "1.0.0", manifestPath: "build.gradle" },
      { ecosystem: "maven", name: "org.foo:bar", version: "2.0.0", manifestPath: "build.gradle" },
    ]);
    expect(pkgs.map(p => p.version).sort()).toEqual(["1.0.0", "2.0.0"]);
  });

  it("unions parent edges when configurations resolve the same package version", () => {
    const pkgs = dedupeResolvedPackages([
      { ecosystem: "maven", name: "org.foo:bar", version: "1.0.0", manifestPath: "build.gradle", requiredBy: ["org.a:a"] },
      { ecosystem: "maven", name: "org.foo:bar", version: "1.0.0", manifestPath: "build.gradle", requiredBy: ["org.b:b"] },
    ]);
    expect(pkgs).toHaveLength(1);
    expect(pkgs[0]?.requiredBy).toEqual(["org.a:a", "org.b:b"]);
  });

  it("reads package.json when no lockfile exists", () => {
    const dir = tempDir();
    fs.writeFileSync(path.join(dir, "package.json"), JSON.stringify({
      dependencies: { lodash: "^4.17.21" },
    }));
    try {
      const parsed = parseLockfile(dir);
      expect(parsed.packages.some(p => p.name === "lodash" && p.version === "4.17.21")).toBe(true);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it("treats build.gradle.kts as gradle", () => {
    const out = filterPackagesByEcosystem([{
      ecosystem: "maven",
      name: "com.example:lib",
      version: "1.0.0",
      manifestPath: "/proj/build.gradle.kts",
    }], "gradle");
    expect(out).toHaveLength(1);
  });
});

describe("gradle catalog and kotlin pin", () => {
  it("bumps a version.ref in libs.versions.toml", () => {
    const dir = tempDir();
    fs.mkdirSync(path.join(dir, "gradle"));
    fs.writeFileSync(path.join(dir, "build.gradle.kts"), "dependencies {\n}\n");
    fs.writeFileSync(path.join(dir, "gradle", "libs.versions.toml"), [
      "[versions]",
      "jackson = \"2.15.0\"",
      "[libraries]",
      "jackson = { module = \"com.fasterxml.jackson.core:jackson-core\", version.ref = \"jackson\" }",
      "",
    ].join("\n"));
    try {
      applyGradleBumps(path.join(dir, "build.gradle.kts"), [{
        packageName: "com.fasterxml.jackson.core:jackson-core",
        targetVersion: "2.17.0",
        because: ["GHSA-test"],
      }]);
      const toml = fs.readFileSync(path.join(dir, "gradle", "libs.versions.toml"), "utf-8");
      expect(toml).toContain("jackson = \"2.17.0\"");
      const build = fs.readFileSync(path.join(dir, "build.gradle.kts"), "utf-8");
      expect(build).not.toContain("implementation('");
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it("moves a catalog sibling that has its own version ref", () => {
    const dir = tempDir();
    fs.mkdirSync(path.join(dir, "gradle"));
    fs.writeFileSync(path.join(dir, "build.gradle"), "dependencies {\n}\n");
    fs.writeFileSync(path.join(dir, "gradle", "libs.versions.toml"), [
      "[versions]",
      "jettyServer = \"12.0.1\"",
      "jettyHttp = \"12.0.1\"",
      "[libraries]",
      "jetty-server = { module = \"org.eclipse.jetty:jetty-server\", version.ref = \"jettyServer\" }",
      "jetty-http = { group = \"org.eclipse.jetty\", name = \"jetty-http\", version.ref = \"jettyHttp\" }",
      "",
    ].join("\n"));
    try {
      applyGradleBumps(path.join(dir, "build.gradle"), [{
        packageName: "org.eclipse.jetty:jetty-server",
        targetVersion: "12.0.8",
        because: ["GHSA-test"],
        installedVersion: "12.0.1",
      }], [], null, undefined, [
        { name: "org.eclipse.jetty:jetty-server", version: "12.0.1" },
        { name: "org.eclipse.jetty:jetty-http", version: "12.0.1" },
      ]);
      const toml = fs.readFileSync(path.join(dir, "gradle", "libs.versions.toml"), "utf-8");
      expect(toml).toContain("jettyServer = \"12.0.8\"");
      expect(toml).toContain("jettyHttp = \"12.0.8\"");
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });
});

describe("security guards", () => {
  it("keeps the cmd line free of the executable path", () => {
    const executable = String.raw`C:\ok & calc\gradlew.bat`;
    const line = windowsBatchArgs(executable, ["dependencies", "--quiet"]);
    expect(line).toEqual(["/d", "/v:on", "/s", "/c", "\"\"!AUTO_BUMPER_BATCH_LAUNCHER!\"\""]);
    expect(line.join(" ")).not.toContain(executable);
    const script = windowsBatchScript(executable, ["dependencies", "--quiet"]);
    expect(script).toContain("setlocal DisableDelayedExpansion");
    expect(script).toContain("\"%EXE%\" \"%A0%\" \"%A1%\"");
    expect(windowsBatchEnv(executable, ["dependencies", "--quiet"]).AUTO_BUMPER_BATCH_EXECUTABLE).toBe(executable);
  });

  it("leaves a bare batch name unquoted so cmd resolves it through PATH", () => {
    const script = windowsBatchScript("mvn.cmd", ["--version"]);
    expect(script).toContain("\r\n%EXE% \"%A0%\"");
    expect(script).not.toContain("\"%EXE%\"");
  });

  it("quotes wrapper paths with cmd metacharacters even without whitespace", () => {
    const script = windowsBatchScript(String.raw`C:\work&whoami\gradlew.bat`, ["dependencies"]);
    expect(script).toContain("\"%EXE%\" \"%A0%\"");
  });

  it("drops batch arg slots past the current command", () => {
    const launch = windowsBatchLaunch("mvn.cmd", ["--version"], {
      AUTO_BUMPER_BATCH_ARG_0: "stale",
      AUTO_BUMPER_BATCH_ARG_4: "stale",
    });
    try {
      expect(launch.env.AUTO_BUMPER_BATCH_ARG_0).toBe("--version");
      expect(launch.env.AUTO_BUMPER_BATCH_ARG_4).toBeUndefined();
      expect(typeof launch.env.AUTO_BUMPER_BATCH_LAUNCHER).toBe("string");
      expect(launch.windowsVerbatimArguments).toBe(true);
    } finally {
      launch.cleanup();
    }
  });

  it("runs a batch file with delayed expansion off", () => {
    if (process.platform !== "win32") return;
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "auto-bumper-echo-"));
    const tricky = path.join(dir, "ok & calc");
    fs.mkdirSync(tricky);
    const bat = path.join(tricky, "echo.bat");
    fs.writeFileSync(bat, "@echo off\r\necho ready!set\r\necho ARG=\"%~1\"\r\n");
    const launch = windowsBatchLaunch(bat, ["a%OS%b & c!d"]);
    try {
      const result = childProcess.spawnSync(launch.file, launch.args, {
        encoding: "utf8",
        env: launch.env,
        windowsVerbatimArguments: true,
      });
      expect(result.status).toBe(0);
      expect(result.stdout).toContain("ready!set");
      expect(result.stdout).toContain("ARG=\"a%OS%b & c!d\"");
    } finally {
      launch.cleanup();
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it("rejects a zip entry that climbs out of the extract dir", () => {
    expect(() => assertNoZipSlip(["ok.json", "../evil.json"])).toThrow(/escapes/);
  });

  it("reads names from a tiny zip central directory", () => {
    const name = "GHSA-1.json";
    const nameBuf = Buffer.from(name);
    const local = Buffer.alloc(30 + nameBuf.length);
    local.writeUInt32LE(0x04034b50, 0);
    local.writeUInt16LE(nameBuf.length, 26);
    nameBuf.copy(local, 30);
    const central = Buffer.alloc(46 + nameBuf.length);
    central.writeUInt32LE(0x02014b50, 0);
    central.writeUInt16LE(nameBuf.length, 28);
    central.writeUInt32LE(0, 42);
    nameBuf.copy(central, 46);
    const eocd = Buffer.alloc(22);
    eocd.writeUInt32LE(0x06054b50, 0);
    eocd.writeUInt16LE(1, 8);
    eocd.writeUInt16LE(1, 10);
    eocd.writeUInt32LE(central.length, 12);
    eocd.writeUInt32LE(local.length, 16);
    const zip = Buffer.concat([local, central, eocd]);
    expect(zipEntryNames(zip)).toEqual([name]);
  });

  it("does not follow a next link off api.github.com", () => {
    expect(extractNextLink('<https://api.github.com/repos/netty/netty/security-advisories?page=2>; rel="next"'))
      .toContain("api.github.com");
    expect(extractNextLink('<https://evil.example/steal>; rel="next"')).toBeNull();
  });

  it("rejects paths that leave the project root", () => {
    const root = path.join(os.tmpdir(), "auto-bumper-root");
    expect(isInsideDir(root, path.join(root, "src"))).toBe(true);
    expect(isInsideDir(root, path.join(root, "..", "other"))).toBe(false);
  });
});
