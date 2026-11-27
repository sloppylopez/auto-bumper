import { describe, expect, test } from "bun:test";
import { matchVulnerabilities } from "../src/lib/matcher.ts";
import {
  SNYK_OFFLINE_ERROR,
  assertSnykOnline,
  loadSnykCliAdvisories,
  parseSnykTestOutput,
  snykTestArgs,
  snykTestJsonToAdvisories,
  type SnykSpawn,
} from "../src/lib/snyk-cli.ts";
import type { PackageRef } from "../src/lib/types.ts";

const MAVEN_VULN = {
  id: "SNYK-JAVA-COMGOOGLEGUAVA-123",
  title: "Guava path traversal",
  severity: "high",
  cvssScore: 7.5,
  packageName: "com.google.guava:guava",
  version: "31.1-jre",
  fixedIn: ["32.0.0-jre", "32.1.0-jre"],
  identifiers: { CVE: ["CVE-2023-2976"], GHSA: ["GHSA-example"] },
  packageManager: "gradle",
};

const NPM_VULN = {
  id: "SNYK-JS-LODASH-456",
  title: "Prototype pollution",
  severity: "medium",
  packageName: "lodash",
  version: "v4.17.15",
  fixedIn: [],
  identifiers: { CVE: [] },
  packageManager: "npm",
};

const ALL_PROJECTS = [
  { packageManager: "gradle", vulnerabilities: [MAVEN_VULN] },
  { packageManager: "npm", vulnerabilities: [NPM_VULN, { id: "SNYK-UNKNOWN", packageName: "leftpad", version: "1.0.0", packageManager: "composer" }] },
];

function pkg(ecosystem: string, name: string, version: string): PackageRef {
  return { ecosystem, name, version, manifestPath: "pom.xml" };
}

describe("snykTestArgs", () => {
  test("org is a separate argv entry", () => {
    expect(snykTestArgs()).toEqual(["test", "--all-projects", "--json"]);
    expect(snykTestArgs("example-org")).toEqual(["test", "--all-projects", "--json", "--org", "example-org"]);
  });
});

describe("snykTestJsonToAdvisories", () => {
  test("maps an all-projects array and keeps only the reported version", () => {
    const advisories = snykTestJsonToAdvisories(ALL_PROJECTS);
    expect(advisories.map(a => a.id).sort()).toEqual(["CVE-2023-2976", "SNYK-JS-LODASH-456"]);

    const guava = advisories.find(a => a.id === "CVE-2023-2976");
    expect(guava?.ecosystems).toEqual(["maven"]);
    expect(guava?.aliases).toEqual(["SNYK-JAVA-COMGOOGLEGUAVA-123", "CVE-2023-2976", "GHSA-example"]);
    expect(guava?.severity).toEqual([{ type: "CVSS_V3_1", score: "7.5" }]);
    expect(guava?.affected[0]?.package?.name).toBe("com.google.guava:guava");
    expect(guava?.affected[0]?.versions).toEqual(["31.1-jre"]);

    const findings = matchVulnerabilities(
      [
        pkg("maven", "com.google.guava:guava", "31.1-jre"),
        pkg("maven", "com.google.guava:guava", "30.0-jre"),
        pkg("npm", "lodash", "4.17.15"),
        pkg("npm", "lodash", "4.17.21"),
      ],
      advisories,
    );
    const guavaFinding = findings.find(f => f.packageName === "com.google.guava:guava");
    expect(guavaFinding?.installedVersion).toBe("31.1-jre");
    expect(guavaFinding?.fixedVersions).toEqual(["32.0.0-jre"]);
    expect(guavaFinding?.severity).toBe("HIGH");
    expect(findings.filter(f => f.packageName === "com.google.guava:guava")).toHaveLength(1);

    const lodash = findings.find(f => f.packageName === "lodash");
    expect(lodash?.id).toBe("SNYK-JS-LODASH-456");
    expect(lodash?.fixedVersions).toEqual([]);
    expect(lodash?.severity).toBe("MODERATE");
    expect(findings.filter(f => f.packageName === "lodash")).toHaveLength(1);
  });

  test("a single project object and a leading banner both parse", () => {
    const one = snykTestJsonToAdvisories({ vulnerabilities: [MAVEN_VULN], packageManager: "maven" });
    expect(one).toHaveLength(1);
    const banner = `Testing /tmp/proj...\n${JSON.stringify([ALL_PROJECTS[1]])}\n`;
    const parsed = snykTestJsonToAdvisories(parseSnykTestOutput(banner));
    expect(parsed.map(a => a.id)).toEqual(["SNYK-JS-LODASH-456"]);
  });

  test("empty fixedIn stays unfixable and a numeric cvss string is kept", () => {
    const advisories = snykTestJsonToAdvisories({
      vulnerabilities: [{ ...NPM_VULN, cvssScore: "9.8", severity: "low", fixedIn: null }],
    });
    expect(advisories[0]?.severity[0]?.score).toBe("9.8");
    const findings = matchVulnerabilities([pkg("npm", "lodash", "4.17.15")], advisories);
    expect(findings[0]?.fixedVersions).toEqual([]);
    expect(findings[0]?.severity).toBe("CRITICAL");
  });
});

describe("loadSnykCliAdvisories", () => {
  test("exit 1 is a result, and --org is forwarded", async () => {
    const spawn: SnykSpawn = async (_command, args) => {
      expect(args).toEqual(["test", "--all-projects", "--json", "--org", "example-org"]);
      return { code: 1, stdout: JSON.stringify(ALL_PROJECTS), stderr: "ignored warning" };
    };
    const advisories = await loadSnykCliAdvisories({ cwd: "/tmp/proj", org: "example-org", spawn });
    expect(advisories).toHaveLength(2);
  });

  test("exit 0 with no vulns yields nothing", async () => {
    const spawn: SnykSpawn = async () => ({ code: 0, stdout: JSON.stringify({ ok: true, vulnerabilities: [] }), stderr: "" });
    expect(await loadSnykCliAdvisories({ cwd: "/tmp/proj", spawn })).toEqual([]);
  });

  test("exit 2 surfaces snyk's error", async () => {
    const spawn: SnykSpawn = async () => ({ code: 2, stdout: "", stderr: "auth required" });
    await expect(loadSnykCliAdvisories({ cwd: "/tmp/proj", spawn })).rejects.toThrow("snyk test failed: auth required");
  });

  test("a missing binary is not a fallback to OSV", async () => {
    const spawn: SnykSpawn = async () => {
      throw Object.assign(new Error("spawn ENOENT"), { code: "ENOENT" });
    };
    await expect(loadSnykCliAdvisories({ cwd: "/tmp/proj", spawn })).rejects.toThrow("snyk was not found on PATH");
  });
});

describe("assertSnykOnline", () => {
  test("rejects --offline", () => {
    expect(() => assertSnykOnline(true)).toThrow(SNYK_OFFLINE_ERROR);
    expect(() => assertSnykOnline(false)).not.toThrow();
  });
});
