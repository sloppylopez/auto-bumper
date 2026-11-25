import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { applyBomPomFloors, findBomPomExposures } from "../src/lib/bom-pom-exposure.ts";
import { coordDeclared, declaredBuildCoords, resolvePublishedPomPlatform } from "../cli/fix.ts";
import type { AdvisoryEntry, Finding } from "../src/lib/types.ts";
import type { FixCandidate } from "../src/lib/fixer.ts";

const CORE = "com.fasterxml.jackson.core:jackson-core";

function mavenAdvisory(id: string, pkg: string, introduced: string, fixed: string): AdvisoryEntry {
  return {
    id,
    aliases: [id],
    ecosystems: ["Maven"],
    summary: `test vulnerability in ${pkg}`,
    severity: [],
    affected: [{
      package: { name: pkg, ecosystem: "Maven" },
      ranges: [{ type: "ECOSYSTEM", events: [{ introduced }, { fixed }] }],
    }],
    links: [],
  };
}

const deepBom = new Map<string, string>([[CORE, "2.21.5"]]);
// Locally the project resolves the safe 2.22.4 — only the published POM carries 2.21.5.
const runtimePackages = new Map<string, string>([[CORE, "2.22.4"]]);

describe("findBomPomExposures", () => {
  it("derives a synthetic finding at the BOM-managed version plus a floor at the local version", async () => {
    const result = await findBomPomExposures(deepBom, [mavenAdvisory("CVE-2026-89425", CORE, "2.19.0", "2.22.0")], new Set(), runtimePackages);
    expect(result.findings).toHaveLength(1);
    const f = result.findings[0]!;
    expect(f.packageName).toBe(CORE);
    expect(f.installedVersion).toBe("2.21.5"); // the BOM pin, not the local version
    expect(f.summary).toContain("published-POM exposure");
    expect(f.summary).toContain("2.22.4");
    expect(result.floors.get(CORE)).toBe("2.22.4");
  });

  it("emits one finding per advisory for the same package", async () => {
    const result = await findBomPomExposures(
      deepBom,
      [mavenAdvisory("CVE-2026-89425", CORE, "2.19.0", "2.22.0"), mavenAdvisory("CVE-2026-89407", CORE, "2.20.0", "2.22.0")],
      new Set(),
      runtimePackages,
    );
    expect(result.findings).toHaveLength(2);
    expect(result.findings.map(f => f.id).sort()).toEqual(["CVE-2026-89407", "CVE-2026-89425"]);
  });

  it("skips coordinates the project declares explicitly", async () => {
    const result = await findBomPomExposures(deepBom, [mavenAdvisory("CVE-2026-89425", CORE, "2.19.0", "2.22.0")], new Set([CORE]), runtimePackages);
    expect(result.findings).toHaveLength(0);
    expect(result.floors.size).toBe(0);
  });

  it("skips when the locally resolved version is itself affected (a real finding owns it)", async () => {
    const local = new Map<string, string>([[CORE, "2.21.5"]]);
    const result = await findBomPomExposures(deepBom, [mavenAdvisory("CVE-2026-89425", CORE, "2.19.0", "2.22.0")], new Set(), local);
    expect(result.findings).toHaveLength(0);
  });

  it("skips packages that are not on the runtime classpath", async () => {
    const result = await findBomPomExposures(deepBom, [mavenAdvisory("CVE-2026-89425", CORE, "2.19.0", "2.22.0")], new Set(), new Map());
    expect(result.findings).toHaveLength(0);
  });

  it("skips when the BOM-managed version is not affected", async () => {
    const clean = new Map<string, string>([[CORE, "2.23.0"]]);
    const result = await findBomPomExposures(clean, [mavenAdvisory("CVE-2026-89425", CORE, "2.19.0", "2.22.0")], new Set(), new Map<string, string>([[CORE, "2.23.0"]]));
    expect(result.findings).toHaveLength(0);
  });

  it("skips packages the BOM does not manage", async () => {
    const other = "org.example:unmanaged-lib";
    const result = await findBomPomExposures(deepBom, [mavenAdvisory("CVE-2026-1", other, "1.0.0", "1.1.0")], new Set(), new Map<string, string>([[other, "1.0.5"]]));
    expect(result.findings).toHaveLength(0);
  });

  it("skips non-Maven (non-coordinate) packages", async () => {
    const npm = mavenAdvisory("CVE-2026-2", "lodash", "4.0.0", "4.6.0");
    npm.affected[0]!.package.ecosystem = "npm";
    const result = await findBomPomExposures(deepBom, [npm], new Set(), new Map<string, string>([["lodash", "4.5.0"]]));
    expect(result.findings).toHaveLength(0);
  });

  it("records the local version as floor even when it is below the BOM-managed one (raising stays a no-op)", async () => {
    const local = new Map<string, string>([[CORE, "2.21.9"]]); // clean locally (window ends at 2.21.8); BOM pin 2.21.5 is affected
    const adv = mavenAdvisory("CVE-2026-3", CORE, "2.21.0", "2.21.8");
    const result = await findBomPomExposures(deepBom, [adv], new Set(), local);
    expect(result.findings).toHaveLength(1);
    expect(result.floors.get(CORE)).toBe("2.21.9");
  });

  it("keeps the highest local version as floor across advisories", async () => {
    const deep = new Map<string, string>([["a:b", "1.0.0"], ["c:d", "1.0.0"]]);
    const runtime = new Map<string, string>([["a:b", "2.0.0"], ["c:d", "3.0.0"]]);
    const advs = [mavenAdvisory("CVE-1", "a:b", "1.0.0", "1.5.0"), mavenAdvisory("CVE-2", "c:d", "1.0.0", "1.5.0")];
    const result = await findBomPomExposures(deep, advs, new Set(), runtime);
    expect(result.floors.get("a:b")).toBe("2.0.0");
    expect(result.floors.get("c:d")).toBe("3.0.0");
  });

  it("reports progress across the advisory list and finishes at the total", async () => {
    const notes: Array<[number, number]> = [];
    const advisories = Array.from({ length: 5 }, (_, i) => mavenAdvisory(`CVE-${i}`, "org.example:other", "1.0.0", "1.1.0"));
    await findBomPomExposures(deepBom, advisories, new Set(), runtimePackages, (done, total) => notes.push([done, total]));
    expect(notes.at(-1)).toEqual([5, 5]);
  });
});

describe("applyBomPomFloors", () => {
  const candidate = (packageName: string, installedVersion: string, targetVersion: string | null, pomExposureDecl?: boolean): FixCandidate => ({
    packageName,
    installedVersion,
    targetVersion,
    isMajor: false,
    findingIds: ["CVE-2026-89425"],
    severity: "HIGH",
    ...(pomExposureDecl ? { pomExposureDecl } : {}),
  });

  it("raises a target below the floor to the floor and recomputes isMajor against the installed version", async () => {
    const out = applyBomPomFloors(
      [candidate(CORE, "2.21.5", "2.22.0")],
      new Map([[CORE, "2.22.4"]]),
    );
    expect(out[0]!.targetVersion).toBe("2.22.4");
    expect(out[0]!.isMajor).toBe(false); // 2.21.5 → 2.22.4 stays within major 2

    const major = applyBomPomFloors(
      [candidate("a:b", "2.9.0", "3.0.1")],
      new Map([["a:b", "3.1.0"]]),
    );
    expect(major[0]!.targetVersion).toBe("3.1.0");
    expect(major[0]!.isMajor).toBe(true); // 2.9.0 → 3.1.0 crosses majors
  });

  it("leaves candidates at or above the floor untouched", async () => {
    const input = [candidate(CORE, "2.21.5", "2.23.0")];
    const out = applyBomPomFloors(input, new Map([[CORE, "2.22.4"]]));
    expect(out[0]).toBe(input[0]); // same reference — no copy needed
  });

  it("pins exposure declarations exactly at the floor in both directions", async () => {
    // A lower advisory fix target must not downgrade an already-safe classpath…
    const raised = applyBomPomFloors(
      [candidate(CORE, "2.21.5", "2.22.0", true)],
      new Map([[CORE, "2.22.4"]]),
    );
    expect(raised[0]!.targetVersion).toBe("2.22.4");

    // …and a higher one must not skew the package away from user-pinned siblings.
    const lowered = applyBomPomFloors(
      [candidate(CORE, "2.21.5", "2.23.0", true)],
      new Map([[CORE, "2.22.4"]]),
    );
    expect(lowered[0]!.targetVersion).toBe("2.22.4");

    // isMajor is recomputed against the installed (BOM-managed) version after the pin.
    const major = applyBomPomFloors(
      [candidate(CORE, "2.21.5", "3.0.2", true)],
      new Map([[CORE, "3.1.8"]]),
    );
    expect(major[0]!.targetVersion).toBe("3.1.8");
    expect(major[0]!.isMajor).toBe(true); // 2.21.5 → 3.1.8 crosses the major line

    // Unmarked candidates are only ever raised, never lowered.
    const input = [candidate(CORE, "2.21.5", "2.23.0")];
    expect(applyBomPomFloors(input, new Map([[CORE, "2.22.4"]]))[0]).toBe(input[0]);
  });

  it("does not touch candidates without a floor and copies the list when floors are empty", async () => {
    const input = [candidate(CORE, "2.21.5", "2.22.0")];
    expect(applyBomPomFloors(input, new Map())).not.toBe(input);
    expect(applyBomPomFloors(input, new Map())[0]).toBe(input[0]);

    const other = applyBomPomFloors(input, new Map([["x:y", "9.9.9"]]));
    expect(other[0]).toBe(input[0]);
  });

  it("leaves unfixable candidates (null target) untouched", async () => {
    const input = [candidate(CORE, "2.21.5", null)];
    const out = applyBomPomFloors(input, new Map([[CORE, "2.22.4"]]));
    expect(out[0]).toBe(input[0]);
  });

  it("synthetic findings flow through as plan candidates with the BOM version installed", async () => {
    // End-to-end shape check: a finding produced by findBomPomExposures carries the fields the
    // fixer needs to build a candidate from it.
    const f: Finding = (await findBomPomExposures(deepBom, [mavenAdvisory("CVE-2026-89425", CORE, "2.19.0", "2.22.0")], new Set(), runtimePackages)).findings[0]!;
    expect(f.packageName).toBe(CORE);
    expect(f.installedVersion).toBe("2.21.5");
    expect(f.fixedVersions.length).toBeGreaterThan(0);
  });
});

describe("coordDeclared", () => {
  it("counts configuration declarations with or without parentheses", async () => {
    expect(coordDeclared('dependencies {\n    implementation "g:a"\n}', "g:a")).toBe(true);
    expect(coordDeclared("api('g:a:v')", "g:a")).toBe(true);
    expect(coordDeclared('implementation(\n    "g:a"\n)', "g:a")).toBe(true);
    expect(coordDeclared('runtimeOnly("g:a:1.0")', "g:a")).toBe(true);
  });

  it("counts explicit BOM imports but not build-time-only mentions", async () => {
    expect(coordDeclared('implementation platform("org.example:bom:1.0")', "org.example:bom")).toBe(true);
    expect(coordDeclared('enforcedPlatform("org.example:bom:1.0")', "org.example:bom")).toBe(true);
    // resolutionStrategy.force keeps the local classpath safe but never reaches the published POM.
    expect(coordDeclared('configurations.all {\n    resolutionStrategy { force "g:a:1.0" }\n}', "g:a")).toBe(false);
    expect(coordDeclared('def core = "g:a"', "g:a")).toBe(false);
  });

  it("does not match substrings of longer coordinates or custom configurations", async () => {
    expect(coordDeclared('implementation "xg:a"', "g:a")).toBe(false);
    expect(coordDeclared('implementation "g:a-long"', "g:a")).toBe(false);
    expect(coordDeclared('myImplementation "g:a"', "g:a")).toBe(false);
    expect(coordDeclared('x.platform("g:a")', "g:a")).toBe(false);
  });

  it("rejects malformed coordinates", async () => {
    expect(coordDeclared('implementation "a"', "a")).toBe(false);
    expect(coordDeclared('implementation "g:a:b:c"', "g:")).toBe(false);
  });
});

describe("declaredBuildCoords", () => {
  it("collects declared coordinates and ignores force lines", async () => {
    const content = [
      "dependencies {",
      '    implementation "g:a"',
      "    api('org.example:lib:1.2.3')",
      '    implementation platform("org.example:bom:1.0")',
      "}",
      'configurations.all { resolutionStrategy { force "g:skip:1.0" } }',
    ].join("\n");
    expect(declaredBuildCoords(content)).toEqual(["g:a", "org.example:lib", "org.example:bom"]);
  });
});

describe("resolvePublishedPomPlatform", () => {
  const gradleProject = (filePath: string) => ({ kind: "gradle" as const, manifestPath: filePath, label: "test" });

  function withTempBuild(build: string, run: (filePath: string) => void): void {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "auto-bumper-pom-platform-"));
    const filePath = path.join(dir, "build.gradle");
    fs.writeFileSync(filePath, build, "utf-8");
    try {
      run(filePath);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  }

  it("falls back to the Spring Boot plugin BOM when no explicit platform is detectable", async () => {
    withTempBuild(
      'plugins {\n    id "org.springframework.boot" version "4.1.1"\n    id "java"\n    id \'maven-publish\'\n}\ndependencies {\n    implementation (enforcedPlatform("org.springframework.boot:spring-boot-dependencies:" + springboot_version))\n}',
      filePath => {
        expect(resolvePublishedPomPlatform(gradleProject(filePath))).toEqual({
          group: "org.springframework.boot",
          artifact: "spring-boot-dependencies",
          version: "4.1.1",
        });
      },
    );
  });

  it("prefers an explicit platform declaration over the plugin fallback", async () => {
    withTempBuild(
      'plugins {\n    id "org.springframework.boot" version "4.1.1"\n}\ndependencies {\n    implementation platform("com.example:my-bom:2.0.0")\n}',
      filePath => {
        expect(resolvePublishedPomPlatform(gradleProject(filePath))).toEqual({
          group: "com.example",
          artifact: "my-bom",
          version: "2.0.0",
        });
      },
    );
  });

  it("returns null without a platform or Spring Boot plugin", async () => {
    withTempBuild('plugins {\n    id \'java\'\n}\ndependencies {\n    implementation "g:a"\n}', filePath => {
      expect(resolvePublishedPomPlatform(gradleProject(filePath))).toBeNull();
    });
  });
});
