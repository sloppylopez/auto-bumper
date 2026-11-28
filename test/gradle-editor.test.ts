import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { AUTO_DEPENDER_GRADLE_MARKER_BEGIN, AUTO_DEPENDER_GRADLE_MARKER_END, GRADLE_MARKER_BEGIN, GRADLE_MARKER_END } from "../src/lib/brand.ts";
import { applyBumps, applyRenames, bumpGradlePlatform, detectGradlePlatform, findShadowedManagedPins, findStaleManagedPins, hasEnforcedPlatform, hasSpringDependencyManagement, normalizeManagedDeclLines, parseUserForces, predictAlignedChecks, readDeclaredVersion, relinkManagedConstraintVersions, removeCoveredAutoBumperDecls, removeManagedPin, upsertPublishedPomDecls, usesMavenPublish } from "../src/lib/gradle-editor.ts";

function withTempGradle(content: string, run: (filePath: string) => void): void {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "auto-bumper-gradle-"));
  const filePath = path.join(dir, "build.gradle");
  fs.writeFileSync(filePath, content, "utf-8");
  try {
    run(filePath);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

function countOccurrences(haystack: string, needle: string): number {
  let count = 0;
  let idx = 0;
  while ((idx = haystack.indexOf(needle, idx)) !== -1) {
    count++;
    idx += needle.length;
  }
  return count;
}

function readGradle(filePath: string): string {
  return fs.readFileSync(filePath, "utf-8");
}

describe("applyBumps", () => {
  it("bumps a literal group:artifact:version dependency", () => {
    withTempGradle(
      `dependencies {
    implementation "com.fasterxml.jackson.core:jackson-databind:2.21.4"
}`,
      filePath => {
        const result = applyBumps(filePath, [{
          packageName: "com.fasterxml.jackson.core:jackson-databind",
          targetVersion: "2.21.5",
          because: ["GHSA-test"],
        }]);
        expect(result.direct).toContain("com.fasterxml.jackson.core:jackson-databind");
        const content = readGradle(filePath);
        expect(content).toContain("com.fasterxml.jackson.core:jackson-databind:2.21.5");
        expect(content).not.toContain(":2.21.4");
      },
    );
  });

  it("bumps via shared def version variable", () => {
    withTempGradle(
      `def jackson_version = "2.21.4"

dependencies {
    implementation "com.fasterxml.jackson.core:jackson-databind:\${jackson_version}"
}`,
      filePath => {
        const result = applyBumps(filePath, [{
          packageName: "com.fasterxml.jackson.core:jackson-databind",
          targetVersion: "2.21.5",
          because: ["GHSA-test"],
        }]);
        expect(result.direct).toContain("com.fasterxml.jackson.core:jackson-databind");
        const content = readGradle(filePath);
        expect(content).toContain('jackson_version = "2.21.5"');
        expect(result.warnings.some(w => w.includes("shared variable"))).toBe(true);
      },
    );
  });

  it("appends managed constraints for transitive deps and stays idempotent on re-run", () => {
    withTempGradle("plugins { id 'java' }\n", filePath => {
      const bump = {
        packageName: "com.example:transitive-lib",
        targetVersion: "2.0.0",
        because: ["CVE-TEST"],
      };

      applyBumps(filePath, [bump]);
      const afterFirst = readGradle(filePath);
      expect(afterFirst).toContain(GRADLE_MARKER_BEGIN);
      expect(afterFirst).toContain("com.example:transitive-lib:2.0.0");

      applyBumps(filePath, [bump]);
      const afterSecond = readGradle(filePath);
      expect(countOccurrences(afterSecond, GRADLE_MARKER_BEGIN)).toBe(1);
      expect(countOccurrences(afterSecond, GRADLE_MARKER_END)).toBe(1);
      expect(afterSecond).toContain("com.example:transitive-lib:2.0.0");
    });
  });

  it("applies an approved downgrade below the declared version and overrides stale higher pins", () => {
    withTempGradle(
      `def jaxb_version = "4.0.9"

dependencies {
    implementation platform("org.springframework.boot:spring-boot-dependencies:3.5.0")
}

configurations.all {
    resolutionStrategy {
        force "org.glassfish.jaxb:jaxb-core:\${jaxb_version}"
        force "org.glassfish.jaxb:jaxb-runtime:\${jaxb_version}"
    }
}`,
      filePath => {
        // A previous run rewrote the shared variable — the user's own force already enforces 4.1.0,
        // so a managed pin at that same version is redundant and must be skipped, not duplicated.
        const first = applyBumps(filePath, [{
          packageName: "org.glassfish.jaxb:jaxb-core",
          targetVersion: "4.1.0",
          because: ["CVE-OLD"],
        }]);
        expect(first.direct).toContain("org.glassfish.jaxb:jaxb-core");
        expect(readGradle(filePath)).not.toContain(GRADLE_MARKER_BEGIN);
        expect(first.warnings.some(w => w.includes("skipped managed pin"))).toBe(true);

        const result = applyBumps(filePath, [{
          packageName: "org.glassfish.jaxb:jaxb-core",
          targetVersion: "3.0.2",
          because: ["CVE-2026-92877"],
          isDowngrade: true,
        }]);
        expect(result.constrained).toContain("org.glassfish.jaxb:jaxb-core");
        // A pin that conflicts with the user's own force is written (approved downgrade) but called out.
        expect(result.warnings.some(w => w.includes("overrides the project's own force"))).toBe(true);
        const content = readGradle(filePath);
        // The downgrade must not be raised back to the declared 4.0.9 nor masked by the stale pin.
        expect(content).toContain("org.glassfish.jaxb:jaxb-core:3.0.2");
        expect(content).not.toContain("org.glassfish.jaxb:jaxb-core:4.1.0");
        // Shared-variable siblings are not dragged down with the downgrade.
        expect(content).not.toContain("org.glassfish.jaxb:jaxb-runtime:3.0.2");
      },
    );
  });
});

const QUARKUS_BUILD = [
  "plugins { id 'io.quarkus' }",
  "",
  "dependencies {",
  '    enforcedPlatform("${quarkusPlatformGroupId}:${quarkusPlatformArtifactId}:${quarkusPlatformVersion}")',
  "}",
].join("\n");

const QUARKUS_PROPS = [
  "quarkusPluginId=io.quarkus",
  "quarkusPluginVersion=3.28.5",
  "quarkusPlatformGroupId=io.quarkus.platform",
  "quarkusPlatformArtifactId=quarkus-bom",
  "quarkusPlatformVersion=3.28.5",
].join("\n");

function withTempGradleAndProperties(build: string, props: string | null, run: (filePath: string, propsPath: string) => void): void {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "auto-bumper-gradle-"));
  const filePath = path.join(dir, "build.gradle");
  const propsPath = path.join(dir, "gradle.properties");
  fs.writeFileSync(filePath, build, "utf-8");
  if (props !== null) fs.writeFileSync(propsPath, props, "utf-8");
  try {
    run(filePath, propsPath);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

describe("platform policy", () => {
  it("detects a property-based Quarkus platform coordinate", () => {
    withTempGradleAndProperties(QUARKUS_BUILD, QUARKUS_PROPS, (filePath, propsPath) => {
      expect(detectGradlePlatform(filePath)).toEqual({
        group: "io.quarkus.platform",
        artifact: "quarkus-bom",
        version: "3.28.5",
        property: "quarkusPlatformVersion",
      });
      expect(fs.existsSync(propsPath)).toBe(true);
    });
  });

  it("detects an inline literal platform coordinate and returns null when unresolvable", () => {
    withTempGradle(
      'dependencies {\n    implementation platform("org.springframework.boot:spring-boot-dependencies:3.2.5")\n}',
      filePath => {
        expect(detectGradlePlatform(filePath)).toEqual({
          group: "org.springframework.boot",
          artifact: "spring-boot-dependencies",
          version: "3.2.5",
        });
      },
    );
    withTempGradle('dependencies {\n    implementation platform("com.example:bom:${unknownVar}")\n}', filePath => {
      expect(detectGradlePlatform(filePath)).toBeNull();
    });
    withTempGradle("plugins { id 'java' }\n", filePath => {
      expect(detectGradlePlatform(filePath)).toBeNull();
    });
  });

  const BOOT_DEF_BUILD = [
    'plugins { id "org.springframework.boot" version "4.1.1" }',
    "",
    'def spring_boot_version = "4.1.1"',
    "",
    "dependencies {",
    '    implementation(enforcedPlatform("org.springframework.boot:spring-boot-dependencies:" + spring_boot_version)) {',
    '        exclude group: "ch.qos.logback", module: "logback-classic"',
    "    }",
    "}",
  ].join("\n");

  it("detects a concatenated-version platform backed by an inline def", () => {
    withTempGradle(BOOT_DEF_BUILD, filePath => {
      expect(detectGradlePlatform(filePath)).toEqual({
        group: "org.springframework.boot",
        artifact: "spring-boot-dependencies",
        version: "4.1.1",
        property: "spring_boot_version",
      });
    });
  });

  it("rewrites an inline-def platform version when bumping the platform", () => {
    withTempGradle(BOOT_DEF_BUILD, filePath => {
      const platform = detectGradlePlatform(filePath);
      expect(platform).not.toBeNull();
      expect(bumpGradlePlatform(platform!, filePath, "4.1.3")).toBe(true);
      expect(fs.readFileSync(filePath, "utf-8")).toContain('def spring_boot_version = "4.1.3"');
    });
  });

  it("bumps a concatenated Boot platform (def and plugins block) in lockstep for boot-module fixes", () => {
    withTempGradle(BOOT_DEF_BUILD, filePath => {
      const result = applyBumps(filePath, [{
        packageName: "org.springframework.boot:spring-boot-actuator",
        targetVersion: "4.1.3",
        because: ["SNYK-JAVA-EXAMPLE-1"],
        installedVersion: "4.1.1",
      }]);
      const content = fs.readFileSync(filePath, "utf-8");
      expect(content).toContain('def spring_boot_version = "4.1.3"');
      expect(content).toMatch(/id\s*["']org\.springframework\.boot["']\s+version\s*["']4\.1\.3["']/);
      expect(result.direct.some(e => e.startsWith("org.springframework.boot:spring-boot-actuator:"))).toBe(true);
    });
  });

  it("bumps the whole Quarkus platform when a BOM-managed fix crosses the minor line", () => {
    withTempGradleAndProperties(QUARKUS_BUILD, QUARKUS_PROPS, (filePath, propsPath) => {
      const result = applyBumps(filePath, [{
        packageName: "io.quarkus:quarkus-vertx-http",
        targetVersion: "3.33.2.1",
        because: ["GHSA-qcxp-gm7m-4j5v"],
        installedVersion: "3.28.5",
      }]);
      const props = readGradle(propsPath);
      expect(props).toContain("quarkusPlatformVersion=3.33.2.1");
      // Quarkus plugin stays in sync with the platform.
      expect(props).toContain("quarkusPluginVersion=3.33.2.1");
      expect(result.direct.some(e => e.startsWith("io.quarkus:quarkus-vertx-http:"))).toBe(true);
      expect(result.appliedTargets?.["io.quarkus:quarkus-vertx-http"]).toBe("3.33.2.1");
      // No single-artifact constraint or force pin for the BOM-managed artifact.
      const content = readGradle(filePath);
      expect(content).not.toContain("io.quarkus:quarkus-vertx-http");
      expect(result.warnings.some(w => w.includes("Bumped io.quarkus.platform:quarkus-bom 3.28.5 → 3.33.2.1"))).toBe(true);
    });
  });

  it("bumps the Quarkus platform for a same-minor fix instead of pinning one extension", () => {
    withTempGradleAndProperties(QUARKUS_BUILD, QUARKUS_PROPS, (filePath, propsPath) => {
      const result = applyBumps(filePath, [{
        packageName: "io.quarkus:quarkus-rest",
        targetVersion: "3.28.9",
        because: ["GHSA-test"],
        installedVersion: "3.28.5",
      }]);
      const props = readGradle(propsPath);
      expect(props).toContain("quarkusPlatformVersion=3.28.9");
      expect(props).toContain("quarkusPluginVersion=3.28.9");
      expect(readGradle(filePath)).not.toContain("quarkus-rest");
      expect(result.constrained).not.toContain("io.quarkus:quarkus-rest");
      expect(result.forced).not.toContain("io.quarkus:quarkus-rest");
      expect(result.appliedTargets?.["io.quarkus:quarkus-rest"]).toBe("3.28.9");
    });
  });

  it("skips non-family cross-minor fixes under an identified platform instead of desynchronizing siblings", () => {
    withTempGradleAndProperties(QUARKUS_BUILD, QUARKUS_PROPS, (filePath, propsPath) => {
      const result = applyBumps(filePath, [{
        packageName: "io.netty:netty-codec-http",
        targetVersion: "4.2.0.Final",
        because: ["GHSA-test"],
        installedVersion: "4.1.115.Final",
      }]);
      expect(result.constrained).not.toContain("io.netty:netty-codec-http");
      expect(result.forced).not.toContain("io.netty:netty-codec-http");
      const content = readGradle(filePath);
      expect(content).not.toContain("io.netty:netty-codec-http");
      expect(result.warnings.some(w => w.includes("crosses a minor line"))).toBe(true);
      const props = readGradle(propsPath);
      expect(props).toContain("quarkusPlatformVersion=3.28.5");
    });
  });

  it("converges multiple family fixes on the highest platform version", () => {
    withTempGradleAndProperties(QUARKUS_BUILD, QUARKUS_PROPS, (filePath, propsPath) => {
      const result = applyBumps(filePath, [
        { packageName: "io.quarkus:quarkus-vertx-http", targetVersion: "3.33.2.1", because: ["GHSA-a"] },
        { packageName: "io.quarkus:quarkus-hibernate-orm", targetVersion: "3.34.0", because: ["GHSA-b"] },
      ]);
      const props = readGradle(propsPath);
      expect(props).toContain("quarkusPlatformVersion=3.34.0");
      expect(result.direct.filter(e => e.includes("via io.quarkus.platform:quarkus-bom")).length).toBe(2);
    });
  });

  it("skips cross-minor fixes when artifact versions do not map to platform releases", () => {
    withTempGradle(
      'dependencies {\n    implementation platform("org.springframework.boot:spring-boot-dependencies:3.2.5")\n}',
      filePath => {
        const result = applyBumps(filePath, [{
          packageName: "org.springframework:spring-web",
          targetVersion: "6.2.0",
          because: ["GHSA-test"],
          installedVersion: "6.1.5",
        }]);
        expect(result.direct).not.toContain("org.springframework:spring-web");
        expect(result.constrained).not.toContain("org.springframework:spring-web");
        expect(result.forced).not.toContain("org.springframework:spring-web");
        const content = readGradle(filePath);
        expect(content).not.toContain("org.springframework:spring-web");
        expect(result.warnings.some(w => w.includes("bump via the BOM/platform"))).toBe(true);
      },
    );
  });

  it("skips cross-minor BOM-managed fixes when the platform version cannot be identified", () => {
    withTempGradle(
      "plugins {\n    id 'org.springframework.boot' version '3.2.5'\n}\n",
      filePath => {
        const result = applyBumps(filePath, [{
          packageName: "org.apache.tomcat.embed:tomcat-embed-core",
          targetVersion: "10.2.0",
          because: ["GHSA-test"],
          installedVersion: "10.1.20",
        }]);
        expect(result.constrained).not.toContain("org.apache.tomcat.embed:tomcat-embed-core");
        expect(result.forced).not.toContain("org.apache.tomcat.embed:tomcat-embed-core");
        const content = readGradle(filePath);
        expect(content).not.toContain("tomcat-embed-core");
        expect(result.warnings.some(w => w.includes("crosses a minor line"))).toBe(true);
      },
    );
  });

  it("still force-pins same-minor BOM-managed fixes when the platform version cannot be identified", () => {
    withTempGradle(
      "plugins {\n    id 'org.springframework.boot' version '3.2.5'\n}\n",
      filePath => {
        const result = applyBumps(filePath, [{
          packageName: "org.apache.tomcat.embed:tomcat-embed-core",
          targetVersion: "10.1.42",
          because: ["GHSA-test"],
          installedVersion: "10.1.20",
        }]);
        expect(result.forced).toContain("org.apache.tomcat.embed:tomcat-embed-core");
      },
    );
  });

  it("rewrites the Spring Boot plugin version for an undeclared starter fix", () => {
    withTempGradle(
      "plugins {\n    id 'org.springframework.boot' version '3.2.5'\n}\n",
      filePath => {
        const result = applyBumps(filePath, [{
          packageName: "org.springframework.boot:spring-boot-starter-web",
          targetVersion: "3.4.1",
          because: ["GHSA-test"],
          installedVersion: "3.2.5",
        }]);
        const content = readGradle(filePath);
        expect(content).toContain("id 'org.springframework.boot' version '3.4.1'");
        expect(content).not.toContain("spring-boot-starter-web");
        expect(content).not.toContain("dependencyManagement {");
        expect(result.constrained).not.toContain("org.springframework.boot:spring-boot-starter-web");
        expect(result.forced).not.toContain("org.springframework.boot:spring-boot-starter-web");
        expect(result.appliedTargets?.["org.springframework.boot:spring-boot-starter-web"]).toBe("3.4.1");
      },
    );
  });

  it("rewrites a Kotlin Spring Boot plugin version", () => {
    withTempGradle(
      'plugins {\n    id("org.springframework.boot") version "3.2.5"\n}\n',
      filePath => {
        applyBumps(filePath, [{
          packageName: "org.springframework.boot:spring-boot-starter-web",
          targetVersion: "3.3.6",
          because: ["GHSA-test"],
          installedVersion: "3.2.5",
        }]);
        expect(readGradle(filePath)).toContain('id("org.springframework.boot") version "3.3.6"');
      },
    );
  });

  it("rewrites springBootVersion when the plugin version is a property", () => {
    const build = "plugins {\n    id 'org.springframework.boot' version '${springBootVersion}'\n}\n";
    withTempGradleAndProperties(build, "springBootVersion=3.2.5", (filePath, propsPath) => {
      applyBumps(filePath, [{
        packageName: "org.springframework.boot:spring-boot-starter-web",
        targetVersion: "3.3.6",
        because: ["GHSA-test"],
        installedVersion: "3.2.5",
      }]);
      expect(readGradle(filePath)).toContain("version '${springBootVersion}'");
      expect(readGradle(propsPath)).toContain("springBootVersion=3.3.6");
    });
  });

  it("bumps spring-boot-dependencies and the plugin together for a same-minor starter fix", () => {
    const build = [
      "plugins {",
      "    id 'org.springframework.boot' version '3.2.5'",
      "}",
      "dependencies {",
      '    implementation platform("org.springframework.boot:spring-boot-dependencies:3.2.5")',
      "}",
    ].join("\n");
    withTempGradle(build, filePath => {
      const result = applyBumps(filePath, [{
        packageName: "org.springframework.boot:spring-boot-starter-web",
        targetVersion: "3.2.6",
        because: ["GHSA-test"],
        installedVersion: "3.2.5",
      }]);
      const content = readGradle(filePath);
      expect(content).toContain("spring-boot-dependencies:3.2.6");
      expect(content).toContain("version '3.2.6'");
      expect(content).not.toContain("spring-boot-starter-web");
      expect(result.warnings.some(w => w.includes("stay on the platform line"))).toBe(true);
    });
  });

});

describe("applyRenames", () => {
  it("renames com.fasterxml jackson coords to tools.jackson on literal dep", () => {
    withTempGradle(
      `dependencies {
    implementation "com.fasterxml.jackson.core:jackson-databind:2.21.4"
}`,
      filePath => {
        const result = applyRenames(filePath, [{
          fromPackage: "com.fasterxml.jackson.core:jackson-databind",
          toPackage: "tools.jackson.core:jackson-databind",
          targetVersion: "3.1.4",
          because: ["GHSA-5jmj-h7xm-6q6v"],
        }]);
        expect(result.direct.length).toBe(1);
        const content = readGradle(filePath);
        expect(content).toContain("tools.jackson.core:jackson-databind:3.1.4");
        expect(content).not.toContain("com.fasterxml.jackson.core:jackson-databind");
      },
    );
  });

  it("does not drag a shared Jackson 2 variable onto the Jackson 3 version", () => {
    withTempGradle(
      `def jackson_core_bom_version = "2.22.3"

dependencies {
    implementation(enforcedPlatform("com.fasterxml.jackson:jackson-bom:" + jackson_core_bom_version))
    implementation "com.fasterxml.jackson.core:jackson-core:\${jackson_core_bom_version}"
    implementation "com.fasterxml.jackson.core:jackson-databind:\${jackson_core_bom_version}"
}`,
      filePath => {
        applyRenames(filePath, [{
          fromPackage: "com.fasterxml.jackson.core:jackson-databind",
          toPackage: "tools.jackson.core:jackson-databind",
          targetVersion: "3.3.0",
          because: ["CVE-2026-110879"],
        }]);
        const content = readGradle(filePath);
        expect(content).toContain('jackson_core_bom_version = "2.22.3"');
        expect(content).toContain('enforcedPlatform("com.fasterxml.jackson:jackson-bom:" + jackson_core_bom_version)');
        expect(content).toContain(`implementation "com.fasterxml.jackson.core:jackson-core:\${jackson_core_bom_version}"`);
        expect(content).toContain("tools.jackson.core:jackson-databind:3.3.0");
        expect(content).not.toContain("com.fasterxml.jackson.core:jackson-databind");
        expect(content).not.toContain('jackson_core_bom_version = "3.3.0"');
      },
    );
  });

  it("lifts the rest of the Jackson 3 family to the renamed databind version", () => {
    withTempGradle(
      `def jacksonBomVersion = "3.2.4" // auto-bumper
def jackson_core_bom_version = "2.22.3"

dependencies {
    implementation(enforcedPlatform("com.fasterxml.jackson:jackson-bom:" + jackson_core_bom_version))
    implementation "com.fasterxml.jackson.core:jackson-core:\${jackson_core_bom_version}"
    implementation "com.fasterxml.jackson.core:jackson-databind:\${jackson_core_bom_version}"
    implementation("tools.jackson:jackson-bom:\${jacksonBomVersion}") // auto-bumper
    implementation "tools.jackson.core:jackson-core:3.2.4"
}

// auto-bumper:begin managed constraints (auto-generated, do not edit)
dependencies {
    constraints {
        implementation("tools.jackson:jackson-bom:\${jacksonBomVersion}") { because 'family alignment with jackson3' }
        implementation('tools.jackson.core:jackson-core:3.2.4') { because 'family alignment with jackson3' }
    }
}
configurations.all {
    resolutionStrategy {
        force "tools.jackson:jackson-bom:\${jacksonBomVersion}"
        force 'tools.jackson.core:jackson-core:3.2.4'
    }
}
// auto-bumper:end
`,
      filePath => {
        applyRenames(filePath, [{
          fromPackage: "com.fasterxml.jackson.core:jackson-databind",
          toPackage: "tools.jackson.core:jackson-databind",
          targetVersion: "3.3.0",
          because: ["CVE-2026-110879"],
        }]);
        const content = readGradle(filePath);
        expect(content).toContain('jackson_core_bom_version = "2.22.3"');
        expect(content).toContain(`com.fasterxml.jackson.core:jackson-core:\${jackson_core_bom_version}`);
        expect(content).toContain('jacksonBomVersion = "3.3.0"');
        expect(content).toContain("tools.jackson.core:jackson-core:3.3.0");
        expect(content).toContain("tools.jackson.core:jackson-databind:3.3.0");
        expect(content).not.toContain("3.2.4");
        expect(content).not.toContain("com.fasterxml.jackson.core:jackson-databind");
      },
    );
  });

  it("renames coords and bumps shared version variable", () => {
    withTempGradle(
      `def jackson_version = "2.21.4"

dependencies {
    implementation "com.fasterxml.jackson.core:jackson-databind:\${jackson_version}"
}`,
      filePath => {
        applyRenames(filePath, [{
          fromPackage: "com.fasterxml.jackson.core:jackson-databind",
          toPackage: "tools.jackson.core:jackson-databind",
          targetVersion: "3.1.4",
          because: ["GHSA-5jmj-h7xm-6q6v"],
        }]);
        const content = readGradle(filePath);
        expect(content).toContain('jackson_version = "3.1.4"');
        expect(content).toContain("tools.jackson.core:jackson-databind");
        expect(content).not.toContain("com.fasterxml.jackson.core:jackson-databind");
      },
    );
  });

  it("adds global exclude for Jackson 3 migration by default", () => {
    withTempGradle(
      `dependencies {
    implementation "com.fasterxml.jackson.core:jackson-databind:2.21.4"
}`,
      filePath => {
        applyRenames(filePath, [{
          fromPackage: "com.fasterxml.jackson.core:jackson-databind",
          toPackage: "tools.jackson.core:jackson-databind",
          targetVersion: "3.1.4",
          because: ["GHSA-5jmj-h7xm-6q6v"],
        }]);
        const content = readGradle(filePath);
        expect(content).toMatch(/exclude\s+group:\s*['"]com\.fasterxml\.jackson\.core['"]/);
      },
    );
  });

  it("adds global exclude when excludeOldCoordinates is true", () => {
    withTempGradle(
      `dependencies {
    implementation "com.fasterxml.jackson.core:jackson-databind:2.21.4"
}`,
      filePath => {
        applyRenames(filePath, [{
          fromPackage: "com.fasterxml.jackson.core:jackson-databind",
          toPackage: "tools.jackson.core:jackson-databind",
          targetVersion: "3.1.4",
          because: ["GHSA-5jmj-h7xm-6q6v"],
        }], { excludeOldCoordinates: true });
        const content = readGradle(filePath);
        expect(content).toMatch(/exclude\s+group:\s*['"]com\.fasterxml\.jackson\.core['"]/);
      },
    );
  });

  it("completes partial Jackson migration: BOM, bare core dep, managed constraints", () => {
    withTempGradle(
      `def jackson_version = "3.1.4"

dependencyManagement {
    imports {
        mavenBom "com.fasterxml.jackson:jackson-bom:\${jackson_version}"
    }
}

dependencies {
    implementation("tools.jackson.core:jackson-databind:\${jackson_version}")
    implementation("com.fasterxml.jackson.core:jackson-core")
}

// auto-bumper:begin managed constraints (auto-generated, do not edit)
dependencies {
    constraints {
        implementation('com.fasterxml.jackson.core:jackson-core:2.21.1') { because 'GHSA-72hv' }
        implementation('com.fasterxml.jackson.core:jackson-databind:2.21.4') { because 'GHSA-other' }
    }
}
// auto-bumper:end
`,
      filePath => {
        const renames = [
          {
            fromPackage: "com.fasterxml.jackson.core:jackson-annotations",
            toPackage: "tools.jackson.core:jackson-annotations",
            targetVersion: "3.1.4",
            because: ["GHSA-5jmj"],
          },
          {
            fromPackage: "com.fasterxml.jackson.core:jackson-core",
            toPackage: "tools.jackson.core:jackson-core",
            targetVersion: "3.1.4",
            because: ["GHSA-5jmj"],
          },
          {
            fromPackage: "com.fasterxml.jackson.core:jackson-databind",
            toPackage: "tools.jackson.core:jackson-databind",
            targetVersion: "3.1.4",
            because: ["GHSA-5jmj"],
          },
        ];
        const result = applyRenames(filePath, renames);
        const content = readGradle(filePath);
        expect(content).toContain('tools.jackson.core:jackson-core');
        expect(content).not.toContain("com.fasterxml.jackson.core:jackson-core");
        expect(content).not.toContain("com.fasterxml.jackson:jackson-bom");
        expect(content).not.toContain("com.fasterxml.jackson.core:jackson-databind:2.21.4");
        expect(content).toContain("tools.jackson.core:jackson-databind:3.1.4");
        expect(result.warnings.some(w => w.includes("jackson-bom"))).toBe(true);
      },
    );
  });

  it("migrates BOM-managed jackson setup with full sibling bundle", () => {
    withTempGradle(
      `def jackson_version = "2.21.4"

dependencyManagement {
    imports {
        mavenBom "com.fasterxml.jackson:jackson-bom:\${jackson_version}"
    }
}

dependencies {
    implementation("com.fasterxml.jackson.core:jackson-databind:\${jackson_version}")
    implementation("com.fasterxml.jackson.core:jackson-core")
}`,
      filePath => {
        const renames = [
          {
            fromPackage: "com.fasterxml.jackson.core:jackson-core",
            toPackage: "tools.jackson.core:jackson-core",
            targetVersion: "3.1.4",
            because: ["GHSA-5jmj-h7xm-6q6v"],
          },
          {
            fromPackage: "com.fasterxml.jackson.core:jackson-databind",
            toPackage: "tools.jackson.core:jackson-databind",
            targetVersion: "3.1.4",
            because: ["GHSA-5jmj-h7xm-6q6v"],
          },
        ];
        applyRenames(filePath, renames);
        const content = readGradle(filePath);
        expect(content).toContain('jackson_version = "3.1.4"');
        expect(content).toContain("tools.jackson.core:jackson-databind");
        expect(content).toContain("tools.jackson.core:jackson-core");
        expect(content).not.toContain("com.fasterxml.jackson.core:jackson-core");
        expect(content).not.toContain("com.fasterxml.jackson:jackson-bom");
        expect(content).toContain("com.fasterxml.jackson.core:jackson-annotations:2.21");
        expect(content).toContain("tools.jackson.core:jackson-core:3.1.4");
        expect(content).toContain("tools.jackson.core:jackson-databind:3.1.4");
        expect(content).not.toMatch(/exclude group: 'com\.fasterxml\.jackson\.core', module: 'jackson-annotations'/);
        expect(content).toMatch(/exclude group: 'com\.fasterxml\.jackson\.core', module: 'jackson-core'/);
        expect(content).toMatch(/exclude group: 'com\.fasterxml\.jackson\.core', module: 'jackson-databind'/);
      },
    );
  });

  describe("hasEnforcedPlatform", () => {
    it("detects enforcedPlatform()", () => {
      expect(hasEnforcedPlatform('implementation(enforcedPlatform("org.springframework.boot:spring-boot-dependencies:3.5.0"))')).toBe(true);
    });

    it("detects platform()", () => {
      expect(hasEnforcedPlatform('implementation(platform("io.spring.platform:platform-bom:1.0.0.RELEASE"))')).toBe(true);
    });

    it("detects mavenBom", () => {
      expect(hasEnforcedPlatform('mavenBom "org.springframework.cloud:spring-cloud-dependencies:2025.0.0"')).toBe(true);
    });

    it("detects the Spring Boot plugin", () => {
      expect(hasEnforcedPlatform("id 'org.springframework.boot' version '3.3.0'")).toBe(true);
      expect(hasEnforcedPlatform('id("io.spring.dependency-management") version "1.1.6"')).toBe(true);
    });

    it("returns false when no BOM present", () => {
      expect(hasEnforcedPlatform('dependencies {\n    implementation "commons-io:commons-io:2.19.0"\n}')).toBe(false);
    });
  });
});

describe("applyBumps BOM-aware cleanup", () => {
  const bomMap = new Map<string, string>([
    ["io.netty:netty-codec-http2", "4.1.139"],
    ["io.netty:netty-handler", "4.1.139"],
    ["io.netty:netty-resolver-dns", "4.1.139"],
    ["com.example:fresh-lib", "2.0.0"],
    ["org.glassfish.jaxb:jaxb-core", "4.0.8"],
  ]);

  const ENFORCED_FILE = `dependencies {
    implementation(enforcedPlatform("io.quarkus.platform:quarkus-bom:3.33.4.1"))
    implementation "org.slf4j:slf4j-api:2.0.16"
}
`;

  function seed(filePath: string, bumps: Array<{ pkg: string; version: string }>): void {
    applyBumps(filePath, bumps.map(b => ({ packageName: b.pkg, targetVersion: b.version, because: ["GHSA-test"] })));
  }

  it("drops stale constraint and force pins, keeps fresh ones", () => {
    withTempGradle(ENFORCED_FILE, filePath => {
      seed(filePath, [
        { pkg: "io.netty:netty-codec-http2", version: "4.1.136" },
        { pkg: "io.netty:netty-handler", version: "4.1.137" },
        { pkg: "com.example:fresh-lib", version: "3.0.0" },
      ]);
      expect(readGradle(filePath)).toContain(GRADLE_MARKER_BEGIN);

      const result = applyBumps(filePath, [], [], bomMap);
      expect(result.droppedStale).toEqual([
        "io.netty:netty-codec-http2@4.1.136",
        "io.netty:netty-handler@4.1.137",
      ]);
      const content = readGradle(filePath);
      expect(content).not.toContain("4.1.136");
      expect(content).not.toContain("4.1.137");
      expect(content).toContain("com.example:fresh-lib:3.0.0");
      expect(result.warnings.some(w => w.includes("dropped stale pin io.netty:netty-codec-http2@4.1.136"))).toBe(true);
    });
  });

  it("is a byte-identical no-op when no pin is stale", () => {
    withTempGradle(ENFORCED_FILE, filePath => {
      seed(filePath, [{ pkg: "com.example:fresh-lib", version: "3.0.0" }]);
      const before = readGradle(filePath);

      const result = applyBumps(filePath, [], [], bomMap);
      expect(result.droppedStale).toBeUndefined();
      expect(readGradle(filePath)).toBe(before);
    });
  });

  it("removes the managed block entirely when every pin is stale", () => {
    withTempGradle(ENFORCED_FILE, filePath => {
      seed(filePath, [
        { pkg: "io.netty:netty-codec-http2", version: "4.1.136" },
        { pkg: "io.netty:netty-resolver-dns", version: "4.1.135" },
      ]);

      const result = applyBumps(filePath, [], [], bomMap);
      expect(result.droppedStale).toHaveLength(2);
      const content = readGradle(filePath);
      expect(content).not.toContain(GRADLE_MARKER_BEGIN);
      expect(content).not.toContain(GRADLE_MARKER_END);
    });
  });

  it("skips new pins at or below the BOM-managed version", () => {
    withTempGradle(ENFORCED_FILE, filePath => {
      const before = readGradle(filePath);
      const result = applyBumps(filePath, [
        { packageName: "io.netty:netty-handler", targetVersion: "4.1.138", because: ["GHSA-x"] },
      ], [], bomMap);
      expect(result.warnings.some(w => w.includes("pin would force a downgrade"))).toBe(true);
      expect(readGradle(filePath)).toBe(before);
    });
  });

  it("keeps new pins above the BOM-managed version", () => {
    withTempGradle(ENFORCED_FILE, filePath => {
      const result = applyBumps(filePath, [
        { packageName: "io.netty:netty-handler", targetVersion: "4.1.140", because: ["GHSA-y"] },
      ], [], bomMap);
      expect(result.warnings.some(w => w.includes("skipped"))).toBe(false);
      expect(readGradle(filePath)).toContain("io.netty:netty-handler:4.1.140");
    });
  });

  it("keeps explicit downgrades below the BOM-managed version", () => {
    withTempGradle(ENFORCED_FILE, filePath => {
      const result = applyBumps(filePath, [
        { packageName: "io.netty:netty-handler", targetVersion: "4.1.130", because: ["GHSA-z"], isDowngrade: true },
      ], [], bomMap);
      expect(result.warnings.some(w => w.includes("skipped"))).toBe(false);
      expect(readGradle(filePath)).toContain("io.netty:netty-handler:4.1.130");
    });
  });

  it("pins cross-minor fixes whose family has no same-line siblings", () => {
    withTempGradle(ENFORCED_FILE, filePath => {
      const guavaBom = new Map<string, string>([
        ["com.google.guava:guava", "33.5.0-jre"],
        ["com.google.guava:failureaccess", "1.0.2"],
        ["com.google.guava:listenablefuture", "9999.0-empty-to-avoid-conflict-with-guava"],
      ]);
      const result = applyBumps(filePath, [
        { packageName: "com.google.guava:guava", targetVersion: "33.7.2-jre", because: ["CVE-2026-102554"], installedVersion: "33.5.0-jre" },
      ], [], guavaBom);
      expect(result.constrained).toContain("com.google.guava:guava");
      expect(result.forced).toContain("com.google.guava:guava");
      expect(readGradle(filePath)).toContain("com.google.guava:guava:33.7.2-jre");
      expect(result.warnings.some(w => w.includes("crosses a minor line"))).toBe(false);
    });
  });

  it("still skips cross-minor fixes when a same-line sibling is BOM-managed", () => {
    withTempGradle(ENFORCED_FILE, filePath => {
      const nettyBom = new Map<string, string>([
        ["io.netty:netty-codec-http", "4.1.135.Final"],
        ["io.netty:netty-codec", "4.1.136.Final"],
        ["io.netty:netty-handler", "4.1.137.Final"],
      ]);
      const result = applyBumps(filePath, [
        { packageName: "io.netty:netty-codec-http", targetVersion: "4.2.0.Final", because: ["GHSA-test"], installedVersion: "4.1.135.Final" },
      ], [], nettyBom);
      expect(result.constrained).not.toContain("io.netty:netty-codec-http");
      expect(result.forced).not.toContain("io.netty:netty-codec-http");
      expect(readGradle(filePath)).not.toContain("io.netty:netty-codec-http");
      expect(result.warnings.some(w => w.includes("crosses a minor line"))).toBe(true);
    });
  });

  it("is idempotent across repeated cleanup runs", () => {
    withTempGradle(ENFORCED_FILE, filePath => {
      seed(filePath, [{ pkg: "io.netty:netty-codec-http2", version: "4.1.136" }]);
      applyBumps(filePath, [], [], bomMap);
      const afterFirst = readGradle(filePath);

      const second = applyBumps(filePath, [], [], bomMap);
      expect(second.droppedStale).toBeUndefined();
      expect(readGradle(filePath)).toBe(afterFirst);
    });
  });

  it("keeps a protected vulnerability-escape pin while dropping other stale pins", () => {
    withTempGradle(ENFORCED_FILE, filePath => {
      seed(filePath, [
        { pkg: "org.glassfish.jaxb:jaxb-core", version: "3.0.2" },
        { pkg: "io.netty:netty-codec-http2", version: "4.1.136" },
      ]);

      const result = applyBumps(filePath, [], [], bomMap, new Set(["org.glassfish.jaxb:jaxb-core"]));
      expect(result.droppedStale).toEqual(["io.netty:netty-codec-http2@4.1.136"]);
      const content = readGradle(filePath);
      expect(content).toContain("org.glassfish.jaxb:jaxb-core:3.0.2");
      expect(content).not.toContain("4.1.136");
    });
  });

  it("drops a stale pin when it is not protected", () => {
    withTempGradle(ENFORCED_FILE, filePath => {
      seed(filePath, [{ pkg: "org.glassfish.jaxb:jaxb-core", version: "3.0.2" }]);

      const result = applyBumps(filePath, [], [], bomMap);
      expect(result.droppedStale).toEqual(["org.glassfish.jaxb:jaxb-core@3.0.2"]);
      expect(readGradle(filePath)).not.toContain("org.glassfish.jaxb:jaxb-core:3.0.2");
    });
  });

  it("keeps the protected pin when new bumps are applied in the same run", () => {
    withTempGradle(ENFORCED_FILE, filePath => {
      seed(filePath, [{ pkg: "org.glassfish.jaxb:jaxb-core", version: "3.0.2" }]);

      applyBumps(filePath, [
        { packageName: "io.netty:netty-handler", targetVersion: "4.1.140", because: ["GHSA-w"] },
      ], [], bomMap, new Set(["org.glassfish.jaxb:jaxb-core"]));
      const content = readGradle(filePath);
      expect(content).toContain("org.glassfish.jaxb:jaxb-core:3.0.2");
      expect(content).toContain("io.netty:netty-handler:4.1.140");
    });
  });

  it("findStaleManagedPins skips protected pins", () => {
    withTempGradle(ENFORCED_FILE, filePath => {
      seed(filePath, [
        { pkg: "org.glassfish.jaxb:jaxb-core", version: "3.0.2" },
        { pkg: "io.netty:netty-codec-http2", version: "4.1.136" },
      ]);

      const stale = findStaleManagedPins(readGradle(filePath), bomMap, new Set(["org.glassfish.jaxb:jaxb-core"]));
      expect(stale).toEqual([{ packageName: "io.netty:netty-codec-http2", version: "4.1.136", bomVersion: "4.1.139" }]);
    });
  });
});
describe("managed block comment preservation", () => {
  it("keeps a human comment above a pin when the managed block is re-rendered", () => {
    withTempGradle(
      `plugins { id 'java' }

dependencies {
    implementation 'com.example:json-schema-validator:2.2.13'
}

${GRADLE_MARKER_BEGIN}
dependencies {
    constraints {
        // Pinned below 2.3.x: json-patch 1.13 is compiled against the 2.0 API and
        // throws NoSuchMethodError under coreutils 1.12.
        implementation('com.networknt:json-schema-validator:2.2.13') { because 'GHSA-json' }
    }
}
${GRADLE_MARKER_END}`,
      filePath => {
        applyBumps(filePath, [{
          packageName: "com.example:other-lib",
          targetVersion: "1.0.1",
          because: ["CVE-TEST"],
        }]);
        const content = readGradle(filePath);
        expect(content).toContain("throws NoSuchMethodError under coreutils 1.12.");
        // The comment must still sit directly above its pin.
        const lines = content.split("\n");
        const pinIdx = lines.findIndex(l => l.includes("com.networknt:json-schema-validator:2.2.13"));
        expect(lines[pinIdx - 1].trim()).toContain("throws NoSuchMethodError under coreutils 1.12.");
      },
    );
  });

  it("preserves existing because clauses when the managed block is re-rendered", () => {
    withTempGradle(
      `plugins { id 'java' }

dependencies {
    implementation 'com.example:json-schema-validator:2.2.13'
}

${GRADLE_MARKER_BEGIN}
dependencies {
    constraints {
        implementation('org.json:json:20260719') { because 'GHSA-ghc9-756g-vrcv' }
    }
}
configurations.all {
    resolutionStrategy {
        force 'org.json:json:20260719'
    }
}
${GRADLE_MARKER_END}`,
      filePath => {
        applyBumps(filePath, [{
          packageName: "org.glassfish.jaxb:jaxb-core",
          targetVersion: "3.0.2",
          because: ["CVE-2026-92877"],
          isDowngrade: true,
          installedVersion: "4.0.9",
        }]);
        const content = readGradle(filePath);
        // The carried-over pin must keep its advisory annotation (regression: the
        // because clause was lost on every re-render because the parser sliced from
        // the match length instead of the match end).
        expect(content).toContain("implementation('org.json:json:20260719') { because 'GHSA-ghc9-756g-vrcv' }");
        expect(content).toContain("force 'org.json:json:20260719'");
        // The new pin carries its own annotation.
        expect(content).toContain("implementation('org.glassfish.jaxb:jaxb-core:3.0.2') { because 'CVE-2026-92877' }");
      },
    );
  });

  it("drops the comment of a removed pin but keeps the others", () => {
    withTempGradle(
      `${GRADLE_MARKER_BEGIN}
dependencies {
    constraints {
        // Keep old: documents why this stays pinned.
        implementation('com.example:keep-old:1.0.0') { because 'GHSA-keep' }
        // Drop me: this pin is going away.
        implementation('com.example:drop-me:1.0.0') { because 'GHSA-drop' }
    }
}
${GRADLE_MARKER_END}`,
      filePath => {
        expect(removeManagedPin(filePath, "com.example:drop-me")).toBe(true);
        const content = readGradle(filePath);
        expect(content).toContain("documents why this stays pinned.");
        expect(content).not.toContain("this pin is going away.");
        expect(content).toContain("com.example:keep-old:1.0.0");
      },
    );
  });

  it("moves a comment with its renamed coordinate and keeps force pins", () => {
    withTempGradle(
      `${GRADLE_MARKER_BEGIN}
dependencies {
    constraints {
        // Old group is deprecated; new group follows.
        implementation('com.fasterxml.jackson.core:jackson-databind:2.19.0') { because 'GHSA-5jmj' }
    }
}
configurations.all {
    resolutionStrategy {
        force 'com.fasterxml.jackson.core:jackson-databind:2.19.4'
        force 'org.example:sibling-lib:1.2.3'
}
${GRADLE_MARKER_END}`,
      filePath => {
        applyRenames(filePath, [{
          fromPackage: "com.fasterxml.jackson.core:jackson-databind",
          toPackage: "tools.jackson.core:jackson-databind",
          targetVersion: "3.1.4",
          because: ["GHSA-5jmj-h7xm-6q6v"],
        }]);
        const content = readGradle(filePath);
        expect(content).toContain("tools.jackson.core:jackson-databind:3.1.4");
        // The comment follows the pin to its new coordinate...
        const lines = content.split("\n");
        const pinIdx = lines.findIndex(l => l.includes("tools.jackson.core:jackson-databind:3.1.4"));
        expect(lines[pinIdx - 1].trim()).toContain("Old group is deprecated");
        // The renamed package's force pin follows it, raised to the rename target...
        expect(content).toContain("force 'tools.jackson.core:jackson-databind:3.1.4'");
        // ...and an unrelated force pin survives the re-render (regression: renames used to drop all forces).
        expect(content).toContain("force 'org.example:sibling-lib:1.2.3'");
      },
    );
  });

  it("does not report a shared-variable bump when the def already satisfies the target", () => {
    withTempGradle(
      `def pg_version = "42.7.14"

dependencies {
    implementation "org.postgresql:postgresql:\${pg_version}"
}`,
      filePath => {
        const result = applyBumps(filePath, [{
          packageName: "org.postgresql:postgresql",
          targetVersion: "42.7.14",
          because: ["CVE-TEST"],
        }]);
        expect(result.warnings.some(w => w.includes("shared variable"))).toBe(false);
      },
    );
  });
});

describe("parseUserForces", () => {
  it("resolves variable-referenced forces outside the managed block and ignores managed pins", () => {
    const content = [
      `def jaxb_version = "4.0.9"`,
      `dependencies { implementation "com.example:app" }`,
      `configurations.all {`,
      `    resolutionStrategy {`,
      `        force "org.glassfish.jaxb:jaxb-core:\${jaxb_version}"`,
      `        force 'org.glassfish.jaxb:jaxb-runtime:\${jaxb_version}'`,
      `        force "com.example:direct:1.2.3"`,
      `        force "com.example:mystery:\${undefined_var}"`,
      `    }`,
      `}`,
      GRADLE_MARKER_BEGIN,
      `force "org.glassfish.jaxb:jaxb-core:9.9.9" // managed pin must not be read as a user force`,
      GRADLE_MARKER_END,
      ``,
    ].join("\n");

    const forces = parseUserForces(content);
    expect(forces.get("org.glassfish.jaxb:jaxb-core")).toBe("4.0.9");
    expect(forces.get("org.glassfish.jaxb:jaxb-runtime")).toBe("4.0.9");
    expect(forces.get("com.example:direct")).toBe("1.2.3");
    expect(forces.has("com.example:mystery")).toBe(false);
  });

  it("returns an empty map when the project has no forces", () => {
    expect(parseUserForces(`dependencies {\n    implementation "a:b:1.0"\n}\n`).size).toBe(0);
  });
});

describe("findShadowedManagedPins", () => {
  const SHADOW_FILE = [
    `def jaxb_version = "4.0.9"`,
    ``,
    `configurations.all {`,
    `    resolutionStrategy {`,
    `        force "org.glassfish.jaxb:jaxb-core:\${jaxb_version}"`,
    `        force 'com.example:direct:1.2.3'`,
    `        force 'org.low:below-user:2.3.0'`,
    `    }`,
    `}`,
    ``,
    GRADLE_MARKER_BEGIN,
    `dependencies {`,
    `    constraints {`,
    `        implementation('org.glassfish.jaxb:jaxb-core:3.0.2') { because 'CVE-2026-92877' }`,
    `        implementation('com.example:direct:1.2.3') { because 'GHSA-test' }`,
    `        implementation('org.low:below-user:3.0.2') { because 'GHSA-low' }`,
    `    }`,
    `}`,
    `configurations.all {`,
    `    resolutionStrategy {`,
    `        force 'org.glassfish.jaxb:jaxb-core:3.0.2'`,
    `        force 'org.low:below-user:3.0.2'`,
    `    }`,
    `}`,
    GRADLE_MARKER_END,
  ].join("\n");

  it("reports pins the user's own force covers at or above, once per package", () => {
    const shadowed = findShadowedManagedPins(SHADOW_FILE);
    expect(shadowed).toEqual([
      { packageName: "org.glassfish.jaxb:jaxb-core", version: "3.0.2", userVersion: "4.0.9" },
      { packageName: "com.example:direct", version: "1.2.3", userVersion: "1.2.3" },
    ]);
  });

  it("keeps pins above the user's force and skips packages rewritten this run", () => {
    const all = findShadowedManagedPins(SHADOW_FILE);
    expect(all.some(s => s.packageName === "org.low:below-user")).toBe(false);
    const touched = findShadowedManagedPins(SHADOW_FILE, new Set(["org.glassfish.jaxb:jaxb-core"]));
    expect(touched.map(s => s.packageName)).toEqual(["com.example:direct"]);
  });

  it("returns empty when there is no managed block or no user forces", () => {
    expect(findShadowedManagedPins(`dependencies {\n    implementation "a:b:1.0"\n}\n`)).toEqual([]);
    const noForces = SHADOW_FILE.replace(`force "org.glassfish.jaxb:jaxb-core:\${jaxb_version}"`, ``)
      .replace(`force 'com.example:direct:1.2.3'`, ``)
      .replace(`force 'org.low:below-user:2.3.0'`, ``);
    expect(findShadowedManagedPins(noForces)).toEqual([]);
  });
});

describe("applyBumps stale shadow cleanup", () => {
  it("removes a pre-existing managed pin the project's own force already covers, and keeps pins above the user force", () => {
    const file = [
      `def jaxb_version = "4.0.9"`,
      ``,
      `configurations.all {`,
      `    resolutionStrategy {`,
      `        force "org.glassfish.jaxb:jaxb-core:\${jaxb_version}"`,
      `        force 'org.low:below-user:2.3.0'`,
      `    }`,
      `}`,
      ``,
      GRADLE_MARKER_BEGIN,
      `dependencies {`,
      `    constraints {`,
      `        implementation('org.glassfish.jaxb:jaxb-core:3.0.2') { because 'CVE-2026-92877' }`,
      `        implementation('org.low:below-user:3.0.2') { because 'GHSA-low' }`,
      `    }`,
      `}`,
      `configurations.all {`,
      `    resolutionStrategy {`,
      `        force 'org.glassfish.jaxb:jaxb-core:3.0.2'`,
      `        force 'org.low:below-user:3.0.2'`,
      `    }`,
      `}`,
      GRADLE_MARKER_END,
    ].join("\n");
    withTempGradle(file, filePath => {
      const result = applyBumps(filePath, [{
        packageName: "org.apache.tomcat.embed:tomcat-embed-core",
        targetVersion: "11.0.27",
        because: ["CVE-2026-101356"],
      }]);
      expect(result.warnings.some(w => w === "removed stale managed pin org.glassfish.jaxb:jaxb-core@3.0.2 — the project's own resolutionStrategy.force already pins it at 4.0.9")).toBe(true);
      const content = readGradle(filePath);
      expect(content).toContain("org.apache.tomcat.embed:tomcat-embed-core:11.0.27");
      expect(content).not.toContain("jaxb-core:3.0.2");
      expect(content).not.toContain("'org.glassfish.jaxb:jaxb-core:3.0.2'");
      // Pin above the user's own force survives — it enforces a newer fix version.
      expect(content).toContain("org.low:below-user:3.0.2");
    });
  });

  it("when the user's own force is bumped in place, the now-redundant managed pin is cleaned up", () => {
    const file = [
      `configurations.all {`,
      `    resolutionStrategy {`,
      `        force 'com.example:direct:1.2.3'`,
      `    }`,
      `}`,
      ``,
      GRADLE_MARKER_BEGIN,
      `dependencies {`,
      `    constraints {`,
      `        implementation('com.example:direct:1.2.3') { because 'GHSA-test' }`,
      `    }`,
      `}`,
      GRADLE_MARKER_END,
    ].join("\n");
    withTempGradle(file, filePath => {
      const result = applyBumps(filePath, [{
        packageName: "com.example:direct",
        targetVersion: "1.2.4",
        because: ["GHSA-next"],
      }]);
      // The project's own force line is the direct declaration — bumped in place to 1.2.4.
      expect(result.direct).toContain("com.example:direct");
      const content = readGradle(filePath);
      expect(content).toContain(`force 'com.example:direct:1.2.4'`);
      // The managed pin is not rewritten in place by the direct bump (that would misclassify it as
      // "direct"); it stays at 1.2.3, is shadowed by the user's own force (now 1.2.4), and removed.
      expect(result.warnings.some(w => w === "removed stale managed pin com.example:direct@1.2.3 — the project's own resolutionStrategy.force already pins it at 1.2.4")).toBe(true);
      expect(content).not.toContain("com.example:direct:1.2.3");
    });
  });

  it("keeps a protected vulnerability-escape pin even when the project's own force covers it — the forced version is itself affected", () => {
    const file = [
      `def jaxb_version = "4.0.9"`,
      ``,
      `configurations.all {`,
      `    resolutionStrategy {`,
      `        force "org.glassfish.jaxb:jaxb-core:\${jaxb_version}"`,
      `    }`,
      `}`,
      ``,
      GRADLE_MARKER_BEGIN,
      `dependencies {`,
      `    constraints {`,
      `        implementation('org.glassfish.jaxb:jaxb-core:3.0.2') { because 'CVE-2026-92877' }`,
      `    }`,
      `}`,
      `configurations.all {`,
      `    resolutionStrategy {`,
      `        force 'org.glassfish.jaxb:jaxb-core:3.0.2'`,
      `    }`,
      `}`,
      GRADLE_MARKER_END,
    ].join("\n");
    const bomManaged = new Map([["org.glassfish.jaxb:jaxb-core", "4.0.9"]]);
    withTempGradle(file, filePath => {
      // Cleanup-only run: the pin is BOM-stale (3.0.2 <= 4.0.9) AND protected (the BOM-managed
      // version is still vulnerable). The user's own force pins it at 4.0.9 — but that forced
      // version is itself affected, and last resolutionStrategy.force wins: our pin (last in the
      // file) keeps the tree clean. Dropping it would reintroduce the finding.
      const result = applyBumps(filePath, [], [], bomManaged, new Set(["org.glassfish.jaxb:jaxb-core"]));
      expect(result.warnings).toEqual([]);
      const content = readGradle(filePath);
      expect(content).toContain("org.glassfish.jaxb:jaxb-core:3.0.2");
      expect(content).toContain(GRADLE_MARKER_BEGIN);
    });
  });

  it("still removes a non-protected shadowed pin when the project's own force covers it", () => {
    const file = [
      `configurations.all {`,
      `    resolutionStrategy {`,
      `        force 'org.glassfish.jaxb:jaxb-core:4.0.9'`,
      `    }`,
      `}`,
      ``,
      GRADLE_MARKER_BEGIN,
      `dependencies {`,
      `    constraints {`,
      `        implementation('org.glassfish.jaxb:jaxb-core:3.0.2') { because 'CVE-2026-92877' }`,
      `    }`,
      `}`,
      GRADLE_MARKER_END,
    ].join("\n");
    // BOM manages 3.0.1 (below the pin) so the pin is NOT BOM-stale — only the shadow path applies.
    const bomManaged = new Map([["org.glassfish.jaxb:jaxb-core", "3.0.1"]]);
    withTempGradle(file, filePath => {
      // Not protected (the forced version is clean) and shadowed by the user's own force —
      // the explicit user decision governs and the redundant pin goes.
      const result = applyBumps(filePath, [], [], bomManaged);
      expect(result.warnings.some(w => w === "removed stale managed pin org.glassfish.jaxb:jaxb-core@3.0.2 — the project's own resolutionStrategy.force already pins it at 4.0.9")).toBe(true);
      const content = readGradle(filePath);
      expect(content).not.toContain("jaxb-core:3.0.2");
      // The block held only this pin — fully cleaned, so the markers go too (idempotent re-runs).
      expect(content).not.toContain(GRADLE_MARKER_BEGIN);
    });
  });

  it("keeps a protected vulnerability-escape pin when no user force shadows it", () => {
    const file = [
      GRADLE_MARKER_BEGIN,
      `dependencies {`,
      `    constraints {`,
      `        implementation('org.glassfish.jaxb:jaxb-core:3.0.2') { because 'CVE-2026-92877' }`,
      `    }`,
      `}`,
      GRADLE_MARKER_END,
    ].join("\n");
    const bomManaged = new Map([["org.glassfish.jaxb:jaxb-core", "4.0.9"]]);
    withTempGradle(file, filePath => {
      // BOM-stale but protected and not shadowed by any user force — dropping it would reintroduce
      // the finding, so cleanup-only runs leave it alone.
      const result = applyBumps(filePath, [], [], bomManaged, new Set(["org.glassfish.jaxb:jaxb-core"]));
      expect(result.warnings).toEqual([]);
      const content = readGradle(filePath);
      expect(content).toContain("org.glassfish.jaxb:jaxb-core:3.0.2");
      expect(content).toContain(GRADLE_MARKER_BEGIN);
    });
  });
});

describe("applyBumps Spring dependency management", () => {
  const SPRING_DM_BUILD = [
    "plugins {",
    "    id 'java'",
    "    id 'io.spring.dependency-management'",
    "}",
    "",
    "dependencies {",
    "    implementation platform(\"org.glassfish.jersey:jersey-bom:3.1.12-managed\")",
    "}",
  ].join("\n");

  it("pins a transitive fix via dependencyManagement (which beats BOM imports and forces) and stays idempotent", () => {
    const classpath = [{ name: "net.minidev:json-smart", version: "2.6.0" }];
    withTempGradle(SPRING_DM_BUILD, filePath => {
      const bump = {
        packageName: "net.minidev:json-smart",
        targetVersion: "2.6.1",
        because: ["SNYK-JAVA-NETMINIDEV-21715438"],
        installedVersion: "2.6.0",
      };
      const result = applyBumps(filePath, [bump], [], null, undefined, classpath);
      expect(result.constrained).toContain("net.minidev:json-smart");
      let content = readGradle(filePath);
      expect(content).toContain("dependencyManagement {");
      expect(content).toContain("dependency 'net.minidev:json-smart:2.6.1'");
      expect(content).toContain("// SNYK-JAVA-NETMINIDEV-21715438");
      expect(result.warnings.some(w => w.includes("pinned 1 package(s) via dependencyManagement"))).toBe(true);

      // Re-run: the pin already exists — no duplicate entries or advisory comments.
      applyBumps(filePath, [bump], [], null, undefined, classpath);
      content = readGradle(filePath);
      expect(countOccurrences(content, "dependency 'net.minidev:json-smart")).toBe(1);
      expect(countOccurrences(content, "// SNYK-JAVA-NETMINIDEV-21715438")).toBe(1);
      expect(content).toContain("dependency 'net.minidev:json-smart:2.6.1'");
    });
  });

  it("aligns the whole classpath family when a cross-minor fix has same-line siblings", () => {
    const classpath = [
      { name: "org.apache.logging.log4j:log4j-api", version: "2.25.5" },
      { name: "org.apache.logging.log4j:log4j-to-slf4j", version: "2.25.5" },
    ];
    withTempGradle(SPRING_DM_BUILD, filePath => {
      const result = applyBumps(filePath, [{
        packageName: "org.apache.logging.log4j:log4j-api",
        targetVersion: "2.26.1",
        because: ["GHSA-test"],
        installedVersion: "2.25.5",
      }], [], null, undefined, classpath);
      expect(result.constrained).toContain("org.apache.logging.log4j:log4j-api");
      expect(result.constrained).toContain("org.apache.logging.log4j:log4j-to-slf4j");
      const content = readGradle(filePath);
      expect(content).toContain("dependency 'org.apache.logging.log4j:log4j-api:2.26.1'");
      expect(content).toContain("dependency 'org.apache.logging.log4j:log4j-to-slf4j:2.26.1'");
      expect(result.warnings.some(w => w.includes("aligned the whole family"))).toBe(true);
      expect(result.warnings.some(w => w.includes("crosses a minor line"))).toBe(false);
    });
  });

  it("pins a cross-minor fix when the classpath shows no same-line sibling", () => {
    const classpath = [{ name: "org.ow2.asm:asm", version: "9.7.1" }];
    withTempGradle(SPRING_DM_BUILD, filePath => {
      const result = applyBumps(filePath, [{
        packageName: "org.ow2.asm:asm",
        targetVersion: "9.11",
        because: ["SNYK-JAVA-ORGOW2ASM-21715452"],
        installedVersion: "9.7.1",
      }], [], null, undefined, classpath);
      expect(result.constrained).toContain("org.ow2.asm:asm");
      expect(readGradle(filePath)).toContain("dependency 'org.ow2.asm:asm:9.11'");
      expect(result.warnings.some(w => w.includes("crosses a minor line"))).toBe(false);
    });
  });

  it("aligns the whole classpath family on non-Spring-DM projects too (managed pins + forces, no dependencyManagement block)", () => {
    const build = [
      "plugins {",
      "    id 'java'",
      "}",
      "",
      "dependencies {",
      "    implementation platform(\"org.glassfish.jersey:jersey-bom:3.1.12-managed\")",
      "}",
    ].join("\n");
    const classpath = [
      { name: "org.apache.logging.log4j:log4j-api", version: "2.25.5" },
      { name: "org.apache.logging.log4j:log4j-to-slf4j", version: "2.25.5" },
    ];
    withTempGradle(build, filePath => {
      const result = applyBumps(filePath, [{
        packageName: "org.apache.logging.log4j:log4j-api",
        targetVersion: "2.26.1",
        because: ["GHSA-test"],
        installedVersion: "2.25.5",
      }], [], null, undefined, classpath);
      expect(result.constrained).toContain("org.apache.logging.log4j:log4j-api");
      expect(result.constrained).toContain("org.apache.logging.log4j:log4j-to-slf4j");
      const content = readGradle(filePath);
      // No dependencyManagement extension on this build — alignment rides on managed pins + forces.
      expect(content).not.toContain("dependencyManagement {");
      expect(content).toContain("org.apache.logging.log4j:log4j-to-slf4j:2.26.1");
      expect(result.warnings.some(w => w.includes("aligned the whole family"))).toBe(true);
      expect(result.warnings.some(w => w.includes("crosses a minor line"))).toBe(false);
    });
  });

  it("skips an aligned family member whose target version is not published (predicate gate)", () => {
    const build = [
      "plugins {",
      "    id 'java'",
      "}",
      "",
      "dependencies {",
      "    implementation platform(\"org.glassfish.jersey:jersey-bom:3.1.12-managed\")",
      "}",
    ].join("\n");
    const classpath = [
      { name: "org.apache.logging.log4j:log4j-api", version: "2.25.5" },
      { name: "org.apache.logging.log4j:log4j-to-slf4j", version: "2.25.5" },
    ];
    withTempGradle(build, filePath => {
      const result = applyBumps(filePath, [{
        packageName: "org.apache.logging.log4j:log4j-api",
        targetVersion: "2.26.1",
        because: ["GHSA-test"],
        installedVersion: "2.25.5",
      }], [], null, undefined, classpath, name => (name === "org.apache.logging.log4j:log4j-to-slf4j" ? false : true));
      // An unpublished sibling blocks the whole co-versioned move.
      expect(result.constrained).not.toContain("org.apache.logging.log4j:log4j-api");
      expect(result.constrained).not.toContain("org.apache.logging.log4j:log4j-to-slf4j");
      const content = readGradle(filePath);
      expect(content).not.toContain("log4j-api:2.26.1");
      expect(content).not.toContain("log4j-to-slf4j");
      expect(result.warnings.some(w => w.includes("blocked") && w.includes("log4j-to-slf4j"))).toBe(true);
    });
  });

  it("bumps the Spring Boot platform instead of pinning spring-web", () => {
    withTempGradle(
      'dependencies {\n    implementation platform("org.springframework.boot:spring-boot-dependencies:3.2.5")\n}',
      filePath => {
        const result = applyBumps(filePath, [{
          packageName: "org.springframework:spring-web",
          targetVersion: "6.2.0",
          because: ["GHSA-test"],
          installedVersion: "6.1.5",
        }], [], null, undefined, undefined, undefined, {
          group: "org.springframework.boot",
          artifact: "spring-boot-dependencies",
          fromVersion: "3.2.5",
          toVersion: "3.2.6",
          coveredPackages: ["org.springframework:spring-web"],
        });
        const content = readGradle(filePath);
        expect(content).toContain("spring-boot-dependencies:3.2.6");
        expect(content).not.toContain("spring-web");
        expect(result.constrained).not.toContain("org.springframework:spring-web");
        expect(result.warnings.some(w => w.includes("3.2.5 → 3.2.6"))).toBe(true);
      },
    );
  });

  it("aligns a direct Jetty declaration with its classpath sibling", () => {
    const build = [
      "dependencies {",
      "    implementation \"org.eclipse.jetty:jetty-server:12.0.1\"",
      "    implementation \"org.eclipse.jetty:jetty-http:12.0.1\"",
      "}",
    ].join("\n");
    const classpath = [
      { name: "org.eclipse.jetty:jetty-server", version: "12.0.1" },
      { name: "org.eclipse.jetty:jetty-http", version: "12.0.1" },
    ];
    withTempGradle(build, filePath => {
      const result = applyBumps(filePath, [{
        packageName: "org.eclipse.jetty:jetty-server",
        targetVersion: "12.0.8",
        because: ["GHSA-test"],
        installedVersion: "12.0.1",
      }], [], null, undefined, classpath);
      const content = readGradle(filePath);
      expect(content).toContain("org.eclipse.jetty:jetty-server:12.0.8");
      expect(content).toContain("org.eclipse.jetty:jetty-http:12.0.8");
      expect(result.warnings.some(w => w.includes("aligned the whole family"))).toBe(true);
    });
  });

  it("does not render dependencyManagement when only the Spring Boot plugin is applied", () => {
    const build = [
      "plugins {",
      "    id 'java'",
      "    id 'org.springframework.boot' version '3.2.5'",
      "}",
      "",
      "dependencies {",
      "    implementation platform(\"org.glassfish.jersey:jersey-bom:3.1.12-managed\")",
      "}",
    ].join("\n");
    withTempGradle(build, filePath => {
      const result = applyBumps(filePath, [{
        packageName: "net.minidev:json-smart",
        targetVersion: "2.6.1",
        because: ["SNYK-JAVA-NETMINIDEV-21715438"],
        installedVersion: "2.6.0",
      }], [], null, undefined, [{ name: "net.minidev:json-smart", version: "2.6.0" }]);
      const content = readGradle(filePath);
      // The Boot plugin does not provide the dependencyManagement extension — a block here breaks the build.
      expect(content).not.toContain("dependencyManagement {");
      expect(result.constrained).toContain("net.minidev:json-smart");
      expect(content).toContain("net.minidev:json-smart:2.6.1");
    });
  });

  it("detects the Spring dependency-management plugin only when explicitly applied", () => {
    expect(hasSpringDependencyManagement("plugins {\n    id 'org.springframework.boot' version '3.2.5'\n}")).toBe(false);
    expect(hasSpringDependencyManagement("plugins {\n    id 'io.spring.dependency-management'\n}")).toBe(true);
    expect(hasSpringDependencyManagement("apply plugin: 'org.springframework.boot'")).toBe(false);
  });

  it("predicts the superset of family-alignment checks before applying", () => {
    const bumps = [{ packageName: "org.apache.logging.log4j:log4j-api", targetVersion: "2.26.1", because: ["GHSA-test"], installedVersion: "2.25.5" }];
    const classpath = [
      { name: "org.apache.logging.log4j:log4j-to-slf4j", version: "2.25.5" },
      { name: "org.apache.logging.log4j:log4j-core", version: "2.26.1" },
      { name: "com.google.guava:guava", version: "33.0.0-jre" },
    ];
    expect(predictAlignedChecks(bumps, classpath)).toEqual([
      { name: "org.apache.logging.log4j:log4j-to-slf4j", version: "2.26.1" },
    ]);
    expect(predictAlignedChecks(bumps, null)).toEqual([]);
  });

  it("does not render dependencyManagement for a bare boot-starter dependency (no extension applied)", () => {
    const build = [
      "plugins {",
      "    id 'java'",
      "}",
      "",
      "dependencies {",
      "    implementation platform(\"org.glassfish.jersey:jersey-bom:3.1.12-managed\")",
      "    implementation 'org.springframework.boot:spring-boot-starter-web:3.4.0'",
      "}",
    ].join("\n");
    withTempGradle(build, filePath => {
      const result = applyBumps(filePath, [{
        packageName: "net.minidev:json-smart",
        targetVersion: "2.6.1",
        because: ["SNYK-JAVA-NETMINIDEV-21715438"],
        installedVersion: "2.6.0",
      }], [], null, undefined, [{ name: "net.minidev:json-smart", version: "2.6.0" }]);
      const content = readGradle(filePath);
      expect(content).not.toContain("dependencyManagement {");
      expect(result.constrained).toContain("net.minidev:json-smart");
    });
  });

  it("credits a dependencyManagement pin written this run even when a managed constraint already sits at the target", () => {
    // Leftover from an earlier run: the constraints block pins json-smart at the fix version, but
    // no dependencyManagement pin exists — on Spring DM projects only the DM pin is effective.
    const build = [
      SPRING_DM_BUILD,
      "",
      "// auto-bumper:begin managed constraints (auto-generated, do not edit)",
      "dependencies {",
      "    constraints {",
      "        implementation('net.minidev:json-smart:2.6.1') { because 'SNYK-JAVA-NETMINIDEV-21715438' }",
      "    }",
      "}",
      "// auto-bumper:end",
    ].join("\n");
    withTempGradle(build, filePath => {
      const result = applyBumps(filePath, [{
        packageName: "net.minidev:json-smart",
        targetVersion: "2.6.1",
        because: ["SNYK-JAVA-NETMINIDEV-21715438"],
        installedVersion: "2.6.0",
      }], [], null, undefined, [{ name: "net.minidev:json-smart", version: "2.6.0" }]);
      expect(result.constrained).toContain("net.minidev:json-smart");
      expect(result.appliedTargets?.["net.minidev:json-smart"]).toBe("2.6.1");
      const content = readGradle(filePath);
      expect(content).toContain("dependency 'net.minidev:json-smart:2.6.1'");
      expect(countOccurrences(content, "implementation('net.minidev:json-smart")).toBe(1);
    });
  });

  it("re-bumps an already-pinned transitive dependency through the managed blocks without misclassifying it as direct", () => {
    // State after a first run: constraint + force + DM pin all at 9.11, no direct declaration.
    const build = [
      SPRING_DM_BUILD,
      "",
      "// auto-bumper:begin managed constraints (auto-generated, do not edit)",
      "dependencies {",
      "    constraints {",
      "        implementation('org.ow2.asm:asm:9.11') { because 'SNYK-JAVA-ORGOW2ASM-21715452' }",
      "    }",
      "}",
      "configurations.all {",
      "    resolutionStrategy {",
      "        force 'org.ow2.asm:asm:9.11'",
      "    }",
      "}",
      "dependencyManagement {",
      "    dependencies {",
      "        // SNYK-JAVA-ORGOW2ASM-21715452",
      "        dependency 'org.ow2.asm:asm:9.11'",
      "    }",
      "}",
      "// auto-bumper:end",
    ].join("\n");
    withTempGradle(build, filePath => {
      const result = applyBumps(filePath, [{
        packageName: "org.ow2.asm:asm",
        targetVersion: "9.11.1",
        because: ["SNYK-JAVA-ORGOW2ASM-21715452"],
        installedVersion: "9.11",
      }], [], null, undefined, [{ name: "org.ow2.asm:asm", version: "9.11" }]);
      expect(result.direct).not.toContain("org.ow2.asm:asm");
      expect(result.constrained).toContain("org.ow2.asm:asm");
      const content = readGradle(filePath);
      expect(countOccurrences(content, "implementation('org.ow2.asm:asm:9.11.1')")).toBe(1);
      expect(countOccurrences(content, "force 'org.ow2.asm:asm:9.11.1'")).toBe(1);
      expect(countOccurrences(content, "dependency 'org.ow2.asm:asm:9.11.1'")).toBe(1);
      expect(content).not.toContain("'org.ow2.asm:asm:9.11'");
      expect(countOccurrences(content, "// SNYK-JAVA-ORGOW2ASM-21715452")).toBe(1);
    });
  });
});

describe("legacy managed-block brands", () => {
  it("consolidates a pre-existing auto-depender block with the current one into a single canonical block", () => {
    const build = [
      "plugins { id 'java' }",
      "",
      AUTO_DEPENDER_GRADLE_MARKER_BEGIN,
      "dependencies {",
      "    constraints {",
      "        implementation('ch.qos.logback:logback-classic:1.6.5') { because 'CVE-2026-104721' }",
      "    }",
      "}",
      "configurations.all {",
      "    resolutionStrategy {",
      "        force 'ch.qos.logback:logback-classic:1.6.5'",
      "    }",
      "}",
      AUTO_DEPENDER_GRADLE_MARKER_END,
      "",
      GRADLE_MARKER_BEGIN,
      "dependencies {",
      "    constraints {",
      "        implementation('org.glassfish.jaxb:jaxb-core:3.0.2') { because 'CVE-2026-92877' }",
      "    }",
      "}",
      GRADLE_MARKER_END,
    ].join("\n");
    withTempGradle(build, filePath => {
      applyBumps(filePath, [{
        packageName: "org.objenesis:objenesis",
        targetVersion: "3.6",
        because: ["CVE-2026-116486"],
      }]);
      const content = readGradle(filePath);
      expect(countOccurrences(content, GRADLE_MARKER_BEGIN)).toBe(1);
      expect(content).not.toContain(AUTO_DEPENDER_GRADLE_MARKER_BEGIN);
      expect(content).toContain("implementation('ch.qos.logback:logback-classic:1.6.5')");
      expect(content).toContain("implementation('org.glassfish.jaxb:jaxb-core:3.0.2')");
      expect(content).toContain("implementation('org.objenesis:objenesis:3.6')");
      expect(content).toContain("force 'ch.qos.logback:logback-classic:1.6.5'");
    });
  });

  it("keeps the canonical block's version when both blocks pin the same package", () => {
    const build = [
      AUTO_DEPENDER_GRADLE_MARKER_BEGIN,
      "dependencies {",
      "    constraints {",
      "        implementation('com.example:lib:1.0.0') { because 'CVE-OLD' }",
      "    }",
      "}",
      AUTO_DEPENDER_GRADLE_MARKER_END,
      "",
      GRADLE_MARKER_BEGIN,
      "dependencies {",
      "    constraints {",
      "        implementation('com.example:lib:1.2.0') { because 'CVE-NEW' }",
      "    }",
      "}",
      GRADLE_MARKER_END,
    ].join("\n");
    withTempGradle(build, filePath => {
      applyBumps(filePath, [{
        packageName: "com.other:tool",
        targetVersion: "2.0.0",
        because: ["CVE-X"],
      }]);
      const content = readGradle(filePath);
      expect(countOccurrences(content, GRADLE_MARKER_BEGIN)).toBe(1);
      expect(content).toContain("implementation('com.example:lib:1.2.0')");
      expect(content).not.toContain(":1.0.0'");
    });
  });

  it("extends an auto-depender-only block in place and migrates it to the canonical markers", () => {
    const build = [
      "plugins { id 'java' }",
      "",
      AUTO_DEPENDER_GRADLE_MARKER_BEGIN,
      "dependencies {",
      "    constraints {",
      "        implementation('org.postgresql:postgresql:42.7.14') { because 'CVE-DB' }",
      "    }",
      "}",
      AUTO_DEPENDER_GRADLE_MARKER_END,
    ].join("\n");
    withTempGradle(build, filePath => {
      applyBumps(filePath, [{
        packageName: "org.objenesis:objenesis",
        targetVersion: "3.6",
        because: ["CVE-2026-116486"],
      }]);
      const content = readGradle(filePath);
      expect(countOccurrences(content, GRADLE_MARKER_BEGIN)).toBe(1);
      expect(content).not.toContain(AUTO_DEPENDER_GRADLE_MARKER_BEGIN);
      expect(content).toContain("implementation('org.postgresql:postgresql:42.7.14')");
      expect(content).toContain("implementation('org.objenesis:objenesis:3.6')");
    });
  });

  it("parseUserForces skips forces inside an auto-depender block", () => {
    const content = [
      AUTO_DEPENDER_GRADLE_MARKER_BEGIN,
      "configurations.all {",
      "    resolutionStrategy {",
      "        force 'ch.qos.logback:logback-classic:1.6.5'",
      "    }",
      "}",
      AUTO_DEPENDER_GRADLE_MARKER_END,
      "",
      "configurations.all {",
      "    resolutionStrategy {",
      "        force 'org.postgresql:postgresql:42.7.9'",
      "    }",
      "}",
    ].join("\n");
    const forces = parseUserForces(content);
    expect(forces.get("org.postgresql:postgresql")).toBe("42.7.9");
    expect(forces.has("ch.qos.logback:logback-classic")).toBe(false);
  });

  it("findStaleManagedPins reports stale pins inside an auto-depender block", () => {
    const content = [
      AUTO_DEPENDER_GRADLE_MARKER_BEGIN,
      "dependencies {",
      "    constraints {",
      "        implementation('ch.qos.logback:logback-classic:1.3.0') { because 'CVE-OLD' }",
      "    }",
      "}",
      AUTO_DEPENDER_GRADLE_MARKER_END,
    ].join("\n");
    const stale = findStaleManagedPins(content, new Map([["ch.qos.logback:logback-classic", "1.6.5"]]));
    expect(stale).toEqual([{ packageName: "ch.qos.logback:logback-classic", version: "1.3.0", bomVersion: "1.6.5" }]);
  });

  it("drops a pin and a marked direct declaration already covered by an imported BOM version", () => {
    const build = [
      'def springCoreVersion = "7.0.11" // auto-bumper',
      'def guavaVersion = "33.7.2-jre" // auto-bumper',
      "",
      "dependencies {",
      '    implementation(enforcedPlatform("org.springframework.boot:spring-boot-dependencies:4.1.3"))',
      '    implementation("org.springframework:spring-core:${springCoreVersion}") // auto-bumper',
      '    implementation("com.google.guava:guava:${guavaVersion}") // auto-bumper',
      "}",
      "",
      GRADLE_MARKER_BEGIN,
      "dependencies {",
      "    constraints {",
      "        implementation(\"org.springframework:spring-core:${springCoreVersion}\") { because 'family alignment with spring-framework' }",
      "        implementation(\"com.google.guava:guava:${guavaVersion}\") { because 'CVE-2026-102554' }",
      "    }",
      "}",
      "configurations.all {",
      "    resolutionStrategy {",
      "        force \"org.springframework:spring-core:${springCoreVersion}\"",
      "        force \"com.google.guava:guava:${guavaVersion}\"",
      "    }",
      "}",
      GRADLE_MARKER_END,
    ].join("\n");
    const bom = new Map([["org.springframework:spring-core", "7.0.11"]]);
    withTempGradle(build, filePath => {
      applyBumps(filePath, [], [], bom);
      const content = readGradle(filePath);
      expect(content).not.toContain("spring-core");
      expect(content).not.toContain("springCoreVersion");
      expect(content).toContain("com.google.guava:guava");
      expect(content).toContain("guavaVersion");
    });
    const kept = removeCoveredAutoBumperDecls(build, bom);
    expect(kept.removed).toEqual(["org.springframework:spring-core"]);
    expect(kept.content).toContain("guava");
  });

  it("does not fan a covered Spring fix out into a family constraint block", () => {
    withTempGradle(
      [
        'def springboot_version = "4.1.3"',
        'plugins { id "org.springframework.boot" version "4.1.3" }',
        "dependencies {",
        '    implementation (enforcedPlatform("org.springframework.boot:spring-boot-dependencies:" + springboot_version))',
        "}",
      ].join("\n"),
      filePath => {
        const bom = new Map([
          ["org.springframework:spring-web", "7.0.11"],
          ["org.springframework:spring-core", "7.0.11"],
          ["org.springframework:spring-aop", "7.0.11"],
          ["org.springframework:spring-beans", "7.0.11"],
        ]);
        const classpath = ["spring-web", "spring-core", "spring-aop", "spring-beans"].map(artifact => ({
          name: `org.springframework:${artifact}`,
          version: "7.0.5",
          configurations: ["runtimeClasspath"],
        }));
        const result = applyBumps(filePath, [{
          packageName: "org.springframework:spring-web",
          targetVersion: "7.0.11",
          because: ["CVE-test"],
          installedVersion: "7.0.5",
        }], [], bom, undefined, classpath);
        const content = readGradle(filePath);
        expect(result.constrained).toEqual([]);
        expect(content).not.toContain("constraints");
        expect(content).not.toContain("org.springframework:spring-");
      },
    );
  });

  it("does not pin a bump the BOM already manages", () => {
    withTempGradle(
      `dependencies {
    implementation(enforcedPlatform("org.springframework.boot:spring-boot-dependencies:4.1.3"))
}`,
      filePath => {
        const result = applyBumps(filePath, [{
          packageName: "org.springframework:spring-core",
          targetVersion: "7.0.11",
          because: ["CVE-test"],
          installedVersion: "7.0.5",
        }], [], new Map([["org.springframework:spring-core", "7.0.11"]]));
        expect(result.constrained).not.toContain("org.springframework:spring-core");
        expect(readGradle(filePath)).not.toContain("spring-core");
      },
    );
  });

  it("removeManagedPin clears a package from every managed block", () => {
    const build = [
      AUTO_DEPENDER_GRADLE_MARKER_BEGIN,
      "dependencies {",
      "    constraints {",
      "        implementation('org.ow2.asm:asm:9.10') { because 'CVE-A' }",
      "        implementation('com.example:keep:2.0.0')",
      "    }",
      "}",
      AUTO_DEPENDER_GRADLE_MARKER_END,
      "",
      GRADLE_MARKER_BEGIN,
      "dependencies {",
      "    constraints {",
      "        implementation('org.ow2.asm:asm:9.11') { because 'CVE-B' }",
      "    }",
      "}",
      GRADLE_MARKER_END,
    ].join("\n");
    withTempGradle(build, filePath => {
      expect(removeManagedPin(filePath, "org.ow2.asm:asm")).toBe(true);
      const content = readGradle(filePath);
      expect(content).not.toContain("org.ow2.asm:asm");
      expect(content).toContain("implementation('com.example:keep:2.0.0')");
    });
  });
});

describe("usesMavenPublish", () => {
  it("detects the maven-publish plugin and publishing blocks", () => {
    expect(usesMavenPublish("plugins {\n    id 'java-library'\n    id 'maven-publish'\n}\n")).toBe(true);
    expect(usesMavenPublish("apply plugin: 'maven-publish'\n")).toBe(true);
    expect(usesMavenPublish("publishing {\n    publications {\n        mavenJava(MavenPublication)\n    }\n}\n")).toBe(true);
  });

  it("does not detect plain library projects", () => {
    expect(usesMavenPublish("plugins {\n    id 'java-library'\n}\ndependencies {\n    implementation 'org.slf4j:slf4j-api:2.0.16'\n}\n")).toBe(false);
  });
});

describe("upsertPublishedPomDecls", () => {
  const PINS = [
    { packageName: "com.fasterxml.jackson.core:jackson-core", targetVersion: "2.22.4" },
    { packageName: "tools.jackson.core:jackson-core", targetVersion: "3.1.8" },
  ];
  const RUNTIME = new Set(["com.fasterxml.jackson.core:jackson-core", "tools.jackson.core:jackson-core"]);

  it("inserts def + implementation variable pairs into the first dependencies block, sorted by coordinate", () => {
    const content = "plugins {\n    id 'java-library'\n}\ndependencies {\n    implementation('org.slf4j:slf4j-api:2.0.16')\n}\n";
    const { content: out, declared } = upsertPublishedPomDecls(content, PINS, RUNTIME, false);
    expect(declared).toEqual(["com.fasterxml.jackson.core:jackson-core", "tools.jackson.core:jackson-core"]);
    // Per-entry version variables, def directly above its implementation line.
    expect(out).toContain(
      '    def jacksonCoreVersion = "2.22.4" // auto-bumper\n' +
        '    implementation("com.fasterxml.jackson.core:jackson-core:${jacksonCoreVersion}") // auto-bumper',
    );
    // Same artifact name under a different group gets a disambiguated variable.
    expect(out).toContain(
      '    def coreJacksonCoreVersion = "3.1.8" // auto-bumper\n' +
        '    implementation("tools.jackson.core:jackson-core:${coreJacksonCoreVersion}") // auto-bumper',
    );
    // Sorted insertion keeps the coordinate order stable across runs.
    expect(out.indexOf("com.fasterxml")).toBeLessThan(out.indexOf("tools.jackson"));
    // The user line is untouched.
    expect(out).toContain("implementation('org.slf4j:slf4j-api:2.0.16')");
  });

  it("is idempotent on a second run", () => {
    const content = "dependencies {\n    implementation('org.slf4j:slf4j-api:2.0.16')\n}\n";
    const first = upsertPublishedPomDecls(content, PINS, RUNTIME, false).content;
    const second = upsertPublishedPomDecls(first, PINS, RUNTIME, false);
    expect(second.content).toBe(first);
    // Nothing was written on the second run — no credit.
    expect(second.declared).toEqual([]);
  });

  it("converges our own legacy marked line to the variable pair when the target moves", () => {
    const content = "dependencies {\n    implementation('com.fasterxml.jackson.core:jackson-core:2.22.4') // auto-bumper\n}\n";
    const { content: out, declared } = upsertPublishedPomDecls(content, [{ packageName: "com.fasterxml.jackson.core:jackson-core", targetVersion: "2.23.0" }], RUNTIME, false);
    expect(declared).toEqual(["com.fasterxml.jackson.core:jackson-core"]);
    expect(out).toContain('def jacksonCoreVersion = "2.23.0" // auto-bumper');
    expect(out).toContain('implementation("com.fasterxml.jackson.core:jackson-core:${jacksonCoreVersion}") // auto-bumper');
    expect(out.match(/jackson-core/g)!.length).toBe(1);
  });

  it("never touches a user-declared coordinate", () => {
    const content = "dependencies {\n    implementation('com.fasterxml.jackson.core:jackson-core:2.9.0')\n}\n";
    const { content: out, declared } = upsertPublishedPomDecls(content, PINS, RUNTIME, false);
    expect(declared).toEqual(["tools.jackson.core:jackson-core"]);
    // The user line stays as-is and no second declaration is added for that coordinate…
    expect(out).toContain("implementation('com.fasterxml.jackson.core:jackson-core:2.9.0')\n");
    expect(out.match(/com\.fasterxml\.jackson\.core:jackson-core/g)!.length).toBe(1);
    // …while the undeclared sibling pin is still declared for the published POM.
    expect(out).toContain('def jacksonCoreVersion = "3.1.8" // auto-bumper');
    expect(out).toContain('implementation("tools.jackson.core:jackson-core:${jacksonCoreVersion}") // auto-bumper');
  });

  it("skips packages that are not on the runtime classpath", () => {
    const content = "dependencies {\n}\n";
    const { content: out } = upsertPublishedPomDecls(content, PINS, new Set(["com.fasterxml.jackson.core:jackson-core"]), false);
    expect(out).toContain('def jacksonCoreVersion = "2.22.4" // auto-bumper');
    expect(out).toContain('implementation("com.fasterxml.jackson.core:jackson-core:${jacksonCoreVersion}") // auto-bumper');
    expect(out).not.toContain("tools.jackson");
  });

  it("leaves content unchanged when there is no dependencies block", () => {
    const content = "plugins {\n    id 'java-library'\n}\n";
    const r = upsertPublishedPomDecls(content, PINS, RUNTIME, false);
    expect(r.content).toBe(content);
    expect(r.declared).toEqual([]);
  });

  it("uses double quotes and val in Kotlin DSL files", () => {
    const content = "dependencies {\n}\n";
    const { content: out } = upsertPublishedPomDecls(content, PINS.slice(0, 1), RUNTIME, true);
    expect(out).toContain('val jacksonCoreVersion = "2.22.4" // auto-bumper');
    expect(out).toContain('implementation("com.fasterxml.jackson.core:jackson-core:${jacksonCoreVersion}") // auto-bumper');
  });

  it("fresh insert writes an exact def + implementation pair with 4-space indent", () => {
    const content = "dependencies {\n}\n";
    const { content: out } = upsertPublishedPomDecls(content, PINS.slice(0, 1), RUNTIME, false);
    expect(out).toBe([
      "dependencies {",
      '    def jacksonCoreVersion = "2.22.4" // auto-bumper',
      '    implementation("com.fasterxml.jackson.core:jackson-core:${jacksonCoreVersion}") // auto-bumper',
      "}",
      "",
    ].join("\n"));
  });

  it("re-bump of a variable-form pair updates only the def version", () => {
    const content = [
      "dependencies {",
      '    def jacksonCoreVersion = "2.22.4" // auto-bumper',
      '    implementation("com.fasterxml.jackson.core:jackson-core:${jacksonCoreVersion}") // auto-bumper',
      "}",
      "",
    ].join("\n");
    const { content: out, declared } = upsertPublishedPomDecls(content, [{ packageName: "com.fasterxml.jackson.core:jackson-core", targetVersion: "2.23.0" }], RUNTIME, false);
    expect(declared).toEqual(["com.fasterxml.jackson.core:jackson-core"]);
    // Byte-identical except for the def version — the implementation line is never rewritten.
    expect(out).toBe(content.replace('def jacksonCoreVersion = "2.22.4"', 'def jacksonCoreVersion = "2.23.0"'));
    const again = upsertPublishedPomDecls(out, [{ packageName: "com.fasterxml.jackson.core:jackson-core", targetVersion: "2.23.0" }], RUNTIME, false);
    expect(again.content).toBe(out);
    expect(again.declared).toEqual([]);
  });

  it("fresh insert places the def in the top-level version block and a single impl line in dependencies{}", () => {
    const content = [
      "plugins {",
      "    id 'java-library'",
      "}",
      "",
      'def slf4j_version = "2.0.16"',
      "// Jackson stays on the 2.x line for annotations",
      'def jackson_annotations_version = "2.21"',
      "",
      "dependencies {",
      "    implementation 'org.slf4j:slf4j-api:' + slf4j_version",
      "}",
      "",
    ].join("\n");
    const { content: out, declared } = upsertPublishedPomDecls(content, PINS, RUNTIME, false);
    expect(declared).toEqual(["com.fasterxml.jackson.core:jackson-core", "tools.jackson.core:jackson-core"]);
    // Both defs land at column 0 right after the last variable line of the block — comment lines
    // do not break the run — and dependencies{} carries one impl line per coordinate.
    const expected = [
      "plugins {",
      "    id 'java-library'",
      "}",
      "",
      'def slf4j_version = "2.0.16"',
      "// Jackson stays on the 2.x line for annotations",
      'def jackson_annotations_version = "2.21"',
      'def jacksonCoreVersion = "2.22.4" // auto-bumper',
      'def coreJacksonCoreVersion = "3.1.8" // auto-bumper',
      "",
      "dependencies {",
      "    implementation 'org.slf4j:slf4j-api:' + slf4j_version",
      '    implementation("com.fasterxml.jackson.core:jackson-core:${jacksonCoreVersion}") // auto-bumper',
      '    implementation("tools.jackson.core:jackson-core:${coreJacksonCoreVersion}") // auto-bumper',
      "}",
      "",
    ].join("\n");
    expect(out).toBe(expected);
  });

  it("inserts implementation lines before the testImplementation section and keeps its comment", () => {
    const content = [
      'def slf4j_version = "2.0.16"',
      "",
      "dependencies {",
      "    implementation 'org.slf4j:slf4j-api:' + slf4j_version",
      "",
      "    // Snapshot testing",
      "    testImplementation(",
      '            "io.github.origin-energy:java-snapshot-testing-junit5:${jackson_snapshot}"',
      "    ),",
      "}",
      "",
    ].join("\n");
    const { content: out, declared } = upsertPublishedPomDecls(content, PINS, RUNTIME, false);
    expect(declared).toEqual(["com.fasterxml.jackson.core:jackson-core", "tools.jackson.core:jackson-core"]);
    const expected = [
      'def slf4j_version = "2.0.16"',
      'def jacksonCoreVersion = "2.22.4" // auto-bumper',
      'def coreJacksonCoreVersion = "3.1.8" // auto-bumper',
      "",
      "dependencies {",
      "    implementation 'org.slf4j:slf4j-api:' + slf4j_version",
      '    implementation("com.fasterxml.jackson.core:jackson-core:${jacksonCoreVersion}") // auto-bumper',
      '    implementation("tools.jackson.core:jackson-core:${coreJacksonCoreVersion}") // auto-bumper',
      "",
      "    // Snapshot testing",
      "    testImplementation(",
      '            "io.github.origin-energy:java-snapshot-testing-junit5:${jackson_snapshot}"',
      "    ),",
      "}",
      "",
    ].join("\n");
    expect(out).toBe(expected);
  });

  it("inserts the implementation pair before the first test configuration", () => {
    const content = [
      "dependencies {",
      "    implementation 'org.slf4j:slf4j-api:2.0.16'",
      "    testRuntimeOnly 'org.junit.platform:junit-platform-launcher:1.11.4'",
      "    testImplementation 'org.junit.jupiter:junit-jupiter:5.11.4'",
      "}",
      "",
    ].join("\n");
    const { content: out } = upsertPublishedPomDecls(content, PINS.slice(0, 1), RUNTIME, false);
    const expected = [
      "dependencies {",
      "    implementation 'org.slf4j:slf4j-api:2.0.16'",
      '    def jacksonCoreVersion = "2.22.4" // auto-bumper',
      '    implementation("com.fasterxml.jackson.core:jackson-core:${jacksonCoreVersion}") // auto-bumper',
      "    testRuntimeOnly 'org.junit.platform:junit-platform-launcher:1.11.4'",
      "    testImplementation 'org.junit.jupiter:junit-jupiter:5.11.4'",
      "}",
      "",
    ].join("\n");
    expect(out).toBe(expected);
  });

  it("re-bump finds the managed def in the top-level version block, not just above the impl", () => {
    const content = [
      'def jacksonCoreVersion = "2.22.4" // auto-bumper',
      "",
      "dependencies {",
      '    implementation("com.fasterxml.jackson.core:jackson-core:${jacksonCoreVersion}") // auto-bumper',
      "}",
      "",
    ].join("\n");
    const { content: out, declared } = upsertPublishedPomDecls(content, [{ packageName: "com.fasterxml.jackson.core:jackson-core", targetVersion: "2.23.0" }], RUNTIME, false);
    expect(declared).toEqual(["com.fasterxml.jackson.core:jackson-core"]);
    // Byte-identical except for the def version — the implementation line is never rewritten.
    expect(out).toBe(content.replace('def jacksonCoreVersion = "2.22.4"', 'def jacksonCoreVersion = "2.23.0"'));
    const again = upsertPublishedPomDecls(out, [{ packageName: "com.fasterxml.jackson.core:jackson-core", targetVersion: "2.23.0" }], RUNTIME, false);
    expect(again.content).toBe(out);
    expect(again.declared).toEqual([]);
  });

  it("fresh insert uses val at column 0 for Kotlin DSL files with a version block", () => {
    const content = 'val slf4j_version = "2.0.16"\n\ndependencies {\n}\n';
    const { content: out } = upsertPublishedPomDecls(content, PINS.slice(0, 1), RUNTIME, true);
    expect(out).toContain('val jacksonCoreVersion = "2.22.4" // auto-bumper\n');
    expect(out).toContain('    implementation("com.fasterxml.jackson.core:jackson-core:${jacksonCoreVersion}") // auto-bumper');
  });

  it("normalizeManagedDeclLines migrates interleaved pairs into the top-level version block", () => {
    const content = [
      'def slf4j_version = "2.0.16"',
      "",
      "dependencies {",
      '    def jacksonCoreVersion = "2.22.4" // auto-bumper',
      '    implementation("com.fasterxml.jackson.core:jackson-core:${jacksonCoreVersion}") // auto-bumper',
      "}",
      "",
    ].join("\n");
    const first = normalizeManagedDeclLines(content, false);
    expect(first.changed).toBe(true);
    const expected = [
      'def slf4j_version = "2.0.16"',
      'def jacksonCoreVersion = "2.22.4" // auto-bumper',
      "",
      "dependencies {",
      '    implementation("com.fasterxml.jackson.core:jackson-core:${jacksonCoreVersion}") // auto-bumper',
      "}",
      "",
    ].join("\n");
    expect(first.content).toBe(expected);
    const second = normalizeManagedDeclLines(first.content, false);
    expect(second.changed).toBe(false);
    expect(second.content).toBe(first.content);
  });

  it("normalizeManagedDeclLines puts legacy lines' defs into the top-level version block", () => {
    const content = [
      'def slf4j_version = "2.0.16"',
      "",
      "dependencies {",
      "    implementation('com.fasterxml.jackson.core:jackson-core:2.22.4') // auto-bumper",
      "}",
      "",
    ].join("\n");
    const first = normalizeManagedDeclLines(content, false);
    expect(first.changed).toBe(true);
    const expected = [
      'def slf4j_version = "2.0.16"',
      'def jacksonCoreVersion = "2.22.4" // auto-bumper',
      "",
      "dependencies {",
      '    implementation("com.fasterxml.jackson.core:jackson-core:${jacksonCoreVersion}") // auto-bumper',
      "}",
      "",
    ].join("\n");
    expect(first.content).toBe(expected);
    const second = normalizeManagedDeclLines(first.content, false);
    expect(second.changed).toBe(false);
  });

  it("applyBumps places the managed declaration variable in the top-level version block", () => {
    withTempGradle(
      [
        "plugins {",
        "    id 'java-library'",
        "    id 'maven-publish'",
        "}",
        "",
        'def slf4j_version = "2.0.16"',
        'def logback_version = "1.5.30"',
        "",
        "dependencies {",
        "    implementation 'org.slf4j:slf4j-api:' + slf4j_version",
        "}",
      ].join("\n"),
      filePath => {
        applyBumps(
          filePath,
          [{ packageName: "com.fasterxml.jackson.core:jackson-core", targetVersion: "2.22.4", because: ["CVE-2026-89425"] }],
          [],
          null,
          undefined,
          [{ name: "com.fasterxml.jackson.core:jackson-core", version: "2.21.5", configurations: ["runtimeClasspath"] }],
        );
        const content = readGradle(filePath);
        // The def sits in the top-level version block at column 0…
        expect(content).toContain('def logback_version = "1.5.30"\ndef jacksonCoreVersion = "2.22.4" // auto-bumper\n');
        // …and dependencies{} carries only the variable-referencing implementation line — no def inside.
        expect(content).toContain('    implementation("com.fasterxml.jackson.core:jackson-core:${jacksonCoreVersion}") // auto-bumper');
        const depsStart = content.indexOf("dependencies {");
        expect(content.slice(depsStart)).not.toMatch(/^\s+def /m);
      },
    );
  });

  it("uses a disambiguated variable name when the user owns the base name", () => {
    const content = 'def jacksonCoreVersion = "9.9"\n\ndependencies {\n}\n';
    const { content: out } = upsertPublishedPomDecls(content, PINS.slice(0, 1), RUNTIME, false);
    expect(out).toContain('def jacksonCoreVersion = "9.9"'); // user def untouched
    expect(out).toContain('def coreJacksonCoreVersion = "2.22.4" // auto-bumper');
    expect(out).toContain('implementation("com.fasterxml.jackson.core:jackson-core:${coreJacksonCoreVersion}") // auto-bumper');
  });

  it("falls back to an inline literal when both variable name candidates are taken", () => {
    const content = 'def jacksonCoreVersion = "9.9"\ndef coreJacksonCoreVersion = "8.8"\n\ndependencies {\n}\n';
    const { content: out } = upsertPublishedPomDecls(content, PINS.slice(0, 1), RUNTIME, false);
    expect(out).toContain('implementation("com.fasterxml.jackson.core:jackson-core:2.22.4") // auto-bumper');
    expect(countOccurrences(out, "auto-bumper")).toBe(1); // no def line written
  });

  it("self-heals a broken variable reference into an inline literal without touching the user line above", () => {
    const content = [
      "dependencies {",
      "    implementation('org.slf4j:slf4j-api:2.0.16')",
      '    implementation("com.fasterxml.jackson.core:jackson-core:${missingVar}") // auto-bumper',
      "}",
      "",
    ].join("\n");
    const { content: out, declared } = upsertPublishedPomDecls(content, PINS.slice(0, 1), RUNTIME, false);
    expect(declared).toEqual(["com.fasterxml.jackson.core:jackson-core"]);
    expect(out).toContain("    implementation('org.slf4j:slf4j-api:2.0.16')"); // user line preserved
    expect(out).toContain('implementation("com.fasterxml.jackson.core:jackson-core:2.22.4") // auto-bumper');
    expect(out).not.toContain("missingVar");
  });

  it("normalizeManagedDeclLines converts legacy marked lines, preserving versions and order", () => {
    const content = [
      "dependencies {",
      "    implementation('org.slf4j:slf4j-api:2.0.16')",
      "    implementation('com.fasterxml.jackson.core:jackson-core:2.22.4') // auto-bumper",
      "    implementation('tools.jackson.core:jackson-core:3.1.8') // auto-bumper",
      "}",
      "",
    ].join("\n");
    const first = normalizeManagedDeclLines(content, false);
    expect(first.changed).toBe(true);
    const slf4j = "    implementation('org.slf4j:slf4j-api:2.0.16')";
    // Unmarked user lines stay byte-identical in place.
    expect(first.content.indexOf(slf4j)).toBe(content.indexOf(slf4j));
    // Versions and coordinate order preserved; both lines converted to variable form.
    expect(first.content).toContain('"2.22.4"');
    expect(first.content).toContain('"3.1.8"');
    expect(first.content.indexOf("com.fasterxml")).toBeLessThan(first.content.indexOf("tools.jackson"));
    expect(countOccurrences(first.content, 'implementation("com.fasterxml.jackson.core:jackson-core:${')).toBe(1);
    expect(countOccurrences(first.content, 'implementation("tools.jackson.core:jackson-core:${')).toBe(1);
    // Idempotent: nothing left to convert.
    const second = normalizeManagedDeclLines(first.content, false);
    expect(second.changed).toBe(false);
    expect(second.content).toBe(first.content);
  });

  it("applyBumps re-bumps a managed variable-form pair without a shared-variable warning", () => {
    withTempGradle(
      [
        "plugins {",
        "    id 'java-library'",
        "    id 'maven-publish'",
        "}",
        "",
        GRADLE_MARKER_BEGIN,
        "dependencies {",
        "    constraints {",
        "        implementation('com.fasterxml.jackson.core:jackson-core:2.22.4') { because 'CVE-2026-89425' }",
        "    }",
        "}",
        GRADLE_MARKER_END,
        "",
        "dependencies {",
        '    def jacksonCoreVersion = "2.22.4" // auto-bumper',
        '    implementation("com.fasterxml.jackson.core:jackson-core:${jacksonCoreVersion}") // auto-bumper',
        "}",
      ].join("\n"),
      filePath => {
        const result = applyBumps(
          filePath,
          [{ packageName: "com.fasterxml.jackson.core:jackson-core", targetVersion: "2.23.0", because: ["CVE-2026-89425"] }],
          [],
          null,
          undefined,
          [{ name: "com.fasterxml.jackson.core:jackson-core", version: "2.22.4", configurations: ["runtimeClasspath"] }],
        );
        const content = readGradle(filePath);
        // The def moved to the new version; the implementation variable line is untouched.
        expect(content).toContain('def jacksonCoreVersion = "2.23.0" // auto-bumper');
        expect(content).toContain('implementation("com.fasterxml.jackson.core:jackson-core:${jacksonCoreVersion}") // auto-bumper');
        // The managed constraint was upgraded; the full GAV now appears exactly once (the constraint line).
        expect(countOccurrences(content, "com.fasterxml.jackson.core:jackson-core:2.23.0")).toBe(1);
        expect(content).not.toContain("2.22.4");
        // Credited as a direct bump of our own declaration — no shared-variable warning.
        expect(result.direct).toContain("com.fasterxml.jackson.core:jackson-core");
        expect(result.warnings.some(w => w.includes("shared variable"))).toBe(false);
      },
    );
  });

  it("applyBumps declares pinned runtime packages explicitly for maven-publish projects", () => {
    withTempGradle(
      [
        "plugins {",
        "    id 'java-library'",
        "    id 'maven-publish'",
        "}",
        "",
        "dependencies {",
        "    implementation 'org.slf4j:slf4j-api:2.0.16'",
        "}",
      ].join("\n"),
      filePath => {
        const result = applyBumps(
          filePath,
          [{ packageName: "com.fasterxml.jackson.core:jackson-core", targetVersion: "2.22.4", because: ["CVE-2026-89425"] }],
          [],
          null,
          undefined,
          [{ name: "com.fasterxml.jackson.core:jackson-core", version: "2.21.5", configurations: ["runtimeClasspath"] }],
        );
        expect(result.constrained).toContain("com.fasterxml.jackson.core:jackson-core");
        const content = readGradle(filePath);
        // Managed constraint lands in the managed block…
        expect(content).toContain(GRADLE_MARKER_BEGIN);
        // …and the explicit declaration (def + variable pair) reaches the published POM.
        expect(content).toContain('def jacksonCoreVersion = "2.22.4" // auto-bumper');
        expect(content).toContain('implementation("com.fasterxml.jackson.core:jackson-core:${jacksonCoreVersion}") // auto-bumper');

        // Second run with the same bump must not duplicate anything (the existing convention here:
        // byte stability is not guaranteed — upsertManagedBlock normalizes surrounding whitespace
        // once), and a third run reaches a fixed point.
        const before = readGradle(filePath);
        applyBumps(
          filePath,
          [{ packageName: "com.fasterxml.jackson.core:jackson-core", targetVersion: "2.22.4", because: ["CVE-2026-89425"] }],
          [],
          null,
          undefined,
          [{ name: "com.fasterxml.jackson.core:jackson-core", version: "2.22.4", configurations: ["runtimeClasspath"] }],
        );
        const afterSecond = readGradle(filePath);
        expect(countOccurrences(afterSecond, GRADLE_MARKER_BEGIN)).toBe(1);
        expect(countOccurrences(afterSecond, 'def jacksonCoreVersion = "2.22.4" // auto-bumper')).toBe(1);
        // The full GAV now appears only in the managed block — the declaration line references the variable.
        expect(countOccurrences(afterSecond, "com.fasterxml.jackson.core:jackson-core:2.22.4")).toBe(1);
        applyBumps(
          filePath,
          [{ packageName: "com.fasterxml.jackson.core:jackson-core", targetVersion: "2.22.4", because: ["CVE-2026-89425"] }],
          [],
          null,
          undefined,
          [{ name: "com.fasterxml.jackson.core:jackson-core", version: "2.22.4", configurations: ["runtimeClasspath"] }],
        );
        expect(readGradle(filePath)).toBe(afterSecond);
      },
    );
  });

  it("applyBumps still declares a pin shadowed by the project's own force (published POM)", () => {
    withTempGradle(
      [
        "plugins {",
        "    id 'java-library'",
        "    id 'maven-publish'",
        "}",
        "",
        "configurations.all {",
        "    resolutionStrategy {",
        '        force "com.fasterxml.jackson.core:jackson-core:2.22.4"',
        "    }",
        "}",
        "",
        "dependencies {",
        "    implementation 'org.slf4j:slf4j-api:2.0.16'",
        "}",
      ].join("\n"),
      filePath => {
        const result = applyBumps(
          filePath,
          [{ packageName: "com.fasterxml.jackson.core:jackson-core", targetVersion: "2.22.4", because: ["CVE-2026-89425"] }],
          [],
          null,
          undefined,
          [{ name: "com.fasterxml.jackson.core:jackson-core", version: "2.22.4", configurations: ["runtimeClasspath"] }],
        );
        const content = readGradle(filePath);
        // The managed pin is dropped as redundant against the user's force…
        expect(result.warnings.some(w => w.includes("skipped managed pin com.fasterxml.jackson.core:jackson-core@2.22.4"))).toBe(true);
        expect(result.constrained).not.toContain("com.fasterxml.jackson.core:jackson-core");
        // …but a force never reaches the generated POM, so the explicit declaration is written and credited.
        expect(result.direct).toContain("com.fasterxml.jackson.core:jackson-core");
        expect(content).toContain('force "com.fasterxml.jackson.core:jackson-core:2.22.4"');
        expect(countOccurrences(content, 'def jacksonCoreVersion = "2.22.4" // auto-bumper')).toBe(1);

        // A second run must not duplicate the declaration.
        applyBumps(
          filePath,
          [{ packageName: "com.fasterxml.jackson.core:jackson-core", targetVersion: "2.22.4", because: ["CVE-2026-89425"] }],
          [],
          null,
          undefined,
          [{ name: "com.fasterxml.jackson.core:jackson-core", version: "2.22.4", configurations: ["runtimeClasspath"] }],
        );
        expect(countOccurrences(readGradle(filePath), 'def jacksonCoreVersion = "2.22.4" // auto-bumper')).toBe(1);
      },
    );
  });

  it("applyBumps does not add explicit declarations without maven-publish", () => {
    withTempGradle(
      [
        "plugins {",
        "    id 'java-library'",
        "}",
        "",
        "dependencies {",
        "    implementation 'org.slf4j:slf4j-api:2.0.16'",
        "}",
      ].join("\n"),
      filePath => {
        applyBumps(
          filePath,
          [{ packageName: "com.fasterxml.jackson.core:jackson-core", targetVersion: "2.22.4", because: ["CVE-2026-89425"] }],
          [],
          null,
          undefined,
          [{ name: "com.fasterxml.jackson.core:jackson-core", version: "2.21.5", configurations: ["runtimeClasspath"] }],
        );
        const content = readGradle(filePath);
        expect(content).not.toContain("// auto-bumper\n");
      },
    );
  });
});

describe("relinkManagedConstraintVersions", () => {
  const bump = {
    packageName: "org.springframework:spring-aop",
    targetVersion: "7.0.11",
    because: ["family alignment with spring-framework"],
  };
  const classpath = [{ name: "org.springframework:spring-aop", version: "6.2.11", configurations: ["runtimeClasspath"] as const }];
  const linked = 'implementation("org.springframework:spring-aop:${springAopVersion}") { because \'family alignment with spring-framework\' }';

  function publishingBuild(versionBlock: boolean): string {
    return [
      "plugins {",
      "    id 'java-library'",
      "    id 'maven-publish'",
      "}",
      "",
      ...(versionBlock ? ['def slf4j_version = "2.0.16"', ""] : []),
      "dependencies {",
      versionBlock
        ? "    implementation 'org.slf4j:slf4j-api:' + slf4j_version"
        : "    implementation 'org.slf4j:slf4j-api:2.0.16'",
      "}",
      "",
    ].join("\n");
  }

  it("points a same-version family-alignment constraint at the top-level variable", () => {
    withTempGradle(publishingBuild(true), filePath => {
      applyBumps(filePath, [bump], [], null, undefined, classpath);
      const content = readGradle(filePath);
      expect(content).toContain('def springAopVersion = "7.0.11" // auto-bumper');
      expect(content).toContain(linked);
      expect(content).not.toContain("spring-aop:7.0.11");
      // The first rewrite of a new block drops the blank line the initial insert left.
      // The apply after that is a no-op: resolve, render, relink, same text.
      applyBumps(filePath, [bump], [], null, undefined, classpath);
      const settled = readGradle(filePath);
      expect(settled).toContain(linked);
      applyBumps(filePath, [bump], [], null, undefined, classpath);
      expect(readGradle(filePath)).toBe(settled);
    });
  });

  it("leaves the constraint literal when the version def is nested in dependencies", () => {
    withTempGradle(publishingBuild(false), filePath => {
      applyBumps(filePath, [bump], [], null, undefined, classpath);
      const content = readGradle(filePath);
      expect(content).toContain('    def springAopVersion = "7.0.11" // auto-bumper');
      expect(content).toContain("implementation('org.springframework:spring-aop:7.0.11') { because 'family alignment with spring-framework' }");
      expect(content).not.toContain(linked);
    });
  });

  it("keeps a literal when the pin version differs from the variable", () => {
    const content = [
      'def springAopVersion = "7.0.11" // auto-bumper',
      'implementation("org.springframework:spring-aop:${springAopVersion}") // auto-bumper',
      "",
      GRADLE_MARKER_BEGIN,
      "dependencies {",
      "    constraints {",
      "        implementation('org.springframework:spring-aop:7.0.12') { because 'family alignment with spring-framework' }",
      "    }",
      "}",
      GRADLE_MARKER_END,
      "",
    ].join("\n");
    expect(relinkManagedConstraintVersions(content)).toBe(content);
  });

  it("compares a ${name} or $name constraint as the column-0 def value", () => {
    const block = (version: string) => [
      'def springAopVersion = "7.0.11" // auto-bumper',
      "",
      GRADLE_MARKER_BEGIN,
      "dependencies {",
      "    constraints {",
      `        implementation("org.springframework:spring-aop:${version}") { because 'family alignment with spring-framework' }`,
      "    }",
      "}",
      GRADLE_MARKER_END,
      "",
    ].join("\n");
    const bom = new Map([["org.springframework:spring-aop", "7.0.11"]]);
    const expected = [{ packageName: "org.springframework:spring-aop", version: "7.0.11", bomVersion: "7.0.11" }];
    expect(findStaleManagedPins(block("${springAopVersion}"), bom)).toEqual(expected);
    expect(findStaleManagedPins(block("$springAopVersion"), bom)).toEqual(expected);
  });

  it("a higher target still wins over a constraint that references the variable", () => {
    const build = [
      "plugins {",
      "    id 'java-library'",
      "    id 'maven-publish'",
      "}",
      "",
      'def springAopVersion = "7.0.11" // auto-bumper',
      "",
      "dependencies {",
      '    implementation("org.springframework:spring-aop:${springAopVersion}") // auto-bumper',
      "}",
      "",
      GRADLE_MARKER_BEGIN,
      "dependencies {",
      "    constraints {",
      `        ${linked}`,
      "    }",
      "}",
      GRADLE_MARKER_END,
      "",
    ].join("\n");
    withTempGradle(build, filePath => {
      applyBumps(filePath, [{ ...bump, targetVersion: "7.0.12" }], [], null, undefined, classpath);
      const content = readGradle(filePath);
      expect(content).toContain('def springAopVersion = "7.0.12" // auto-bumper');
      expect(content).toContain(linked);
      expect(content).not.toContain("7.0.11");
    });
  });

  it("removeManagedPin keeps a sibling constraint on its version variable", () => {
    const build = [
      'def springAopVersion = "7.0.11" // auto-bumper',
      'implementation("org.springframework:spring-aop:${springAopVersion}") // auto-bumper',
      "",
      GRADLE_MARKER_BEGIN,
      "dependencies {",
      "    constraints {",
      `        ${linked}`,
      "        implementation('com.example:other:1.0.0') { because 'CVE' }",
      "    }",
      "}",
      GRADLE_MARKER_END,
      "",
    ].join("\n");
    withTempGradle(build, filePath => {
      expect(removeManagedPin(filePath, "com.example:other")).toBe(true);
      const content = readGradle(filePath);
      expect(content).not.toContain("com.example:other");
      expect(content).toContain(linked);
    });
  });

  it("points same-version force lines at the top-level variable and leaves the rest literal", () => {
    const content = [
      'def springAopVersion = "7.0.11" // auto-bumper',
      'def springAspectsVersion = "7.0.11" // auto-bumper',
      'implementation("org.springframework:spring-aop:${springAopVersion}") // auto-bumper',
      'implementation("org.springframework:spring-aspects:${springAspectsVersion}") // auto-bumper',
      "",
      GRADLE_MARKER_BEGIN,
      "configurations.all {",
      "    resolutionStrategy {",
      "        force 'org.postgresql:postgresql:42.7.15'",
      "        force 'org.springframework:spring-aop:7.0.11'",
      "        force 'org.springframework:spring-aspects:7.0.11'",
      "        force 'org.springframework:spring-aop:7.0.12'",
      "    }",
      "}",
      GRADLE_MARKER_END,
      "",
    ].join("\n");
    const out = relinkManagedConstraintVersions(content);
    expect(out).toContain('force "org.springframework:spring-aop:${springAopVersion}"');
    expect(out).toContain('force "org.springframework:spring-aspects:${springAspectsVersion}"');
    expect(out).toContain("force 'org.postgresql:postgresql:42.7.15'");
    expect(out).toContain("force 'org.springframework:spring-aop:7.0.12'");
  });

  it("compares a force ${name} as the column-0 def value", () => {
    const content = [
      'def springAopVersion = "7.0.11" // auto-bumper',
      GRADLE_MARKER_BEGIN,
      "configurations.all {",
      "    resolutionStrategy {",
      '        force "org.springframework:spring-aop:${springAopVersion}"',
      "    }",
      "}",
      GRADLE_MARKER_END,
      "",
    ].join("\n");
    expect(findStaleManagedPins(content, new Map([["org.springframework:spring-aop", "7.0.11"]]))).toEqual([
      { packageName: "org.springframework:spring-aop", version: "7.0.11", bomVersion: "7.0.11" },
    ]);
  });

  it("removeManagedPin keeps a sibling force on its version variable", () => {
    const build = [
      'def springAopVersion = "7.0.11" // auto-bumper',
      'implementation("org.springframework:spring-aop:${springAopVersion}") // auto-bumper',
      "",
      GRADLE_MARKER_BEGIN,
      "configurations.all {",
      "    resolutionStrategy {",
      '        force "org.springframework:spring-aop:${springAopVersion}"',
      "        force 'com.example:other:1.0.0'",
      "    }",
      "}",
      GRADLE_MARKER_END,
      "",
    ].join("\n");
    withTempGradle(build, filePath => {
      expect(removeManagedPin(filePath, "com.example:other")).toBe(true);
      const content = readGradle(filePath);
      expect(content).not.toContain("com.example:other");
      expect(content).toContain('force "org.springframework:spring-aop:${springAopVersion}"');
    });
  });
});
