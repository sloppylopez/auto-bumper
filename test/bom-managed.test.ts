import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { computeProtectedPins, declaredCoordsNeedDeepBom, fetchBomManagedVersions, fetchBomManagedVersionsDeep, fetchBomPomXml, parseBomImports, parseBomManagedVersions, resolveBomManagedVersionsDeep, setBomRepoPreferWindowForTests } from "../src/lib/bom-managed.ts";
import { applyBumps } from "../src/lib/gradle-editor.ts";
import type { AdvisoryEntry } from "../src/lib/types.ts";

function depEntry(group: string, artifact: string, version: string, extra = ""): string {
  return [
    "      <dependency>",
    `        <groupId>${group}</groupId>`,
    `        <artifactId>${artifact}</artifactId>`,
    `        <version>${version}</version>`,
    extra,
    "      </dependency>",
  ].filter(Boolean).join("\n");
}

const BOM_POM = [
  '<?xml version="1.0" encoding="UTF-8"?>',
  "<project>",
  "  <modelVersion>4.0.0</modelVersion>",
  "  <groupId>io.quarkus.platform</groupId>",
  "  <artifactId>quarkus-bom</artifactId>",
  "  <version>3.33.4.1</version>",
  "  <packaging>pom</packaging>",
  "  <properties>",
  "    <netty.version>4.1.139.Final</netty.version>",
  "    <jackson.version>2.19.2</jackson.version>",
  "    <nested.version>${jackson.version}</nested.version>",
  "  </properties>",
  "  <dependencyManagement>",
  "    <dependencies>",
  depEntry("io.netty", "netty-codec-http2", "${netty.version}"),
  depEntry("com.fasterxml.jackson.core", "jackson-databind", "${jackson.version}"),
  depEntry("org.example", "nested-prop-lib", "${nested.version}"),
  "    </dependencies>",
  "  </dependencyManagement>",
  "</project>",
].join("\n");

describe("parseBomManagedVersions", () => {
  it("resolves literal and property versions into group:artifact keys", () => {
    const map = parseBomManagedVersions(BOM_POM);
    expect(map.get("io.netty:netty-codec-http2")).toBe("4.1.139.Final");
    expect(map.get("com.fasterxml.jackson.core:jackson-databind")).toBe("2.19.2");
  });

  it("resolves nested property references", () => {
    const map = parseBomManagedVersions(BOM_POM);
    expect(map.get("org.example:nested-prop-lib")).toBe("2.19.2");
  });

  it("skips import-scoped entries (nested BOMs)", () => {
    const pom = [
      "<project>",
      "  <dependencyManagement>",
      "    <dependencies>",
      depEntry("io.spring.boot", "spring-boot-dependencies", "3.5.0", "        <type>pom</type>\n        <scope>import</scope>"),
      "    </dependencies>",
      "  </dependencyManagement>",
      "</project>",
    ].join("\n");
    expect(parseBomManagedVersions(pom).size).toBe(0);
  });

  it("skips entries with unresolvable property versions", () => {
    const pom = [
      "<project>",
      "  <dependencyManagement>",
      "    <dependencies>",
      depEntry("org.example", "missing-prop-lib", "${does.not.exist}"),
      "    </dependencies>",
      "  </dependencyManagement>",
      "</project>",
    ].join("\n");
    expect(parseBomManagedVersions(pom).size).toBe(0);
  });

  it("skips inactive profile dependency management and profile-only properties", () => {
    const pom = [
      "<project>",
      "  <profiles>",
      "    <profile>",
      "      <properties><profile.version>9.9.9</profile.version></properties>",
      "      <dependencyManagement>",
      "        <dependencies>",
      depEntry("org.example", "profile-only-lib", "${profile.version}"),
      "        </dependencies>",
      "      </dependencyManagement>",
      "    </profile>",
      "  </profiles>",
      "</project>",
    ].join("\n");
    expect(parseBomManagedVersions(pom).size).toBe(0);
  });

  it("still skips a profile when a comment contains a closing profiles tag", () => {
    const pom = [
      "<project>",
      "  <profiles>",
      "    <!-- </profiles> -->",
      "    <profile>",
      "      <dependencyManagement>",
      "        <dependencies>",
      depEntry("org.example", "profile-only-lib", "9.9.9"),
      "        </dependencies>",
      "      </dependencyManagement>",
      "    </profile>",
      "  </profiles>",
      "  <dependencyManagement>",
      "    <dependencies>",
      depEntry("org.example", "root-lib", "1.2.3"),
      "    </dependencies>",
      "  </dependencyManagement>",
      "</project>",
    ].join("\n");
    const map = parseBomManagedVersions(pom);
    expect(map.has("org.example:profile-only-lib")).toBe(false);
    expect(map.get("org.example:root-lib")).toBe("1.2.3");
  });

  it("skips cyclic properties that remain unresolved after the resolution limit", () => {
    const pom = [
      "<project>",
      "  <properties>",
      "    <a>${b}</a>",
      "    <b>${a}</b>",
      "  </properties>",
      "  <dependencyManagement><dependencies>",
      depEntry("org.example", "cyclic-prop-lib", "${a}"),
      "  </dependencies></dependencyManagement>",
      "</project>",
    ].join("\n");
    expect(parseBomManagedVersions(pom).size).toBe(0);
  });

  it("keeps the first declaration when a coordinate appears in multiple sections", () => {
    const pom = [
      "<project>",
      "  <dependencyManagement>",
      "    <dependencies>",
      depEntry("org.example", "dup-lib", "1.0.0"),
      "    </dependencies>",
      "  </dependencyManagement>",
      "  <profiles>",
      "    <profile>",
      "      <dependencyManagement>",
      "        <dependencies>",
      depEntry("org.example", "dup-lib", "2.0.0"),
      "        </dependencies>",
      "      </dependencyManagement>",
      "    </profile>",
      "  </profiles>",
      "</project>",
    ].join("\n");
    const map = parseBomManagedVersions(pom);
    expect(map.get("org.example:dup-lib")).toBe("1.0.0");
  });

  it("returns an empty map for a POM without dependencyManagement", () => {
    expect(parseBomManagedVersions("<project><groupId>x</groupId></project>").size).toBe(0);
  });
});

describe("fetchBomManagedVersions", () => {
  const MANIFEST = [
    "plugins { id 'java' }",
    "repositories {",
    '    maven { url "https://repo.internal.example/m2" }',
    "    mavenCentral()",
    "}",
  ].join("\n");

  function cacheFile(cacheDir: string): string {
    return path.join(cacheDir, "db", "bom", "io.quarkus.platform__quarkus-bom__3.33.4.1.json");
  }

  async function withTempCache(run: (cacheDir: string, manifestPath: string) => Promise<void>): Promise<void> {
    const cacheDir = fs.mkdtempSync(path.join(os.tmpdir(), "auto-bumper-bom-cache-"));
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "auto-bumper-bom-manifest-"));
    const manifestPath = path.join(dir, "build.gradle");
    fs.writeFileSync(manifestPath, MANIFEST, "utf-8");
    const prev = process.env.AUTO_BUMPER_CACHE_DIR;
    process.env.AUTO_BUMPER_CACHE_DIR = cacheDir;
    try {
      await run(cacheDir, manifestPath);
    } finally {
      if (prev === undefined) delete process.env.AUTO_BUMPER_CACHE_DIR;
      else process.env.AUTO_BUMPER_CACHE_DIR = prev;
      fs.rmSync(cacheDir, { recursive: true, force: true });
      fs.rmSync(dir, { recursive: true, force: true });
    }
  }

  function stubFetch(handler: (url: string) => Response | Promise<Response>): () => void {
    const realFetch = globalThis.fetch;
    globalThis.fetch = ((url: RequestInfo | URL) => Promise.resolve(handler(String(url)))) as typeof globalThis.fetch;
    return () => { globalThis.fetch = realFetch; };
  }

  it("fetches the BOM POM, parses managed versions, and caches the result", async () => {
    await withTempCache(async (cacheDir, manifestPath) => {
      let fetches = 0;
      const restore = stubFetch(url => {
        fetches++;
        if (url.includes("repo.internal.example")) return new Response(null, { status: 500 });
        return new Response(BOM_POM, { status: 200 });
      });
      try {
        const map = await fetchBomManagedVersions(manifestPath, "io.quarkus.platform", "quarkus-bom", "3.33.4.1");
        expect(map).not.toBeNull();
        expect(map!.get("io.netty:netty-codec-http2")).toBe("4.1.139.Final");
        expect(fetches).toBe(2); // internal repo failed, Maven Central succeeded
        expect(fs.existsSync(cacheFile(cacheDir))).toBe(true);
      } finally {
        restore();
      }
    });
  });

  it("returns null without caching when no repository serves the BOM POM", async () => {
    await withTempCache(async (cacheDir, manifestPath) => {
      const restore = stubFetch(() => new Response(null, { status: 500 }));
      try {
        const map = await fetchBomManagedVersions(manifestPath, "io.quarkus.platform", "quarkus-bom", "3.33.4.1");
        expect(map).toBeNull();
        expect(fs.existsSync(cacheFile(cacheDir))).toBe(false);
      } finally {
        restore();
      }
    });
  });

  it("serves repeat lookups from the cache without fetching", async () => {
    await withTempCache(async (_cacheDir, manifestPath) => {
      let fetches = 0;
      const restore = stubFetch(() => {
        fetches++;
        return new Response(BOM_POM, { status: 200 });
      });
      try {
        const first = await fetchBomManagedVersions(manifestPath, "io.quarkus.platform", "quarkus-bom", "3.33.4.1");
        expect(first).not.toBeNull();
        expect(fetches).toBeGreaterThan(0);

        fetches = 0;
        globalThis.fetch = (() => Promise.reject(new Error("network disabled"))) as typeof globalThis.fetch;
        const second = await fetchBomManagedVersions(manifestPath, "io.quarkus.platform", "quarkus-bom", "3.33.4.1");
        expect(second).not.toBeNull();
        expect(second!.get("com.fasterxml.jackson.core:jackson-databind")).toBe("2.19.2");
        expect(fetches).toBe(0); // cache hit — no network
      } finally {
        restore();
      }
    });
  });
  it("does not cache a POM without managed versions", async () => {
    await withTempCache(async (cacheDir, manifestPath) => {
      const restore = stubFetch(() => new Response("<project></project>", { status: 200 }));
      try {
        const map = await fetchBomManagedVersions(manifestPath, "io.quarkus.platform", "quarkus-bom", "3.33.4.1");
        expect(map).toBeNull();
        expect(fs.existsSync(cacheFile(cacheDir))).toBe(false);
      } finally {
        restore();
      }
    });
  });

  it("fetches the BOM plus imported nested BOMs and caches under .deep.json", async () => {
    await withTempCache(async (cacheDir, manifestPath) => {
      const restore = stubFetch(url => {
        if (url.includes("repo.internal.example")) return new Response(null, { status: 500 });
        if (url.includes("jackson-bom")) return new Response(NESTED_BOM_POM, { status: 200 });
        return new Response(ROOT_BOM_WITH_IMPORTS, { status: 200 });
      });
      try {
        const map = await fetchBomManagedVersionsDeep(manifestPath, "io.quarkus.platform", "quarkus-bom", "3.33.4.1");
        expect(map).not.toBeNull();
        // Root-managed entry survives, and the nested BOM's entries are merged in.
        expect(map!.get("org.example:root-lib")).toBe("1.0.0");
        expect(map!.get("com.fasterxml.jackson.core:jackson-databind")).toBe("2.19.2");
        const deepCache = `${cacheFile(cacheDir)}.deep.json`;
        expect(fs.existsSync(deepCache)).toBe(true);
        // The flat cache is untouched — a plain fetch would still miss and re-fetch.
        expect(fs.existsSync(cacheFile(cacheDir))).toBe(false);
      } finally {
        restore();
      }
    });
  });

  it("serves repeat deep lookups from the .deep.json cache without fetching", async () => {
    await withTempCache(async (_cacheDir, manifestPath) => {
      let fetches = 0;
      const restore = stubFetch(() => {
        fetches++;
        return new Response(ROOT_BOM_WITH_IMPORTS, { status: 200 });
      });
      try {
        const first = await fetchBomManagedVersionsDeep(manifestPath, "io.quarkus.platform", "quarkus-bom", "3.33.4.1");
        expect(first).not.toBeNull();

        fetches = 0;
        globalThis.fetch = (() => Promise.reject(new Error("network disabled"))) as typeof globalThis.fetch;
        const second = await fetchBomManagedVersionsDeep(manifestPath, "io.quarkus.platform", "quarkus-bom", "3.33.4.1");
        expect(second).not.toBeNull();
        expect(second!.get("org.example:root-lib")).toBe("1.0.0");
        expect(fetches).toBe(0); // cache hit — no network
      } finally {
        restore();
      }
    });
  });

  it("reuses the root POM already parsed for the flat map", async () => {
    await withTempCache(async (cacheDir, manifestPath) => {
      let rootFetches = 0;
      const restore = stubFetch(url => {
        if (url.includes("/quarkus-bom/")) rootFetches++;
        if (url.includes("jackson-bom")) return new Response(NESTED_BOM_POM, { status: 200 });
        return new Response(ROOT_BOM_WITH_IMPORTS, { status: 200 });
      });
      try {
        await fetchBomManagedVersions(manifestPath, "io.quarkus.platform", "quarkus-bom", "3.33.4.1");
        const afterFlat = rootFetches;
        expect(fs.existsSync(`${cacheFile(cacheDir)}.parts.json`)).toBe(true);
        const map = await fetchBomManagedVersionsDeep(manifestPath, "io.quarkus.platform", "quarkus-bom", "3.33.4.1");
        expect(rootFetches).toBe(afterFlat);
        expect(map!.get("com.fasterxml.jackson.core:jackson-databind")).toBe("2.19.2");
      } finally {
        restore();
      }
    });
  });

  it("does not cache a partial deep map when needed coordinates are covered early", async () => {
    await withTempCache(async (cacheDir, manifestPath) => {
      const imported = (artifact: string, version: string) =>
        depEntry("org.example", artifact, version, "        <type>pom</type>\n        <scope>import</scope>");
      const bom = (entries: string) =>
        `<project><dependencyManagement><dependencies>${entries}</dependencies></dependencyManagement></project>`;
      const root = bom(
        depEntry("org.example", "root-lib", "1.0.0") +
          imported("first-bom", "1.0.0") +
          imported("second-bom", "1.0.0") +
          imported("third-bom", "1.0.0"),
      );
      const calls: string[] = [];
      const restore = stubFetch(url => {
        calls.push(url);
        if (url.includes("first-bom")) {
          return new Response(bom(depEntry("org.example", "shared-lib", "1.0.0") + depEntry("org.example", "first-only-lib", "1.0.0")), { status: 200 });
        }
        if (url.includes("second-bom")) {
          return new Response(bom(depEntry("org.example", "shared-lib", "2.0.0") + depEntry("org.example", "second-only-lib", "1.0.0")), { status: 200 });
        }
        if (url.includes("third-bom")) {
          return new Response(bom(depEntry("org.example", "third-only-lib", "1.0.0")), { status: 200 });
        }
        return new Response(root, { status: 200 });
      });
      try {
        const map = await fetchBomManagedVersionsDeep(manifestPath, "io.quarkus.platform", "quarkus-bom", "3.33.4.1", {
          needed: new Set(["org.example:second-only-lib"]),
        });
        expect(map!.get("org.example:shared-lib")).toBe("1.0.0");
        expect(map!.get("org.example:second-only-lib")).toBe("1.0.0");
        expect(calls.some(url => url.includes("third-bom"))).toBe(false);
        expect(fs.existsSync(`${cacheFile(cacheDir)}.deep.json`)).toBe(false);
      } finally {
        restore();
      }
    });
  });

  it("keeps the project repository POM when it answers inside the prefer window", async () => {
    await withTempCache(async (_cacheDir, manifestPath) => {
      setBomRepoPreferWindowForTests(200);
      const restore = stubFetch(url => {
        if (url.includes("repo.internal.example")) {
          return new Response(`<project><dependencyManagement><dependencies>${depEntry("org.example", "from-project", "1.0.0")}</dependencies></dependencyManagement></project>`, { status: 200 });
        }
        return new Promise(resolve => setTimeout(() => resolve(new Response(`<project><dependencyManagement><dependencies>${depEntry("org.example", "from-central", "1.0.0")}</dependencies></dependencyManagement></project>`, { status: 200 })), 40));
      });
      try {
        const xml = await fetchBomPomXml(manifestPath, "org.example", "lib", "1.0.0");
        expect(xml).toContain("from-project");
      } finally {
        setBomRepoPreferWindowForTests(null);
        restore();
      }
    });
  });

  it("uses Maven Central when the project repository is slower than the prefer window", async () => {
    await withTempCache(async (_cacheDir, manifestPath) => {
      setBomRepoPreferWindowForTests(20);
      const restore = stubFetch(url => {
        if (url.includes("repo.internal.example")) {
          return new Promise(resolve => setTimeout(() => resolve(new Response(`<project><dependencyManagement><dependencies>${depEntry("org.example", "from-project", "1.0.0")}</dependencies></dependencyManagement></project>`, { status: 200 })), 80));
        }
        return new Response(`<project><dependencyManagement><dependencies>${depEntry("org.example", "from-central", "1.0.0")}</dependencies></dependencyManagement></project>`, { status: 200 });
      });
      try {
        const xml = await fetchBomPomXml(manifestPath, "org.example", "lib", "1.0.0");
        expect(xml).toContain("from-central");
      } finally {
        setBomRepoPreferWindowForTests(null);
        restore();
      }
    });
  });

  it("waits for the project repository when Maven Central has no POM", async () => {
    await withTempCache(async (_cacheDir, manifestPath) => {
      setBomRepoPreferWindowForTests(15);
      const restore = stubFetch(url => {
        if (url.includes("repo.internal.example")) {
          return new Promise(resolve => setTimeout(() => resolve(new Response(`<project><dependencyManagement><dependencies>${depEntry("org.example", "private-lib", "1.0.0")}</dependencies></dependencyManagement></project>`, { status: 200 })), 40));
        }
        return new Response(null, { status: 404 });
      });
      try {
        const xml = await fetchBomPomXml(manifestPath, "org.example", "private-lib", "1.0.0");
        expect(xml).toContain("private-lib");
      } finally {
        setBomRepoPreferWindowForTests(null);
        restore();
      }
    });
  });
});

const ROOT_BOM_WITH_IMPORTS = [
  "<?xml version=\"1.0\" encoding=\"UTF-8\"?>",
  "<project>",
  "  <modelVersion>4.0.0</modelVersion>",
  "  <groupId>io.quarkus.platform</groupId>",
  "  <artifactId>quarkus-bom</artifactId>",
  "  <version>3.33.4.1</version>",
  "  <packaging>pom</packaging>",
  "  <dependencyManagement>",
  "    <dependencies>",
  depEntry("org.example", "root-lib", "1.0.0"),
  depEntry("com.fasterxml.jackson.core", "jackson-core", "2.19.0"),
  depEntry("com.fasterxml.jackson", "jackson-bom", "2.19.0", "        <type>pom</type>\n        <scope>import</scope>"),
  "    </dependencies>",
  "  </dependencyManagement>",
  "</project>",
].join("\n");

const NESTED_BOM_POM = [
  "<?xml version=\"1.0\" encoding=\"UTF-8\"?>",
  "<project>",
  "  <groupId>com.fasterxml.jackson</groupId>",
  "  <artifactId>jackson-bom</artifactId>",
  "  <version>2.19.0</version>",
  "  <packaging>pom</packaging>",
  "  <dependencyManagement>",
  "    <dependencies>",
  depEntry("com.fasterxml.jackson.core", "jackson-core", "2.19.2"),
  depEntry("com.fasterxml.jackson.core", "jackson-databind", "2.19.2"),
  "    </dependencies>",
  "  </dependencyManagement>",
  "</project>",
].join("\n");

describe("parseBomImports", () => {
  it("returns import-scoped entries with resolved properties, in declaration order", () => {
    const pom = [
      "<project>",
      "  <properties>",
      "    <nested.bom.version>2.19.0</nested.bom.version>",
      "  </properties>",
      "  <dependencyManagement>",
      "    <dependencies>",
      depEntry("org.example", "plain-lib", "1.0.0"),
      depEntry("com.fasterxml.jackson", "jackson-bom", "${nested.bom.version}", "        <type>pom</type>\n        <scope>import</scope>"),
      "    </dependencies>",
      "  </dependencyManagement>",
      "</project>",
    ].join("\n");
    expect(parseBomImports(pom)).toEqual([
      { group: "com.fasterxml.jackson", artifact: "jackson-bom", version: "2.19.0" },
    ]);
  });

  it("returns an empty list when nothing is import-scoped", () => {
    expect(parseBomImports(BOM_POM)).toEqual([]);
  });
});

describe("resolveBomManagedVersionsDeep", () => {
  type Fetcher = (group: string, artifact: string, version: string) => Promise<string | null>;

  function fetcherFor(entries: Record<string, string>): Fetcher {
    const log: string[] = [];
    return async (g, a, v) => {
      log.push(`${g}:${a}@${v}`);
      return entries[`${g}:${a}@${v}`] ?? null;
    };
  }

  it("merges root and imported BOMs; outer declarations win", async () => {
    const fetchPomXml = fetcherFor({
      "com.fasterxml.jackson:jackson-bom@2.19.0": NESTED_BOM_POM,
    });
    const map = await resolveBomManagedVersionsDeep(ROOT_BOM_WITH_IMPORTS, fetchPomXml);
    expect(map.get("org.example:root-lib")).toBe("1.0.0");
    // Root declares jackson-core 2.19.0 — it must win over the nested BOM's 2.19.2.
    expect(map.get("com.fasterxml.jackson.core:jackson-core")).toBe("2.19.0");
    // Not declared in the root, so the nested value is merged in.
    expect(map.get("com.fasterxml.jackson.core:jackson-databind")).toBe("2.19.2");
  });

  it("lets the first import win when two imported BOMs manage the same coordinate", async () => {
    const root = [
      "<project>",
      "  <dependencyManagement>",
      "    <dependencies>",
      depEntry("org.example", "first-bom", "1.0.0", "        <type>pom</type>\n        <scope>import</scope>"),
      depEntry("org.example", "second-bom", "1.0.0", "        <type>pom</type>\n        <scope>import</scope>"),
      "    </dependencies>",
      "  </dependencyManagement>",
      "</project>",
    ].join("\n");
    const bom = (entries: string) => [
      "<project>",
      `  <dependencyManagement><dependencies>${entries}  </dependencies></dependencyManagement>`,
      "</project>",
    ].join("\n");
    const fetchPomXml = fetcherFor({
      "org.example:first-bom@1.0.0": bom(depEntry("org.example", "shared-lib", "1.0.0") + depEntry("org.example", "first-only-lib", "1.0.0")),
      "org.example:second-bom@1.0.0": bom(depEntry("org.example", "shared-lib", "2.0.0") + depEntry("org.example", "second-only-lib", "1.0.0")),
    });
    const map = await resolveBomManagedVersionsDeep(root, fetchPomXml);
    expect(map.get("org.example:first-only-lib")).toBe("1.0.0");
    expect(map.get("org.example:second-only-lib")).toBe("1.0.0");
    // shared-lib is managed by both imports; the first import's value wins.
    expect(map.get("org.example:shared-lib")).toBe("1.0.0");
  });

  it("stops following imports at the depth cap", async () => {
    const chain = (ownLib: string, importLib?: string) => [
      "<project>",
      "  <dependencyManagement><dependencies>",
      depEntry("org.example", ownLib, "1.0.0"),
      ...(importLib ? [depEntry("org.example", importLib, "1.0.0", "        <type>pom</type>\n        <scope>import</scope>")] : []),
      "  </dependencies></dependencyManagement>",
      "</project>",
    ].join("\n");
    const fetchPomXml = fetcherFor({
      "org.example:mid-bom@1.0.0": chain("mid-lib", "leaf-bom"),
      "org.example:leaf-bom@1.0.0": chain("leaf-lib"),
    });
    const root = [
      "<project>",
      "  <dependencyManagement><dependencies>",
      depEntry("org.example", "root-lib", "1.0.0"),
      depEntry("org.example", "mid-bom", "1.0.0", "        <type>pom</type>\n        <scope>import</scope>"),
      "  </dependencies></dependencyManagement>",
      "</project>",
    ].join("\n");

    const shallow = await resolveBomManagedVersionsDeep(root, fetchPomXml, 1);
    expect(shallow.get("org.example:root-lib")).toBe("1.0.0");
    expect(shallow.get("org.example:mid-lib")).toBe("1.0.0"); // first-level import still merged
    expect(shallow.has("org.example:leaf-lib")).toBe(false); // its import chain is cut

    const deep = await resolveBomManagedVersionsDeep(root, fetchPomXml, 3);
    expect(deep.get("org.example:leaf-lib")).toBe("1.0.0");
  });

  it("guards against import cycles without refetching", async () => {
    const bomA = [
      "<project>",
      "  <dependencyManagement><dependencies>",
      depEntry("org.example", "a-lib", "1.0.0"),
      depEntry("org.example", "bom-b", "1.0.0", "        <type>pom</type>\n        <scope>import</scope>"),
      "  </dependencies></dependencyManagement>",
      "</project>",
    ].join("\n");
    const bomB = [
      "<project>",
      "  <dependencyManagement><dependencies>",
      depEntry("org.example", "b-lib", "1.0.0"),
      depEntry("org.example", "bom-a", "1.0.0", "        <type>pom</type>\n        <scope>import</scope>"),
      "  </dependencies></dependencyManagement>",
      "</project>",
    ].join("\n");
    let fetches = 0;
    const fetchPomXml: Fetcher = async (g, a) => {
      fetches++;
      return a === "bom-a" ? bomA : bomB;
    };
    const map = await resolveBomManagedVersionsDeep(bomA, fetchPomXml);
    expect(map.get("org.example:a-lib")).toBe("1.0.0");
    expect(map.get("org.example:b-lib")).toBe("1.0.0");
    // bom-a (root) + bom-b; the cycle back to bom-a is not followed again.
    expect(fetches).toBe(2);
  });

  it("tolerates an unserved nested BOM", async () => {
    const map = await resolveBomManagedVersionsDeep(ROOT_BOM_WITH_IMPORTS, fetcherFor({}));
    expect(map.get("org.example:root-lib")).toBe("1.0.0");
    expect(map.has("com.fasterxml.jackson.core:jackson-databind")).toBe(false);
  });

  it("fetches a node's imports concurrently within the concurrency bound", async () => {
    const root = [
      "<project>",
      "  <dependencyManagement><dependencies>",
      ...Array.from(
        { length: 10 },
        (_, i) => depEntry("org.example", `bom-${i}`, "1.0.0", "        <type>pom</type>\n        <scope>import</scope>"),
      ),
      "  </dependencies></dependencyManagement>",
      "</project>",
    ].join("\n");
    let inFlight = 0;
    let maxInFlight = 0;
    // Resolves immediately: the worker pool starts every worker's first fetch synchronously,
    // so overlap is structural (no wall-clock delay needed) — a serial walk would peak at 1.
    const fetchPomXml: Fetcher = (_g, a) => {
      inFlight++;
      maxInFlight = Math.max(maxInFlight, inFlight);
      return Promise.resolve(
        `<project><dependencyManagement><dependencies>${depEntry("org.example", `${a}-lib`, "1.0.0")}</dependencies></dependencyManagement></project>`,
      ).finally(() => {
        inFlight--;
      });
    };
    const map = await resolveBomManagedVersionsDeep(root, fetchPomXml);
    expect(maxInFlight).toBeGreaterThan(1); // parallel, not serial
    expect(maxInFlight).toBeLessThanOrEqual(8); // bounded by the default concurrency
    for (let i = 0; i < 10; i++) expect(map.get(`org.example:bom-${i}-lib`)).toBe("1.0.0");
  });

  it("stops once the needed coordinate is covered and does not fetch a later import", async () => {
    const imported = (artifact: string) =>
      depEntry("org.example", artifact, "1.0.0", "        <type>pom</type>\n        <scope>import</scope>");
    const bom = (entries: string) =>
      `<project><dependencyManagement><dependencies>${entries}</dependencies></dependencyManagement></project>`;
    const root = bom(imported("first-bom") + imported("second-bom") + imported("third-bom"));
    const calls: string[] = [];
    const fetchPomXml: Fetcher = async (_g, artifact) => {
      calls.push(artifact);
      if (artifact === "first-bom") return bom(depEntry("org.example", "shared-lib", "1.0.0") + depEntry("org.example", "first-only-lib", "1.0.0"));
      if (artifact === "second-bom") return bom(depEntry("org.example", "shared-lib", "2.0.0") + depEntry("org.example", "second-only-lib", "1.0.0"));
      return bom(depEntry("org.example", "third-only-lib", "1.0.0"));
    };
    const map = await resolveBomManagedVersionsDeep(root, fetchPomXml, 3, 8, new Set(["org.example:second-only-lib"]));
    expect(calls).toEqual(["first-bom", "second-bom"]);
    expect(map.get("org.example:shared-lib")).toBe("1.0.0");
    expect(map.get("org.example:second-only-lib")).toBe("1.0.0");
    expect(map.has("org.example:third-only-lib")).toBe(false);
  });
});

function withTempGradle(content: string, run: (filePath: string) => void): void {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "auto-bumper-bom-"));
  const filePath = path.join(dir, "build.gradle");
  fs.writeFileSync(filePath, content, "utf-8");
  try {
    run(filePath);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

const JAXB_CORE = "org.glassfish.jaxb:jaxb-core";

function jaxbAdvisory(introduced: string): AdvisoryEntry {
  return {
    id: "CVE-2026-92877",
    aliases: ["CVE-2026-92877"],
    ecosystems: ["Maven"],
    summary: "test vulnerability in jaxb-core",
    severity: [],
    affected: [{
      package: { name: JAXB_CORE, ecosystem: "Maven" },
      ranges: [{ type: "ECOSYSTEM", events: [{ introduced }] }],
    }],
    links: [],
  };
}

describe("computeProtectedPins", () => {
  const bomMap = new Map<string, string>([[JAXB_CORE, "4.0.8"]]);

  function seedEscapePin(filePath: string): void {
    applyBumps(filePath, [{ packageName: JAXB_CORE, targetVersion: "3.0.2", because: ["CVE-2026-92877"], isDowngrade: true }]);
  }

  it("protects a downgrade escape while the BOM-managed version is still affected", () => {
    withTempGradle(`dependencies {\n    implementation "org.slf4j:slf4j-api:2.0.16"\n}\n`, filePath => {
      seedEscapePin(filePath);

      const protectedPins = computeProtectedPins(fs.readFileSync(filePath, "utf-8"), bomMap, [jaxbAdvisory("4.0.0-M4")]);
      expect(protectedPins.get(JAXB_CORE)).toEqual({ packageName: JAXB_CORE, version: "3.0.2", bomVersion: "4.0.8" });
    });
  });

  it("does not protect a pin when the BOM-managed version is clean", () => {
    withTempGradle(`dependencies {\n    implementation "org.slf4j:slf4j-api:2.0.16"\n}\n`, filePath => {
      seedEscapePin(filePath);

      const protectedPins = computeProtectedPins(fs.readFileSync(filePath, "utf-8"), bomMap, [jaxbAdvisory("9.0.0")]);
      expect(protectedPins.size).toBe(0);
    });
  });

  it("does not protect a pin that is itself affected", () => {
    withTempGradle(`dependencies {\n    implementation "org.slf4j:slf4j-api:2.0.16"\n}\n`, filePath => {
      seedEscapePin(filePath);

      const protectedPins = computeProtectedPins(fs.readFileSync(filePath, "utf-8"), bomMap, [jaxbAdvisory("1.0.0")]);
      expect(protectedPins.size).toBe(0);
    });
  });
});

describe("declaredCoordsNeedDeepBom", () => {
  const flat = new Map([["org.springframework:spring-web", "6.1.5"], ["com.fasterxml.jackson.core:jackson-core", "2.17.0"]]);

  it("skips the deep fetch when every declared coordinate is already in the flat map", () => {
    expect(declaredCoordsNeedDeepBom(flat, ["org.springframework:spring-web", "com.fasterxml.jackson.core:jackson-core"])).toBe(false);
  });

  it("deep-fetches when a declared coordinate is missing from the flat map", () => {
    expect(declaredCoordsNeedDeepBom(flat, ["org.springframework:spring-web", "io.netty:netty-codec-http2"])).toBe(true);
  });

  it("deep-fetches when the flat map could not be loaded", () => {
    expect(declaredCoordsNeedDeepBom(null, ["org.springframework:spring-web"])).toBe(true);
  });
});
