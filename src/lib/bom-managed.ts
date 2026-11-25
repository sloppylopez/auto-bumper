/**
 * BOM managed-version lookup for Gradle platform detection.
 *
 * Fetches the platform BOM's POM (e.g. io.quarkus.platform:quarkus-bom:3.33.4.1) from the
 * project's repositories (Maven Central as fallback), extracts its dependencyManagement
 * versions, and caches them per BOM version — a published BOM is immutable, so a cache
 * hit needs no TTL. All network access is best-effort: any failure yields null and the
 * caller keeps best-effort behavior (no pin cleanup, no pin filtering).
 */
import fs from "node:fs";
import path from "node:path";
import { bomImportConcurrency, extractRepoUrls, fetchText, MAVEN_CENTRAL, stripTrailingSlashes } from "./repo-metadata.ts";
import { getCacheRoot } from "../path.ts";
import { findStaleManagedPins } from "./gradle-editor.ts";
import type { StaleManagedPin } from "./gradle-editor.ts";
import { isVersionAffectedByAdvisories } from "./matcher.ts";
import type { AdvisoryEntry } from "./types.ts";

/**
 * Managed versions declared by a BOM POM's <dependencyManagement> sections.
 * Key: "groupId:artifactId", value: version with ${property} references resolved.
 * Import-scoped (nested BOM) entries and unresolvable versions are skipped. Pure — unit-testable.
 */
/** `<profiles>` at `index`, not `<profile>`. */
function profilesTagAt(content: string, index: number): { close: boolean; end: number } | null {
  const close = content.startsWith("</", index);
  const nameAt = index + (close ? 2 : 1);
  if (!content.startsWith("profiles", nameAt)) return null;
  const after = nameAt + "profiles".length;
  const next = content[after];
  if (next !== ">" && next !== "/" && next !== " " && next !== "\t" && next !== "\n" && next !== "\r") return null;
  const gt = content.indexOf(">", after);
  if (gt === -1) return null;
  return { close: close || content[gt - 1] === "/", end: gt + 1 };
}

/** End index of a `<!-- -->` or `<![CDATA[ ]]>` section starting at `i`; null when neither. */
function skipXmlSection(xml: string, i: number): number | null {
  if (xml.startsWith("<!--", i)) {
    const end = xml.indexOf("-->", i + 4);
    return end === -1 ? xml.length : end + 3;
  }
  if (xml.startsWith("<![CDATA[", i)) {
    const end = xml.indexOf("]]>", i + 9);
    return end === -1 ? xml.length : end + 3;
  }
  return null;
}

/** Drop every `<profiles>` section. Activation is not evaluated. Comments and CDATA do not end the section. */
function stripProfiles(xml: string): string {
  let out = "";
  let i = 0;
  let depth = 0;
  while (i < xml.length) {
    const skip = skipXmlSection(xml, i);
    if (skip !== null) {
      out += depth === 0 ? xml.slice(i, skip) : "";
      i = skip;
      continue;
    }
    const tag = xml[i] === "<" ? profilesTagAt(xml, i) : null;
    if (!tag) {
      out += depth === 0 ? xml[i]! : "";
      i++;
      continue;
    }
    depth = tag.close ? Math.max(0, depth - 1) : depth + 1;
    i = tag.end;
  }
  return out;
}

interface BomPomParse {
  /** Non-import managed entries ("group:artifact" → version), first declaration wins. */
  managed: Map<string, string>;
  /** Import-scoped (nested BOM) entries in declaration order, properties resolved. */
  imports: Array<{ group: string; artifact: string; version: string }>;
}

function parseBomPom(pomXml: string): BomPomParse {
  const managed = new Map<string, string>();
  const imports: Array<{ group: string; artifact: string; version: string }> = [];
  const unconditionalPom = stripProfiles(pomXml);
  const props = parsePomProperties(unconditionalPom);

  /** Resolve ${property} references (up to 3 nested levels). Null when unresolvable. */
  const resolveRef = (value: string): string | null => {
    let v = value.trim();
    for (let i = 0; i < 3; i++) {
      const m = /^\$\{([^}]+)\}$/.exec(v);
      if (!m) return v;
      const next = props.get(m[1]!);
      if (next === undefined) return null;
      v = next.trim();
    }
    return /\$\{[^}]+\}/.test(v) ? null : v;
  };

  for (const dm of unconditionalPom.matchAll(/<dependencyManagement>[\s\S]*?<\/dependencyManagement>/g)) {
    const section = dm[0]!;
    for (const dep of section.matchAll(/<dependency>([\s\S]*?)<\/dependency>/g)) {
      const body = dep[1]!;
      const scope = tagValue(body, "scope");
      const type = tagValue(body, "type");
      const g = tagValue(body, "groupId");
      const a = tagValue(body, "artifactId");
      const v = tagValue(body, "version");
      if (!g || !a || !v) continue;
      const group = resolveRef(g);
      const artifact = resolveRef(a);
      const version = resolveRef(v);
      if (!group || !artifact || !version) continue; // unresolvable property — best-effort skip
      if (scope === "import" || type === "pom") {
        imports.push({ group, artifact, version });
        continue;
      }
      const key = `${group}:${artifact}`;
      if (!managed.has(key)) managed.set(key, version); // first declaration wins (Maven semantics)
    }
  }
  return { managed, imports };
}

export function parseBomManagedVersions(pomXml: string): Map<string, string> {
  return parseBomPom(pomXml).managed;
}

/** Import-scoped entries of a BOM POM's dependencyManagement (nested BOMs), properties resolved. */
export function parseBomImports(pomXml: string): Array<{ group: string; artifact: string; version: string }> {
  return parseBomPom(pomXml).imports;
}

/**
 * Managed versions of a BOM including its imported nested BOMs (e.g. spring-boot-dependencies →
 * jackson-bom). `fetchPomXml` resolves one imported BOM's raw POM (null when unserved). Outer
 * declarations win over imported ones, and among imports the first declaration wins (Maven
 * semantics); `depthCap` bounds the import chain and a seen-set guards against cycles. Pure —
 * unit-testable with an injected fetcher.
 *
 * When `needed` is omitted, a node's direct imports are fetched concurrently (bounded by
 * `concurrency`) and then applied in declaration order. When `needed` is set, imports are applied
 * one at a time and the walk stops once every needed coordinate has a version — a later import
 * cannot override an earlier one, so it is not fetched.
 */
export async function resolveBomManagedVersionsDeep(
  rootPomXml: string,
  fetchPomXml: (group: string, artifact: string, version: string) => Promise<string | null>,
  depthCap = 3,
  concurrency = 8,
  needed?: ReadonlySet<string>,
): Promise<Map<string, string>> {
  const walked = await walkBomImports(
    parseBomPom(rootPomXml),
    async (group, artifact, version) => {
      const xml = await fetchPomXml(group, artifact, version);
      return xml ? parseBomPom(xml) : null;
    },
    depthCap,
    concurrency,
    needed,
  );
  return walked.map;
}

interface BomParts {
  managed: Map<string, string>;
  imports: Array<{ group: string; artifact: string; version: string }>;
}

async function walkBomImports(
  root: BomParts,
  load: (group: string, artifact: string, version: string) => Promise<BomParts | null>,
  depthCap: number,
  concurrency: number,
  needed?: ReadonlySet<string>,
  onImport?: (done: number, total: number) => void,
): Promise<{ map: Map<string, string>; stoppedEarly: boolean }> {
  const out = new Map<string, string>();
  // Coordinates already scheduled for fetch. Each distinct coordinate is fetched at most once,
  // which bounds cycles (a nested BOM re-importing an ancestor) and diamonds alike.
  const seen = new Set<string>();
  let stoppedEarly = false;
  const track = !!needed && needed.size > 0;

  function covered(): boolean {
    if (!track || !needed) return false;
    for (const key of needed) if (!out.has(key)) return false;
    return true;
  }

  async function walk(node: BomParts | null, depth: number): Promise<void> {
    if (!node) return;
    for (const [k, v] of node.managed) if (!out.has(k)) out.set(k, v);
    if (depth >= depthCap) return;
    const pending: Array<{ group: string; artifact: string; version: string }> = [];
    for (const imp of node.imports) {
      const key = `${imp.group}:${imp.artifact}@${imp.version}`;
      if (seen.has(key)) continue; // cycle, diamond, or duplicate — already scheduled higher up
      seen.add(key);
      pending.push(imp);
    }
    if (pending.length === 0) return;
    // Covered with imports left unfetched: the map is not a full deep walk, so it must not be cached as one.
    if (covered()) {
      stoppedEarly = true;
      return;
    }

    if (track) {
      for (let i = 0; i < pending.length; i++) {
        if (covered()) {
          stoppedEarly = true;
          return;
        }
        const imp = pending[i]!;
        const child = await load(imp.group, imp.artifact, imp.version);
        if (depth === 0) onImport?.(i + 1, pending.length);
        await walk(child, depth + 1);
      }
      return;
    }

    const loaded: Array<BomParts | null> = new Array(pending.length);
    let cursor = 0;
    let reported = 0;
    await Promise.all(
      Array.from({ length: Math.min(concurrency, pending.length) }, async () => {
        while (true) {
          const i = cursor++;
          if (i >= pending.length) return;
          const imp = pending[i]!;
          loaded[i] = await load(imp.group, imp.artifact, imp.version);
          if (depth === 0) onImport?.(++reported, pending.length);
        }
      }),
    );
    for (let i = 0; i < pending.length; i++) await walk(loaded[i] ?? null, depth + 1);
  }

  await walk(root, 0);
  return { map: out, stoppedEarly };
}

/**
 * True when a declared coordinate is absent from the flat BOM map, so the caller must fetch
 * imported BOMs. A null flat map cannot answer. Every declared coordinate already present means
 * the flat map's versions are the ones Maven would use (the importer's own entry wins).
 */
export function declaredCoordsNeedDeepBom(
  flat: ReadonlyMap<string, string> | null,
  declared: readonly string[],
): boolean {
  if (!flat) return true;
  for (const coord of declared) if (!flat.has(coord)) return true;
  return false;
}

/** <properties> entries of a POM (name → literal value). */
function parsePomProperties(pomXml: string): Map<string, string> {
  const props = new Map<string, string>();
  const m = /<properties>([\s\S]*?)<\/properties>/.exec(pomXml);
  if (!m) return props;
  for (const p of m[1]!.matchAll(/<([A-Za-z][\w.-]*)>([^<]*)</g)) {
    props.set(p[1]!, p[2]!.trim());
  }
  return props;
}

/** Value of one <tag>...</tag> inside a dependency entry, trimmed. Null when absent. */
function tagValue(depBody: string, tag: string): string | null {
  const m = new RegExp(`<${tag}>([^<]+)</${tag}>`).exec(depBody);
  return m ? m[1]!.trim() : null;
}

/** Cache directory for parsed BOM maps (under the project's .auto-bumper root). */
function bomCacheDir(): string {
  return path.join(getCacheRoot(), "db", "bom");
}

function bomCachePath(group: string, artifact: string, version: string): string {
  const safe = (s: string) => s.replace(/[^A-Za-z0-9._-]/g, "_");
  return path.join(bomCacheDir(), `${safe(group)}__${safe(artifact)}__${safe(version)}.json`);
}

function readCachedBomMap(cachePath: string): Map<string, string> | null {
  try {
    const raw = fs.readFileSync(cachePath, "utf-8");
    const entries = JSON.parse(raw) as Array<[string, string]>;
    if (!Array.isArray(entries)) return null;
    return new Map(entries);
  } catch {
    return null; // missing or corrupt cache — treat as miss
  }
}

/** Atomic replace (Windows-safe). Cache write failure is not fatal. */
function writeCachedBomMap(cachePath: string, map: Map<string, string>): void {
  try {
    fs.mkdirSync(path.dirname(cachePath), { recursive: true });
    const tmp = `${cachePath}.tmp`;
    fs.writeFileSync(tmp, JSON.stringify([...map.entries()]));
    fs.renameSync(tmp, cachePath);
  } catch {
    // The parsed map is still returned to the caller.
  }
}

interface CachedBomParts {
  managed: Array<[string, string]>;
  imports: Array<{ group: string; artifact: string; version: string }>;
}

function partsCachePath(group: string, artifact: string, version: string): string {
  return `${bomCachePath(group, artifact, version)}.parts.json`;
}

function readCachedBomParts(cachePath: string): BomParts | null {
  try {
    const raw = JSON.parse(fs.readFileSync(cachePath, "utf-8")) as CachedBomParts;
    if (!raw || !Array.isArray(raw.managed) || !Array.isArray(raw.imports)) return null;
    return { managed: new Map(raw.managed), imports: raw.imports };
  } catch {
    return null;
  }
}

function writeCachedBomParts(group: string, artifact: string, version: string, parts: BomParts): void {
  const cachePath = partsCachePath(group, artifact, version);
  try {
    fs.mkdirSync(path.dirname(cachePath), { recursive: true });
    const tmp = `${cachePath}.tmp`;
    const body: CachedBomParts = { managed: [...parts.managed.entries()], imports: parts.imports };
    fs.writeFileSync(tmp, JSON.stringify(body));
    fs.renameSync(tmp, cachePath);
  } catch {
    // The parsed parts are still returned to the caller.
  }
}

/**
 * Managed versions of a platform BOM as published in its POM. Cached per BOM version under
 * .auto-bumper/db/bom (BOMs are immutable once published). Null when no repository served a
 * parseable BOM POM (offline, auth failure, unknown layout) — callers keep best-effort behavior.
 */
export async function fetchBomManagedVersions(
  manifestPath: string,
  group: string,
  artifact: string,
  version: string,
): Promise<Map<string, string> | null> {
  const cachePath = bomCachePath(group, artifact, version);
  const cached = readCachedBomMap(cachePath);
  if (cached) return cached;

  const bases = repoBases(manifestPath);
  for (const base of bases) {
    const pom = await fetchText(pomUrl(base, group, artifact, version));
    if (!pom) continue;
    const parsed = parseBomPom(pom);
    if (parsed.managed.size === 0) continue; // not a BOM, or no resolvable versions — try the next repository
    writeCachedBomMap(cachePath, parsed.managed);
    writeCachedBomParts(group, artifact, version, parsed);
    return parsed.managed;
  }
  return null;
}

/** How long a project repository may trail Maven Central and still win. */
let repoPreferWindowMs = 1000;

export function setBomRepoPreferWindowForTests(ms: number | null): void {
  repoPreferWindowMs = ms ?? 1000;
}

function repoBases(manifestPath: string): string[] {
  const bases = extractRepoUrls(manifestPath, "gradle");
  if (!bases.some(b => stripTrailingSlashes(b) === MAVEN_CENTRAL)) bases.push(MAVEN_CENTRAL);
  return bases;
}

function pomUrl(base: string, group: string, artifact: string, version: string): string {
  const groupPath = group.replaceAll(".", "/");
  return `${stripTrailingSlashes(base)}/${groupPath}/${artifact}/${version}/${artifact}-${version}.pom`;
}

function isCentral(base: string): boolean {
  return stripTrailingSlashes(base) === MAVEN_CENTRAL;
}

function hasBomContent(xml: string | null): boolean {
  if (!xml) return false;
  const parsed = parseBomPom(xml);
  return parsed.managed.size > 0 || parsed.imports.length > 0;
}

function delay(ms: number): Promise<null> {
  return new Promise(resolve => setTimeout(() => resolve(null), ms));
}

/** First POM body among urls. Null when every request fails. */
function firstPom(urls: string[]): Promise<string | null> {
  if (urls.length === 0) return Promise.resolve(null);
  return new Promise(resolve => {
    let pending = urls.length;
    let settled = false;
    const miss = () => {
      if (settled) return;
      pending--;
      if (pending === 0) resolve(null);
    };
    for (const url of urls) {
      void fetchText(url).then(body => {
        if (settled) return;
        if (body) {
          settled = true;
          resolve(body);
          return;
        }
        miss();
      }, miss);
    }
  });
}

/**
 * Project repositories and Maven Central are requested together. The project body wins when it
 * arrives within `repoPreferWindowMs` of Central (or Central has no POM). A private coordinate
 * still waits: Central answers 404 quickly, and a null Central result does not start the window.
 */
async function racePomXml(bases: string[], group: string, artifact: string, version: string): Promise<string | null> {
  const preferred = bases.filter(base => !isCentral(base));
  const central = bases.filter(base => isCentral(base));
  if (preferred.length === 0 || central.length === 0) {
    for (const base of bases) {
      const pom = await fetchText(pomUrl(base, group, artifact, version));
      if (hasBomContent(pom)) return pom;
    }
    return null;
  }
  const preferredTask = firstPom(preferred.map(base => pomUrl(base, group, artifact, version)));
  const centralTask = firstPom(central.map(base => pomUrl(base, group, artifact, version)));
  const first = await Promise.race([
    preferredTask.then(body => ({ source: "preferred" as const, body })),
    centralTask.then(body => ({ source: "central" as const, body })),
  ]);
  if (first.source === "preferred") {
    if (hasBomContent(first.body)) return first.body;
    const centralBody = await centralTask;
    return hasBomContent(centralBody) ? centralBody : null;
  }
  if (!hasBomContent(first.body)) {
    const preferredBody = await preferredTask;
    return hasBomContent(preferredBody) ? preferredBody : null;
  }
  const late = await Promise.race([preferredTask, delay(repoPreferWindowMs)]);
  if (hasBomContent(late)) return late;
  return first.body;
}

/** Raw BOM POM text. Project repositories and Maven Central are raced. Null when unserved. */
export async function fetchBomPomXml(
  manifestPath: string,
  group: string,
  artifact: string,
  version: string,
): Promise<string | null> {
  return racePomXml(repoBases(manifestPath), group, artifact, version);
}

async function loadBomParts(
  manifestPath: string,
  group: string,
  artifact: string,
  version: string,
): Promise<BomParts | null> {
  const cached = readCachedBomParts(partsCachePath(group, artifact, version));
  if (cached) return cached;
  const xml = await fetchBomPomXml(manifestPath, group, artifact, version);
  if (!xml) return null;
  const parsed = parseBomPom(xml);
  if (parsed.managed.size === 0 && parsed.imports.length === 0) return null;
  writeCachedBomParts(group, artifact, version, parsed);
  return parsed;
}

export interface DeepBomFetchOptions {
  /** Coordinates the caller still needs. Omit for a full import walk. */
  needed?: ReadonlySet<string>;
  /** Root-import progress: how many of the root BOM's imports have been fetched. */
  onImport?: (done: number, total: number) => void;
}

/**
 * Managed versions of a platform BOM including imported nested BOMs — the versions that actually
 * reach a published artifact's dependency set. Same best-effort contract as fetchBomManagedVersions.
 * A finished walk is cached under `.deep.json`. An early stop is not: a later call may need
 * coordinates that live in an import this walk did not fetch. Each parsed POM is cached on its own.
 */
export async function fetchBomManagedVersionsDeep(
  manifestPath: string,
  group: string,
  artifact: string,
  version: string,
  options?: DeepBomFetchOptions,
): Promise<Map<string, string> | null> {
  const cachePath = `${bomCachePath(group, artifact, version)}.deep.json`;
  const cached = readCachedBomMap(cachePath);
  if (cached) return cached;

  const root = await loadBomParts(manifestPath, group, artifact, version);
  if (!root || root.managed.size === 0) return null;
  const walked = await walkBomImports(
    root,
    (g, a, v) => loadBomParts(manifestPath, g, a, v),
    3,
    bomImportConcurrency(),
    options?.needed,
    options?.onImport,
  );
  if (!walked.stoppedEarly) writeCachedBomMap(cachePath, walked.map);
  return walked.map;
}

/**
 * Stale managed pins whose removal would reintroduce a known vulnerability: the BOM-managed
 * version is affected while the pinned version is not (e.g. a downgrade escape below
 * `introduced` when no forward fix exists). These must survive BOM pin cleanup. Pure — unit-testable.
 */
export function computeProtectedPins(
  content: string,
  bomManaged: ReadonlyMap<string, string>,
  advisories: readonly AdvisoryEntry[],
): Map<string, StaleManagedPin> {
  const protectedPins = new Map<string, StaleManagedPin>();
  for (const stale of findStaleManagedPins(content, bomManaged)) {
    // Probe each version in its own matcher call: matchVulnerabilities dedupes findings
    // per (advisory, package), so a single two-version probe would collapse to one finding.
    if (
      isVersionAffectedByAdvisories(stale.packageName, stale.bomVersion, "maven", advisories) &&
      !isVersionAffectedByAdvisories(stale.packageName, stale.version, "maven", advisories)
    ) {
      protectedPins.set(stale.packageName, stale);
    }
  }
  return protectedPins;
}
