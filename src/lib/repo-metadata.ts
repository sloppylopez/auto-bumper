import fs from "node:fs";
import { compareMavenVersion } from "./matcher.ts";

/**
 * Repository metadata queries used to re-target fixes when the OSV fixed version
 * is not available in the project's repositories (e.g. yanked releases).
 * All network access is best-effort: any failure yields null and the caller falls
 * back to a safe rollback.
 */

export const MAVEN_CENTRAL = "https://repo.maven.apache.org/maven2";

/** Extract repository base URLs declared in a Gradle or Maven manifest. */
export function extractRepoUrls(manifestPath: string, kind: "gradle" | "maven"): string[] {
  let content: string;
  try {
    content = fs.readFileSync(manifestPath, "utf-8");
  } catch {
    return [];
  }

  const urls = new Set<string>();
  if (kind === "gradle") {
    // url 'https://...' / url "..." / url uri("...") / url = uri("...") — covers maven { url ... } blocks
    for (const m of content.matchAll(/url\s*(?:=\s*)?(?:uri\(\s*)?["'](https?:\/\/[^"']+)["']/g)) {
      urls.add(m[1]!);
    }
    if (/mavenCentral\s*\(/.test(content)) urls.add(MAVEN_CENTRAL);
    if (/jcenter\s*\(/.test(content)) urls.add("https://jcenter.bintray.com");
    if (/\bgoogle\s*\(/.test(content)) urls.add("https://dl.google.com/dl/android/maven2");
  } else {
    collectMavenRepoUrls(content, urls);
  }

  return [...urls];
}

/** Collect <url> entries from a Maven <repositories> block. */
function collectMavenRepoUrls(content: string, urls: Set<string>): void {
  const repos = /<repositories>[\s\S]*?<\/repositories>/.exec(content);
  if (repos) {
    for (const m of repos[0].matchAll(/<url>([^<]+)<\/url>/g)) urls.add(m[1]!.trim());
  }
  if (urls.size === 0) urls.add(MAVEN_CENTRAL); // Maven always has central implicitly
}

/** True when `version` appears exactly in the <versions> list of a maven-metadata.xml body. Null when the body has no <versions> element. Pure — unit-testable. */
export function versionInMetadata(xml: string, version: string): boolean | null {
  const versions = /<versions>([\s\S]*?)<\/versions>/.exec(xml);
  if (!versions) return null;
  for (const m of versions[0].matchAll(/<version>([^<]+)<\/version>/g)) {
    if (m[1]!.trim() === version) return true;
  }
  return false;
}

/** Smallest non-SNAPSHOT version strictly greater than `minVersion`, or null. Pure — unit-testable. */
export function pickNextVersion(versions: string[], minVersion: string): string | null {
  const above = versions.filter(v => !isPreReleaseOrSnapshot(v) && compareMavenVersion(v, minVersion) > 0);
  if (above.length === 0) return null;
  above.sort(compareMavenVersion);
  return above[0]!;
}

/** Newest GA release (no SNAPSHOT, milestone, RC, alpha/beta or Java build qualifier) strictly below `boundary`, or null. Pure — unit-testable. */
export function pickPreviousVersion(versions: string[], boundary: string): string | null {
  const below = versions.filter(v => !isPreReleaseOrSnapshot(v) && compareMavenVersion(v, boundary) < 0);
  if (below.length === 0) return null;
  let best = below[0];
  for (const v of below.slice(1)) {
    if (compareMavenVersion(v, best) > 0) best = v;
  }
  return best;
}

/** Version entries of a Maven maven-metadata.xml, in document order. */
export function extractMetadataVersions(body: string): string[] {
  const versions = [...body.matchAll(/<version>([^<]+)<\/version>/g)].map(m => m[1].trim());
  const latest = /<latest>([^<]+)<\/latest>/.exec(body);
  if (latest) {
    const v = latest[1].trim();
    if (!versions.includes(v)) versions.push(v);
  }
  return versions;
}

/**
 * True for pre-release / snapshot version strings (Maven convention): SNAPSHOT, milestones
 * (-M1 / .M1), alpha/beta (-Beta1 / .Beta1), release candidates (-RC1/-CR1/.RC1), early
 * access/dev builds, and Java build qualifiers (-b02, -b140310.1920). Qualifiers may be
 * dash- or dot-separated. GA releases carry no suffix or a final/release word (.FINAL,
 * .RELEASE) and pass through.
 */
export function isPreReleaseOrSnapshot(version: string): boolean {
  return /SNAPSHOT$/i.test(version) ||
    /[.-](alpha|beta|rc|cr|milestone|ea|dev)(\d*)$|[.-]m\d+$/i.test(version) ||
    /-b\d+(\.\d+)*$/i.test(version);
}

/** Opt-in bump stages. Least mature first: alpha, beta, milestone, rc. */
export type PreReleaseStage = "alpha" | "beta" | "milestone" | "rc";

/** CLI flag that consents to one stage. `-y` does not set these. */
export const PRE_RELEASE_FLAG: Record<PreReleaseStage, string> = {
  alpha: "--allow-alpha",
  beta: "--allow-beta",
  milestone: "--allow-milestone",
  rc: "--allow-rc",
};

/**
 * Stage of a pre-release, or null for a GA release and for pre-releases no flag
 * accepts (SNAPSHOT, ea, dev, Java `-bNN`). `RC` and `CR` share the rc stage.
 * Dash or dot qualifier (`4.0.0-M1`, `9.2.0.Beta1`).
 */
export function preReleaseStage(version: string): PreReleaseStage | null {
  if (!isPreReleaseOrSnapshot(version)) return null;
  if (/[.-](rc|cr)\d*$/i.test(version)) return "rc";
  if (/[.-]milestone\d*$|[.-]m\d+$/i.test(version)) return "milestone";
  if (/[.-]beta\d*$/i.test(version)) return "beta";
  if (/[.-]alpha\d*$/i.test(version)) return "alpha";
  return null;
}

/** Consent flag for this pre-release, or null when no flag accepts it. */
export function preReleaseConsentFlag(version: string): string | null {
  const stage = preReleaseStage(version);
  return stage ? PRE_RELEASE_FLAG[stage] : null;
}

/** True when `version` is a pre-release of a stage the caller opted into. */
export function preReleaseAllowed(version: string, allow: ReadonlySet<PreReleaseStage>): boolean {
  const stage = preReleaseStage(version);
  return stage !== null && allow.has(stage);
}

/** The qualifier after the last dash, e.g. "jre" in "33.6.0-jre". */
function qualifierSuffix(version: string): string {
  const idx = version.lastIndexOf("-");
  return idx > 0 ? version.slice(idx + 1) : "";
}

/**
 * Build-variant candidates for a target version that is not published bare (guava-style
 * releases ship as `-jre`/`-android` only), in preference order: the installed version's
 * own variant first so a -jre line stays on -jre, then the other. Pure — unit-testable.
 */
export function buildVariantCandidates(targetVersion: string, installedVersion?: string): string[] {
  const suffix = qualifierSuffix(installedVersion ?? "");
  const order = (suffix === "jre" || suffix === "android") ? [suffix] : [];
  for (const s of ["jre", "android"]) if (!order.includes(s)) order.push(s);
  return order.map(s => `${targetVersion}-${s}`);
}

/**
 * Newest non-prerelease Maven release strictly newer than `currentVersion`
 * (Maven version ordering), or null when the newest available is not newer
 * (or there are no versions). Ties on numeric equality (e.g. 33.7.2-jre vs
 * 33.7.2-android) prefer the release carrying the same qualifier suffix as
 * `currentVersion`, else the first in document order — so a -jre line stays
 * on -jre when the vendor publishes both variants of the same number.
 */
export function latestReleaseVersion(versions: string[], currentVersion: string): string | null {
  const eligible = versions.filter(v => !isPreReleaseOrSnapshot(v) && compareMavenVersion(v, currentVersion) > 0);
  if (eligible.length === 0) return null;
  let best = eligible[0];
  for (const v of eligible.slice(1)) {
    const cmp = compareMavenVersion(v, best);
    if (cmp > 0) best = v;
    else if (cmp === 0) {
      // Numeric tie: prefer the one matching the current qualifier suffix.
      const curSuffix = qualifierSuffix(currentVersion);
      if (curSuffix && qualifierSuffix(v) === curSuffix && qualifierSuffix(best) !== curSuffix) best = v;
    }
  }
  return best;
}

/**
 * True when Basic auth from the environment should be sent to this host.
 * A label must be exactly `artifactory` or the host must be `*.jfrog.io`.
 * `notartifactory.example` does not qualify.
 */
export function hostAcceptsEnvCredentials(host: string): boolean {
  const labels = host.toLowerCase().split(".");
  if (labels.at(-1) === "io" && labels.at(-2) === "jfrog") return true;
  return labels.includes("artifactory");
}

export interface RepoRequestInit {
  headers: Record<string, string>;
  /** `manual` when a password is attached, so a redirect cannot carry it. */
  redirect: "follow" | "manual";
}

/** Headers for a repository metadata GET. Passwords go only to https, and never on a redirect. */
export function repoRequestInit(url: string, creds?: { user?: string; pass?: string }): RepoRequestInit | null {
  let parsed: URL;
  try {
    parsed = new URL(url);
  } catch {
    return null;
  }
  if (parsed.protocol !== "https:" && parsed.protocol !== "http:") return null;

  const headers: Record<string, string> = {};
  const user = creds?.user;
  const pass = creds?.pass;
  if (parsed.protocol === "https:" && user && pass && hostAcceptsEnvCredentials(parsed.hostname)) {
    const basicAuth = Buffer.from(`${user}:${pass}`).toString("base64");
    headers.Authorization = `Basic ${basicAuth}`;
    return { headers, redirect: "manual" };
  }
  return { headers, redirect: "follow" };
}

// ── Circuit breaker for degraded repository hosts ────────────────────────────────────────────
// A fetch exception (timeout, DNS failure, connection refused) means the network path to that
// host is broken — not that an artifact is missing; a response body that stalls past its read
// deadline counts the same way. Without a breaker, every candidate in the
// planning pass re-probes the dead host and burns 10s each (the v1.0.2 stall: ~27 serial calls
// × 2 bases × 10s ≈ 9 minutes of silence). After two consecutive network failures a host is
// skipped, but only for REPROBE_WINDOW_MS at a time: the fast mirror behind a flaky VPN (the
// common case — corporate JFrog + Central fallback) recovers mid-run and must rejoin instead of
// leaving every remaining fetch on the slower fallback. A truly dead host costs at most one
// 10s timeout per window; a complete response — even 404/401 — proves the path is alive and
// resets the counter fully (headers alone do not: the body may still stall). Process-lifetime
// state: one CLI invocation is one run.
const NETWORK_FAILURES_TO_TRIP = 2;
/** A tripped host gets exactly one re-probe per window, so recovery takes at most one minute. */
export const REPROBE_WINDOW_MS = 60_000;

interface HostBreakerState {
  failures: number;
  /** When the host entered (or re-entered) the tripped state. */
  trippedAt: number | null;
  /** Consecutive complete-but-slow responses (cleared only by sustained fast responses). */
  slowCount: number;
  /** Consecutive fast responses since the last evidence — two in a row clear slowCount. */
  fastStreak: number;
  /** When the host was demoted for responding too slowly. */
  degradedAt: number | null;
}

const breakerByHost = new Map<string, HostBreakerState>();
/** Hosts that have returned a complete, fast response in this process. */
const fastRepoHosts = new Set<string>();

function freshHostState(): HostBreakerState {
  return { failures: 0, trippedAt: null, slowCount: 0, fastStreak: 0, degradedAt: null };
}

function recordNetworkFailure(host: string): void {
  const s = breakerByHost.get(host) ?? freshHostState();
  s.failures += 1;
  if (s.failures >= NETWORK_FAILURES_TO_TRIP) s.trippedAt = Date.now(); // (re)trip counts from now
  breakerByHost.set(host, s);
}

/** A host is skipped while tripped and its re-probe window has not elapsed. */
function isTripped(host: string): boolean {
  const s = breakerByHost.get(host);
  if (!s || s.failures < NETWORK_FAILURES_TO_TRIP) return false;
  return Date.now() - (s.trippedAt ?? 0) < REPROBE_WINDOW_MS;
}

/** Hosts currently skipped by the breaker. */
export function trippedRepoHosts(): string[] {
  return [...breakerByHost.keys()].filter(isTripped);
}

/** A complete response slower than this is evidence of a degraded (not dead) host. */
const SLOW_RESPONSE_MS = 10_000;
/** Test hook: override the slow-response threshold (null restores the production default). */
let slowResponseMsForTests: number | null = null;
export function setSlowResponseThresholdForTests(ms: number | null): void {
  slowResponseMsForTests = ms;
}
const SLOW_RESPONSES_TO_DEGRADE = 2;

/** A complete but pathologically slow response counts toward demoting the host. */
function recordSlowResponse(host: string): void {
  const s = breakerByHost.get(host) ?? freshHostState();
  s.slowCount += 1;
  if (s.slowCount >= SLOW_RESPONSES_TO_DEGRADE) s.degradedAt = Date.now(); // (re)demote counts from now
  breakerByHost.set(host, s);
}

/** A demoted host is skipped while its re-probe window has not elapsed. */
function isDegraded(host: string): boolean {
  const s = breakerByHost.get(host);
  if (!s || s.degradedAt === null) return false;
  return Date.now() - s.degradedAt < REPROBE_WINDOW_MS;
}

/** Hosts currently skipped because they respond too slowly. */
export function degradedRepoHosts(): string[] {
  return [...breakerByHost.keys()].filter(isDegraded);
}

/** Test hook: clear breaker state between tests. */
export function resetRepoHostBreakerForTests(): void {
  breakerByHost.clear();
  fastRepoHosts.clear();
}

/**
 * How many imported BOMs to fetch at once. Stay at 8 until a host has answered quickly
 * and none are tripped or demoted, so the first wave does not stampede a slow repository.
 */
export function bomImportConcurrency(): number {
  if (degradedRepoHosts().length > 0 || trippedRepoHosts().length > 0) return 8;
  return fastRepoHosts.size === 0 ? 8 : 16;
}

/** Hard deadline for reading a response body, separate from the header timeout below. */
const FETCH_BODY_TIMEOUT_MS = 30_000;
/** Test hook: override the body-read deadline (null restores the production default). */
let bodyTimeoutMsForTests: number | null = null;
export function setFetchBodyTimeoutForTests(ms: number | null): void {
  bodyTimeoutMsForTests = ms;
}

/** Hard deadline for the headers phase. Bun ties a fetch signal to body reads as well, so a signal
 *  left attached would fail every slow-but-alive response at this point — the host is bounded by an
 *  explicit AbortController that is cleared once the headers arrive. */
const FETCH_HEADER_TIMEOUT_MS = 10_000;

/**
 * Read a response body with a hard deadline. A host that accepts connections and sends headers but
 * then stalls the stream (observed on a corporate JFrog under concurrent load) would hang `res.text()`
 * forever. A stalled body is evidence of a broken path, not a missing artifact: cancel it and count a
 * network failure for the host so the breaker can skip it. A rejected body read returns null WITHOUT
 * attribution — headers arrived fine, so the path is alive.
 */
async function readBodyWithTimeout(res: Response, host: string, startedAt: number): Promise<string | null> {
  let timer: ReturnType<typeof setTimeout> | undefined;
  let timedOut = false;
  const deadline = new Promise<null>(resolve => {
    timer = setTimeout(() => {
      timedOut = true;
      resolve(null);
    }, bodyTimeoutMsForTests ?? FETCH_BODY_TIMEOUT_MS);
  });
  const text = res.text().catch(() => null as string | null); // never an unhandled rejection
  const raced = await Promise.race([text, deadline]);
  clearTimeout(timer!);
  if (timedOut) {
    res.body?.cancel().catch(() => {});
    recordNetworkFailure(host);
    return null;
  }
  noteUsableResponse(host, startedAt); // body read completed (or failed after headers) — path is alive
  return raced; // null here means the body read itself failed — not a host failure
}

/** A complete response proves the host's path is alive. A fast one clears failures (and rejoins a
 *  penalized host); a slow one counts toward demoting the host so a faster fallback can serve
 *  (re-probed every minute). */
function noteUsableResponse(host: string, startedAt: number): void {
  if (Date.now() - startedAt > (slowResponseMsForTests ?? SLOW_RESPONSE_MS)) {
    fastRepoHosts.delete(host);
    recordSlowResponse(host);
  } else {
    fastRepoHosts.add(host);
    markHostAlive(host);
  }
}

/** A complete, usable response proves the host's path is alive and clears its failure count. While
 *  penalized (tripped or demoted) it is a successful re-probe: full reset, the host rejoins.
 *  Otherwise a single fast response does NOT clear slow evidence — a flapping host (slow, fast,
 *  slow) must still be able to demote instead of making every fetch pay its latency; two
 *  consecutive fast responses prove sustained health and do clear it. */
function markHostAlive(host: string): void {
  const s = breakerByHost.get(host);
  if (!s) return;
  s.failures = 0;
  if (s.trippedAt !== null || s.degradedAt !== null) {
    s.trippedAt = null;
    s.degradedAt = null;
    s.slowCount = 0;
    s.fastStreak = 0;
    return;
  }
  s.fastStreak += 1;
  if (s.fastStreak >= 2) {
    s.slowCount = 0;
    s.fastStreak = 0;
  }
}

/** One fetch attempt attributed to its host for the breaker, with a hard header deadline. Null on
 *  skip (tripped or demoted) or network failure; startedAt lets the caller measure total response
 *  latency. Liveness is NOT claimed here: an eager reset on header arrival would erase body-stall
 *  failures (headers OK, stream never completes) before they can accumulate a trip, so the caller
 *  marks the host alive only once the response is fully usable. */
async function fetchWithBreaker(url: string | URL, init: RequestInit): Promise<{ res: Response; startedAt: number } | null> {
  let host: string;
  try {
    host = new URL(url).hostname;
  } catch {
    return null;
  }
  if (isTripped(host) || isDegraded(host)) return null;
  const startedAt = Date.now();
  const ctrl = new AbortController();
  const headerTimer = setTimeout(() => ctrl.abort(), FETCH_HEADER_TIMEOUT_MS);
  let res: Response;
  try {
    res = await fetch(url, { ...init, signal: ctrl.signal });
  } catch {
    clearTimeout(headerTimer);
    recordNetworkFailure(host); // a header timeout and a network error are host evidence alike
    return null;
  }
  clearTimeout(headerTimer);
  return { res, startedAt }; // liveness is proven by the caller once the response is fully usable
}

/** Fetch a document with a short timeout and optional env-based Basic auth. Null on any failure. */
export async function fetchText(url: string): Promise<string | null> {
  const init = repoRequestInit(url, {
    user: process.env.JFROG_USER || process.env.MAVEN_USERNAME,
    pass: process.env.JFROG_TOKEN || process.env.MAVEN_PASSWORD,
  });
  if (!init) return null;
  let host = "";
  try {
    host = new URL(url).hostname;
  } catch {
    return null; // malformed URL — repoRequestInit should have rejected it already
  }

  try {
    const first = await fetchWithBreaker(url, { headers: init.headers, redirect: init.redirect });
    if (!first) return null;
    const res = first.res;
    if (init.redirect === "manual" && res.status >= 300 && res.status < 400) {
      noteUsableResponse(host, first.startedAt); // origin answered completely — it is alive whatever we do with the redirect
      const loc = res.headers.get("location");
      if (!loc) return null;
      let next: URL;
      try {
        next = new URL(loc, url);
      } catch {
        return null; // malformed Location — not a network failure of the origin host
      }
      if (next.protocol !== "https:") return null;
      // The follow hop is a different host: it checks and trips its own breaker entry.
      const again = await fetchWithBreaker(next, { redirect: "manual" });
      if (!again || !again.res.ok) {
        if (again) noteUsableResponse(next.hostname, again.startedAt); // complete response from the follow host
        return null;
      }
      return await readBodyWithTimeout(again.res, next.hostname, again.startedAt);
    }
    if (!res.ok) {
      noteUsableResponse(host, first.startedAt); // a complete 4xx/5xx response proves the path is alive
      return null;
    }
    return await readBodyWithTimeout(res, host, first.startedAt);
  } catch {
    // Body-read failure after headers arrived — don't attribute it to the host.
    return null;
  }
}

/** Remove trailing slashes (linear scan, no regex). */
export function stripTrailingSlashes(s: string): string {
  let end = s.length;
  while (end > 0 && s[end - 1] === "/") end--;
  return s.slice(0, end);
}

/**
 * Smallest version available in the project's repositories that is strictly greater
 * than `minVersion`, or null when none exists or metadata cannot be fetched
 * (offline, auth failure, unknown layout). Best-effort.
 */
export async function findNextAvailableVersion(
  manifestPath: string,
  kind: "gradle" | "maven",
  packageName: string,
  minVersion: string,
): Promise<string | null> {
  const [group, name] = packageName.split(":");
  if (!group || !name) return null;

  const baseUrls = extractRepoUrls(manifestPath, kind);
  if (baseUrls.length === 0) return null;

  const groupPath = group.replaceAll(".", "/");
  const seen = new Set<string>();
  for (const base of baseUrls) {
    const url = `${stripTrailingSlashes(base)}/${groupPath}/${name}/maven-metadata.xml`;
    const xml = await fetchText(url);
    if (!xml) continue;
    for (const m of xml.matchAll(/<version>([^<]+)<\/version>/g)) {
      seen.add(m[1]!.trim());
    }
  }

  return pickNextVersion([...seen], minVersion);
}

/**
 * Latest non-prerelease release of `packageName` strictly newer than
 * `currentVersion`, read from the repository's maven-metadata.xml (the project's
 * declared repositories first, then Maven Central). `version` is null when nothing
 * newer exists or no metadata was reachable; `metadataFound` distinguishes "already
 * at the latest release" from "no metadata could be fetched".
 */
export async function findLatestAvailableVersion(
  manifestPath: string,
  kind: "gradle" | "maven",
  packageName: string,
  currentVersion: string,
): Promise<{ version: string | null; metadataFound: boolean }> {
  const [group, artifact] = packageName.split(":");
  if (!group || !artifact) return { version: null, metadataFound: false };

  let bases = extractRepoUrls(manifestPath, kind);
  if (!bases.some(b => stripTrailingSlashes(b) === MAVEN_CENTRAL)) bases.push(MAVEN_CENTRAL);
  const groupPath = group.replaceAll(".", "/");
  for (const base of bases) {
    const xml = await fetchText(`${stripTrailingSlashes(base)}/${groupPath}/${artifact}/maven-metadata.xml`);
    if (!xml) continue;
    const versions = extractMetadataVersions(xml);
    if (versions.length === 0) continue;
    return { version: latestReleaseVersion(versions, currentVersion), metadataFound: true };
  }
  return { version: null, metadataFound: false };
}

/**
 * Newest non-prerelease release of `packageName` strictly below `boundary`, read from the
 * repository's maven-metadata.xml (the project's declared repositories first, then Maven
 * Central). Null when nothing below the boundary exists or no metadata was reachable.
 * Best-effort.
 */
export async function findPreviousAvailableVersion(
  manifestPath: string,
  kind: "gradle" | "maven",
  packageName: string,
  boundary: string,
): Promise<string | null> {
  const [group, artifact] = packageName.split(":");
  if (!group || !artifact) return null;

  let bases = extractRepoUrls(manifestPath, kind);
  if (!bases.some(b => stripTrailingSlashes(b) === MAVEN_CENTRAL)) bases.push(MAVEN_CENTRAL);
  const groupPath = group.replaceAll(".", "/");
  for (const base of bases) {
    const xml = await fetchText(`${stripTrailingSlashes(base)}/${groupPath}/${artifact}/maven-metadata.xml`);
    if (!xml) continue;
    const versions = extractMetadataVersions(xml);
    if (versions.length === 0) continue;
    return pickPreviousVersion(versions, boundary);
  }
  return null;
}

/**
 * Every version listed in the maven-metadata.xml of the project's declared repositories
 * plus Maven Central (union; GA and pre-release alike, callers filter). Null when no
 * metadata could be fetched at all (offline, auth failure) — callers keep best-effort
 * behavior.
 */
export async function listAvailableVersions(
  manifestPath: string,
  kind: "gradle" | "maven",
  packageName: string,
): Promise<string[] | null> {
  const [group, name] = packageName.split(":");
  if (!group || !name) return null;

  let bases = extractRepoUrls(manifestPath, kind);
  if (!bases.some(b => stripTrailingSlashes(b) === MAVEN_CENTRAL)) bases.push(MAVEN_CENTRAL);
  const groupPath = group.replaceAll(".", "/");
  const seen = new Set<string>();
  for (const base of bases) {
    const xml = await fetchText(`${stripTrailingSlashes(base)}/${groupPath}/${name}/maven-metadata.xml`);
    if (!xml) continue;
    for (const v of extractMetadataVersions(xml)) seen.add(v);
  }
  return seen.size > 0 ? [...seen] : null;
}

/**
 * Whether `version` is listed in the maven-metadata.xml of any of the project's repositories.
 * True when a repository lists it; false when metadata was fetched but no repository lists
 * the version (e.g. an advisory "fixed" version that was never published); null when no
 * metadata could be fetched at all (offline, auth failure) — callers keep best-effort behavior.
 */
export async function versionPublishedInRepos(
  manifestPath: string,
  kind: "gradle" | "maven",
  packageName: string,
  version: string,
): Promise<boolean | null> {
  const [group, name] = packageName.split(":");
  if (!group || !name) return null;

  const baseUrls = extractRepoUrls(manifestPath, kind);
  if (baseUrls.length === 0) return null;

  const groupPath = group.replaceAll(".", "/");
  let fetchedAny = false;
  for (const base of baseUrls) {
    const url = `${stripTrailingSlashes(base)}/${groupPath}/${name}/maven-metadata.xml`;
    const xml = await fetchText(url);
    if (!xml) continue;
    fetchedAny = true;
    if (versionInMetadata(xml, version)) return true;
  }
  return fetchedAny ? false : null;
}
