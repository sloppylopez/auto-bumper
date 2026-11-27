/**
 * Advisories from the local Snyk CLI (`snyk test --all-projects --json`).
 * Used only when scan/fix is passed `--snyk`. The OSV dump and the supplemental
 * sources (including the security.snyk.io page cache) are not consulted.
 *
 * Each reported vulnerability becomes an OSV-shaped entry whose affected set is
 * the installed version Snyk named, plus a `fixed` event from the first `fixedIn`
 * value. Other versions of the same package stay unmatched.
 */
import { spawn } from "node:child_process";
import type { AdvisoryEntry } from "./types.ts";

/** Thrown when `--snyk` is combined with `--offline`. */
export const SNYK_OFFLINE_ERROR = "--snyk requires network access; drop --offline.";

export function assertSnykOnline(offline: boolean | undefined): void {
  if (offline) throw new Error(SNYK_OFFLINE_ERROR);
}

/** Same label buckets as the public-page converter in snyk-advisories.ts. */
const SNYK_SEVERITY_SCORE: Record<string, string> = { critical: "9.0", high: "7.5", medium: "4.0", low: "3.0" };

export interface SnykSpawnResult {
  code: number | null;
  stdout: string;
  stderr: string;
}

/** `command` is `snyk.exe` on Windows and `snyk` elsewhere. `args` are already split. */
export type SnykSpawn = (command: string, args: string[], cwd: string) => Promise<SnykSpawnResult>;

export function snykExecutable(): string {
  return process.platform === "win32" ? "snyk.exe" : "snyk";
}

/** Argv for `snyk test`. `--org` is a separate argument so the org id is never shell-quoted. */
export function snykTestArgs(org?: string): string[] {
  const args = ["test", "--all-projects", "--json"];
  if (org) args.push("--org", org);
  return args;
}

interface SnykCliVuln {
  id?: string;
  title?: string;
  severity?: string;
  cvssScore?: number | string;
  packageName?: string;
  version?: string;
  fixedIn?: Array<string | null> | null;
  identifiers?: { CVE?: string[]; GHSA?: string[] };
  language?: string;
  packageManager?: string;
}

interface SnykCliProject {
  packageManager?: string;
  vulnerabilities?: SnykCliVuln[];
}

interface GroupedVuln {
  id: string;
  aliases: string[];
  ecosystem: string;
  packageName: string;
  summary: string;
  score: string;
  versions: Set<string>;
  fixed: Set<string>;
  links: Array<{ url: string }>;
}

/** Map a Snyk package manager (or language) onto an auto-bumper ecosystem. Null when we cannot match it. */
function ecosystemFor(packageManager: string | undefined, language: string | undefined): string | null {
  const key = (packageManager ?? language ?? "").toLowerCase();
  if (key === "maven" || key === "gradle" || key === "java") return "maven";
  if (key === "npm" || key === "yarn" || key === "pnpm" || key === "javascript") return "npm";
  if (key === "pip" || key === "poetry" || key === "pipenv" || key === "python") return "pypi";
  if (key === "cargo" || key === "rust") return "crates.io";
  if (key === "gomodules" || key === "golang" || key === "go") return "go";
  return null;
}

function cleanVersion(version: string): string {
  return version.trim().replace(/^v/, "");
}

function snykScore(vuln: SnykCliVuln): string {
  const raw = vuln.cvssScore;
  if (typeof raw === "number" && Number.isFinite(raw)) return String(raw);
  if (typeof raw === "string" && /^\d/.test(raw.trim())) {
    const n = Number.parseFloat(raw.trim());
    if (Number.isFinite(n)) return String(n);
  }
  return SNYK_SEVERITY_SCORE[(vuln.severity ?? "").toLowerCase()] ?? "3.0";
}

/** First `{` or `[` through its matching close, so a banner in front of the JSON is ignored. */
export function extractJson(text: string): string {
  const start = text.search(/[\[{]/);
  if (start < 0) throw new Error("snyk test did not return JSON.");
  let depth = 0;
  let inStr = false;
  let esc = false;
  for (let i = start; i < text.length; i++) {
    const c = text[i];
    if (inStr) {
      if (esc) {
        esc = false;
        continue;
      }
      if (c === "\\") {
        esc = true;
        continue;
      }
      if (c === '"') inStr = false;
      continue;
    }
    if (c === '"') {
      inStr = true;
      continue;
    }
    if (c === "{" || c === "[") depth++;
    else if (c === "}" || c === "]") {
      depth--;
      if (depth === 0) return text.slice(start, i + 1);
    }
  }
  throw new Error("snyk test did not return JSON.");
}

export function parseSnykTestOutput(stdout: string): unknown {
  const text = stdout.replace(/^\uFEFF/, "").trim();
  if (!text) return [];
  try {
    return JSON.parse(text) as unknown;
  } catch {
    return JSON.parse(extractJson(text)) as unknown;
  }
}

function asProjects(payload: unknown): SnykCliProject[] {
  if (Array.isArray(payload)) return payload.filter((item): item is SnykCliProject => !!item && typeof item === "object");
  if (payload && typeof payload === "object") return [payload as SnykCliProject];
  return [];
}

function firstFixed(fixedIn: SnykCliVuln["fixedIn"]): string | null {
  if (!Array.isArray(fixedIn)) return null;
  for (const item of fixedIn) {
    if (typeof item !== "string") continue;
    const cleaned = cleanVersion(item);
    if (cleaned) return cleaned;
  }
  return null;
}

/**
 * Convert `snyk test --json` output (one project object, or an array from `--all-projects`)
 * into advisory entries. Unknown ecosystems and rows without an id, package, or version are dropped.
 */
export function snykTestJsonToAdvisories(payload: unknown): AdvisoryEntry[] {
  const grouped = new Map<string, GroupedVuln>();
  for (const project of asProjects(payload)) {
    const vulns = Array.isArray(project.vulnerabilities) ? project.vulnerabilities : [];
    for (const vuln of vulns) {
      if (!vuln || typeof vuln !== "object") continue;
      const snykId = typeof vuln.id === "string" ? vuln.id.trim() : "";
      const rawName = typeof vuln.packageName === "string" ? vuln.packageName.trim() : "";
      const version = typeof vuln.version === "string" ? cleanVersion(vuln.version) : "";
      if (!snykId || !rawName || !version) continue;
      const ecosystem = ecosystemFor(vuln.packageManager ?? project.packageManager, vuln.language);
      if (!ecosystem) continue;
      const packageName = ecosystem === "maven" ? rawName.toLowerCase() : rawName;
      const cves = (vuln.identifiers?.CVE ?? []).filter((c): c is string => typeof c === "string" && c.length > 0);
      const ghsas = (vuln.identifiers?.GHSA ?? []).filter((c): c is string => typeof c === "string" && c.length > 0);
      const id = cves[0] ?? snykId;
      const key = `${ecosystem}\0${packageName.toLowerCase()}\0${id}`;
      let group = grouped.get(key);
      if (!group) {
        group = {
          id,
          aliases: [...new Set([snykId, ...cves, ...ghsas])],
          ecosystem,
          packageName,
          summary: vuln.title?.trim() || snykId,
          score: snykScore(vuln),
          versions: new Set(),
          fixed: new Set(),
          links: [
            { url: `https://security.snyk.io/vuln/${snykId}` },
            ...cves.map((c) => ({ url: `https://nvd.nist.gov/vuln/detail/${c}` })),
          ],
        };
        grouped.set(key, group);
      }
      group.versions.add(version);
      const fixed = firstFixed(vuln.fixedIn);
      if (fixed) group.fixed.add(fixed);
    }
  }

  const entries: AdvisoryEntry[] = [];
  for (const group of grouped.values()) {
    const versions = [...group.versions];
    entries.push({
      id: group.id,
      aliases: group.aliases,
      ecosystems: [group.ecosystem],
      summary: group.summary,
      severity: [{ type: "CVSS_V3_1", score: group.score }],
      affected: [
        {
          package: { name: group.packageName, ecosystem: group.ecosystem },
          versions,
          ranges: [
            {
              type: "ECOSYSTEM",
              events: [...group.fixed].map((fixed) => ({ fixed })),
              database_specific: {
                extracted_events: versions.map((version) => ({
                  range: [{ introduced: version }, { last_affected: version }],
                })),
              },
            },
          ],
        },
      ],
      links: group.links,
    });
  }
  return entries;
}

function isEnoent(err: unknown): boolean {
  return !!err && typeof err === "object" && "code" in err && (err as { code?: string }).code === "ENOENT";
}

function defaultSpawn(command: string, args: string[], cwd: string): Promise<SnykSpawnResult> {
  return new Promise((resolve, reject) => {
    const child = spawn(command, args, { cwd, windowsHide: true });
    let stdout = "";
    let stderr = "";
    child.stdout.setEncoding("utf8");
    child.stderr.setEncoding("utf8");
    child.stdout.on("data", (chunk: string) => {
      stdout += chunk;
    });
    child.stderr.on("data", (chunk: string) => {
      stderr += chunk;
    });
    child.on("error", reject);
    child.on("close", (code) => {
      resolve({ code, stdout, stderr });
    });
  });
}

export interface SnykCliLoadOptions {
  cwd: string;
  org?: string;
  /** Test double. Production uses the `snyk` executable on PATH. */
  spawn?: SnykSpawn;
}

/**
 * Run `snyk test` in `cwd` and return advisory entries.
 * Exit code 1 means vulnerabilities were found. Exit code 2 and above is a failure.
 * A missing executable fails the scan; there is no fallback to the OSV database.
 */
export async function loadSnykCliAdvisories(opts: SnykCliLoadOptions): Promise<AdvisoryEntry[]> {
  const command = snykExecutable();
  const args = snykTestArgs(opts.org);
  const run = opts.spawn ?? defaultSpawn;
  let result: SnykSpawnResult;
  try {
    result = await run(command, args, opts.cwd);
  } catch (err) {
    if (isEnoent(err)) {
      throw new Error("snyk was not found on PATH. Install the Snyk CLI, then open a new terminal.");
    }
    throw err;
  }
  const code = result.code;
  if (code === 0 || code === 1) return snykTestJsonToAdvisories(parseSnykTestOutput(result.stdout));
  const detail = (result.stderr || result.stdout).trim() || `snyk exited ${code ?? "unknown"}`;
  throw new Error(`snyk test failed: ${detail}`);
}
