#!/usr/bin/env bun
/**
 * Auto-Bumper Fix — Polyglot auto-remediation for Java, npm, Rust, Python.
 *
 * Usage:
 *   fix [path] [--dry-run] [--apply] [-y|--yes] [--allow-major] [--allow-renames] [--allow-downgrades] [--allow-source-migrations] [--apply-excludes] [--force-exclude=group:artifact] [--allow-alpha] [--allow-beta] [--allow-milestone] [--allow-rc] [--latest] [--offline] [--snyk] [--snyk-org=<id>] [options]
 *   bun cli/fix.ts [path] [options]   (local dev)
 */
import fs from "node:fs";
import childProcess from "node:child_process";
import path from "node:path";
import readline from "node:readline";
import { defaultSpinnerFactory, type Spinner } from "../src/lib/spinner.ts";
import { runAutoBumperScan, normalizeCliPath, pathHint } from "../src/scan.ts";
import { GRADLE_ALL_CONFIGURATIONS, detectGradlew, detectMaven, listNestedManifests, parseBuildGradleDirect, parsePomProperties, parsePomXmlDirect, windowsBatchLaunch } from "../src/lib/parse-lockfile.ts";
import { buildFixPlan, familyOf, majorOf, packageAdvisoryEntries, pickSafeEscapeVersion, planFamilyMigrations, withDowngradeVersion, withNextFixVersion } from "../src/lib/fixer.ts";
import type { FixCandidate, FixPlan } from "../src/lib/fixer.ts";
import { bumpApplyMethod, normalizeBumpApplyResult, type BumpApplyResult } from "../src/lib/apply-method.ts";
import { companionExclusions } from "../src/lib/fix-bundles.ts";
import { selectUnresolvableRollbacks } from "../src/lib/unresolvable.ts";
import { buildVariantCandidates, degradedRepoHosts, findLatestAvailableVersion, findNextAvailableVersion, isPreReleaseOrSnapshot, listAvailableVersions, PRE_RELEASE_FLAG, preReleaseConsentFlag, trippedRepoHosts, versionPublishedInRepos, type PreReleaseStage } from "../src/lib/repo-metadata.ts";
import { computeProtectedPins, fetchBomManagedVersions, fetchBomManagedVersionsDeep } from "../src/lib/bom-managed.ts";
import { applyBomPomFloors, findBomPomExposures } from "../src/lib/bom-pom-exposure.ts";
import { lowestCoveringVersion } from "../src/lib/platform-cover.ts";
import { compareMavenVersion, isVersionAffected, isVersionAffectedByAdvisories, matchVulnerabilities } from "../src/lib/matcher.ts";
import {
  applyBumps as applyGradleBumps,
  applyRenames as applyGradleRenames,
  backupBuildGradle,
  detectGradlePlatform,
  detectSpringBootPlugin,
  discardBackup as discardGradleBackup,
  findShadowedManagedPins,
  findStaleManagedPins,
  maskManagedRegions,
  managedBecauseIds,
  usesMavenPublish,
  parseUserForces,
  predictAlignedChecks,
  removeManagedPin as removeGradleManagedPin,
  restoreBuildGradle,
  restoreDeclaredVersion as restoreGradleDeclaredVersion,
} from "../src/lib/gradle-editor.ts";
import type { BootPlatformBump, GradlePlatform, RenameRequest, ShadowedManagedPin, StaleManagedPin } from "../src/lib/gradle-editor.ts";
import {
  applyBumps as applyMavenBumps,
  applyRenames as applyMavenRenames,
  detectMavenBootPlatform,
  backupPomXml,
  discardBackup as discardMavenBackup,
  removeManagedPin as removeMavenManagedPin,
  restorePomXml,
} from "../src/lib/pom-editor.ts";
import {
  applyBumps as applyNpmBumps,
  applyRenames as applyNpmRenames,
  backupPackageJson,
  discardBackup as discardNpmBackup,
  restorePackageJson,
  findPackageJson,
  type BumpRequest,
  type RenameRequest as NpmRenameRequest,
} from "../src/lib/npm-editor.ts";
import {
  applyBumps as applyCargoBumps,
  applyRenames as applyCargoRenames,
  backupCargoToml,
  discardBackup as discardCargoBackup,
  restoreCargoToml,
} from "../src/lib/cargo-editor.ts";
import {
  applyToRequirementsTxt,
  applyToPyprojectToml,
  applyRenamesToRequirementsTxt,
  applyRenamesToPyprojectToml,
  backupRequirementsTxt,
  discardRequirementsBackup,
  restoreRequirementsTxt,
  backupPyprojectToml,
  discardPyprojectBackup,
  restorePyprojectToml,
} from "../src/lib/python-editor.ts";
import {
  analyzeBuildGradleFile,
  analyzeFixPlan,
} from "../src/lib/gradle-health.ts";
import { applyPolicyForRenames, consumerVariantsForFamily, expandRenameBundle, KNOWN_RENAMES, sourceMigrationsForAppliedRenames, topLevelAncestors } from "../src/lib/maven-renames.ts";
import { scanEcosystemFilterForKind } from "../src/lib/ecosystem-filter.ts";
import type { RenameApplyPolicy, SourceMigrationConfig } from "../src/lib/maven-renames.ts";
import {
  applySourceMigrations,
  describeSourceMigrations,
  discardSourceMigrationBackups,
  restoreSourceMigrationBackups,
} from "../src/lib/source-migrations.ts";
import { findJavaImportUsages } from "../src/lib/java-import-editor.ts";
import { discardStaleBackup, runApplyTransaction } from "../src/lib/backup.ts";
import type { AdvisoryEntry, Finding, PackageRef } from "../src/lib/types.ts";
import {
  filterRedundantFixes,
  planSignature,
  renamesForMixedClasspathCompletion,
} from "../src/lib/fix-plan-filter.ts";
import {
  findingSignature,
  fixLoopStopReason,
  fixLoopStopMessage,
} from "../src/lib/fix-loop.ts";
import {
  overlayManifestDirectDeps,
  MANIFEST_OVERLAY_WARNING,
  fixLoopBlockedMessage,
} from "../src/lib/manifest-overlay.ts";
import { lockRefreshCommands, refreshProjectLocks } from "../src/lib/lockfile-refresh.ts";
import { renameNeedsSourceMigration } from "../src/lib/rename-source-gate.ts";
import { colorizeFixReport, formatUnresolvableSection, paint, stdoutColorEnabled, uniqueRollbackCount } from "../src/lib/report-color.ts";

const args = process.argv.slice(2);
const yesFlag = args.includes("--yes") || args.includes("-y");
// -y is a flag, not a path. Every other non-option token is the project directory.
const targetPath = args.find(a => a !== "-y" && !a.startsWith("--")) || ".";
if (args.includes("--yolo")) {
  console.error("Error: --yolo was removed. Use --apply. Add --strict to exit 1 if vulnerabilities remain.");
  process.exit(2);
}
const dryRun = args.includes("--dry-run");
  // -y / --yes says yes to every consent prompt. --dry-run still only prints the plan.
  // Does not imply --force-exclude (those break class loading), --latest, or the
  // pre-release stage flags (--allow-alpha, --allow-beta, --allow-milestone, --allow-rc).
  const applyFlag = args.includes("--apply") || (yesFlag && !dryRun);
const allowMajor = args.includes("--allow-major") || yesFlag;
const allowDowngrades = args.includes("--allow-downgrades") || yesFlag;
const allowRenames = args.includes("--allow-renames") || yesFlag;
const applyExcludes = args.includes("--apply-excludes") || yesFlag;
const deprecatedJavaImports = args.includes("--allow-java-imports");
const allowSourceMigrations = args.includes("--allow-source-migrations") || deprecatedJavaImports || yesFlag;
const allowPreRelease = new Set<PreReleaseStage>(
  (Object.keys(PRE_RELEASE_FLAG) as PreReleaseStage[]).filter(stage => args.includes(PRE_RELEASE_FLAG[stage])),
);
if (deprecatedJavaImports) {
  console.error("Warning: --allow-java-imports is deprecated; use --allow-source-migrations");
}
const offlineFlag = args.includes("--offline");
const snykFlag = args.includes("--snyk");
const snykOrg = args.find(a => a.startsWith("--snyk-org="))?.slice("--snyk-org=".length) || undefined;
if (snykFlag && offlineFlag) {
  console.error("Error: --snyk requires network access; drop --offline.");
  process.exit(2);
}

const latestFlag = args.includes("--latest");
if (latestFlag && offlineFlag) {
  console.error("Error: --latest requires network access; drop --offline.");
  process.exit(2);
}
const strictExit = args.includes("--strict");
const formatFlag = args.find(a => a.startsWith("--format"));
const outputFormat = formatFlag ? formatFlag.split("=")[1] : "markdown";
const maxIterFlag = args.find(a => a.startsWith("--max-iterations"));
const maxIterations = maxIterFlag
  ? Number.parseInt(maxIterFlag.split("=")[1]!, 10)
  : 10;
const excludeArgs = args.filter(a => a.startsWith("--exclude=")).map(a => a.split("=")[1]!);
const forceExcludeArgs = args.filter(a => a.startsWith("--force-exclude=")).map(a => a.split("=")[1]!);
const forceExcludeCoords = new Set(forceExcludeArgs.map(s => s.toLowerCase()));
const ecosystemFlag = args.find(a => a.startsWith("--ecosystem="));
const ecosystemFilter = ecosystemFlag ? ecosystemFlag.split("=")[1]?.toLowerCase() : null;

const isTTY = process.stdin.isTTY && process.stdout.isTTY;

// Supported auto-fix ecosystems
type FixEcosystem = "maven" | "gradle" | "npm" | "crates.io" | "pypi";
interface ProjectInfo {
  kind: FixEcosystem;
  manifestPath: string;
  label: string;
}

interface AppliedBump {
  packageName: string;
  from: string;
  to: string;
  method: string;
  findingIds: string[];
  isRename?: boolean;
  manifestPath?: string;
  /** True for preemptive --latest bumps (no advisory finding). */
  latest?: boolean;
  /** True when this bump moved the project to an OLDER release (downgrade-only fix). */
  isDowngrade?: boolean;
}

/** One coherent whole-family migration executed in this run (all members pinned to one version). */
interface FamilyMigrationReport {
  family: string;
  targetVersion: string;
  memberCount: number;
  /** Members whose coordinate was renamed as part of the migration (old -> new). */
  renamedMembers?: Record<string, string>;
  /** Consumer artifacts swapped to an ecosystem-specific variant as part of the migration (base -> variant). */
  consumerVariants?: Record<string, string>;
}

/** Detect ALL fixable projects in directory */
function findProjects(dir: string, filter?: string | null): ProjectInfo[] {
  const resolved = normalizeCliPath(dir);
  const projects: ProjectInfo[] = [];

  // npm
  const pkgJson = findPackageJson(resolved);
  if (pkgJson && (!filter || filter === "npm")) {
    projects.push({ kind: "npm", manifestPath: pkgJson, label: "npm" });
  }

  // Rust
  const cargoToml = path.join(resolved, "Cargo.toml");
  if (fs.existsSync(cargoToml) && (!filter || filter === "crates.io")) {
    projects.push({ kind: "crates.io", manifestPath: cargoToml, label: "Rust" });
  }

  // Python — edit every manifest that can declare the pin. A tooling-only
  // pyproject.toml must not hide requirements.txt, and Poetry needs both.
  const reqTxt = path.join(resolved, "requirements.txt");
  const pyproject = path.join(resolved, "pyproject.toml");
  if (!filter || filter === "pypi") {
    const hasReq = fs.existsSync(reqTxt);
    const hasPy = fs.existsSync(pyproject);
    if (hasReq) {
      projects.push({
        kind: "pypi",
        manifestPath: reqTxt,
        label: hasPy ? "Python (requirements.txt)" : "Python",
      });
    }
    if (hasPy) {
      projects.push({
        kind: "pypi",
        manifestPath: pyproject,
        label: hasReq ? "Python (pyproject.toml)" : "Python",
      });
    }
  }

  const pom = path.join(resolved, "pom.xml");
  const gradle = path.join(resolved, "build.gradle");
  const gradleKts = path.join(resolved, "build.gradle.kts");
  if (fs.existsSync(pom) && (!filter || filter === "maven")) {
    projects.push({ kind: "maven", manifestPath: pom, label: "Maven" });
  }
  if (fs.existsSync(gradle) && (!filter || filter === "gradle")) {
    projects.push({ kind: "gradle", manifestPath: gradle, label: "Gradle" });
  } else if (fs.existsSync(gradleKts) && (!filter || filter === "gradle")) {
    projects.push({ kind: "gradle", manifestPath: gradleKts, label: "Gradle" });
  }

  const nestedLabel: Record<string, string> = {
    maven: "Maven",
    gradle: "Gradle",
    npm: "npm",
    "crates.io": "Rust",
    pypi: "Python",
  };
  for (const manifest of listNestedManifests(resolved)) {
    const ecoFilter = manifest.kind === "crates.io" ? "crates.io" : manifest.kind === "pypi" ? "pypi" : manifest.kind;
    if (filter && filter !== ecoFilter) continue;
    const rel = path.relative(resolved, manifest.filePath).replaceAll("\\", "/");
    projects.push({
      kind: manifest.kind,
      manifestPath: manifest.filePath,
      label: `${nestedLabel[manifest.kind] ?? manifest.kind} (${rel})`,
    });
  }

  return projects;
}

function ask(question: string): Promise<boolean> {
  if (!isTTY) return Promise.resolve(false);
  const rl = readline.createInterface({ input: process.stdin, output: process.stdout });
  return new Promise(resolve => {
    rl.question(question, answer => {
      rl.close();
      resolve(/^y(es)?$/i.test(answer.trim()));
    });
  });
}

interface PlanReportOptions {
  applied: AppliedBump[];
  unfixableRemaining: FixCandidate[];
  excludeFailed?: Set<string>;
  excludeRefused?: Set<string>;
  labels: string[];
  skippedMajors: FixCandidate[];
  skippedUnpublished?: FixCandidate[];
  applyNotes?: string[];
  remainingFindings?: Array<{ packageName: string; installedVersion: string; id: string; aliases: string[] }>;
  skippedRenames?: FixCandidate[];
  healthWarnings?: string[];
  familyMigrations?: FamilyMigrationReport[];
  sourceMigrations?: SourceMigrationConfig | null;
  skippedSourceMigrations?: boolean;
  skippedUnresolvable?: AppliedBump[];
}

function pushHealthWarnings(lines: string[], warnings: string[]): void {
  if (warnings.length === 0) return;
  lines.push(`## Health warnings (${warnings.length})`, "");
  for (const w of warnings) lines.push(`- ${w}`);
  lines.push("");
}

function pushApplied(lines: string[], applied: AppliedBump[]): void {
  if (applied.length === 0) return;
  lines.push(`## Applied (${applied.length})`, "");
  for (const a of applied) {
    const ref = a.latest ? "(latest)" : a.findingIds.length > 0 ? `[${a.findingIds.join(", ")}]` : "(co-versioned pin)";
    lines.push(`- ${a.packageName}: ${a.from} -> ${a.to} (${a.method}) ${ref}`);
  }
  lines.push("");
}

/** Manifest edits and skips made by the apply step that are not vulnerability fixes (stale-pin cleanup, force overrides, …). */
function pushApplyNotes(lines: string[], notes: string[]): void {
  if (notes.length === 0) return;
  lines.push(`## Apply notes (${notes.length})`, "");
  for (const n of notes) lines.push(`- ${n}`);
  lines.push("");
}

function pushFamilyMigrations(lines: string[], migrations: FamilyMigrationReport[]): void {
  if (migrations.length === 0) return;
  lines.push(`## Family migrations (${migrations.length})`, "");
  for (const m of migrations) {
    const renames = Object.entries(m.renamedMembers ?? {}).map(([from, to]) => `${from.split(":")[1]} -> ${to.split(":")[1]}`);
    const variants = Object.entries(m.consumerVariants ?? {}).map(([from, to]) => `${from.split(":")[1]} -> ${to.split(":")[1]}`);
    lines.push(`- family '${m.family}': ${m.memberCount} artifacts pinned to ${m.targetVersion}${renames.length + variants.length > 0 ? ` (${[...renames, ...variants].join(", ")})` : ""} — the co-versioned family moves together; verify compatibility with dependencies built against the old line (e.g. test-scope stubs)`);
  }
  lines.push("");
}

function pushPlannedBumps(lines: string[], fixable: FixCandidate[]): void {
  if (fixable.length === 0) return;
  lines.push(`## Planned bumps (${fixable.length})`, "", "| Package | Current | Target | Major | Advisories |", "|---------|---------|--------|-------|------------|");
  for (const c of fixable) {
    lines.push(`| ${c.packageName} | ${c.installedVersion} | ${c.targetVersion}${c.isDowngrade ? " ↓" : ""} | ${c.isMajor ? "yes" : "no"} | ${c.findingIds.length > 0 ? c.findingIds.slice(0, 2).join(", ") : "—"} |`);
  }
  if (fixable.some(c => c.isDowngrade)) lines.push("- Downgrades (↓) move to an OLDER GA release — pre-releases, milestones, RCs and Java builds are never downgrade targets. Applied only with --allow-downgrades; a downgrade crossing a major boundary is additionally gated by --allow-major. Each is compile-checked and rolled back automatically if the build fails.");
  lines.push("");
}

function pushPlannedRenames(lines: string[], renames: FixCandidate[]): void {
  if (renames.length === 0) return;
  lines.push(`## Planned renames (${renames.length})`, "", "| From | To | Version | Advisories |", "|------|----|---------|------------|");
  for (const c of renames) {
    lines.push(`| ${c.packageName} | ${c.renameTo} | ${c.targetVersion} | ${c.findingIds.slice(0, 2).join(", ")} |`);
  }
  lines.push("");
}

function pushSourceMigrations(lines: string[], sourceMigrations: SourceMigrationConfig | null, skippedSourceMigrations: boolean): void {
  if (!sourceMigrations) return;
  lines.push("## Planned source migrations", "");
  for (const line of describeSourceMigrations(sourceMigrations)) {
    lines.push(`- ${line}`);
  }
  lines.push("- Import prefix rewrites only — API breaking changes may still need manual fixes.");
  if (skippedSourceMigrations) {
    lines.push("- Source migrations skipped — use --allow-source-migrations (with --allow-renames) or approve at prompt.");
  }
  lines.push("");
}

function pushSkippedRenames(lines: string[], skippedRenames: FixCandidate[]): void {
  if (skippedRenames.length === 0) return;
  lines.push(`## Skipped renames (${skippedRenames.length})`, "");
  for (const s of skippedRenames) {
    lines.push(`- ${s.packageName} -> ${s.renameTo} @ ${s.targetVersion} (declined or use --allow-renames)`);
  }
  lines.push("");
}

function pushSkippedMajors(lines: string[], skippedMajors: FixCandidate[]): void {
  if (skippedMajors.length === 0) return;
  lines.push(`## Skipped major version changes (${skippedMajors.length})`, "");
  for (const s of skippedMajors) {
    lines.push(`- ${s.packageName}: ${s.installedVersion} -> ${s.targetVersion} (declined or use --allow-major)`);
  }
  lines.push("");
}

function pushSkippedUnpublished(lines: string[], skippedUnpublished: FixCandidate[]): void {
  const all = collectSkippedUnpublished(skippedUnpublished);
  if (all.length === 0) return;
  lines.push(`## Skipped unpublished targets (${all.length})`, "");
  for (const s of all) {
    lines.push(`- ${s.packageName}: ${s.installedVersion} -> ${s.targetVersion} (advisory target not published in any project repository)`);
  }
  lines.push("");
}

function pushSkippedUnresolvable(lines: string[], skippedUnresolvable: AppliedBump[]): void {
  lines.push(...formatUnresolvableSection(skippedUnresolvable));
}

/** How to accept a pre-release-only fix. SNAPSHOT, ea, dev, and Java -b builds name no flag. */
function preReleaseFixAdvice(packageName: string, version: string, installed: string): string {
  const exclude = `--exclude=${packageName}`;
  const flag = preReleaseConsentFlag(version);
  if (!flag) return `manual decision required (accept the pre-release, or ${exclude})`;
  const major = majorOf(version) !== majorOf(installed) ? " (crosses a major boundary — also pass --allow-major)" : "";
  return `pass ${flag} to apply it${major}, or ${exclude}`;
}

function pushUnfixable(lines: string[], unfixable: FixCandidate[], unfixableRemaining: FixCandidate[], excludeFailed?: Set<string>, excludeRefused?: Set<string>): void {
  const all = collectUnfixable(unfixable, unfixableRemaining);
  if (all.length === 0) return;
  lines.push(`## Unfixable (${all.length})`, "");
  for (const u of all) {
    if (excludeFailed?.has(u.packageName)) {
      lines.push(`- ${u.packageName}@${u.installedVersion} — no fixed version in OSV, and it cannot be excluded (likely a direct dependency) — remove it from the manifest manually, or use --exclude=${u.packageName}`);
    } else if (u.familyClamped) {
      lines.push(`- ${u.packageName}@${u.installedVersion} — ${u.familyClamped} (consider --exclude=${u.packageName}, or re-run with --apply-excludes)`);
    } else if (u.downgradeTarget) {
      const crossesMajor = majorOf(u.downgradeTarget!) !== majorOf(u.installedVersion);
      lines.push(`- ${u.packageName}@${u.installedVersion} — no fixed version in OSV; GA downgrade target ${u.downgradeTarget} available (below introduced ${u.introduced ?? "?"}) — pass --allow-downgrades to apply it${crossesMajor ? ` (crosses major boundary — also pass --allow-major)` : ""}${u.preReleaseOnlyFix ? ` (forward fix exists only as pre-release ${u.preReleaseOnlyFix} — ${preReleaseFixAdvice(u.packageName, u.preReleaseOnlyFix, u.installedVersion)})` : ""}`);
    } else if (u.preReleaseOnlyFix) {
      lines.push(`- ${u.packageName}@${u.installedVersion} — no GA fix available; only pre-release ${u.preReleaseOnlyFix} fixes this — ${preReleaseFixAdvice(u.packageName, u.preReleaseOnlyFix, u.installedVersion)}`);
    } else if (excludeRefused?.has(u.packageName)) {
      lines.push(`- ${u.packageName}@${u.installedVersion} — no fixed version in OSV; auto-exclusion was refused (still required on the resolved classpath or imported by source) — use --exclude=${u.packageName} to stop reporting it, or pass --force-exclude=${u.packageName} if you accept removing it from the classpath`);
    } else {
      lines.push(`- ${u.packageName}@${u.installedVersion} — no fixed version in OSV (consider --exclude=${u.packageName}, or re-run with --apply-excludes)`);
    }
  }
  lines.push("");
}

function pushRemainingFindings(lines: string[], remainingFindings: Array<{ packageName: string; installedVersion: string; id: string; aliases: string[] }>): void {
  if (remainingFindings.length === 0) return;
  lines.push(`## Remaining vulnerabilities (${remainingFindings.length})`, "", "| Package | Installed | Advisory |", "|---------|-----------|----------|");
  for (const f of remainingFindings) {
    const alias = f.aliases[0] || f.id;
    lines.push(`| \`${f.packageName}\` | ${f.installedVersion} | ${alias} |`);
  }
  lines.push("");
}

function planMarkdown(plan: FixPlan, opts: PlanReportOptions): string {
  const label = opts.labels.length === 1 ? opts.labels[0] : opts.labels.join(", ");
  const lines = [`# Auto-Bumper ${label} Fix Report`, ""];
  pushReportStatus(lines, plan, opts);
  pushHealthWarnings(lines, opts.healthWarnings ?? []);
  pushFamilyMigrations(lines, opts.familyMigrations ?? []);
  pushApplied(lines, opts.applied);
  pushApplyNotes(lines, opts.applyNotes ?? []);
  pushPlannedBumps(lines, [...plan.fixable, ...plan.downgrades]);
  pushPlannedRenames(lines, plan.renames);
  pushSourceMigrations(lines, opts.sourceMigrations ?? null, opts.skippedSourceMigrations ?? false);
  pushSkippedRenames(lines, opts.skippedRenames ?? []);
  pushSkippedMajors(lines, opts.skippedMajors);
  pushSkippedUnpublished(lines, opts.skippedUnpublished ?? []);
  pushSkippedUnresolvable(lines, opts.skippedUnresolvable ?? []);
  pushUnfixable(lines, plan.unfixable, opts.unfixableRemaining, opts.excludeFailed, opts.excludeRefused);
  pushRemainingFindings(lines, opts.remainingFindings ?? []);
  return lines.join("\n");
}

function pushReportStatus(lines: string[], plan: FixPlan, opts: PlanReportOptions): void {
  const unfixable = collectUnfixable(plan.unfixable, opts.unfixableRemaining);
  const status: string[] = [];
  if (unfixable.length > 0) status.push(`Unfixable ${unfixable.length}`);
  const remaining = opts.remainingFindings ?? [];
  if (remaining.length > 0) status.push(`Remaining ${remaining.length}`);
  const rollbacks = uniqueRollbackCount(opts.skippedUnresolvable ?? []);
  if (rollbacks > 0) status.push(`Rolled back ${rollbacks}`);
  if (opts.skippedMajors.length > 0) status.push(`Skipped major ${opts.skippedMajors.length}`);
  const skippedRenames = opts.skippedRenames ?? [];
  if (skippedRenames.length > 0) status.push(`Skipped renames ${skippedRenames.length}`);
  const skippedUnpublished = collectSkippedUnpublished(opts.skippedUnpublished ?? []);
  if (skippedUnpublished.length > 0) status.push(`Skipped unpublished ${skippedUnpublished.length}`);
  const warnings = opts.healthWarnings ?? [];
  if (warnings.length > 0) status.push(`Warnings ${warnings.length}`);
  if (opts.applied.length > 0) status.push(`Applied ${opts.applied.length}`);
  const applyNotes = opts.applyNotes ?? [];
  if (applyNotes.length > 0) status.push(`Apply notes ${applyNotes.length}`);
  const planned = plan.fixable.length + plan.downgrades.length + plan.renames.length;
  if (planned > 0) status.push(`Planned ${planned}`);
  const families = opts.familyMigrations ?? [];
  if (families.length > 0) status.push(`Families ${families.length}`);
  if (status.length > 0) lines.push(status.join(" · "), "");
}

/** One line per pass re-skips the same candidate; report it once. */
function collectSkippedUnpublished(skipped: FixCandidate[]): FixCandidate[] {
  const seen = new Set<string>();
  const all: FixCandidate[] = [];
  for (const s of skipped) {
    const key = `${s.packageName}@${s.targetVersion ?? ""}`;
    if (seen.has(key)) continue;
    seen.add(key);
    all.push(s);
  }
  return all;
}

function collectUnfixable(unfixable: FixCandidate[], unfixableRemaining: FixCandidate[]): FixCandidate[] {
  const seen = new Set<string>();
  const all: FixCandidate[] = [];
  for (const u of [...unfixable, ...unfixableRemaining]) {
    const key = `${u.packageName}@${u.installedVersion}`;
    if (seen.has(key)) continue;
    seen.add(key);
    all.push(u);
  }
  return all;
}

function printReport(markdown: string): void {
  const color = outputFormat !== "json" && stdoutColorEnabled();
  console.log(colorizeFixReport(markdown, color));
}

function logTone(message: string, code: string): void {
  console.log(paint(message, code));
}

async function filterByMajorGate(candidates: FixCandidate[], verb: "bump" | "downgrade" = "bump") {
  const approved: FixCandidate[] = [];
  const skipped: FixCandidate[] = [];

  for (const c of candidates) {
    if (!c.isMajor) {
      approved.push(c);
      continue;
    }
    if (allowMajor) {
      approved.push(c);
      continue;
    }
    if (dryRun) {
      skipped.push(c);
      continue;
    }
    if (isTTY) {
      const ok = await ask(
        `Major ${verb} ${c.packageName}: ${c.installedVersion} -> ${c.targetVersion}? [y/N] `,
      );
      if (ok) approved.push(c);
      else skipped.push(c);
    } else {
      skipped.push(c);
    }
  }

  return { approved, skipped };
}

async function filterByRenameGate(candidates: FixCandidate[]) {
  const approved: FixCandidate[] = [];
  const skipped: FixCandidate[] = [];

  for (const c of candidates) {
    if (allowRenames) {
      approved.push(c);
      continue;
    }
    if (dryRun) {
      skipped.push(c);
      continue;
    }
    if (isTTY) {
      const ok = await ask(
        `Rename ${c.packageName} -> ${c.renameTo} @ ${c.targetVersion}? [y/N] `,
      );
      if (ok) approved.push(c);
      else skipped.push(c);
    } else {
      skipped.push(c);
    }
  }

  return { approved, skipped };
}

/** Gate for unfixable packages: exclude them from the dependency graph when approved. Exclusions are only expressible in Maven/Gradle manifests. */
export async function filterByExcludeGate(
  unfixable: FixCandidate[],
  projects: ProjectInfo[],
  preApproved: Set<string>,
  failed: Set<string>,
  packages: PackageRef[],
  forceExclude: Set<string>,
): Promise<{ approved: FixCandidate[]; warnings: string[]; refused: Set<string> }> {
  const approved: FixCandidate[] = [];
  const warnings: string[] = [];
  const refused = new Set<string>();
  if (!projects.some(isMavenLike)) return { approved, warnings, refused };
  // coordinate (lowercase) -> PackageRef, so each candidate's own dependents can be read from its requiredBy edge list.
  const byCoord = new Map<string, PackageRef>();
  for (const p of packages) byCoord.set(p.name.toLowerCase(), p);
  const seen = new Set<string>();
  for (const c of unfixable) {
    if (c.ecosystem && c.ecosystem !== "maven") continue;
    if (!c.packageName.includes(":")) continue;
    if (seen.has(c.packageName)) continue;
    seen.add(c.packageName);
    if (failed.has(c.packageName)) continue;
    // requiredBy lists the coordinates that require this one on the resolved classpath. Excluding it from all
    // configurations would remove classes those dependents still load. Refuse unless explicitly forced.
    const dependents = [...(byCoord.get(c.packageName.toLowerCase())?.requiredBy ?? [])];
    if (dependents.length > 0 && !forceExclude.has(c.packageName.toLowerCase())) {
      warnings.push(`Refused to exclude ${c.packageName} (no fix version): required by ${dependents.join(", ")} on the resolved classpath — removing it from all configurations breaks class loading. Exclude it manually in the manifest if you accept the risk, or pass --force-exclude=${c.packageName}.`);
      refused.add(c.packageName);
      continue;
    }
    // Source-import guard: excluding an artifact whose packages the code imports directly breaks compilation
    // (the requiredBy graph does not see direct source usage). Over-rejection is safe — forceExclude overrides.
    const group = c.packageName.split(":")[0]?.toLowerCase() ?? "";
    if (group) {
      const importers = projects.filter(isMavenLike).flatMap(p => findJavaImportUsages(path.dirname(p.manifestPath), group));
      if (importers.length > 0 && !forceExclude.has(c.packageName.toLowerCase())) {
        warnings.push(`Refused to exclude ${c.packageName} (no fix version): source code imports ${group}.* (${importers.slice(0, 3).join(", ")}${importers.length > 3 ? ", …" : ""}) — excluding it breaks compilation. Exclude it manually in the manifest if you accept the risk, or pass --force-exclude=${c.packageName}.`);
        refused.add(c.packageName);
        continue;
      }
    }
    if (dryRun) continue;
    if (applyExcludes || preApproved.has(c.packageName)) {
      approved.push(c);
      continue;
    }
    if (isTTY) {
      const ok = await ask(
        `Exclude ${c.packageName}@${c.installedVersion} from the dependency graph (no fix version exists)? It is removed at runtime — verify no code path needs it. [y/N] `,
      );
      if (ok) approved.push(c);
    }
  }

  return { approved, warnings, refused };
}

async function filterBySourceGate(
  renames: FixCandidate[],
  hasApprovedRenames: boolean,
): Promise<{ approved: boolean }> {
  const config = sourceMigrationsForAppliedRenames(renamesForSourceMigrations(renames));
  if (!config || !hasApprovedRenames) return { approved: false };

  if (allowSourceMigrations) return { approved: true };
  if (dryRun) return { approved: false };
  if (isTTY) {
    const ok = await ask("Apply source migrations for renamed coordinates? [y/N] ");
    return { approved: ok };
  }
  return { approved: false };
}

function dedupeApplied(applied: AppliedBump[]): AppliedBump[] {
  const seen = new Set<string>();
  const out: AppliedBump[] = [];
  for (const a of applied) {
    const key = `${a.packageName}|${a.from}|${a.to}`;
    if (seen.has(key)) continue;
    seen.add(key);
    out.push(a);
  }
  return out;
}

function recordApplied(
  applied: AppliedBump[],
  seen: Set<string>,
  entry: AppliedBump,
): boolean {
  const key = `${entry.packageName}|${entry.from}|${entry.to}`;
  if (seen.has(key)) return false;
  seen.add(key);
  applied.push(entry);
  return true;
}

/** Key for a candidate's target coordinate@version (renames key on the new coordinate). */
function unresolvableKey(c: { packageName: string; targetVersion?: string | null; renameTo?: string }): string {
  return `${(c.renameTo ?? c.packageName).toLowerCase()}@${(c.targetVersion ?? "").toLowerCase()}`;
}

/** Filter out candidates whose target coordinate@version is known-unresolvable this session; log each drop. */
function dropUnresolvable<T extends { packageName: string; targetVersion?: string | null; renameTo?: string }>(list: T[], sessionUnresolvable: Set<string>): T[] {
  const kept = list.filter(c => !sessionUnresolvable.has(unresolvableKey(c)));
  for (const c of list) {
    if (!kept.includes(c)) logTone(`  ~ skipped: ${c.packageName} — target version not resolvable from project repositories`, "33");
  }
  return kept;
}

/**
 * A known coordinate move with no fixed version (empty target) takes the newest published
 * GA release of the successor. If that lookup fails, the finding goes back to unfixable
 * instead of disappearing.
 */
async function resolveOpenRenameTargets(plan: FixPlan, projects: ProjectInfo[]): Promise<void> {
  const project = projects.find(isMavenLike);
  const unresolved: FixCandidate[] = [];
  for (const rename of plan.renames) {
    if (rename.targetVersion || !rename.renameTo) {
      if (!rename.targetVersion) unresolved.push(rename);
      continue;
    }
    if (!project) {
      unresolved.push(rename);
      continue;
    }
    const latest = await findLatestAvailableVersion(project.manifestPath, project.kind, rename.renameTo, "0");
    if (!latest.version) {
      unresolved.push(rename);
      continue;
    }
    rename.targetVersion = latest.version;
    rename.isMajor = majorOf(latest.version) !== majorOf(rename.installedVersion);
  }
  if (unresolved.length === 0) return;
  const dropped = new Set(unresolved);
  plan.renames = plan.renames.filter(r => !dropped.has(r));
  for (const rename of unresolved) {
    plan.unfixable.push({ ...rename, targetVersion: null, renameTo: undefined, isRename: false });
  }
}

/** Re-target an applied bump to the smallest repository version above the failed one; true on success. */
async function reTargetUnresolvable(r: AppliedBump, project: ProjectInfo & { kind: "maven" | "gradle" }, appliedKeys: Set<string>): Promise<boolean> {
  const next = await findNextAvailableVersion(project.manifestPath, project.kind, r.packageName, r.to);
  if (!next) return false;
  const failed = r.to;
  applyManifestBumps(project, [
    { packageName: r.packageName, targetVersion: next, because: [`re-targeted: ${failed} unavailable in project repositories`] },
  ], []);
  appliedKeys.delete(`${r.packageName}|${r.from}|${failed}`);
  r.to = next;
  appliedKeys.add(`${r.packageName}|${r.from}|${next}`);
  logTone(`  ~ re-targeted ${r.packageName}: version ${failed} not available in project repositories, using ${next} instead`, "33");
  return true;
}

/** Restore the declared version for a direct bump that is being rolled back. */
function restoreDirectBump(project: ProjectInfo, r: AppliedBump): void {
  if (project.kind === "gradle") {
    if (!restoreGradleDeclaredVersion(project.manifestPath, r.packageName, r.from, r.to)) {
      logTone(`  ! could not restore declared version for ${r.packageName} — expected ${r.to}, file may have changed since apply`, "33");
    }
  } else {
    const inverse = applyManifestBumps(project, [
      { packageName: r.packageName, targetVersion: r.from, because: ["rollback-unresolvable"] },
    ], []);
    for (const w of inverse.warnings) console.log(`  [${project.label}] ${w}`);
  }
}

/** Roll back (or re-target) one applied bump whose target is unresolvable; returns manifest changes made. */
async function handleUnresolvableRecord(
  r: AppliedBump,
  project: ProjectInfo | undefined,
  allApplied: AppliedBump[],
  appliedKeys: Set<string>,
  allSkippedUnresolvable: AppliedBump[],
  sessionUnresolvable: Set<string>,
): Promise<number> {
  if (project && isMavenLike(project)) {
    const mavenProject = project; // narrowed copy — property checks don't narrow the object itself in TS 5.x
    try {
      // Prefer re-targeting: smallest version in the project repositories above the failed one.
      if (await reTargetUnresolvable(r, mavenProject, appliedKeys)) return 1;

      logTone(`  ! no version above ${r.to} found in project repositories for ${r.packageName} — rolling back`, "33");
      // No alternative version — full rollback.
      const removePin = project.kind === "gradle" ? removeGradleManagedPin : removeMavenManagedPin;
      removePin(project.manifestPath, r.packageName);
      if (r.method === "direct") restoreDirectBump(project, r);
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      console.error(`  ! rollback of ${r.packageName} failed: ${msg}`);
      return 0;
    }
  }
  const idx = allApplied.indexOf(r);
  if (idx !== -1) allApplied.splice(idx, 1);
  appliedKeys.delete(`${r.packageName}|${r.from}|${r.to}`);
  allSkippedUnresolvable.push(r);
  sessionUnresolvable.add(`${r.packageName.toLowerCase()}@${r.to.toLowerCase()}`);
  logTone(`  ~ rolled back ${r.packageName}: target ${r.to} not resolvable from project repositories (kept ${r.from})`, "33");
  return 1;
}

/**
 * Handle applied bumps whose target version cannot be resolved (e.g. yanked releases).
 * Prefers re-targeting to the smallest version available in the project's repositories
 * above the failed one; falls back to a full rollback (remove pins, restore the original
 * declared version). Returns the number of manifest changes made (re-targets + rollbacks).
 */
async function rollBackUnresolvable(
  records: AppliedBump[],
  projects: ProjectInfo[],
  allApplied: AppliedBump[],
  appliedKeys: Set<string>,
  allSkippedUnresolvable: AppliedBump[],
  sessionUnresolvable: Set<string>,
): Promise<number> {
  let count = 0;
  for (const r of records) {
    const project = projects.find(p => p.manifestPath === r.manifestPath);
    count += await handleUnresolvableRecord(r, project, allApplied, appliedKeys, allSkippedUnresolvable, sessionUnresolvable);
  }
  return count;
}

function backupManifest(project: ProjectInfo): void {
  switch (project.kind) {
    case "maven": backupPomXml(project.manifestPath); break;
    case "gradle": backupBuildGradle(project.manifestPath); break;
    case "npm": backupPackageJson(project.manifestPath); break;
    case "crates.io": backupCargoToml(project.manifestPath); break;
    case "pypi":
      if (project.manifestPath.endsWith("pyproject.toml")) backupPyprojectToml(project.manifestPath);
      else backupRequirementsTxt(project.manifestPath);
      break;
  }
}

function restoreManifestBackup(project: ProjectInfo): boolean {
  switch (project.kind) {
    case "maven": return restorePomXml(project.manifestPath);
    case "gradle": return restoreBuildGradle(project.manifestPath);
    case "npm": return restorePackageJson(project.manifestPath);
    case "crates.io": return restoreCargoToml(project.manifestPath);
    case "pypi":
      return project.manifestPath.endsWith("pyproject.toml")
        ? restorePyprojectToml(project.manifestPath)
        : restoreRequirementsTxt(project.manifestPath);
    default: return false;
  }
}

function restoreSession(projects: ProjectInfo[], sourcePaths: string[]): void {
  for (const p of projects) restoreManifestBackup(p);
  restoreSourceMigrationBackups(sourcePaths);
}

function discardManifestBackup(project: ProjectInfo): void {
  switch (project.kind) {
    case "maven": discardMavenBackup(project.manifestPath); break;
    case "gradle": discardGradleBackup(project.manifestPath); break;
    case "npm": discardNpmBackup(project.manifestPath); break;
    case "crates.io": discardCargoBackup(project.manifestPath); break;
    case "pypi":
      if (project.manifestPath.endsWith("pyproject.toml")) discardPyprojectBackup(project.manifestPath);
      else discardRequirementsBackup(project.manifestPath);
      break;
  }
}

function applyManifestBumps(project: ProjectInfo, bumps: BumpRequest[], excludes: { packageName: string; attachTo?: string[] }[], bomManaged: ReadonlyMap<string, string> | null = null, protectedPins?: ReadonlySet<string>, classpathPackages?: PackageRef[], alignedMemberOk?: (packageName: string, version: string) => boolean | null, bootBump?: BootPlatformBump | null): BumpApplyResult {
  if (project.kind === "maven") return normalizeBumpApplyResult(applyMavenBumps(project.manifestPath, bumps, excludes, classpathPackages, alignedMemberOk, bootBump));
  if (project.kind === "gradle") return normalizeBumpApplyResult(applyGradleBumps(project.manifestPath, bumps, excludes, bomManaged, protectedPins, classpathPackages, alignedMemberOk, bootBump));
  if (project.kind === "npm") return normalizeBumpApplyResult(applyNpmBumps(project.manifestPath, bumps, excludes));
  if (project.kind === "crates.io") return normalizeBumpApplyResult(applyCargoBumps(project.manifestPath, bumps, excludes));
  if (project.manifestPath.endsWith("pyproject.toml")) return normalizeBumpApplyResult(applyToPyprojectToml(project.manifestPath, bumps, excludes));
  return normalizeBumpApplyResult(applyToRequirementsTxt(project.manifestPath, bumps, excludes));
}

function applyManifestRenames(project: ProjectInfo, renames: RenameRequest[]) {
  if (project.kind === "gradle") return applyGradleRenames(project.manifestPath, renames);
  if (project.kind === "maven") return applyMavenRenames(project.manifestPath, renames);
  if (project.kind === "npm") {
    const result = applyNpmRenames(project.manifestPath, renames as NpmRenameRequest[]);
    return {
      direct: result.bumped,
      constrained: [] as string[],
      warnings: result.warnings,
    };
  }
  if (project.kind === "crates.io") {
    const result = applyCargoRenames(project.manifestPath, renames as NpmRenameRequest[]);
    return {
      direct: result.bumped,
      constrained: [] as string[],
      warnings: result.warnings,
    };
  }
  if (project.kind === "pypi") {
    const result = project.manifestPath.endsWith("pyproject.toml")
      ? applyRenamesToPyprojectToml(project.manifestPath, renames as NpmRenameRequest[])
      : applyRenamesToRequirementsTxt(project.manifestPath, renames as NpmRenameRequest[]);
    return {
      direct: result.bumped,
      constrained: [] as string[],
      warnings: result.warnings,
    };
  }
  return { direct: [] as string[], constrained: [] as string[], warnings: [] as string[] };
}

/**
 * Load platform BOM managed-version maps for Gradle projects (best-effort, cached per BOM version).
 * Skipped in offline mode; failures leave the project without a map (no cleanup, no pin filtering).
 */
async function loadBomManagedMaps(projects: ProjectInfo[]): Promise<Map<string, Map<string, string>>> {
  const maps = new Map<string, Map<string, string>>();
  if (offlineFlag) return maps;
  for (const project of projects) {
    if (project.kind !== "gradle") continue;
    let platform: GradlePlatform | null = null;
    try {
      platform = detectGradlePlatform(project.manifestPath);
    } catch {
      // Unreadable build file — no BOM map.
    }
    if (!platform) continue;
    // The flat POM skips import-scoped BOMs. Spring Framework and Spring Security live there,
    // so a shallow map treats them as unmanaged and pins versions the platform already sets.
    const bomMap = await fetchBomManagedVersionsDeep(project.manifestPath, platform.group, platform.artifact, platform.version)
      ?? await fetchBomManagedVersions(project.manifestPath, platform.group, platform.artifact, platform.version);
    if (bomMap) maps.set(project.manifestPath, bomMap);
  }
  return maps;
}

/**
 * The platform BOM whose managed versions govern a project's published POM: an explicit
 * `platform("g:a:v")` / `enforcedPlatform(...)` call, or — for Spring Boot plugin projects whose
 * platform line the detector can't parse (e.g. version built by string concatenation) — the
 * spring-boot-dependencies BOM matching the plugin version, which the plugin imports itself.
 */
export function resolvePublishedPomPlatform(project: ProjectInfo): GradlePlatform | null {
  try {
    const platform = detectGradlePlatform(project.manifestPath);
    if (platform) return platform;
  } catch {
    // Unreadable build file — no explicit platform.
  }
  const declared = declaredBoot(project);
  return declared && declared.artifact === BOOT_BOM
    ? { group: declared.group, artifact: declared.artifact, version: declared.version }
    : null;
}

/** Runtime-classpath coordinates of one manifest. These are the packages a published POM can expose. */
function runtimeClasspathCoords(packages: readonly PackageRef[], manifestPath: string): string[] {
  const seen = new Set<string>();
  const out: string[] = [];
  for (const pkg of packages) {
    if (pkg.manifestPath !== manifestPath) continue;
    if (!pkg.configurations?.includes("runtimeClasspath")) continue;
    if (seen.has(pkg.name)) continue;
    seen.add(pkg.name);
    out.push(pkg.name);
  }
  return out;
}

/**
 * Deep BOM maps (root + imported nested BOMs) for Gradle projects that publish Maven artifacts —
 * only those have a published-POM blind spot. Best-effort, cached per BOM version; skipped offline.
 * The import walk stops once every declared and runtime coordinate missing from the flat map is covered.
 */
async function loadDeepBomMaps(
  projects: ProjectInfo[],
  packages: readonly PackageRef[],
  onProgress?: (text: string) => void,
): Promise<Map<string, Map<string, string>>> {
  const maps = new Map<string, Map<string, string>>();
  if (offlineFlag) return maps;
  for (const project of projects) {
    if (project.kind !== "gradle") continue;
    let content: string;
    try {
      content = fs.readFileSync(project.manifestPath, "utf-8");
    } catch {
      continue;
    }
    if (!usesMavenPublish(content)) continue;
    const platform = resolvePublishedPomPlatform(project);
    if (!platform) continue;
    // The platform coordinate is the BOM itself, not a member that lives in an imported BOM.
    const declared = declaredBuildCoords(content).filter(coord => coord !== `${platform.group}:${platform.artifact}`);
    const runtime = runtimeClasspathCoords(packages, project.manifestPath);
    const flat = await fetchBomManagedVersions(project.manifestPath, platform.group, platform.artifact, platform.version);
    const needed = new Set<string>();
    if (flat) {
      for (const coord of declared) if (!flat.has(coord)) needed.add(coord);
      for (const coord of runtime) if (!flat.has(coord)) needed.add(coord);
      if (needed.size === 0) {
        maps.set(project.manifestPath, flat);
        continue;
      }
    }
    const major = majorOf(platform.version);
    const deep = await fetchBomManagedVersionsDeep(project.manifestPath, platform.group, platform.artifact, platform.version, {
      needed: flat ? needed : undefined,
      onImport: (done, total) => onProgress?.(`${platform.artifact} ${major}.x, imported BOM ${done}/${total}`),
    });
    if (deep) maps.set(project.manifestPath, deep);
  }
  return maps;
}

/** Configurations whose declarations carry a coordinate into the published POM. Test/compile-only
 *  configurations never reach it, nor do resolutionStrategy.force lines, excludes or comments —
 *  those are build-time only and leave the BOM-managed version exposed downstream. */
const DECLARING_CONFIG_RE = String.raw`(?<![\w.$-])(?:implementation|api|runtimeOnly|platform|enforcedPlatform)\s*(?:\(\s*)?["']`;

/** group:artifact keys declared in a dependency configuration. Managed pins and force lines are not declarations. */
export function declaredBuildCoords(content: string): string[] {
  const masked = maskManagedRegions(content);
  const re = new RegExp(`${DECLARING_CONFIG_RE}([^"']+)["']`, "g");
  const seen = new Set<string>();
  const out: string[] = [];
  for (const m of masked.matchAll(re)) {
    const raw = m[1] ?? "";
    const split = raw.indexOf(":");
    if (split <= 0 || split === raw.length - 1) continue;
    const group = raw.slice(0, split);
    const after = raw.slice(split + 1);
    const next = after.indexOf(":");
    const artifact = next === -1 ? after : after.slice(0, next);
    if (!group || !artifact) continue;
    const key = `${group}:${artifact}`;
    if (seen.has(key)) continue;
    seen.add(key);
    out.push(key);
  }
  return out;
}

/** True when the coordinate is declared as an actual dependency in (masked) build content — a
 *  configuration call (`implementation "g:a"`, `api('g:a:v')`) or explicit BOM import, not merely
 *  mentioned in a force line, exclude, comment or variable definition. */
export function coordDeclared(content: string, coord: string): boolean {
  const idx = coord.indexOf(":");
  if (idx <= 0 || idx === coord.length - 1) return false;
  const escaped = coord.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  return new RegExp(`${DECLARING_CONFIG_RE}${escaped}(?![\\w.-])`).test(content);
}

/**
 * Append published-POM blind-spot findings to an aggregate scan result (maven-publish projects only)
 * and return fix-target floors: the locally resolved safe version per exposed package, which must not
 * be downgraded by the advisory-derived target for the BOM-managed version.
 */
async function attachBomPomExposures(
  projects: ProjectInfo[],
  findings: Finding[],
  packages: PackageRef[],
  advisories: readonly AdvisoryEntry[],
  onProgress?: (text: string) => void,
): Promise<Map<string, string>> {
  const floors = new Map<string, string>();
  for (const [manifestPath, deepBom] of await loadDeepBomMaps(projects, packages, onProgress)) {
    let content: string;
    try {
      content = fs.readFileSync(manifestPath, "utf-8");
    } catch {
      continue;
    }
    // Managed pins are build-time only — a coordinate pinned in the managed block is NOT declared.
    const masked = maskManagedRegions(content);
    const declaredCoords = new Set<string>();
    for (const coord of deepBom.keys()) if (coordDeclared(masked, coord)) declaredCoords.add(coord);
    const runtimePackages = new Map<string, string>();
    for (const p of packages) {
      if (p.manifestPath !== manifestPath || !p.configurations?.includes("runtimeClasspath")) continue;
      runtimePackages.set(p.name, p.version);
    }
    const exposures = await findBomPomExposures(deepBom, advisories, declaredCoords, runtimePackages, (done, total) => {
      onProgress?.(`published POM ${done}/${total}`);
    });
    if (exposures.findings.length > 0 && outputFormat !== "json") {
      for (const f of exposures.findings) console.log(`  ~ published-POM exposure: ${f.packageName} — BOM-managed ${f.installedVersion} is vulnerable; local classpath resolves the safe version`);
    }
    findings.push(...exposures.findings);
    for (const [pkg, floor] of exposures.floors) {
      const prev = floors.get(pkg);
      if (!prev || compareMavenVersion(floor, prev) > 0) floors.set(pkg, floor);
    }
  }
  return floors;
}

/** Per-project protected pins: stale managed pins whose removal would reintroduce a known vulnerability. */
export function computeProtectedPinsByProject(projects: ProjectInfo[], bomMaps: Map<string, Map<string, string>>, advisories: readonly AdvisoryEntry[]): Map<string, Map<string, StaleManagedPin>> {
  const out = new Map<string, Map<string, StaleManagedPin>>();
  for (const p of projects) {
    if (p.kind !== "gradle") continue;
    const map = bomMaps.get(p.manifestPath);
    if (!map) continue;
    try {
      const content = fs.readFileSync(p.manifestPath, "utf-8");
      let pins = computeProtectedPins(content, map, advisories);
      // A pin the project's own force already covers at or above is normally not protected: the
      // user's explicit decision wins, and keeping our escape pin would split the co-versioned
      // family. Exception: when the user-forced version is itself affected — then our pin (last
      // resolutionStrategy.force wins) is what keeps the tree clean, and dropping it would
      // reintroduce the vulnerability.
      const shadowed = findShadowedManagedPins(content);
      if (shadowed.length > 0) {
        pins = new Map(
          [...pins].filter(([pkg]) => {
            const sh = shadowed.find(s => s.packageName === pkg);
            return !sh || isVersionAffectedByAdvisories(pkg, sh.userVersion, "maven", advisories);
          }),
        );
      }
      if (pins.size > 0) out.set(p.manifestPath, pins);
    } catch {
      // Unreadable build file — skip.
    }
  }
  return out;
}

/** Set of protected pin names for one project (undefined when there are none). */
function protectedNames(protectedByProject: ReadonlyMap<string, ReadonlyMap<string, StaleManagedPin>> | undefined, project: ProjectInfo): ReadonlySet<string> | undefined {
  const pins = protectedByProject?.get(project.manifestPath);
  return pins ? new Set(pins.keys()) : undefined;
}

/** True when the managed block has pins to clean up: BOM-stale (not vulnerability escapes) or shadowed by the project's own force. */
function bomPinCleanupNeeded(project: ProjectInfo, bomMaps: Map<string, Map<string, string>>, protectedByProject?: ReadonlyMap<string, ReadonlyMap<string, StaleManagedPin>>): boolean {
  if (project.kind !== "gradle") return false;
  try {
    const content = fs.readFileSync(project.manifestPath, "utf-8");
    const map = bomMaps.get(project.manifestPath);
    const prot = protectedNames(protectedByProject, project);
    if (map && findStaleManagedPins(content, map, prot).length > 0) return true;
    return findShadowedManagedPins(content).some(s => !prot?.has(s.packageName));
  } catch {
    return false;
  }
}

/**
 * Drop managed pins that the platform BOM now manages at or above (they only force older versions),
 * and pins the project's own resolutionStrategy.force already covers (they would silently shadow an
 * explicit decision). Runs on clean exits and nothing-approved breaks too, so a stale block gets
 * cleaned up eventually. Returns true when it rewrote a manifest.
 */
async function cleanupStaleBomPins(projects: ProjectInfo[], bomMaps: Map<string, Map<string, string>>, protectedByProject?: ReadonlyMap<string, ReadonlyMap<string, StaleManagedPin>>): Promise<boolean> {
  if (outputFormat === "json") return false; // machine output stays pure
  const details: Array<{ project: ProjectInfo; stale: StaleManagedPin[]; shadowed: ShadowedManagedPin[] }> = [];
  for (const project of projects) {
    if (project.kind !== "gradle") continue;
    try {
      const content = fs.readFileSync(project.manifestPath, "utf-8");
      const map = bomMaps.get(project.manifestPath);
      // Protected pins (vulnerability escapes) are never dropped as shadowed: the project's own
      // force is itself affected, so our pin — last resolutionStrategy.force wins — keeps it clean.
      const prot = protectedNames(protectedByProject, project);
      const shadowed = findShadowedManagedPins(content).filter(s => !prot?.has(s.packageName));
      const shadowedNames = new Set(shadowed.map(s => s.packageName));
      const stale = (map ? findStaleManagedPins(content, map, prot) : []).filter(s => !shadowedNames.has(s.packageName));
      if (stale.length > 0 || shadowed.length > 0) details.push({ project, stale, shadowed });
    } catch {
      // Unreadable build file — skip.
    }
  }
  if (details.length === 0) return false;
  const list = details.flatMap(d => [
    ...d.stale.map(s => `${s.packageName}@${s.version} (BOM manages ${s.bomVersion})`),
    ...d.shadowed.map(s => `${s.packageName}@${s.version} (project force already pins ${s.userVersion})`),
  ]).join(", ");
  if (dryRun || (!applyFlag && !isTTY)) {
    console.log(`  ~ stale pin(s): ${list} — run with --apply to drop`);
    return false;
  }
  const proceed = applyFlag || await ask(`Drop ${details.reduce((n, d) => n + d.stale.length + d.shadowed.length, 0)} stale managed pin(s)? [y/N] `);
  if (!proceed) return false;
  let changed = false;
  for (const { project } of details) {
    try {
      backupBuildGradle(project.manifestPath);
      const result = applyGradleBumps(project.manifestPath, [], [], bomMaps.get(project.manifestPath) ?? null, protectedNames(protectedByProject, project));
      for (const w of result.warnings) console.log(`  [${project.label}] ${w}`);
      discardGradleBackup(project.manifestPath);
      changed = true;
    } catch {
      restoreBuildGradle(project.manifestPath);
    }
  }
  return changed;
}
function renamesForSourceMigrations(renames: FixCandidate[]): Array<{
  packageName: string;
  renameTo?: string;
  ecosystem?: string;
}> {
  return renames.map(r => ({
    packageName: r.packageName,
    renameTo: r.renameTo,
    ecosystem: r.ecosystem,
  }));
}

function projectEcosystemForKind(kind: FixEcosystem): string {
  switch (kind) {
    case "npm": return "npm";
    case "pypi": return "pypi";
    case "crates.io": return "crates.io";
    default: return "maven";
  }
}

function renamesForProject(
  project: ProjectInfo,
  renames: RenameRequest[],
  findings: Array<{ packageName: string; ecosystem: string }>,
  packages: PackageRef[],
): RenameRequest[] {
  const eco = projectEcosystemForKind(project.kind);
  // Migration-bundled renames carry no finding on the old coordinate; apply them where that coordinate resolves.
  const projectClasspath = new Set(packages.filter(p => p.manifestPath === project.manifestPath).map(p => p.name));
  return renames.filter(r => {
    const findingEco = findings.find(f => f.packageName === r.fromPackage)?.ecosystem;
    if (findingEco !== eco) return !!r.kind && projectClasspath.has(r.fromPackage);
    if (isRootProject(project)) return true;
    return projectDeclaresPackage(project, r.fromPackage);
  });
}

function mapBumps(approved: FixCandidate[]): BumpRequest[] {
  return approved.map(c => ({
    packageName: c.packageName,
    targetVersion: c.targetVersion!,
    because: c.findingIds,
    ecosystem: c.ecosystem,
    isDowngrade: c.isDowngrade === true,
    installedVersion: c.installedVersion,
    pomExposureDecl: c.pomExposureDecl,
  }));
}

/** Cross-pass cache of publication checks (same coordinate@version is not re-fetched). */
const publishedVersionCache = new Map<string, boolean | null>();
const isMavenLike = (p: ProjectInfo): p is ProjectInfo & { kind: "maven" | "gradle" } =>
  p.kind === "maven" || p.kind === "gradle";

/** Cross-pass cache of --latest lookups (same coordinate@version is not re-fetched). */
const latestVersionCache = new Map<string, { version: string | null; metadataFound: boolean }>();
/** Coordinate@versions already reported as having no release metadata this run. */
const latestNullLogged = new Set<string>();
/** Cached --latest lookup for one coordinate@installed version (logs missing metadata once per key). */
async function cachedLatestLookup(project: ProjectInfo & { kind: "maven" | "gradle" }, name: string, installed: string): Promise<{ version: string | null; metadataFound: boolean }> {
  const key = `${name}@${installed}`;
  const hit = latestVersionCache.get(key);
  if (hit) return hit;
  const lookup = await findLatestAvailableVersion(project.manifestPath, project.kind, name, installed);
  latestVersionCache.set(key, lookup);
  if (lookup.version === null && !lookup.metadataFound && !latestNullLogged.has(key)) {
    latestNullLogged.add(key);
    console.log(`  [${project.label}] ${name}: no release metadata found — skipping --latest`);
  }
  return lookup;
}

/**
 * Preemptive --latest candidates: for every directly declared Maven/Gradle
 * dependency, the newest non-prerelease release strictly newer than the
 * installed version (per the project's own repository metadata). Coordinates
 * with no advisory finding are included too; already-latest and excluded
 * coordinates produce nothing. Recomputed each pass so applied bumps drop out.
 */
export async function buildLatestCandidates(
  project: ProjectInfo,
  allPackages: Array<{ name: string; version: string }>,
  excludes: Set<string>,
): Promise<FixCandidate[]> {
  if (!isMavenLike(project)) return [];
  let declared: Array<{ name: string; version: string }>;
  try {
    const parsed = project.kind === "gradle"
      ? parseBuildGradleDirect(project.manifestPath)
      : parsePomXmlDirect(project.manifestPath);
    declared = parsed.packages.map(p => ({ name: p.name, version: p.version }));
  } catch {
    return [];
  }

  // Dedupe coordinates, keeping the highest declared version (a managed-block
  // pin can differ from a direct declaration).
  const byCoord = new Map<string, string>();
  for (const d of declared) {
    if (excludes.has(d.name)) continue;
    const prev = byCoord.get(d.name);
    if (prev === undefined || compareMavenVersion(d.version, prev) > 0) byCoord.set(d.name, d.version);
  }

  const out: FixCandidate[] = [];
  for (const [name, declaredVersion] of byCoord) {
    const installed = allPackages.find(p => p.name === name)?.version ?? declaredVersion;
    const lookup = await cachedLatestLookup(project, name, installed);
    if (!lookup.version) continue; // already at the latest release, or metadata unreachable (logged above)
    out.push({
      packageName: name,
      installedVersion: installed,
      targetVersion: lookup.version,
      isMajor: majorOf(lookup.version) !== majorOf(installed),
      findingIds: [],
      severity: "UNKNOWN",
      ecosystem: "maven",
      latest: true,
    });
  }
  return out;
}

/**
 * Merge preemptive --latest candidates into advisory-driven fixable candidates:
 * a coordinate already planned keeps its advisory identity (findingIds, severity)
 * but its target is raised to the newer of advisory/latest; new coordinates are appended.
 */
function mergeLatestCandidates(fixable: FixCandidate[], latest: FixCandidate[]): void {
  for (const lc of latest) {
    const existing = fixable.find(c => c.packageName === lc.packageName && !c.latest);
    if (existing) {
      if (compareMavenVersion(lc.targetVersion!, existing.targetVersion!) > 0) {
        const target = lc.targetVersion!;
        existing.targetVersion = target;
        existing.isMajor = majorOf(target) !== majorOf(existing.installedVersion);
      }
    } else {
      fixable.push(lc);
    }
  }
}

/** A published `-jre`/`-android` build of an unpublished target, preferring the installed version's own variant. */
async function findPublishedBuildVariant(
  mavenProject: ProjectInfo & { kind: "maven" | "gradle" },
  packageName: string,
  targetVersion: string,
  installedVersion: string,
): Promise<string | null> {
  for (const candidate of buildVariantCandidates(targetVersion, installedVersion)) {
    const key = `${packageName.toLowerCase()}@${candidate.toLowerCase()}`;
    let published = publishedVersionCache.get(key);
    if (published === undefined) {
      published = await versionPublishedInRepos(mavenProject.manifestPath, mavenProject.kind, packageName, candidate);
      publishedVersionCache.set(key, published);
    }
    if (published === true) return candidate;
  }
  return null;
}

/**
 * Drop maven candidates whose advisory target version is not published in any of the
 * project's repositories. Vendor advisories sometimes claim "fixed" versions that were
 * never released; pinning them breaks resolution for stricter Maven builds. Candidates
 * whose metadata cannot be fetched are kept (best-effort, same as re-targeting). When the
 * bare release is unpublished but a `-jre`/`-android` build of it is (guava-style releases),
 * the candidate is re-targeted to that build instead of skipped.
 */
async function dropUnpublishedTargets(
  candidates: FixCandidate[],
  projects: ProjectInfo[],
  findings: Array<{ packageName: string; ecosystem: string }>,
): Promise<{ kept: FixCandidate[]; skipped: FixCandidate[] }> {
  const mavenProject = projects.find(isMavenLike);
  if (!mavenProject) return { kept: candidates, skipped: [] };

  const kept: FixCandidate[] = [];
  const skipped: FixCandidate[] = [];
  for (const c of candidates) {
    const eco = c.ecosystem ?? findings.find(f => f.packageName === c.packageName)?.ecosystem;
    if (eco !== "maven" || !c.targetVersion) {
      kept.push(c);
      continue;
    }
    const key = `${c.packageName.toLowerCase()}@${c.targetVersion.toLowerCase()}`;
    let published = publishedVersionCache.get(key);
    if (published === undefined) {
      published = await versionPublishedInRepos(mavenProject.manifestPath, mavenProject.kind, c.packageName, c.targetVersion);
      publishedVersionCache.set(key, published);
    }
    if (published === false) {
      const variant = await findPublishedBuildVariant(mavenProject, c.packageName, c.targetVersion, c.installedVersion);
      if (variant) {
        console.log(`  ~ retargeted: ${c.packageName} — advisory target ${c.targetVersion} is not published; using build variant ${variant}`);
        c.targetVersion = variant;
        kept.push(c);
        continue;
      }
      console.log(`  ~ skipped: ${c.packageName} — advisory target ${c.targetVersion} is not published in any project repository`);
      skipped.push(c);
      continue;
    }
    kept.push(c);
  }
  return { kept, skipped };
}

function mapRenames(approved: FixCandidate[]): RenameRequest[] {
  return approved
    .filter(c => c.isRename && c.renameTo && c.targetVersion)
    .map(c => ({
      fromPackage: c.packageName,
      toPackage: c.renameTo!,
      targetVersion: c.targetVersion!,
      because: c.findingIds,
      ...(c.consumerVariant ? { kind: "consumerVariant" as const } : c.familyMigrated ? { kind: "familyMigrated" as const } : {}),
    }));
}

type RenameApplyResult = {
  direct?: string[];
  constrained?: string[];
  excluded?: string[];
  warnings: string[];
};

/** How a bundled rename was applied (null = not applied to this project). */
function appliedRenameMethod(
  result: RenameApplyResult,
  candidate: FixCandidate,
): "direct" | "constrained" | "excluded" | null {
  if (!candidate.renameTo) return null;
  const label = `${candidate.packageName} -> ${candidate.renameTo}`;
  if (result.direct?.some(d => d === label || d.startsWith(`${label}:`))) return "direct";
  if (result.constrained?.some(d => d === label || d.startsWith(`${label}:`))) return "constrained";
  if (result.excluded?.includes(candidate.packageName)) return "excluded";
  return null;
}

function dedupeAdvisories<T extends { id: string }>(advisories: T[]): T[] {
  const seen = new Set<string>();
  return advisories.filter(a => {
    if (seen.has(a.id)) return false;
    seen.add(a.id);
    return true;
  });
}

let sessionProjects: ProjectInfo[] = [];
let sessionJavaPaths: string[] = [];

/** Shared mutable state for one fix-loop run (passed to pass helpers). */
interface FixLoopContext {
  resolvedTarget: string;
  projects: ProjectInfo[];
  labels: string[];
  ecoFilters: Set<string>;
  allApplied: AppliedBump[];
  appliedKeys: Set<string>;
  allSourceChanged: string[];
  allSkippedMajors: FixCandidate[];
  allSkippedRenames: FixCandidate[];
  allSkippedUnpublished: FixCandidate[];
  allSkippedUnresolvable: AppliedBump[];
  allRolledBackDowngrades: AppliedBump[];
  /** Downgrades applied but not compile-checked (environment cannot build the project); kept, reported, and counted as incomplete under strict exit. */
  unverifiedDowngrades: number;
  sessionUnresolvable: Set<string>;
  approvedExcludeCoords: Set<string>;
  excludeFailedCoords: Set<string>;
  /** Coordinates the exclude gate refused (still required on the classpath or imported by source) — report points at --force-exclude. */
  excludeRefusedCoords: Set<string>;
  /** Apply-step notes (stale-pin cleanup, force overrides, skips) that are not vulnerability fixes; rendered in the report. */
  applyNotes: string[];
  /** Warnings already printed verbatim this pass, so later stages do not repeat them on the console. */
  passLoggedWarnings: Set<string>;
  lastUnfixable: FixCandidate[];
  lastFamilyMigrations: FamilyMigrationReport[];
  lastHealthWarnings: string[];
  iteration: number;
  prevFindingSig: string | null;
  prevPlanSig: string | null;
  lastAppliedCount: number;
  findingCountHistory: number[];
  /** True when a manifest moved but the lockfile was not rewritten. Later scans must trust the lock. */
  lockUnsynced: boolean;
  /** True when a Java tree or the GHSA cache was missing, so a zero-finding result is not clean. */
  incompleteScan: boolean;
  /** Live spinner for the post-scan planning window (BOM maps → candidate analysis); null outside it. */
  planSpinner: Spinner | null;
}

/** Example manifest names for the "no projects found" error (per ecosystem filter). */
function manifestExamplesForFilter(filter: string | null): string {
  if (filter === "npm") return "package.json";
  if (filter === "crates.io") return "Cargo.toml";
  if (filter === "pypi") return "requirements.txt, pyproject.toml";
  if (filter === "maven") return "pom.xml";
  if (filter === "gradle") return "build.gradle, build.gradle.kts";
  return "pom.xml, build.gradle, package.json, Cargo.toml, requirements.txt, pyproject.toml";
}

function failNoProjects(resolvedTarget: string): never {
  if (!fs.existsSync(resolvedTarget)) {
    console.error(`Path not found: ${targetPath}`);
    console.error(`Resolved to: ${resolvedTarget}`);
    const hint = pathHint(targetPath);
    if (hint) console.error(hint);
  } else {
    const supported = ecosystemFilter ? `Supported manifests for '${ecosystemFilter}': ` : "Supported manifests: ";
    console.error(`${supported}${manifestExamplesForFilter(ecosystemFilter)}`);
    console.error(`None found in ${resolvedTarget}.`);
  }
  process.exit(2);
}

interface ScanPassResult {
  findings: Finding[];
  warnings: string[];
  advisories: AdvisoryEntry[];
  packages: PackageRef[];
  unresolved: string[];
}

/**
 * Replace lockfile versions with manifest pins, then re-match so a bump is not
 * still reported only because the lockfile was not regenerated.
 */
function overlayScanResult(
  packages: PackageRef[],
  findings: Finding[],
  advisories: AdvisoryEntry[],
  projectRoot: string,
  extraExcludes: string[] = [],
): { packages: PackageRef[]; findings: Finding[]; overlaid: string[] } {
  const overlay = overlayManifestDirectDeps(packages, projectRoot);
  if (overlay.overlaid.length === 0) return { packages, findings, overlaid: [] };
  const excluded = new Set([...excludeArgs, ...extraExcludes]);
  const rematched = matchVulnerabilities(overlay.packages, advisories)
    .filter(f => !excluded.has(f.packageName));
  return { packages: overlay.packages, findings: rematched, overlaid: overlay.overlaid };
}

/** One scan pass over every project ecosystem, plus per-pass bookkeeping (unresolved set, manifest overlay, warning log). */
async function runScanPass(ctx: FixLoopContext): Promise<ScanPassResult> {
  const result: ScanPassResult = { findings: [], warnings: [], advisories: [], packages: [], unresolved: [] };
  for (const eco of ctx.ecoFilters) {
    const scan = await runAutoBumperScan(ctx.resolvedTarget, {
      ecosystemFilter: eco,
      quietBanner: ctx.iteration > 1,
      ora: defaultSpinnerFactory,
      spinnerPrefix: maxIterations > 1 ? `Pass ${ctx.iteration}/${maxIterations}` : undefined,
      gradleConfigurations: GRADLE_ALL_CONFIGURATIONS,
      offline: offlineFlag,
      excludePackages: [...excludeArgs, ...ctx.approvedExcludeCoords],
      snyk: snykFlag,
      snykOrg,
    });
    result.findings.push(...scan.findings);
    result.warnings.push(...scan.warnings);
    result.advisories.push(...scan.advisories);
    result.packages.push(...scan.packages);
    for (const u of scan.unresolved ?? []) {
      if (!result.unresolved.includes(u)) result.unresolved.push(u);
    }
    if (scan.incomplete) ctx.incompleteScan = true;
  }
  // Remember every coordinate the build could not resolve — never re-apply a fix targeting it.
  for (const u of result.unresolved) ctx.sessionUnresolvable.add(u);

  if (ctx.iteration > 1 && !ctx.lockUnsynced) {
    const overlay = overlayScanResult(result.packages, result.findings, result.advisories, ctx.resolvedTarget, [...ctx.approvedExcludeCoords]);
    result.packages = overlay.packages;
    result.findings = overlay.findings;
    if (overlay.overlaid.length > 0) console.log(`  ${MANIFEST_OVERLAY_WARNING}`);
  } else if (ctx.iteration > 1 && ctx.lockUnsynced) {
    console.log("  Lockfile was not updated. Scan uses the lockfile, not the manifest.");
  }

  ctx.passLoggedWarnings = new Set<string>();
  for (const w of Array.from(new Set(result.warnings))) {
    ctx.passLoggedWarnings.add(w);
    console.log(`  ${w}`);
  }

  if (result.packages.length === 0) {
    console.error("No packages scanned — ecosystem filter matched nothing or dependency resolution failed.");
    process.exit(2);
  }
  return result;
}

/** Report a clean run and exit (all findings fixed, rolled-back fixes, or nothing to do). */
function reportCleanExit(ctx: FixLoopContext): never {
  if (ctx.incompleteScan) {
    console.error("Scan incomplete: dependency tree or advisory data was not fully loaded. Not reporting a clean result.");
    process.exit(2);
  }
  // Successfully excluded packages are reported in the Applied section — do not re-list them as unfixable.
  const unfixableShown = ctx.lastUnfixable.filter(u => !ctx.approvedExcludeCoords.has(u.packageName));
  if (outputFormat === "json") {
    console.log(JSON.stringify({ status: "clean", applied: ctx.allApplied, skippedMajors: ctx.allSkippedMajors, skippedUnpublished: ctx.allSkippedUnpublished, skippedUnresolvable: ctx.allSkippedUnresolvable, rolledBackDowngrades: ctx.allRolledBackDowngrades, unverifiedDowngrades: ctx.unverifiedDowngrades }, null, 2));
  } else if (ctx.allSkippedUnresolvable.length > 0 || ctx.allRolledBackDowngrades.length > 0) {
    printReport(planMarkdown({ fixable: [], unfixable: [], renames: [], downgrades: [] }, { applied: ctx.allApplied, unfixableRemaining: unfixableShown, labels: ctx.labels, skippedMajors: ctx.allSkippedMajors, skippedUnpublished: ctx.allSkippedUnpublished, excludeRefused: ctx.excludeRefusedCoords, applyNotes: ctx.applyNotes, skippedRenames: ctx.allSkippedRenames, healthWarnings: ctx.lastHealthWarnings, familyMigrations: ctx.lastFamilyMigrations, sourceMigrations: null, skippedSourceMigrations: false, skippedUnresolvable: ctx.allSkippedUnresolvable }));
    if (ctx.allSkippedUnresolvable.length > 0) logTone(`Remaining issues: ${ctx.allSkippedUnresolvable.length} fix(es) rolled back — target version not resolvable from project repositories.`, "33");
    if (ctx.allRolledBackDowngrades.length > 0) logTone(`Remaining issues: ${ctx.allRolledBackDowngrades.length} downgrade(s) rolled back — build failed after downgrade; original versions kept.`, "33");
  } else if (ctx.allApplied.length > 0) {
    printReport(planMarkdown({ fixable: [], unfixable: [], renames: [], downgrades: [] }, { applied: ctx.allApplied, unfixableRemaining: unfixableShown, labels: ctx.labels, skippedMajors: ctx.allSkippedMajors, skippedUnpublished: ctx.allSkippedUnpublished, excludeRefused: ctx.excludeRefusedCoords, applyNotes: ctx.applyNotes, skippedRenames: ctx.allSkippedRenames, healthWarnings: ctx.lastHealthWarnings, familyMigrations: ctx.lastFamilyMigrations, sourceMigrations: null, skippedSourceMigrations: false }));
    logTone("All vulnerabilities fixed.", "32");
  } else {
    logTone("No vulnerabilities found.", "32");
  }
  if (ctx.unverifiedDowngrades > 0) logTone(`Unverified downgrades: ${ctx.unverifiedDowngrades} — compile check skipped because this environment cannot build the project; re-run with the project's JDK to verify.`, "33");
  for (const p of ctx.projects) discardManifestBackup(p);
  discardSourceMigrationBackups(ctx.allSourceChanged);
  if (ctx.lockUnsynced && ctx.allApplied.length > 0) {
    console.error("Lockfile was not updated after apply. The lock may still pin the vulnerable version.");
    process.exit(1);
  }
  process.exit((ctx.allSkippedUnresolvable.length > 0 || ctx.allRolledBackDowngrades.length > 0 || ctx.unverifiedDowngrades > 0) && strictExit ? 1 : 0);
}

/** Plan + gate decisions for one pass. */
interface PassPlan {
  plan: FixPlan;
  approved: FixCandidate[];
  skippedMajors: FixCandidate[];
  approvedRenames: FixCandidate[];
  skippedRenames: FixCandidate[];
  effectiveApproved: FixCandidate[];
  effectiveRenames: FixCandidate[];
  effectiveExcludes: FixCandidate[];
  policy: RenameApplyPolicy;
}

/** True when `version` is still affected by any advisory that names this package — a proposed target must escape all of them. */
function isUnsafeFor(advisories: AdvisoryEntry[], candidate: FixCandidate, eco: string): (version: string) => boolean {
  const entries = packageAdvisoryEntries(advisories, candidate.packageName, eco);
  return (version: string) => entries.some(e => isVersionAffected(candidate.packageName, version, eco, e));
}

/** When OSV only has last_affected, pin a published GA release that escapes every affected window of the package. */
async function promoteLastAffectedFixes(
  plan: FixPlan,
  projects: ProjectInfo[],
  advisories: AdvisoryEntry[],
  versionsFor: (packageName: string) => Promise<string[] | null>,
): Promise<void> {
  const project = projects.find(isMavenLike);
  if (!project || offlineFlag) return;
  const still: FixCandidate[] = [];
  for (const candidate of plan.unfixable) {
    if ((candidate.ecosystem || "maven") !== "maven" || !candidate.lastAffected) {
      still.push(candidate);
      continue;
    }
    const eco = candidate.ecosystem || "maven";
    const versions = await versionsFor(candidate.packageName);
    const safe = versions ? pickSafeEscapeVersion(versions, candidate.installedVersion, "up", eco, isUnsafeFor(advisories, candidate, eco)) : null;
    const promoted = withNextFixVersion(candidate, safe);
    if (!promoted) {
      // introduced set → the downgrade pass below reports the consolidated unsatisfiable verdict.
      if (!candidate.introduced) console.log(`  ~ ${candidate.packageName}: last affected ${candidate.lastAffected}, no published release after it`);
      still.push(candidate);
      continue;
    }
    console.log(`  ~ ${candidate.packageName}: last affected ${candidate.lastAffected}, using next published ${promoted.targetVersion}`);
    plan.fixable.push(promoted);
  }
  plan.unfixable = still;
}

/**
 * Co-versioned-family gate for cross-major downgrades. A downgrade that moves a family member to
 * another major line splits the family unless every classpath sibling moves with it. A sibling
 * pinned by the project's own resolutionStrategy.force on another line makes the move unsafe —
 * refuse. The candidate's own such pin is respected only when the pinned version is not affected:
 * a managed force written after the project's forces wins (last-wins in Gradle), so a pin to an
 * affected version does not make the split permanent — that is the escape-pin case, and only the
 * candidate moves (siblings stay on their line; no advisory requires moving them). Otherwise each
 * sibling is pulled along to the newest safe GA release on the target line, preferring the
 * primary's exact version when published for that artifact.
 */
export async function downgradeFamilyGate(
  familyName: string,
  candidate: FixCandidate,
  targetVersion: string,
  classpath: ReadonlyArray<{ packageName: string; installedVersion: string; ecosystem: string }>,
  manifestPath: string,
  advisories: AdvisoryEntry[],
  versionsFor: (packageName: string) => Promise<string[] | null>,
): Promise<{ refuse: string } | { pullAlong: FixCandidate[]; note?: string }> {
  const targetMajor = majorOf(targetVersion);
  let userForces: Map<string, string> | undefined;
  const loadUserForces = (): Map<string, string> => {
    if (!userForces) userForces = parseUserForces(fs.readFileSync(manifestPath, "utf-8"));
    return userForces;
  };
  const selfPin = loadUserForces().get(candidate.packageName);
  if (selfPin !== undefined && majorOf(selfPin) !== targetMajor) {
    if (!isVersionAffectedByAdvisories(candidate.packageName, selfPin, "maven", advisories)) {
      return { refuse: `the project pins ${candidate.packageName} itself via its own resolutionStrategy.force at ${selfPin}` };
    }
    return { pullAlong: [], note: `escape pin: overriding the project's own force at ${selfPin} (last resolutionStrategy.force wins; the pinned version is affected)` };
  }
  const pullAlong: FixCandidate[] = [];
  const siblings = classpath.filter(
    p => p.ecosystem === "maven" && p.packageName !== candidate.packageName && familyOf(p.packageName)?.name === familyName && majorOf(p.installedVersion) !== targetMajor,
  );
  for (const sib of siblings) {
    const pin = loadUserForces().get(sib.packageName);
    if (pin !== undefined && majorOf(pin) !== targetMajor) {
      return { refuse: `sibling ${sib.packageName} is pinned by the project's own resolutionStrategy.force at ${pin}` };
    }
    const versions = await versionsFor(sib.packageName);
    if (!versions) return { refuse: `cannot verify published releases for sibling ${sib.packageName}` };
    const unsafe = isUnsafeFor(advisories, { ...candidate, packageName: sib.packageName }, "maven");
    const line = versions.filter(v => majorOf(v) === targetMajor && !isPreReleaseOrSnapshot(v) && !unsafe(v));
    if (line.length === 0) return { refuse: `no safe ${targetMajor}.x release exists for sibling ${sib.packageName}` };
    const chosen = line.find(v => compareMavenVersion(v, targetVersion) === 0) ?? line.reduce((a, b) => (compareMavenVersion(a, b) >= 0 ? a : b));
    pullAlong.push({
      packageName: sib.packageName,
      installedVersion: sib.installedVersion,
      targetVersion: chosen,
      isMajor: true,
      findingIds: candidate.findingIds,
      severity: candidate.severity,
      ecosystem: "maven",
      isDowngrade: true,
    });
  }
  return { pullAlong };
}

/** When OSV has no forward fix, a published GA release below the installed one that escapes every affected window fixes the finding. */
async function promoteDowngradeFixes(
  plan: FixPlan,
  projects: ProjectInfo[],
  advisories: AdvisoryEntry[],
  versionsFor: (packageName: string) => Promise<string[] | null>,
  classpath: ReadonlyArray<{ packageName: string; installedVersion: string; ecosystem: string }>,
): Promise<void> {
  const project = projects.find(isMavenLike);
  if (!project || offlineFlag) return;
  const still: FixCandidate[] = [];
  for (const candidate of plan.unfixable) {
    if ((candidate.ecosystem || "maven") !== "maven" || !candidate.introduced) {
      still.push(candidate);
      continue;
    }
    const eco = candidate.ecosystem || "maven";
    const versions = await versionsFor(candidate.packageName);
    const safe = versions ? pickSafeEscapeVersion(versions, candidate.installedVersion, "down", eco, isUnsafeFor(advisories, candidate, eco)) : null;
    const promoted = withDowngradeVersion(candidate, safe);
    if (!promoted) {
      if (candidate.lastAffected && versions) {
        console.log(`  ~ ${candidate.packageName}: unsatisfiable — no published GA version escapes all affected windows (introduced ${candidate.introduced}, last_affected ${candidate.lastAffected}); manual decision required`);
      } else {
        console.log(`  ~ ${candidate.packageName}: no published release below introduced ${candidate.introduced}`);
      }
      still.push(candidate);
      continue;
    }
    // Co-versioned-family gate: a cross-major downgrade must not leave family siblings on the old line.
    let pullAlong: FixCandidate[] = [];
    const fam = familyOf(candidate.packageName);
    if (fam && majorOf(promoted.targetVersion!) !== majorOf(candidate.installedVersion)) {
      const gate = await downgradeFamilyGate(fam.name, candidate, promoted.targetVersion!, classpath, project.manifestPath, advisories, versionsFor);
      if ("refuse" in gate) {
        console.log(`  ~ ${candidate.packageName}: no forward fix; downgrade to ${promoted.targetVersion} refused — ${gate.refuse}`);
        still.push({ ...candidate, familyClamped: `downgrade to ${promoted.targetVersion!} would split family '${fam.name}': ${gate.refuse}` });
        continue;
      }
      pullAlong = gate.pullAlong;
      if (gate.note) console.log(`  ~ ${candidate.packageName}: ${gate.note}`);
    }
    if (allowDowngrades) {
      console.log(`  ~ ${candidate.packageName}: no forward fix; downgrading to ${promoted.targetVersion} (escapes all affected windows)${promoted.isMajor ? ` — crosses major boundary, gated by --allow-major` : ""}`);
      plan.downgrades.push(promoted, ...pullAlong);
      for (const sib of pullAlong) console.log(`  ~ ${sib.packageName}: moved with ${candidate.packageName} downgrade — ${sib.installedVersion} -> ${sib.targetVersion}`);
    } else {
      const siblings = pullAlong.length > 0 ? `; would also move ${pullAlong.map(s => `${s.packageName} ${s.installedVersion} -> ${s.targetVersion}`).join(", ")}` : "";
      console.log(`  ~ ${candidate.packageName}: no forward fix; safe downgrade target ${promoted.targetVersion} available (escapes all affected windows)${siblings} — pass --allow-downgrades to apply it`);
      still.push({ ...candidate, downgradeTarget: promoted.targetVersion! });
    }
  }
  plan.unfixable = still;
}

/**
 * Co-versioned families (jetty, netty, vertx, jackson) that are stuck get a coherent whole-family
 * move: pin every classpath member to a single published GA version on the newest installed line
 * or a higher line where no member is affected by any advisory. A family is stuck when an affected
 * member has no fixable candidate, a guard-clamped/demoted candidate, or a target that is not
 * published in any project repository (e.g. the 11.x line went EOL below its own minimal fix).
 * Maven only — Gradle coordinates the family through BOMs/platforms instead of pins.
 */
async function applyFamilyMigrations(
  plan: FixPlan,
  projects: ProjectInfo[],
  advisories: AdvisoryEntry[],
  versionsFor: (packageName: string) => Promise<string[] | null>,
  classpath: ReadonlyArray<{ packageName: string; installedVersion: string; ecosystem: string }>,
  findings: Finding[],
  packages: PackageRef[],
): Promise<FamilyMigrationReport[]> {
  const project = projects.find(isMavenLike);
  if (!project || offlineFlag) return [];
  const migrations = planFamilyMigrations(classpath, findings);
  if (migrations.length === 0) return [];
  for (const mg of migrations) {
    console.log(`  ~ family '${mg.familyName}': ${mg.memberPackages.length} members — ${mg.memberPackages.join(", ")}`);
  }

  const reports: FamilyMigrationReport[] = [];
  for (const mig of migrations) {
    const memberSet = new Set(mig.memberPackages);
    const installedOf = new Map<string, string>();
    for (const p of classpath) if (memberSet.has(p.packageName)) installedOf.set(p.packageName, p.installedVersion);
    const findingIdsOf = new Map<string, string[]>();
    for (const f of findings) {
      if (!memberSet.has(f.packageName)) continue;
      const ids = findingIdsOf.get(f.packageName) ?? [];
      ids.push(f.id);
      findingIdsOf.set(f.packageName, ids);
    }

    const lists = await Promise.all(mig.memberPackages.map(m => versionsFor(m)));
    if (lists.some(l => l === null)) continue; // metadata unavailable — keep per-artifact verdicts
    const listSets = lists.map(l => new Set(l!));

    // Members whose coordinate was renamed upstream (e.g. Jetty 12's http2-* -> jetty-http2-*)
    // can still migrate when the old coordinate no longer publishes on the target line.
    const successorOf = new Map<string, string>();
    for (const m of mig.memberPackages) {
      const s = KNOWN_RENAMES[m];
      if (s) successorOf.set(m, s);
    }
    const successors = [...new Set(successorOf.values())];
    const succLists = await Promise.all(successors.map(s => versionsFor(s)));
    if (succLists.some(l => l === null)) continue; // metadata unavailable — keep per-artifact verdicts
    const succSets = new Map(successors.map((s, i) => [s, new Set(succLists[i]!)]));
    // Stuck? An affected member whose candidate is missing, guard-clamped, or targets an
    // unpublished version cannot be fixed by the per-artifact flow.
    const stuck = mig.memberPackages.some((m, i) => {
      if (!findingIdsOf.has(m)) return false;
      const c = plan.fixable.find(x => x.packageName === m && (x.ecosystem || "maven") === "maven");
      if (!c || c.targetVersion === null) return true;
      if (c.familyClamped) return true;
      return !listSets[i].has(c.targetVersion);
    });
    if (!stuck) continue; // per-artifact flow already handles this family

    const unsafeAt = new Map<string, (v: string) => boolean>();
    for (const m of mig.memberPackages) {
      const successor = successorOf.get(m);
      const entries = packageAdvisoryEntries(advisories, m, "maven");
      const succEntries = successor ? packageAdvisoryEntries(advisories, successor, "maven") : [];
      unsafeAt.set(m, v =>
        entries.some(e => isVersionAffected(m, v, "maven", e)) ||
        succEntries.some(e => isVersionAffected(successor!, v, "maven", e)),
      );
    }

    let target: string | null = null;
    let participating: string[] = [];
    for (const lineMajor of mig.linesToTry) {
      // Members available on this line: the own list while it still publishes there, otherwise
      // the renamed successor's list. Discontinued members (e.g. Jetty 12 dropped the alpn
      // modules) have no version on the line and stay at their current version.
      const effective = new Map<string, Set<string>>();
      mig.memberPackages.forEach((m, i) => {
        const ownHasLine = [...listSets[i]].some(v => majorOf(v) === lineMajor && !isPreReleaseOrSnapshot(v));
        if (ownHasLine) { effective.set(m, listSets[i]); return; }
        const s = successorOf.get(m);
        if (s) effective.set(m, succSets.get(s)!);
      });
      const membersOnLine = [...effective.keys()];
      if (membersOnLine.length === 0) continue; // no member publishes on this line at all
      const lineSets = membersOnLine.map(m => effective.get(m)!);
      const common: string[] = [];
      for (const v of lineSets[0]!) {
        if (majorOf(v) !== lineMajor || isPreReleaseOrSnapshot(v)) continue;
        if (lineSets.every(s => s.has(v))) common.push(v);
      }
      common.sort((a, b) => compareMavenVersion(a, b));
      for (const v of common) {
        if (membersOnLine.every(m => !unsafeAt.get(m)!(v))) { target = v; break; }
      }
      if (!target && common.length > 0) {
        const blocker = membersOnLine.find(m => unsafeAt.get(m)!(common[common.length - 1]));
        console.log(`  ~ family '${mig.familyName}': line ${lineMajor}: ${common.length} common version(s), none clears all advisories${blocker ? ` — ${blocker} still affected at ${common[common.length - 1]}` : ""}`);
      }
      if (target) { participating = membersOnLine; break; }
    }

    if (!target) {
      console.log(`  ~ family '${mig.familyName}': no published release line clears all advisories — keeping per-artifact verdicts`);
      continue;
    }
    // Participating members whose own coordinate no longer publishes on the target line migrate via rename.
    const renamedOf = new Map<string, string>();
    for (const m of participating) {
      const i = mig.memberPackages.indexOf(m);
      const s = successorOf.get(m);
      if (!s) continue;
      const ownHasTargetLine = [...listSets[i]].some(v => majorOf(v) === majorOf(target!) && !isPreReleaseOrSnapshot(v));
      if (!ownHasTargetLine) renamedOf.set(m, s);
    }
    if (renamedOf.size > 0 && !allowRenames) {
      console.log(`  ~ family '${mig.familyName}': migration to ${target} requires coordinate renames (${[...renamedOf.entries()].map(([f, t]) => `${f} -> ${t}`).join(", ")}) — pass --allow-renames to proceed`);
      continue;
    }
    const crossMajor = participating.some(m => majorOf(target) !== majorOf(installedOf.get(m)!));
    console.log(`  ~ family '${mig.familyName}': migrating ${participating.length} of ${mig.memberPackages.length} artifacts to ${target}${crossMajor ? " (cross-major, gated by --allow-major)" : ""}${participating.length < mig.memberPackages.length ? `; ${mig.memberPackages.length - participating.length} member(s) have no version on this line and stay put` : ""}`);

    for (const m of participating) {
      const installed = installedOf.get(m)!;
      const findingIds = findingIdsOf.get(m) ?? [];
      const isMajor = majorOf(target) !== majorOf(installed);
      const successor = renamedOf.get(m);
      if (successor) {
        // The old coordinate dies on this line: emit a rename candidate instead of a pin.
        plan.fixable = plan.fixable.filter(c => !(c.packageName === m && (c.ecosystem || "maven") === "maven"));
        const reason = `family '${mig.familyName}' migrated to ${successor} @ ${target} for coherence`;
        const existing = plan.renames.find(c => c.packageName === m && (c.ecosystem || "maven") === "maven");
        if (existing) {
          existing.renameTo = successor;
          existing.targetVersion = target;
          existing.isMajor = isMajor;
          existing.findingIds = findingIds;
          delete existing.familyClamped;
          delete existing.sameMajorTarget;
          existing.familyMigrated = reason;
        } else {
          plan.renames.push({
            packageName: m,
            installedVersion: installed,
            targetVersion: target,
            isMajor,
            findingIds,
            severity: "UNKNOWN",
            ecosystem: "maven",
            renameTo: successor,
            isRename: true,
            familyMigrated: reason,
          });
        }
        continue;
      }
      const reason = `family '${mig.familyName}' pinned to ${target} for coherence`;
      const existing = plan.fixable.find(c => c.packageName === m && (c.ecosystem || "maven") === "maven");
      if (existing) {
        existing.targetVersion = target;
        existing.isMajor = isMajor;
        existing.findingIds = findingIds;
        delete existing.familyClamped;
        delete existing.sameMajorTarget;
        existing.familyMigrated = reason;
      } else {
        plan.fixable.push({
          packageName: m,
          installedVersion: installed,
          targetVersion: target,
          isMajor,
          findingIds,
          severity: "UNKNOWN",
          ecosystem: "maven",
          familyMigrated: reason,
        });
      }
    }
    // Consumer artifacts with ecosystem-specific builds must move to the matching variant, otherwise
    // stripping their old transitive coordinates leaves them without an implementation layer.
    const swappedVariants: Record<string, string> = {};
    for (const variant of consumerVariantsForFamily(mig.familyName)) {
      const installed = classpath.find(p => p.packageName === variant.from)?.installedVersion;
      if (!installed) continue;
      if (classpath.some(p => p.packageName === variant.to)) continue; // already on the migrated variant
      // Only a direct dependency of the project (top-level in the resolved tree) can be swapped in place.
      if (!topLevelAncestors(variant.from, packages).has(variant.from)) continue;
      const reason = `consumer variant: ${variant.from} -> ${variant.to} for family '${mig.familyName}' coherence`;
      const existing = plan.renames.find(c => c.packageName === variant.from && (c.ecosystem || "maven") === "maven");
      if (existing) {
        existing.renameTo = variant.to;
        existing.targetVersion = installed;
        existing.isMajor = false;
        delete existing.familyClamped;
        delete existing.sameMajorTarget;
        existing.familyMigrated = reason;
        existing.consumerVariant = true;
      } else {
        plan.renames.push({
          packageName: variant.from,
          installedVersion: installed,
          targetVersion: installed, // the variant publishes the same version line
          isMajor: false,
          findingIds: [],
          severity: "UNKNOWN",
          ecosystem: "maven",
          renameTo: variant.to,
          isRename: true,
          familyMigrated: reason,
          consumerVariant: true,
        });
      }
      swappedVariants[variant.from] = variant.to;
    }
    // Demoted (unfixable) copies of migrating members are now fixable through the migration.
    const migratingSet = new Set(participating);
    plan.unfixable = plan.unfixable.filter(c => !migratingSet.has(c.packageName) || (c.ecosystem || "maven") !== "maven");
    reports.push({ family: mig.familyName, targetVersion: target, memberCount: participating.length, renamedMembers: Object.fromEntries(renamedOf), consumerVariants: swappedVariants });
  }
  return reports;
}

async function buildPassPlan(ctx: FixLoopContext, scan: ScanPassResult, latestCandidates: FixCandidate[]): Promise<PassPlan> {
  const advisories = dedupeAdvisories(scan.advisories);
  const classpath = scan.packages.map(p => ({ packageName: p.name, installedVersion: p.version, ecosystem: p.ecosystem }));
  const plan = buildFixPlan(scan.findings, advisories, classpath, { allowPreRelease });
  const versionLists = new Map<string, Promise<string[] | null>>();
  const versionsFor = (packageName: string): Promise<string[] | null> => {
    let pending = versionLists.get(packageName);
    if (!pending) {
      const project = ctx.projects.find(isMavenLike);
      pending = project ? listAvailableVersions(project.manifestPath, project.kind, packageName) : Promise.resolve(null);
      versionLists.set(packageName, pending);
    }
    return pending;
  };
  // The planning spinner dies when a note line is printed and resumes on the next text change.
  const spin = (text: string) => { if (ctx.planSpinner) ctx.planSpinner.text = text; };

  await resolveOpenRenameTargets(plan, ctx.projects);
  await promoteLastAffectedFixes(plan, ctx.projects, advisories, versionsFor);
  spin("Analyzing fix candidates…"); // resumes if the promotion notes above printed
  await promoteDowngradeFixes(plan, ctx.projects, advisories, versionsFor, classpath);
  ctx.lastFamilyMigrations = await applyFamilyMigrations(plan, ctx.projects, advisories, versionsFor, classpath, scan.findings, scan.packages);
  plan.renames = expandRenameBundle(plan.renames, scan.packages);
  if (latestFlag && latestCandidates.length > 0) mergeLatestCandidates(plan.fixable, latestCandidates);

  const healthWarnings = Array.from(new Set([
    ...analyzeFixPlan(plan, scan.packages),
    ...ctx.projects.filter(p => p.kind === "gradle").flatMap(p => analyzeBuildGradleFile(p.manifestPath)),
  ]));
  if (sourceMigrationsForAppliedRenames(renamesForSourceMigrations(plan.renames)) && !allowSourceMigrations) {
    healthWarnings.push("Coordinate rename may break compile until source is updated — see Planned source migrations in dry-run, or pass --allow-source-migrations (requires --allow-renames).");
  }
  // The scan feed already printed this pass's health warnings verbatim; only emphasize new ones.
  for (const w of healthWarnings) {
    if (!ctx.passLoggedWarnings.has(w)) logTone(`  ! ${w}`, "33");
    ctx.passLoggedWarnings.add(w);
  }
  ctx.lastHealthWarnings = healthWarnings;
  ctx.lastUnfixable = plan.unfixable;
  // Approved here; promoted to approvedExcludeCoords only after runApplyPass verifies every touched project wrote the exclusion.
  const { approved: effectiveExcludes, warnings: excludeGateWarnings, refused } = await filterByExcludeGate(plan.unfixable, ctx.projects, ctx.approvedExcludeCoords, ctx.excludeFailedCoords, scan.packages, forceExcludeCoords);
  for (const c of refused) ctx.excludeRefusedCoords.add(c);
  for (const w of excludeGateWarnings) {
    if (!ctx.passLoggedWarnings.has(w)) logTone(`  ! ${w}`, "33");
    ctx.passLoggedWarnings.add(w);
  }
  if (excludeGateWarnings.length > 0) ctx.lastHealthWarnings.push(...excludeGateWarnings);

  spin("Filtering candidates…"); // resumes if the health/exclude-gate notes above printed
  const { approved, skipped } = await filterByMajorGate(plan.fixable);
  ctx.allSkippedMajors.push(...skipped);
  const { approved: approvedRenames, skipped: skippedRenames } = await filterByRenameGate(plan.renames);
  ctx.allSkippedRenames.push(...skippedRenames);

  const manifestPaths = ctx.projects.map(p => p.manifestPath);
  const filtered = filterRedundantFixes(approved, approvedRenames, scan.packages, manifestPaths);
  for (const s of filtered.skipped) logTone(`  ~ skipped: ${s}`, "33");
  let effectiveApproved: FixCandidate[] = dropUnresolvable(filtered.fixable, ctx.sessionUnresolvable);
  let effectiveRenames: FixCandidate[] = dropUnresolvable(filtered.renames, ctx.sessionUnresolvable);
  if (effectiveRenames.length === 0) {
    effectiveRenames = dropUnresolvable(renamesForMixedClasspathCompletion(approvedRenames, scan.packages), ctx.sessionUnresolvable);
  }
  spin("Checking published releases…"); // resumes if the skip/drop notes above printed
  const unpublished = await dropUnpublishedTargets(effectiveApproved, ctx.projects, scan.findings);
  effectiveApproved = unpublished.kept;
  ctx.allSkippedUnpublished.push(...unpublished.skipped);
  const { approved: downgradeApproved, skipped: skippedDowngrades } = await filterByMajorGate(plan.downgrades, "downgrade");
  ctx.allSkippedMajors.push(...skippedDowngrades);
  if (downgradeApproved.length > 0) effectiveApproved = [...effectiveApproved, ...dropUnresolvable(downgradeApproved, ctx.sessionUnresolvable)];
  const policy = applyPolicyForRenames(effectiveRenames.map(r => ({ fromPackage: r.packageName, toPackage: r.renameTo ?? "" })));
  return { plan, approved, skippedMajors: skipped, approvedRenames, skippedRenames, effectiveApproved, effectiveRenames, effectiveExcludes, policy };
}

/** Nothing left to apply this pass: report and exit, or stop the loop when gates blocked real work. Returns true when the caller must break. */
function handleNothingApproved(ctx: FixLoopContext, pass: PassPlan, findingCount: number): boolean {
  if (pass.approved.length > 0 || pass.approvedRenames.length > 0) {
    console.log(fixLoopBlockedMessage({
      findingCount,
      skippedMajors: pass.skippedMajors.length,
      skippedRenames: pass.skippedRenames.length,
      skippedSourceBoundRenames: pass.skippedRenames.filter(r => renameNeedsSourceMigration(r)).length,
    }));
    return true;
  }
  const showPlan = dryRun && (pass.plan.fixable.length > 0 || pass.plan.downgrades.length > 0 || pass.plan.renames.length > 0);
  if (showPlan) {
    printReport(planMarkdown(pass.plan, { applied: ctx.allApplied, unfixableRemaining: ctx.lastUnfixable, labels: ctx.labels, skippedMajors: ctx.allSkippedMajors, skippedUnpublished: ctx.allSkippedUnpublished, excludeRefused: ctx.excludeRefusedCoords, applyNotes: ctx.applyNotes, remainingFindings: [], skippedRenames: ctx.allSkippedRenames, healthWarnings: ctx.lastHealthWarnings, familyMigrations: ctx.lastFamilyMigrations, sourceMigrations: sourceMigrationsForAppliedRenames(renamesForSourceMigrations(pass.plan.renames)), excludeFailed: ctx.excludeFailedCoords }));
    process.exit(0);
  }
  printReport(planMarkdown({ ...pass.plan, fixable: [] }, { applied: ctx.allApplied, unfixableRemaining: ctx.lastUnfixable, labels: ctx.labels, skippedMajors: ctx.allSkippedMajors, skippedUnpublished: ctx.allSkippedUnpublished, excludeRefused: ctx.excludeRefusedCoords, applyNotes: ctx.applyNotes, remainingFindings: [], skippedRenames: ctx.allSkippedRenames, healthWarnings: ctx.lastHealthWarnings, familyMigrations: ctx.lastFamilyMigrations, sourceMigrations: null, skippedSourceMigrations: false, skippedUnresolvable: ctx.allSkippedUnresolvable, excludeFailed: ctx.excludeFailedCoords }));
  logTone("Nothing to apply.", "33");
  if (pass.skippedMajors.length > 0) logTone(`  - ${pass.skippedMajors.length} major version change(s) skipped — approve at prompt, or use --allow-major`, "33");
  if (pass.skippedRenames.length > 0) logTone(`  - ${pass.skippedRenames.length} rename(s) skipped — approve at prompt, or use --allow-renames`, "33");
  if (pass.plan.unfixable.length > 0) logTone(applyExcludes
    ? `  - ${pass.plan.unfixable.length} package(s) have no OSV fix version — use --exclude=group:artifact to ignore them (auto-exclusion already ran; refusals are in Health warnings)`
    : `  - ${pass.plan.unfixable.length} package(s) have no OSV fix version — use --exclude=group:artifact to ignore, or re-run with --apply-excludes to exclude them from the dependency graph`, "31");
  if (applyExcludes && pass.plan.unfixable.length > 0 && !ctx.projects.some(isMavenLike)) logTone("  - exclusions need a Maven/Gradle manifest — nothing to apply", "33");
  process.exit(dryRun || !strictExit ? 0 : 1);
}

/** Fix-loop stop gate. `includeCap` selects the pre-plan checks (cap/stall/oscillation) vs post-plan (stall/oscillation only). */
function loopStopped(ctx: FixLoopContext, findingCount: number, findingSig: string, includeCap: boolean, planSig?: string, prevPlanSig?: string | null): boolean {
  const stopReason = fixLoopStopReason({
    findingCount,
    findingSig,
    prevFindingSig: ctx.prevFindingSig,
    iteration: ctx.iteration,
    maxIterations,
    lastAppliedCount: ctx.lastAppliedCount,
    findingCountHistory: ctx.findingCountHistory,
    planSig,
    prevPlanSig,
  });
  if (stopReason === null) return false;
  const stop = includeCap
    ? stopReason === "cap" || stopReason === "stall" || stopReason === "oscillation"
    : stopReason === "stall" || stopReason === "oscillation";
  if (!stop) return false;
  console.log(fixLoopStopMessage(stopReason, { findingCount, maxIterations }));
  return true;
}

/** Preemptive --latest candidates across all projects (empty when --latest is off). */
async function buildLatestForProjects(ctx: FixLoopContext, packages: PackageRef[]): Promise<FixCandidate[]> {
  if (!latestFlag) return [];
  const excludedPkgs = new Set(excludeArgs);
  return (await Promise.all(ctx.projects.map(p => buildLatestCandidates(p, packages, excludedPkgs)))).flat();
}

/** Source migrations that would run if this pass applied (for dry-run reporting; null when none planned). */
function plannedSourceMigrationsFor(pass: PassPlan): SourceMigrationConfig | null {
  let renames: FixCandidate[];
  if (dryRun) renames = pass.plan.renames;
  else if (pass.effectiveRenames.length > 0) renames = pass.effectiveRenames;
  else renames = pass.plan.renames;
  return sourceMigrationsForAppliedRenames(renamesForSourceMigrations(renames));
}

interface ApplyBatch {
  bumps: BumpRequest[];
  renames: RenameRequest[];
  effectiveApproved: FixCandidate[];
  effectiveRenames: FixCandidate[];
  effectiveExcludes: FixCandidate[];
  excludes: Array<{ packageName: string; attachTo?: string[] }>;
  findings: Finding[];
  packages: PackageRef[];
}

/** Build the apply batch for one pass (policy pins, rename requests, exclude coordinates). */
function buildApplyBatch(pass: PassPlan, findings: Finding[], packages: PackageRef[]): ApplyBatch {
  let bumps = mapBumps(pass.effectiveApproved).filter(b => !pass.policy.rejectPins.has(b.packageName));
  for (const p of pass.policy.extraPins) {
    if (!bumps.some(b => b.packageName === p.packageName)) {
      bumps.push({ packageName: p.packageName, targetVersion: p.version, because: ["migration-policy"] });
    }
  }
  const renames = mapRenames(pass.effectiveRenames);
  // Old coordinates of migrated families are excluded from the configurations that still pull them in —
  // unless a consumer-variant swap already removes them from the classpath entirely.
  const swappedConsumers = new Set(pass.effectiveRenames.filter(r => r.consumerVariant).map(r => r.packageName));
  const oldCoordExcludes: Array<{ packageName: string; attachTo?: string[] }> = [];
  if (pass.policy.excludeOldCoordinates) {
    for (const r of pass.effectiveRenames) {
      if (r.consumerVariant) continue; // its from-coordinate is removed by the swap itself
      if (!packages.some(p => p.name === r.packageName)) continue; // no longer on the resolved classpath
      const sources = topLevelAncestors(r.packageName, packages);
      if (sources.size > 0 && [...sources].every(s => swappedConsumers.has(s))) {
        console.log(`  ~ exclusion of ${r.packageName} not needed — all sources (${[...sources].join(", ")}) are being swapped to a migrated variant`);
        continue;
      }
      oldCoordExcludes.push({ packageName: r.packageName, attachTo: sources.size > 0 ? [...sources] : undefined });
    }
  }
  const excludes = [
    ...excludeArgs.map(coord => ({ packageName: coord })),
    ...pass.effectiveExcludes.filter(c => !excludeArgs.includes(c.packageName)).map(c => ({ packageName: c.packageName })),
    ...oldCoordExcludes,
  ];
  return { bumps, renames, effectiveApproved: pass.effectiveApproved, effectiveRenames: pass.effectiveRenames, effectiveExcludes: pass.effectiveExcludes, excludes, findings, packages };
}

function isRootProject(project: ProjectInfo): boolean {
  const dir = path.dirname(project.manifestPath);
  return !sessionProjects.some(other =>
    other.kind === project.kind && path.dirname(other.manifestPath).length < dir.length,
  );
}

function projectDeclaresPackage(project: ProjectInfo, packageName: string): boolean {
  if (project.kind === "maven" || project.kind === "gradle") return projectDeclaresCoord(project, packageName);
  let text: string;
  try {
    text = fs.readFileSync(project.manifestPath, "utf-8");
  } catch {
    return false;
  }
  if (project.kind === "npm") {
    try {
      const data = JSON.parse(text) as Record<string, unknown>;
      for (const section of ["dependencies", "devDependencies", "optionalDependencies", "peerDependencies"]) {
        const deps = data[section];
        if (deps && typeof deps === "object" && packageName in (deps as Record<string, unknown>)) return true;
      }
    } catch {
      return false;
    }
    return false;
  }
  if (project.kind === "crates.io") {
    const escaped = packageName.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
    return new RegExp(`^\\s*${escaped}\\s*=`, "m").test(text);
  }
  const norm = packageName.toLowerCase().replace(/[_\s]+/g, "-");
  return text.split(/\r?\n/).some(line => {
    const quoted = /["']([A-Za-z0-9_.-]+)/.exec(line);
    const plain = /^\s*([A-Za-z0-9_.-]+)\s*(===|==|>=|<=|~=|!=|>|<|=)/.exec(line);
    const name = (quoted?.[1] ?? plain?.[1] ?? "").toLowerCase().replace(/[_\s]+/g, "-");
    return name === norm;
  });
}

function projectDeclaresCoord(project: ProjectInfo, coord: string): boolean {
  let text: string;
  try {
    text = fs.readFileSync(project.manifestPath, "utf-8");
  } catch {
    return false;
  }
  const [group, artifact] = coord.split(":");
  if (!group || !artifact) return text.includes(coord);
  if (text.includes(`${group}:${artifact}`)) return true;
  if (project.kind !== "maven") return false;
  const blocks = text.match(/<dependency>[\s\S]*?<\/dependency>/g) || [];
  return blocks.some(block =>
    block.includes(`<groupId>${group}</groupId>`) && block.includes(`<artifactId>${artifact}</artifactId>`),
  );
}

/** Bumps belonging to one project (maven/gradle share the maven ecosystem). */
function bumpsForProject(project: ProjectInfo, batch: ApplyBatch): BumpRequest[] {
  return batch.bumps.filter(b => {
    const pkgEco = b.ecosystem ?? batch.findings.find(f => f.packageName === b.packageName)?.ecosystem;
    if (project.kind === "maven" || project.kind === "gradle") {
      if (pkgEco !== "maven") return false;
      if (isRootProject(project)) return true;
      return projectDeclaresCoord(project, b.packageName);
    }
    if (pkgEco !== project.kind) return false;
    if (isRootProject(project)) return true;
    return projectDeclaresPackage(project, b.packageName);
  });
}

interface ProjectApplyOutcome { direct: number; constrained: number; fileChanges: number; renamed: boolean; excludedWritten: string[] }

/** Record one applied bump by method classification and update the outcome counters. */
function recordBumpOutcome(outcome: ProjectApplyOutcome, method: "direct" | "constrained", c: FixCandidate, ctx: FixLoopContext, project: ProjectInfo, appliedTarget?: string): void {
  outcome.fileChanges++;
  if (method === "direct") outcome.direct++; else outcome.constrained++;
  recordApplied(ctx.allApplied, ctx.appliedKeys, {
    packageName: c.packageName,
    from: c.installedVersion,
    to: appliedTarget ?? c.targetVersion!,
    method,
    findingIds: c.findingIds,
    latest: c.latest,
    isDowngrade: c.isDowngrade,
    manifestPath: project.manifestPath,
  });
}

/** Record one applied rename (excluded renames are recorded without counters) and update the outcome. */
function recordRenameOutcome(outcome: ProjectApplyOutcome, method: "direct" | "constrained" | "excluded", c: FixCandidate, ctx: FixLoopContext, project: ProjectInfo): void {
  outcome.renamed = true;
  if (method === "direct") { outcome.fileChanges++; outcome.direct++; }
  else if (method === "constrained") { outcome.fileChanges++; outcome.constrained++; }
  recordApplied(ctx.allApplied, ctx.appliedKeys, {
    packageName: c.packageName,
    from: `${c.packageName}@${c.installedVersion}`,
    to: `${c.renameTo}@${c.targetVersion}`,
    method,
    findingIds: c.findingIds,
    isRename: true,
    manifestPath: project.manifestPath,
  });
}

/**
 * Companion classpath exclusions required by this project's fixes (fix-bundles). Triggered by the
 * advisories of the bumps applied this run, plus self-heal: advisory IDs already present in the
 * manifest's managed-block `because` clauses from an earlier run. Gradle only — pom.xml exclusions
 * are per-dependency and need a dedicated path (no Maven bundle exists yet).
 */
function companionExcludesForProject(project: ProjectInfo, projectBumps: BumpRequest[]): Array<{ packageName: string; reason?: string }> {
  if (project.kind !== "gradle") return [];
  const ids = new Set<string>();
  for (const b of projectBumps) for (const id of b.because) ids.add(id);
  try {
    for (const id of managedBecauseIds(fs.readFileSync(project.manifestPath, "utf8"))) ids.add(id);
  } catch {
    // Unreadable manifest — nothing to self-heal.
  }
  return companionExclusions(ids).map(ex => ({ packageName: ex.coordinate, reason: ex.reason }));
}

/** True when the managed block already carries a bundle-triggering advisory but this run would otherwise leave the project untouched (self-heal target). */
function bundleSelfHealNeeded(project: ProjectInfo): boolean {
  if (project.kind !== "gradle") return false;
  try {
    return companionExclusions(managedBecauseIds(fs.readFileSync(project.manifestPath, "utf8"))).length > 0;
  } catch {
    return false;
  }
}

function applyProjectBumps(project: ProjectInfo, batch: ApplyBatch, ctx: FixLoopContext, outcome: ProjectApplyOutcome, bomMap: ReadonlyMap<string, string> | null = null, protectedPins?: ReadonlySet<string>, alignedMemberOk?: (packageName: string, version: string) => boolean | null, bootBump?: BootPlatformBump | null): void {
  const projectBumps = bumpsForProject(project, batch);
  const companionExcludes = companionExcludesForProject(project, projectBumps);
  for (const ex of companionExcludes) console.log(`  [${project.label}] fix-bundle exclusion: ${ex.packageName}`);
  const excludes = [...batch.excludes, ...companionExcludes];
  const hasExcludes = isMavenLike(project) && excludes.length > 0;
  if (projectBumps.length === 0 && !hasExcludes && bomMap === null) return;
  const applyResult = applyManifestBumps(project, projectBumps, excludes, bomMap, protectedPins, batch.packages, alignedMemberOk, bootBump);
  for (const w of applyResult.warnings) {
    console.log(`  [${project.label}] ${w}`);
    if (!ctx.applyNotes.includes(w)) ctx.applyNotes.push(w);
  }
  // Record applied bumps by method classification (direct + constrained are both written to disk)
  const recorded = new Set<string>();
  for (const c of batch.effectiveApproved) {
    const method = bumpApplyMethod(applyResult, c.packageName);
    if (method === "direct" || method === "constrained") {
      recordBumpOutcome(outcome, method, c, ctx, project, applyResult.appliedTargets?.[c.packageName]);
      recorded.add(c.packageName);
    }
  }
  // Family-alignment siblings expanded by the editor are not approved candidates of their own —
  // record them so the report and re-run dedupe see the pins that were actually written.
  for (const pkg of applyResult.constrained) {
    if (recorded.has(pkg)) continue;
    const ref = batch.packages.find(p => p.name === pkg);
    recordBumpOutcome(outcome, "constrained", {
      packageName: pkg,
      installedVersion: ref?.version ?? "",
      targetVersion: applyResult.appliedTargets?.[pkg] ?? null,
      isMajor: false,
      findingIds: [],
      severity: "UNKNOWN",
    }, ctx, project, applyResult.appliedTargets?.[pkg]);
  }
  // Exclusions: report which were actually written to this manifest; runApplyPass aggregates across projects before recording.
  for (const c of batch.effectiveExcludes) {
    if (applyResult.missed.includes(c.packageName)) outcome.excludedWritten.push(c.packageName);
  }
  if (projectBumps.length === 0 && outcome.excludedWritten.length > 0) outcome.fileChanges++;
  if (companionExcludes.length > 0 && projectBumps.length === 0 && outcome.excludedWritten.length === 0) outcome.fileChanges++;
  if (applyResult.droppedStale?.length) outcome.fileChanges++;
}

/** Apply this project's share of approved renames and record outcomes by method. */
function applyProjectRenames(project: ProjectInfo, batch: ApplyBatch, ctx: FixLoopContext, outcome: ProjectApplyOutcome): void {
  const projectRenames = renamesForProject(project, batch.renames, batch.findings, batch.packages);
  if (projectRenames.length === 0) return;
  const renameResult = applyManifestRenames(project, projectRenames);
  for (const w of renameResult.warnings) console.log(`  [${project.label}] ${w}`);
  for (const c of batch.effectiveRenames) {
    const method = appliedRenameMethod(renameResult, c);
    if (!method) continue;
    recordRenameOutcome(outcome, method, c, ctx, project);
  }
}

/** Apply this project's share of the batch and record applied entries. */
function applyProjectFixes(project: ProjectInfo, batch: ApplyBatch, ctx: FixLoopContext, bomMap: ReadonlyMap<string, string> | null = null, protectedPins?: ReadonlySet<string>, alignedMemberOk?: (packageName: string, version: string) => boolean | null, bootBump?: BootPlatformBump | null): ProjectApplyOutcome {
  const outcome: ProjectApplyOutcome = { direct: 0, constrained: 0, fileChanges: 0, renamed: false, excludedWritten: [] };
  applyProjectBumps(project, batch, ctx, outcome, bomMap, protectedPins, alignedMemberOk, bootBump);
  applyProjectRenames(project, batch, ctx, outcome);
  return outcome;
}

const BOOT_GROUP = "org.springframework.boot";
const BOOT_BOM = "spring-boot-dependencies";
const BOOT_VERSION_CAP = 40;

function declaredBoot(project: ProjectInfo): { group: string; artifact: string; version: string } | null {
  try {
    if (project.kind === "gradle") {
      const platform = detectGradlePlatform(project.manifestPath);
      if (platform && platform.group === BOOT_GROUP && (platform.artifact === BOOT_BOM || platform.artifact === "spring-boot-starter-parent")) {
        return { group: platform.group, artifact: platform.artifact, version: platform.version };
      }
      const plugin = detectSpringBootPlugin(project.manifestPath);
      if (!plugin) return null;
      return { group: BOOT_GROUP, artifact: BOOT_BOM, version: plugin.version };
    }
    if (project.kind === "maven") return detectMavenBootPlatform(fs.readFileSync(project.manifestPath, "utf-8"));
  } catch {
    return null;
  }
  return null;
}

/** Lowest Boot release that manages every pending fix, or null when Boot is present but no release covers them. */
async function resolveBootBump(project: ProjectInfo, bumps: BumpRequest[]): Promise<BootPlatformBump | null | undefined> {
  if (project.kind !== "maven" && project.kind !== "gradle") return undefined;
  const declared = declaredBoot(project);
  if (!declared) return undefined;
  if (offlineFlag) return null;
  const kind = project.kind === "maven" ? "maven" : "gradle";
  const currentMap = await fetchBomManagedVersions(project.manifestPath, BOOT_GROUP, BOOT_BOM, declared.version);
  if (!currentMap) return null;
  const requirements = bumps.filter(b => {
    if (b.isDowngrade) return false;
    if (b.packageName.startsWith(`${BOOT_GROUP}:`)) return false;
    const managed = currentMap.get(b.packageName);
    return managed !== undefined && compareMavenVersion(b.targetVersion, managed) > 0;
  });
  if (requirements.length === 0) return undefined;
  const listed = await listAvailableVersions(project.manifestPath, kind, `${BOOT_GROUP}:${declared.artifact}`);
  if (!listed) return null;
  const candidates: string[] = [];
  for (const version of [...listed].sort((a, b) => compareMavenVersion(a, b))) {
    if (compareMavenVersion(version, declared.version) <= 0) continue;
    if (!allowMajor && majorOf(version) !== majorOf(declared.version)) continue;
    // Pre-releases are never platform targets — an RC BOM is not a production fix.
    if (isPreReleaseOrSnapshot(version)) continue;
    candidates.push(version);
    if (candidates.length >= BOOT_VERSION_CAP) break;
  }
  const chosen = await lowestCoveringVersion(candidates, requirements, version =>
    fetchBomManagedVersions(project.manifestPath, BOOT_GROUP, BOOT_BOM, version),
  );
  if (!chosen) return null;
  return {
    group: declared.group,
    artifact: declared.artifact,
    fromVersion: declared.version,
    toVersion: chosen,
    coveredPackages: requirements.map(req => req.packageName),
  };
}

/**
 * Pre-check the targets of cross-minor family expansion against the project's repositories so the
 * transaction never force-pins a version that does not exist there (e.g. aligning spring-boot 4.x
 * to 7.0.9). Returns the gradle-editor predicate: false = unpublished (member skipped),
 * true/null = published or unknown (allowed, best-effort as before); undefined when nothing to check.
 */
async function buildAlignedMemberPredicate(
  manifestPath: string,
  projectBumps: BumpRequest[],
  classpathPackages: readonly { name: string; version: string }[] | null,
  kind: "gradle" | "maven" = "gradle",
): Promise<((packageName: string, version: string) => boolean | null) | undefined> {
  const checks = predictAlignedChecks(projectBumps, classpathPackages);
  if (checks.length === 0) return undefined;
  const answers = new Map<string, boolean | null>();
  await Promise.all(checks.map(async check => {
    answers.set(
      `${check.name.toLowerCase()}@${check.version.toLowerCase()}`,
      await versionPublishedInRepos(manifestPath, kind, check.name, check.version),
    );
  }));
  return (name, version) => answers.get(`${name.toLowerCase()}@${version.toLowerCase()}`) ?? null;
}

/** Run the source-migration pass after renames landed (returns changed file count). */
function applySourceMigrationPass(ctx: FixLoopContext, effectiveRenames: FixCandidate[]): number {
  const sourceConfig = sourceMigrationsForAppliedRenames(renamesForSourceMigrations(effectiveRenames));
  if (!sourceConfig) return 0;
  const sourceResult = applySourceMigrations(ctx.resolvedTarget, sourceConfig);
  for (const w of sourceResult.warnings) console.log(`  [source] ${w}`);
  for (const f of sourceResult.changed) {
    console.log(`  [source] ${path.relative(ctx.resolvedTarget, f)}`);
    ctx.allSourceChanged.push(f);
    recordApplied(ctx.allApplied, ctx.appliedKeys, {
      packageName: path.relative(ctx.resolvedTarget, f),
      from: "source-migration",
      to: "migrated",
      method: "direct",
      findingIds: [],
    });
  }
  return sourceResult.changed.length;
}

interface ApplyPassOutcome { passFileChanges: number; totalDirect: number; totalConstrained: number }

/** Transactional apply for one pass: backup touched manifests, apply per project (+ source migrations), restore on failure. */
async function runApplyPass(ctx: FixLoopContext, projectsToTouch: ProjectInfo[], batch: ApplyBatch, applySource: boolean, bomMaps: Map<string, Map<string, string>>, protectedByProject?: ReadonlyMap<string, ReadonlyMap<string, StaleManagedPin>>): Promise<ApplyPassOutcome> {
  const outcome: ApplyPassOutcome = { passFileChanges: 0, totalDirect: 0, totalConstrained: 0 };
  const perOutcomes: ProjectApplyOutcome[] = [];
  let renamesAppliedThisPass = false;
  // Pre-check family-expansion targets against each Gradle project's repositories BEFORE the
  // transaction (the apply callback must stay synchronous): unpublished members get skipped.
  const alignedPredicates = new Map<string, (name: string, version: string) => boolean | null>();
  const bootBumps = new Map<string, BootPlatformBump | null>();
  for (const project of projectsToTouch) {
    if (project.kind !== "gradle" && project.kind !== "maven") continue;
    const projectBumps = bumpsForProject(project, batch);
    const kind = project.kind === "maven" ? "maven" : "gradle";
    const predicate = await buildAlignedMemberPredicate(project.manifestPath, projectBumps, batch.packages, kind);
    if (predicate) alignedPredicates.set(project.manifestPath, predicate);
    const cover = await resolveBootBump(project, projectBumps);
    if (cover !== undefined) bootBumps.set(project.manifestPath, cover);
  }
  const applySpinner = defaultSpinnerFactory(
    maxIterations > 1 ? `Pass ${ctx.iteration}/${maxIterations} · Applying fixes...` : "Applying fixes...",
  ).start();
  try {
    runApplyTransaction({
      prepare: () => {
        for (const project of projectsToTouch) backupManifest(project);
      },
      restore: () => restoreSession(ctx.projects, ctx.allSourceChanged),
      apply: () => {
        for (const project of projectsToTouch) {
          const per = applyProjectFixes(project, batch, ctx, bomMaps.get(project.manifestPath) ?? null, protectedNames(protectedByProject, project), alignedPredicates.get(project.manifestPath), bootBumps.get(project.manifestPath));
          perOutcomes.push(per);
          outcome.passFileChanges += per.fileChanges;
          outcome.totalDirect += per.direct;
          outcome.totalConstrained += per.constrained;
          if (per.renamed) renamesAppliedThisPass = true;
        }
        if (applySource && renamesAppliedThisPass) {
          const changed = applySourceMigrationPass(ctx, batch.effectiveRenames);
          outcome.passFileChanges += changed;
          outcome.totalDirect += changed;
        }
        sessionJavaPaths = [...ctx.allSourceChanged];
      },
    });
  } catch (applyErr) {
    applySpinner.fail("Apply failed — restoring backups.");
    throw applyErr;
  }
  // An exclusion only counts when every touched project wrote it (Maven cannot exclude a direct dependency).
  for (const c of batch.effectiveExcludes) {
    const failedProjects = projectsToTouch.filter((_, i) => !perOutcomes[i]?.excludedWritten.includes(c.packageName));
    if (failedProjects.length === 0) {
      ctx.approvedExcludeCoords.add(c.packageName);
      recordApplied(ctx.allApplied, ctx.appliedKeys, { packageName: c.packageName, from: c.installedVersion, to: "excluded", method: "direct", findingIds: c.findingIds });
    } else {
      ctx.excludeFailedCoords.add(c.packageName);
      logTone(`  ⚠️ could not exclude ${c.packageName} in ${failedProjects.map(p => p.label).join(", ")} — likely a direct dependency, which Maven cannot exclude. Remove it from the manifest manually, or use --exclude=${c.packageName}`, "31");
    }
  }
  applySpinner.succeed(
    outcome.passFileChanges > 0
      ? `Applied ${outcome.passFileChanges} file change(s): ${outcome.totalDirect} direct, ${outcome.totalConstrained} constrained.`
      : batch.effectiveExcludes.length > 0 && ctx.excludeFailedCoords.size > 0
        ? "No file changes — approved exclusions could not be written (see warnings)."
        : batch.effectiveApproved.length > 0
          ? "No file changes — planned fixes are already in the manifests but still vulnerable on the classpath; a pin may be overridden by BOM/Spring dependency management (see warnings)."
          : `No file changes needed (plan already satisfied).`,
  );
  return outcome;
}

/** Dry-run/CI report or interactive confirm before applying. Exits when not proceeding. */
async function reportOrConfirmApply(ctx: FixLoopContext, pass: PassPlan, plannedSourceMigrations: SourceMigrationConfig | null, applySource: boolean): Promise<void> {
  if (dryRun || (!applyFlag && !isTTY)) {
    printReport(planMarkdown(
      // Show what apply will actually execute (after unresolvable/unpublished drops), not the raw plan —
      // a raw candidate whose target is unpublished would otherwise appear as a phantom planned bump.
      { ...pass.plan, fixable: pass.effectiveApproved, renames: pass.effectiveRenames, downgrades: [] },
      { applied: ctx.allApplied, unfixableRemaining: ctx.lastUnfixable, labels: ctx.labels, skippedMajors: ctx.allSkippedMajors, skippedUnpublished: ctx.allSkippedUnpublished, excludeRefused: ctx.excludeRefusedCoords, applyNotes: ctx.applyNotes, remainingFindings: [], skippedRenames: dryRun ? [] : ctx.allSkippedRenames, healthWarnings: ctx.lastHealthWarnings, familyMigrations: ctx.lastFamilyMigrations, sourceMigrations: plannedSourceMigrations, skippedSourceMigrations: plannedSourceMigrations !== null && !applySource && !allowSourceMigrations, excludeFailed: ctx.excludeFailedCoords },
    ));
    process.exit(0);
  }
  if (!applyFlag && isTTY && ctx.iteration === 1) {
    printReport(planMarkdown(
      { ...pass.plan, fixable: pass.effectiveApproved, renames: pass.effectiveRenames, downgrades: [] },
      { applied: ctx.allApplied, unfixableRemaining: ctx.lastUnfixable, labels: ctx.labels, skippedMajors: ctx.allSkippedMajors, skippedUnpublished: ctx.allSkippedUnpublished, excludeRefused: ctx.excludeRefusedCoords, applyNotes: ctx.applyNotes, remainingFindings: [], skippedRenames: ctx.allSkippedRenames, healthWarnings: ctx.lastHealthWarnings, familyMigrations: ctx.lastFamilyMigrations, sourceMigrations: plannedSourceMigrations, skippedSourceMigrations: plannedSourceMigrations !== null && !applySource, excludeFailed: ctx.excludeFailedCoords },
    ));
    const total = pass.effectiveApproved.length + pass.effectiveRenames.length + pass.effectiveExcludes.length;
    const proceed = await ask(`Apply ${total} change(s)? [y/N] `);
    if (!proceed) process.exit(1);
  }
}

/** Final verification scan across all project ecosystems. */
async function runFinalScan(ctx: FixLoopContext): Promise<{ findings: Finding[]; packages: PackageRef[]; unresolved: string[] }> {
  const findings: Finding[] = [];
  const packages: PackageRef[] = [];
  const advisories: AdvisoryEntry[] = [];
  const unresolved: string[] = [];
  for (const eco of ctx.ecoFilters) {
    const result = await runAutoBumperScan(ctx.resolvedTarget, {
      ecosystemFilter: eco,
      quietBanner: true,
      ora: defaultSpinnerFactory,
      spinnerPrefix: "Final check",
      gradleConfigurations: GRADLE_ALL_CONFIGURATIONS,
      offline: offlineFlag,
      excludePackages: [...excludeArgs, ...ctx.approvedExcludeCoords],
      snyk: snykFlag,
      snykOrg,
    });
    findings.push(...result.findings);
    packages.push(...result.packages);
    advisories.push(...result.advisories);
    for (const u of result.unresolved ?? []) {
      if (!unresolved.includes(u)) unresolved.push(u);
    }
    if (result.incomplete) ctx.incompleteScan = true;
  }
  // The scan line above is the last thing a person sees. This check can sit on the CPU for a long
  // time, so keep a live line up until the report itself prints.
  const reportSpinner = defaultSpinnerFactory("Preparing the final report…").start();
  try {
    await attachBomPomExposures(ctx.projects, findings, packages, advisories, text => {
      reportSpinner.text = `Preparing the final report… ${text}`;
    });
  } finally {
    reportSpinner.stop();
  }
  if (ctx.lockUnsynced) {
    console.log("  Lockfile was not updated. Final check uses the lockfile, not the manifest.");
    return { findings, packages, unresolved };
  }
  const overlay = overlayScanResult(packages, findings, advisories, ctx.resolvedTarget, [...ctx.approvedExcludeCoords]);
  if (overlay.overlaid.length > 0) console.log(`  ${MANIFEST_OVERLAY_WARNING}`);
  return { findings: overlay.findings, packages: overlay.packages, unresolved };
}

/** Crate names applied in dir. Renames use the new name (`to` is `name@version`). */
function cargoPackageNames(ctx: FixLoopContext, dir: string): string[] {
  const resolved = path.resolve(dir);
  const names: string[] = [];
  for (const bump of ctx.allApplied) {
    if (!bump.manifestPath) continue;
    if (path.resolve(path.dirname(bump.manifestPath)) !== resolved) continue;
    if (!bump.manifestPath.replaceAll("\\", "/").endsWith("Cargo.toml")) continue;
    const at = bump.to.lastIndexOf("@");
    const name = bump.isRename && at > 0 ? bump.to.slice(0, at) : bump.packageName;
    if (name && !names.includes(name)) names.push(name);
  }
  return names;
}

/** After a manifest edit, rewrite npm/Cargo/Poetry lockfiles so the next scan sees the new pins. */
function refreshLocksAfterApply(ctx: FixLoopContext, dirs: string[]): void {
  const seen = new Set<string>();
  for (const dir of dirs) {
    const resolved = path.resolve(dir);
    if (seen.has(resolved)) continue;
    seen.add(resolved);
    const cargoPackages = cargoPackageNames(ctx, resolved);
    const planned = lockRefreshCommands(resolved, { cargoPackages });
    if (planned.length === 0) continue;
    if (offlineFlag) {
      ctx.lockUnsynced = true;
      console.log(`  Lockfile left unchanged (--offline) in ${resolved}. It may still pin the vulnerable version.`);
      continue;
    }
    console.log(`  Updating lockfile (${planned.map(c => c.label).join(", ")})...`);
    for (const result of refreshProjectLocks(resolved, 300_000, { cargoPackages })) {
      if (result.warn) console.log(`  ${result.warn}`);
      if (result.ok) console.log(`  Lockfile updated (${result.label}).`);
      else {
        ctx.lockUnsynced = true;
        console.log(`  Lockfile update failed (${result.label}): ${result.detail}`);
      }
    }
  }
}

/** Compile-check command for a Java project; null when no build tool is available. */
function javaCompileCommand(project: ProjectInfo): { bin: string; args: string[]; label: string } | null {
  const dir = path.dirname(project.manifestPath);
  if (project.kind === "gradle") {
    const gradlew = detectGradlew(dir);
    return gradlew ? { bin: gradlew, args: ["compileJava", "compileTestJava", "--console=plain", "-q"], label: "gradlew compileJava compileTestJava" } : null;
  }
  const mvn = detectMaven(dir);
  return mvn ? { bin: mvn.executable, args: ["-q", "-DskipTests", "test-compile"], label: "mvn -q -DskipTests test-compile" } : null;
}

/**
 * Distill a failed build log into the lines that explain why it failed. Maven's generic
 * "[Help 1]" footer is dropped; when present the "Failed to execute goal" / "FAILURE:" headline
 * leads, followed by the concrete error lines that carry with it.
 */
export function extractBuildFailureDetail(text: string): string {
  const noise = /^(?:\[ERROR\]\s*)?(?:For more information about the errors|To see the full stack trace|Re-run Maven using the -X switch|\[Help \d+\])/i;
  const lines = text.split(/\r?\n/).map(l => l.trim()).filter(l => l !== "" && !noise.test(l));
  if (lines.length === 0) return "";
  const head = lines.findIndex(l => /Failed to execute goal|FAILURE: Build failed/i.test(l));
  if (head !== -1) return lines.slice(head, head + 6).join(" ");
  const errors = lines.filter(l => /error|fail/i.test(l));
  return (errors.length > 0 ? errors : lines.slice(-3)).slice(0, 6).join(" ");
}

/** Run a compile check synchronously; on failure returns the error lines from the build log. */
function runCompileCheck(command: { bin: string; args: string[] }, cwd: string): { ok: boolean; detail: string } {
  const base = { encoding: "utf-8" as const, timeout: 900_000, cwd, maxBuffer: 10 * 1024 * 1024, windowsHide: true, shell: false as const };
  let result;
  if (process.platform === "win32" && /\.(cmd|bat)$/i.test(command.bin)) {
    const launch = windowsBatchLaunch(command.bin, command.args);
    try {
      result = childProcess.spawnSync(launch.file, launch.args, {
        ...base,
        env: launch.env,
        windowsVerbatimArguments: launch.windowsVerbatimArguments,
      });
    } finally {
      launch.cleanup();
    }
  } else {
    result = childProcess.spawnSync(command.bin, command.args, base);
  }
  if (result.status === 0 && !result.error) return { ok: true, detail: "" };
  const text = `${result.stderr || ""}\n${result.stdout || ""}`.trim();
  const detail = extractBuildFailureDetail(text);
  return { ok: false, detail: (detail || result.error?.message || `exit ${result.status}`).slice(0, 800) };
}

/** Parse a `java -version` banner (e.g. `openjdk version "21.0.5"`, `java version "1.8.0_392"`) into a major version. */
export function parseJavaMajorVersion(banner: string): number | null {
  const m = /version "(\d+)(?:\.(\d+))?/.exec(banner);
  if (!m) return null;
  return m[1] === "1" && m[2] ? Number(m[2]) : Number(m[1]);
}

/** Major version of the JDK a compile check would run on (JAVA_HOME, else PATH's java); null when undeterminable. */
function detectJavaMajorVersion(): number | null {
  let bin = "java";
  const home = process.env.JAVA_HOME;
  if (home) {
    const candidate = path.join(home, "bin", process.platform === "win32" ? "java.exe" : "java");
    if (fs.existsSync(candidate)) bin = candidate;
  }
  try {
    const r = childProcess.spawnSync(bin, ["-version"], { encoding: "utf-8", timeout: 30_000, windowsHide: true });
    return parseJavaMajorVersion(`${r.stderr || ""}\n${r.stdout || ""}`);
  } catch {
    return null;
  }
}

/**
 * The Java release a Maven build compiles against: the compiler plugin's <release> when set,
 * else the maven.compiler.release property, else java.version. Null when the pom declares none.
 */
export function mavenRequiredJavaRelease(pomPath: string): number | null {
  let content: string;
  try {
    content = fs.readFileSync(pomPath, "utf-8");
  } catch {
    return null;
  }
  const properties = parsePomProperties(content);
  const resolve = (value: string): string => value.replace(/\$\{([^}]+)\}/g, (_, name) => properties[name] ?? _);
  const candidates: string[] = [];
  // Compiler plugin <release>: shorthand <maven-compiler-plugin>…</maven-compiler-plugin>, else the full <plugin> block.
  let block = /<maven-compiler-plugin>([\s\S]*?)<\/maven-compiler-plugin>/.exec(content)?.[1];
  if (block === undefined) {
    const idx = content.indexOf("maven-compiler-plugin");
    if (idx !== -1) {
      const end = content.indexOf("</plugin>", idx);
      if (end !== -1) block = content.slice(idx, end);
    }
  }
  const pluginRelease = block ? /<release>\s*([^<\s][^<]*?)\s*<\/release>/.exec(block) : undefined;
  if (pluginRelease) candidates.push(resolve(pluginRelease[1]));
  for (const key of ["maven.compiler.release", "java.version"]) {
    const value = properties[key];
    if (value) candidates.push(resolve(value));
  }
  for (const candidate of candidates) {
    const m = /^(\d+)(?:\.(\d+))?$/.exec(candidate.trim());
    if (!m) continue;
    return m[1] === "1" && m[2] ? Number(m[2]) : Number(m[1]);
  }
  return null;
}

/**
 * Compile-check projects whose applied batch contains downgrades. A downgrade moves to an older
 * release whose API may not satisfy the project's code; when the build fails, that project's
 * downgrade bumps are rolled back one by one (original versions kept) and the target is marked
 * unresolvable for the rest of the session so the loop does not retry it.
 */
function verifyDowngradeBuilds(ctx: FixLoopContext, projectsToTouch: ProjectInfo[]): void {
  for (const project of projectsToTouch) {
    if (!isMavenLike(project)) continue;
    const downgrades = ctx.allApplied.filter(r => r.manifestPath === project.manifestPath && r.isDowngrade);
    if (downgrades.length === 0) continue;
    if (offlineFlag) {
      console.log(`  ! ${project.label}: skipping compile check for ${downgrades.length} downgrade(s) — --offline`);
      continue;
    }
    const command = javaCompileCommand(project);
    if (!command) {
      console.log(`  ! ${project.label}: no build tool found — skipping compile check for ${downgrades.length} downgrade(s)`);
      continue;
    }
    // Preflight: when this environment's JDK cannot build the project at all (older than the
    // release the pom targets), a failed compile check would be environmental noise — keep the
    // downgrade(s) unverified instead of rolling them back on a false positive.
    if (project.kind === "maven") {
      const required = mavenRequiredJavaRelease(project.manifestPath);
      if (required !== null) {
        const have = detectJavaMajorVersion();
        if (have !== null && have < required) {
          const msg = `${project.label}: ${downgrades.length} downgrade(s) NOT compile-checked — pom targets Java ${required} but this environment provides Java ${have}; set JAVA_HOME to JDK ${required}+ and re-run to verify`;
          logTone(`  ! ${msg}`, "33");
          ctx.lastHealthWarnings.push(msg);
          ctx.unverifiedDowngrades += downgrades.length;
          continue;
        }
      }
    }
    console.log(`  Compiling ${project.label} after downgrade (${command.label})...`);
    const result = runCompileCheck(command, path.dirname(project.manifestPath));
    if (result.ok) {
      logTone(`  ! ${project.label}: downgrade(s) compile-checked only — runtime behavior NOT verified; run the project's test suite`, "33");
      continue;
    }
    logTone(`  ! ${project.label}: build failed after downgrade: ${result.detail}`, "31");
    for (const r of downgrades) {
      const removePin = project.kind === "gradle" ? removeGradleManagedPin : removeMavenManagedPin;
      removePin(project.manifestPath, r.packageName);
      if (r.method === "direct") restoreDirectBump(project, r);
      const idx = ctx.allApplied.indexOf(r);
      if (idx !== -1) ctx.allApplied.splice(idx, 1);
      ctx.appliedKeys.delete(`${r.packageName}|${r.from}|${r.to}`);
      ctx.sessionUnresolvable.add(`${r.packageName.toLowerCase()}@${r.to.toLowerCase()}`);
      ctx.allRolledBackDowngrades.push(r);
      logTone(`  ~ rolled back ${r.packageName}: build failed after downgrade to ${r.to} (kept ${r.from})`, "33");
    }
  }
}

/** Final report after the fix loop; always exits. */
function reportFinal(ctx: FixLoopContext, finalFindings: Finding[]): never {
  const reportApplied = dedupeApplied(ctx.allApplied);
  // Successfully excluded packages are reported in the Applied section — do not re-list them as unfixable.
  const unfixableShown = ctx.lastUnfixable.filter(u => !ctx.approvedExcludeCoords.has(u.packageName));
  printReport(planMarkdown(
    { fixable: [], unfixable: unfixableShown, renames: [], downgrades: [] },
    { applied: reportApplied, unfixableRemaining: unfixableShown, labels: ctx.labels, skippedMajors: ctx.allSkippedMajors, skippedUnpublished: ctx.allSkippedUnpublished, excludeRefused: ctx.excludeRefusedCoords, applyNotes: ctx.applyNotes, remainingFindings: finalFindings.map(f => ({ packageName: f.packageName, installedVersion: f.installedVersion, id: f.id, aliases: f.aliases })), skippedRenames: ctx.allSkippedRenames, healthWarnings: ctx.lastHealthWarnings, familyMigrations: ctx.lastFamilyMigrations, sourceMigrations: null, skippedSourceMigrations: false, skippedUnresolvable: ctx.allSkippedUnresolvable, excludeFailed: ctx.excludeFailedCoords },
  ));
  // The run reached a terminal state — crash recovery is over, so clean up backups on every
  // exit path; a leftover .bak would otherwise look like an unprocessed restore.
  for (const p of ctx.projects) discardManifestBackup(p);
  discardSourceMigrationBackups(ctx.allSourceChanged);
  if (ctx.lockUnsynced && reportApplied.length > 0) {
    console.error("Lockfile was not updated after apply. The lock may still pin the vulnerable version.");
    process.exit(1);
  }
  if (finalFindings.length === 0 && ctx.allSkippedUnresolvable.length === 0 && ctx.allRolledBackDowngrades.length === 0 && ctx.unverifiedDowngrades === 0) {
    if (ctx.incompleteScan) {
      console.error("Scan incomplete: dependency tree or advisory data was not fully loaded. Not reporting a clean result.");
      process.exit(2);
    }
    logTone(reportApplied.length > 0 ? "All vulnerabilities fixed." : "No vulnerabilities found.", "32");
    process.exit(0);
  }
  if (finalFindings.length > 0) logTone(`Remaining vulnerabilities: ${finalFindings.length}`, "31");
  if (ctx.allSkippedUnresolvable.length > 0) logTone(`Rolled back fixes: ${ctx.allSkippedUnresolvable.length} — target version not resolvable from project repositories.`, "33");
  if (ctx.allRolledBackDowngrades.length > 0) logTone(`Rolled back downgrades: ${ctx.allRolledBackDowngrades.length} — build failed after downgrade; original versions kept.`, "33");
  if (ctx.unverifiedDowngrades > 0) logTone(`Unverified downgrades: ${ctx.unverifiedDowngrades} — compile check skipped because this environment cannot build the project; re-run with the project's JDK to verify.`, "33");
  if (reportApplied.length > 0) logTone("Bumps were applied. Re-run scan to verify, or use --exclude=group:artifact for unfixable OSV noise.", "34");
  process.exit((finalFindings.length > 0 || ctx.allSkippedUnresolvable.length > 0 || ctx.allRolledBackDowngrades.length > 0 || ctx.unverifiedDowngrades > 0) && strictExit ? 1 : 0);
}

async function main() {
  const resolvedTarget = normalizeCliPath(targetPath);
  const projects = findProjects(resolvedTarget, ecosystemFilter);
  sessionProjects = projects;

  if (projects.length === 0) failNoProjects(resolvedTarget);

  const labels = projects.map(p => p.label);
  console.log(`Found ${labels.join(", ")} project${projects.length > 1 ? "s" : ""} in ${resolvedTarget}`);
  // The cache (.auto-bumper) resolves from process.cwd(); anchor it to the target project so results do not depend on where the CLI was invoked.
  process.chdir(resolvedTarget);

  const ctx: FixLoopContext = {
    resolvedTarget,
    projects,
    labels,
    ecoFilters: new Set(projects.map(p => scanEcosystemFilterForKind(p.kind))),
    allApplied: [],
    appliedKeys: new Set<string>(),
    allSourceChanged: [],
    allSkippedMajors: [],
    allSkippedRenames: [],
    allSkippedUnpublished: [],
    allSkippedUnresolvable: [],
    sessionUnresolvable: new Set<string>(),
    approvedExcludeCoords: new Set<string>(),
    excludeFailedCoords: new Set<string>(),
    excludeRefusedCoords: new Set<string>(),
    applyNotes: [],
    passLoggedWarnings: new Set<string>(),
    lastUnfixable: [],
    lastFamilyMigrations: [],
    allRolledBackDowngrades: [],
    unverifiedDowngrades: 0,
    lastHealthWarnings: [],
    iteration: 0,
    prevFindingSig: null,
    prevPlanSig: null,
    lastAppliedCount: 0,
    findingCountHistory: [],
    lockUnsynced: false,
    incompleteScan: false,
    planSpinner: null,
  };

  // Prune stale backups left by earlier runs: if the manifest has since diverged from its .bak,
  // that snapshot is no longer a valid pre-state and could restore stale content on failure.
  // An identical .bak (e.g. an interrupted run) is still valid and is kept. Never touch files in dry-run.
  if (!dryRun && (applyFlag || isTTY)) {
    for (const p of projects) discardStaleBackup(p.manifestPath);
  }
  while (ctx.iteration < maxIterations) {
    ctx.iteration++;
    const scan = await runScanPass(ctx);
    // The planning window is network-heavy and otherwise silent (BOM maps, published-release checks,
    // family analysis) — keep a live line so a slow link does not look like a hang.
    ctx.planSpinner = defaultSpinnerFactory("Planning fixes…").start();
    await rollBackUnresolvable(selectUnresolvableRollbacks(ctx.allApplied, scan.unresolved, scan.packages), projects, ctx.allApplied, ctx.appliedKeys, ctx.allSkippedUnresolvable, ctx.sessionUnresolvable);

    // Published-POM blind spot: maven-publish projects carry the platform BOM's version into their
    // generated POM for every undeclared package — invisible to the local classpath scan, visible
    // to artifact scanners (Snyk). Derive synthetic findings + fix-target floors before planning.
    ctx.planSpinner.text = "Checking published POM exposures…";
    const bomPomFloors = await attachBomPomExposures(projects, scan.findings, scan.packages, scan.advisories, text => {
      if (ctx.planSpinner) ctx.planSpinner.text = text;
    });

    const latestCandidates = await buildLatestForProjects(ctx, scan.packages);
    ctx.planSpinner.text = "Loading platform BOM…";
    const bomMaps = await loadBomManagedMaps(projects);
    const protectedByProject = computeProtectedPinsByProject(projects, bomMaps, scan.advisories);
    if (outputFormat !== "json") {
      for (const pins of protectedByProject.values()) {
        for (const [pkg, st] of pins) console.log(`  ~ keeping pin ${pkg}@${st.version} — BOM-managed ${st.bomVersion} is still vulnerable; dropping it would reintroduce the finding`);
      }
    }
    ctx.planSpinner.text = "Cleaning up stale pins…"; // resumes if the pin notes above interrupted it
    const cleanedStalePins = await cleanupStaleBomPins(projects, bomMaps, protectedByProject);

    // A pin dropped this iteration can expose a finding the pre-cleanup scan did not see — rescan first.
    if (scan.findings.length === 0 && !cleanedStalePins && (!latestFlag || latestCandidates.length === 0)) reportCleanExit(ctx);

    const currentSig = findingSignature(scan.findings);
    ctx.findingCountHistory.push(scan.findings.length);
    if (loopStopped(ctx, scan.findings.length, currentSig, true)) { ctx.planSpinner.stop(); break; }

    ctx.planSpinner.text = "Analyzing fix candidates…";
    const pass = await buildPassPlan(ctx, scan, latestCandidates);
    ctx.planSpinner.stop();
    ctx.planSpinner = null;
    // A repository host that timed out during planning is temporarily skipped (re-probed every minute) — say so once.
    if (outputFormat !== "json") {
      for (const host of trippedRepoHosts()) logTone(`  ! ${host} unresponsive (network timeouts) — temporarily skipped; re-probed every minute until it recovers`, "33");
      for (const host of degradedRepoHosts()) logTone(`  ! ${host} responding slowly — temporarily skipped in favor of faster repositories; re-probed every minute until it recovers`, "33");
    }
    // Never downgrade a locally-safe version to the advisory's minimal fix for the BOM-managed one.
    pass.effectiveApproved = applyBomPomFloors(pass.effectiveApproved, bomPomFloors);
    const nothingToApply = pass.effectiveApproved.length === 0 && pass.effectiveRenames.length === 0 && pass.effectiveExcludes.length === 0;
    if (nothingToApply) {
      // Pin cleanup rewrote a manifest this iteration — the scan predates it, so rescan once for a
      // report that reflects the new resolution instead of exiting on stale findings.
      if (cleanedStalePins) continue;
      if (handleNothingApproved(ctx, pass, scan.findings.length)) break;
    }

    const currentPlanSig = planSignature(pass.effectiveApproved, pass.effectiveRenames);
    if (loopStopped(ctx, scan.findings.length, currentSig, false, currentPlanSig, ctx.prevPlanSig)) break;

    const plannedSourceMigrations = plannedSourceMigrationsFor(pass);
    const batch = buildApplyBatch(pass, scan.findings, scan.packages);
    const { approved: applySource } = await filterBySourceGate(pass.effectiveRenames, pass.effectiveRenames.length > 0);
    await reportOrConfirmApply(ctx, pass, plannedSourceMigrations, applySource);

    const projectsToTouch = projects.filter(project => bumpsForProject(project, batch).length > 0 || renamesForProject(project, batch.renames, batch.findings, batch.packages).length > 0 || (pass.effectiveExcludes.length > 0 && isMavenLike(project)) || bomPinCleanupNeeded(project, bomMaps, protectedByProject) || bundleSelfHealNeeded(project));
    const applied = await runApplyPass(ctx, projectsToTouch, batch, applySource, bomMaps, protectedByProject);
    ctx.lastAppliedCount = applied.passFileChanges;
    if (applied.passFileChanges > 0) {
      refreshLocksAfterApply(ctx, projectsToTouch.map(p => path.dirname(p.manifestPath)));
    }
    verifyDowngradeBuilds(ctx, projectsToTouch);
    ctx.prevPlanSig = currentPlanSig;
    ctx.prevFindingSig = currentSig;
  }

  let finalScan = await runFinalScan(ctx);
  const finalRollbacks = await rollBackUnresolvable(selectUnresolvableRollbacks(ctx.allApplied, finalScan.unresolved, finalScan.packages), projects, ctx.allApplied, ctx.appliedKeys, ctx.allSkippedUnresolvable, ctx.sessionUnresolvable);
  if (finalRollbacks > 0) finalScan = await runFinalScan(ctx);

  reportFinal(ctx, finalScan.findings);
}

if (import.meta.main) {
  try {
    await main();
  } catch (err) {
    if (sessionProjects.length > 0) {
      console.error("Restoring backups after failure...");
      restoreSession(sessionProjects, sessionJavaPaths);
    }
    const msg = err instanceof Error ? err.message : String(err);
    console.error(`Fix failed: ${msg}`);
    process.exit(2);
  }
}
