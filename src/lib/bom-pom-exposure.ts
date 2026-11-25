/**
 * Published-POM blind spot: a Gradle project that publishes with maven-publish carries the
 * platform BOM's managed versions into its generated POM for every package it does not declare
 * explicitly. Managed constraints and resolutionStrategy.force are build-time only — they never
 * reach the published artifact, so downstream consumers resolve the (possibly vulnerable) BOM
 * version even though this project's own classpath is safe.
 *
 * The scan sees the locally resolved versions and reports clean while Snyk scans the published
 * POM and reports findings. This module derives synthetic findings for exactly that gap:
 * packages where the deep BOM (root + imported nested BOMs) manages a vulnerable version, the
 * project does not declare the coordinate, the package is on the runtime classpath (so it ends
 * up in the published artifact), and the locally resolved version is NOT itself affected (that
 * case already has a real finding). It also computes floor versions: the advisory-derived fix
 * target for the BOM version can sit below the safe local version, and applying it would
 * downgrade the project.
 */
import type { AdvisoryEntry, Finding } from "./types.ts";
import { compareMavenVersion, isVersionAffectedByAdvisories, findingForVersion } from "./matcher.ts";
import type { FixCandidate } from "./fixer.ts";
import { majorOf } from "./fixer.ts";

export interface BomPomExposures {
  /** One synthetic finding per (advisory, package); installedVersion is the BOM-managed version. */
  findings: Finding[];
  /** Package → locally resolved safe version to floor fix targets at. */
  floors: Map<string, string>;
}

/**
 * Cross-reference a deep BOM managed map against advisories and the project's runtime classpath.
 * Unit-testable. `declaredCoords` is the set of "group:artifact" coordinates declared in
 * the build file (user or auto-bumper); declared packages reach the published POM at their own
 * versions, so they are not exposed through the BOM pin.
 */
export async function findBomPomExposures(
  deepBom: ReadonlyMap<string, string>,
  advisories: readonly AdvisoryEntry[],
  declaredCoords: ReadonlySet<string>,
  runtimePackages: ReadonlyMap<string, string>,
  onProgress?: (done: number, total: number) => void,
): Promise<BomPomExposures> {
  const findings: Finding[] = [];
  const floors = new Map<string, string>();
  const seen = new Set<string>();
  const total = advisories.length;
  // About 40 text updates across the list. The loop also yields so a live hourglass can flip;
  // a tight scan otherwise holds the thread and the last line looks frozen.
  const noteStep = Math.max(1, Math.ceil(total / 40));
  let sinceYield = 0;

  const note = (done: number) => {
    if (!onProgress) return;
    if (done !== total && done % noteStep !== 0) return;
    onProgress(done, total);
  };
  const breathe = async (done: number) => {
    note(done);
    sinceYield = 0;
    await new Promise<void>(resolve => setImmediate(resolve));
  };

  for (let i = 0; i < advisories.length; i++) {
    const advisory = advisories[i]!;
    let slow = false;
    for (const affected of advisory.affected ?? []) {
      const pkgName = affected.package?.name;
      if (!pkgName || !pkgName.includes(":")) continue; // maven coordinates only
      if (affected.package?.ecosystem && affected.package.ecosystem.toLowerCase() !== "maven") continue;

      const bomVersion = deepBom.get(pkgName);
      if (!bomVersion) continue;
      slow = true;
      if (!isVersionAffectedByAdvisories(pkgName, bomVersion, "maven", advisories)) continue;
      if (declaredCoords.has(pkgName)) continue; // declared → reaches the POM at its own version

      const localVersion = runtimePackages.get(pkgName);
      if (!localVersion) continue; // not on the runtime classpath → not in the published artifact
      if (isVersionAffectedByAdvisories(pkgName, localVersion, "maven", advisories)) continue; // real finding owns it

      const key = `${advisory.id}:${pkgName}`;
      if (seen.has(key)) continue;
      seen.add(key);

      const finding = findingForVersion(advisory, pkgName, bomVersion);
      if (!finding) continue; // defensive: range check disagreed
      findings.push({
        ...finding,
        summary: `${finding.summary} (BOM-managed ${bomVersion}; published-POM exposure — project resolves ${localVersion} locally)`,
        bomPomExposure: true,
      });

      if (compareMavenVersion(localVersion, bomVersion) > 0) {
        const prev = floors.get(pkgName);
        if (!prev || compareMavenVersion(localVersion, prev) > 0) floors.set(pkgName, localVersion);
      }
    }
    sinceYield++;
    if (slow || sinceYield >= 200) await breathe(i + 1);
  }
  note(total);

  return { findings, floors };
}

/**
 * Raise fix targets to the locally resolved safe version when the advisory-derived target (the
 * smallest GA above the BOM-managed version) would sit below it — applying it would downgrade an
 * already-safe package. Exposure candidates are pin-targeted at the floor EXACTLY in both
 * directions: their purpose is a declaration at the version the classpath already resolves, so
 * neither a lower advisory fix (downgrade) nor a higher one (family skew against user-pinned
 * siblings) may move local resolution. Pure — unit-testable.
 */
export function applyBomPomFloors(
  candidates: readonly FixCandidate[],
  floors: ReadonlyMap<string, string>,
): FixCandidate[] {
  if (floors.size === 0) return [...candidates];
  return candidates.map(c => {
    const floor = floors.get(c.packageName);
    if (!floor || c.targetVersion === null) return c;
    if (c.pomExposureDecl) {
      return compareMavenVersion(floor, c.targetVersion) !== 0
        ? { ...c, targetVersion: floor, isMajor: majorOf(floor) !== majorOf(c.installedVersion) }
        : c;
    }
    if (compareMavenVersion(floor, c.targetVersion) > 0) {
      return { ...c, targetVersion: floor, isMajor: majorOf(floor) !== majorOf(c.installedVersion) };
    }
    return c;
  });
}
