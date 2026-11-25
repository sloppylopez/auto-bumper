/**
 * Pick the lowest platform release whose managed set covers every pending fix.
 * Callers supply the version list and BOM maps. No network here.
 */
import { compareMavenVersion } from "./matcher.ts";
import { isPreReleaseOrSnapshot } from "./repo-metadata.ts";

function majorOf(version: string): number {
  const match = /^(\d+)/.exec(version.replace(/^v/, ""));
  return match ? Number.parseInt(match[1], 10) : 0;
}

export interface PlatformRequirement {
  packageName: string;
  targetVersion: string;
}

/** True when `managed` is at or above every requirement. A missing map does not cover. */
function mapCoversRequirements(
  managed: ReadonlyMap<string, string> | null,
  requirements: readonly PlatformRequirement[],
): boolean {
  if (!managed) return false;
  for (const req of requirements) {
    const have = managed.get(req.packageName);
    if (have === undefined || compareMavenVersion(have, req.targetVersion) < 0) return false;
  }
  return true;
}

/**
 * Lowest GA release strictly above `current` whose managed map is at or above every requirement.
 * Stays on the current major unless `allowMajor`. Pre-releases (milestones, RCs, snapshots) are
 * never chosen — a production project is not moved to an RC platform without an explicit human
 * decision. Versions the map cannot answer are skipped.
 */
export function chooseCoveringPlatformVersion(
  current: string,
  versions: readonly string[],
  requirements: readonly PlatformRequirement[],
  managedAt: (version: string) => ReadonlyMap<string, string> | null,
  allowMajor: boolean,
): string | null {
  if (requirements.length === 0) return null;
  const currentMajor = majorOf(current);
  const sorted = [...versions].sort((a, b) => compareMavenVersion(a, b));
  for (const version of sorted) {
    if (compareMavenVersion(version, current) <= 0) continue;
    if (!allowMajor && majorOf(version) !== currentMajor) continue;
    if (isPreReleaseOrSnapshot(version)) continue;
    if (mapCoversRequirements(managedAt(version), requirements)) return version;
  }
  return null;
}

/**
 * Lowest candidate whose managed map covers every requirement.
 *
 * `candidates` is ascending and already filtered (newer than current, major policy, no
 * pre-releases). Probes exponentially (0, 1, 3, 7, 15, ...) and binary-searches the gap under
 * the first hit, so a near cover costs one load and a far or missing cover stays logarithmic.
 * A null map counts as "does not cover". Assumes managed versions only move forward: once a
 * release covers, every later release covers too.
 */
export async function lowestCoveringVersion(
  candidates: readonly string[],
  requirements: readonly PlatformRequirement[],
  load: (version: string) => Promise<ReadonlyMap<string, string> | null>,
): Promise<string | null> {
  if (requirements.length === 0 || candidates.length === 0) return null;
  const coveredAt = new Map<number, boolean>();
  const coversAt = async (index: number): Promise<boolean> => {
    const cached = coveredAt.get(index);
    if (cached !== undefined) return cached;
    const covered = mapCoversRequirements(await load(candidates[index]!), requirements);
    coveredAt.set(index, covered);
    return covered;
  };

  let prev = -1;
  let i = 0;
  while (i < candidates.length) {
    if (await coversAt(i)) {
      let best = i;
      let lo = prev + 1;
      let hi = i - 1;
      while (lo <= hi) {
        const mid = (lo + hi) >> 1;
        if (await coversAt(mid)) {
          best = mid;
          hi = mid - 1;
        } else {
          lo = mid + 1;
        }
      }
      return candidates[best]!;
    }
    prev = i;
    if (i === candidates.length - 1) break;
    const next = i === 0 ? 1 : i * 2 + 1;
    i = Math.min(next, candidates.length - 1);
    if (i === prev) break;
  }
  return null;
}
