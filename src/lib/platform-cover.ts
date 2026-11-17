/**
 * Pick the lowest platform release whose managed set covers every pending fix.
 * Callers supply the version list and BOM maps. No network here.
 */
import { compareMavenVersion } from "./matcher.ts";

function majorOf(version: string): number {
  const match = /^(\d+)/.exec(version.replace(/^v/, ""));
  return match ? Number.parseInt(match[1], 10) : 0;
}

export interface PlatformRequirement {
  packageName: string;
  targetVersion: string;
}

/**
 * Lowest version strictly above `current` whose managed map is at or above every requirement.
 * Stays on the current major unless `allowMajor`. Versions the map cannot answer are skipped.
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
    const managed = managedAt(version);
    if (!managed) continue;
    const covers = requirements.every(req => {
      const have = managed.get(req.packageName);
      return have !== undefined && compareMavenVersion(have, req.targetVersion) >= 0;
    });
    if (covers) return version;
  }
  return null;
}
