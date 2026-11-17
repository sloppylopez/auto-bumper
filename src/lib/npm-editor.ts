/**
 * NPM Editor — Bump versions in package.json.
 *
 * Strategy:
 * 1. Read package.json
 * 2. Match deps in "dependencies" and "devDependencies"
 * 3. Replace version strings with target versions (keeping semver prefix)
 * 4. Write updated package.json
 */
import fs from "node:fs";
import path from "node:path";
import { backupFile, discardBackup as removeBackups, restoreFile } from "./backup.ts";

export interface BumpRequest {
  packageName: string;
  targetVersion: string;
  because: string[];
  /** Ecosystem of the bump; present on --latest bumps that carry no advisory finding. */
  ecosystem?: string;
  /** True when the target is strictly below the installed version. */
  isDowngrade?: boolean;
  /** Installed version reported by the scan, when known. */
  installedVersion?: string;
}

export interface RenameRequest {
  fromPackage: string;
  toPackage: string;
  targetVersion: string;
  because: string[];
}

export interface ApplyResult {
  bumped: string[];
  missed: string[];
  warnings: string[];
}

export function backupPackageJson(filePath: string): void {
  if (!fs.existsSync(filePath)) return;
  backupFile(filePath);
}

export function restorePackageJson(filePath: string): boolean {
  return restoreFile(filePath);
}

export function discardBackup(filePath: string): void {
  removeBackups(filePath);
}

/** Find package.json in directory or parents */
export function findPackageJson(dir: string): string | null {
  let current = path.resolve(dir);
  const root = path.dirname(current);
  while (current !== root) {
    const p = path.join(current, "package.json");
    if (fs.existsSync(p)) return p;
    current = path.dirname(current);
  }
  // Check starting dir too
  const p = path.join(path.resolve(dir), "package.json");
  if (fs.existsSync(p)) return p;
  return null;
}

/**
 * Apply version bumps to package.json.
 * Keeps existing semver prefixes (^, ~, >=) and replaces the version number.
 */
export function applyBumps(packageJsonPath: string, bumps: BumpRequest[], _excludes?: { packageName: string }[]): ApplyResult {
  const bumped: string[] = [];
  const missed: string[] = [];
  const warnings: string[] = [];

  if (!fs.existsSync(packageJsonPath)) {
    warnings.push(`package.json not found: ${packageJsonPath}`);
    return { bumped, missed, warnings };
  }

  const content = fs.readFileSync(packageJsonPath, "utf-8");
  const pkg = JSON.parse(content) as PackageJsonShape;
  const style = detectOverrideStyle(packageJsonPath);
  let dirty = false;

  for (const bump of bumps) {
    const result = processSingleBump(pkg, bump.packageName, bump.targetVersion, style, packageJsonPath);
    if (result.warning) warnings.push(result.warning);
    if (!result.changed || !result.change) {
      missed.push(bump.packageName);
    } else {
      bumped.push(result.change);
      if (!result.external) dirty = true;
    }
  }

  if (dirty) fs.writeFileSync(packageJsonPath, JSON.stringify(pkg, null, 2) + "\n");

  return { bumped, missed, warnings };
}

type DepSection = "dependencies" | "devDependencies" | "optionalDependencies" | "peerDependencies";

interface PackageJsonShape {
  dependencies?: Record<string, string>;
  devDependencies?: Record<string, string>;
  optionalDependencies?: Record<string, string>;
  peerDependencies?: Record<string, string>;
  overrides?: Record<string, unknown>;
  resolutions?: Record<string, unknown>;
  pnpm?: { overrides?: Record<string, unknown> };
}

type OverrideStyle = "npm" | "yarn" | "pnpm";

/** Lockfile beside package.json decides which transitive pin install will honor. */
function detectOverrideStyle(packageJsonPath: string): OverrideStyle {
  const dir = path.dirname(packageJsonPath);
  const has = (name: string) => fs.existsSync(path.join(dir, name));
  if (has("package-lock.json")) return "npm";
  if (has("yarn.lock")) return "yarn";
  if (has("pnpm-lock.yaml")) return "pnpm";
  return "npm";
}

function writeTransitiveOverride(
  pkg: PackageJsonShape,
  name: string,
  target: string,
  style: OverrideStyle,
): { changed: boolean; label: string } {
  if (style === "yarn") {
    pkg.resolutions = pkg.resolutions || {};
    if (pkg.resolutions[name] === target) return { changed: false, label: "resolution" };
    pkg.resolutions[name] = target;
    return { changed: true, label: "resolution" };
  }
  if (style === "pnpm") {
    pkg.pnpm = pkg.pnpm || {};
    pkg.pnpm.overrides = pkg.pnpm.overrides || {};
    if (pkg.pnpm.overrides[name] === target) return { changed: false, label: "pnpm override" };
    pkg.pnpm.overrides[name] = target;
    return { changed: true, label: "pnpm override" };
  }
  pkg.overrides = pkg.overrides || {};
  if (pkg.overrides[name] === target) return { changed: false, label: "override" };
  pkg.overrides[name] = target;
  return { changed: true, label: "override" };
}

/** Bare name, name@version, a yarn glob prefix, and a nested parent>name. A scoped name keeps its leading @. */
function overrideKeyMatches(key: string, name: string): boolean {
  let leaf = key.trim();
  const nested = leaf.lastIndexOf(">");
  if (nested >= 0) leaf = leaf.slice(nested + 1).trim();
  if (leaf.startsWith("**/")) leaf = leaf.slice(3);
  return leaf === name || leaf.startsWith(`${name}@`);
}

/** Raise every string pin of `name` to the exact target. Nested override objects keep their other keys. */
function raiseOverridePins(pkg: PackageJsonShape, name: string, target: string): boolean {
  let changed = false;
  const touch = (node: unknown): void => {
    if (!node || typeof node !== "object" || Array.isArray(node)) return;
    for (const [key, value] of Object.entries(node as Record<string, unknown>)) {
      if (overrideKeyMatches(key, name)) {
        if (typeof value === "string") {
          if (value !== target) {
            (node as Record<string, unknown>)[key] = target;
            changed = true;
          }
        } else if (value && typeof value === "object" && !Array.isArray(value)) {
          const obj = value as Record<string, unknown>;
          if (obj["."] !== target) {
            obj["."] = target;
            changed = true;
          }
        }
      } else if (value && typeof value === "object") {
        touch(value);
      }
    }
  };
  if (pkg.overrides) touch(pkg.overrides);
  if (pkg.resolutions) touch(pkg.resolutions);
  if (pkg.pnpm?.overrides) touch(pkg.pnpm.overrides);
  return changed;
}

function versionParts(version: string): number[] | null {
  const match = /^v?(\d+)(?:\.(\d+))?(?:\.(\d+))?/.exec(version.trim());
  if (!match) return null;
  return [Number(match[1]), Number(match[2] ?? 0), Number(match[3] ?? 0)];
}

function compareParts(a: number[], b: number[]): number {
  for (let i = 0; i < 3; i++) {
    const diff = (a[i] ?? 0) - (b[i] ?? 0);
    if (diff !== 0) return diff;
  }
  return 0;
}

/** True when an npm range already allows `target` (caret, tilde, and comparator forms). */
function rangeAdmits(spec: string, target: string): boolean {
  return spec.split("||").some(part => oneRangeAdmits(part.trim(), target));
}

function oneRangeAdmits(spec: string, target: string): boolean {
  const alias = parseNpmAlias(spec);
  const body = (alias ? alias.version : spec).trim();
  if (body === "*" || body === "x" || body === "latest" || body === "") return true;
  const op = semverOperator(body);
  const floor = versionParts(body.slice(op.length));
  const want = versionParts(target);
  if (!floor || !want) return false;
  const cmp = compareParts(want, floor);
  if (op === "" || op === "=") return cmp === 0;
  if (op === ">") return cmp > 0;
  if (op === ">=") return cmp >= 0;
  if (op === "<") return cmp < 0;
  if (op === "<=") return cmp <= 0;
  if (op === "~" || op === "~=") return cmp >= 0 && want[0] === floor[0] && want[1] === floor[1];
  if (op === "^") {
    if (cmp < 0) return false;
    if (floor[0] > 0) return want[0] === floor[0];
    if (floor[1] > 0) return want[0] === 0 && want[1] === floor[1];
    return want[0] === 0 && want[1] === 0 && want[2] === floor[2];
  }
  return false;
}

/** Edit `catalog` / `catalogs.<name>` in pnpm-workspace.yaml. Keeps the existing operator. */
export function bumpPnpmCatalog(filePath: string, packageName: string, catalogName: string | null, target: string): boolean {
  if (!fs.existsSync(filePath)) return false;
  const original = fs.readFileSync(filePath, "utf-8");
  const lines = original.split(/\n/);
  let section: "none" | "catalog" | "catalogs" = "none";
  let nested: string | null = null;
  let changed = false;
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i] ?? "";
    if (/^\S/.test(line)) {
      const top = /^([A-Za-z0-9_-]+):\s*(?:#.*)?$/.exec(line);
      section = top?.[1] === "catalog" ? "catalog" : top?.[1] === "catalogs" ? "catalogs" : "none";
      nested = null;
      continue;
    }
    if (section === "catalogs") {
      const sub = /^  ([A-Za-z0-9_.-]+):\s*(?:#.*)?$/.exec(line);
      if (sub) {
        nested = sub[1];
        continue;
      }
    }
    const inDefault = section === "catalog" && catalogName === null;
    const inNamed = section === "catalogs" && catalogName !== null && nested === catalogName;
    if (!inDefault && !inNamed) continue;
    const pin = /^(\s+)(['"]?)([^'":\s]+)\2:\s*(['"]?)([^"'#]+?)\4\s*(?:#.*)?$/.exec(line);
    if (!pin || pin[3] !== packageName) continue;
    const next = `${inclusiveFloorOperator(semverOperator(pin[5]))}${target}`;
    if (pin[5] === next) continue;
    lines[i] = `${pin[1]}${pin[2]}${packageName}${pin[2]}: ${pin[4]}${next}${pin[4]}`;
    changed = true;
  }
  if (!changed) return false;
  const text = lines.join("\n");
  fs.writeFileSync(filePath, original.endsWith("\n") && !text.endsWith("\n") ? `${text}\n` : text);
  return true;
}

const DEP_SECTIONS: DepSection[] = [
  "dependencies",
  "devDependencies",
  "optionalDependencies",
  "peerDependencies",
];

/** Process a single bump request — returns the change string or marks as missed */
function processSingleBump(
  pkg: PackageJsonShape,
  name: string,
  target: string,
  style: OverrideStyle,
  packageJsonPath: string,
): { changed: boolean; change?: string; warning?: string; external?: boolean } {
  const section = findDependencySection(pkg, name);
  if (!section) {
    const written = writeTransitiveOverride(pkg, name, target, style);
    if (!written.changed) return { changed: false };
    return { changed: true, change: `${name}: ${written.label} -> ${target}` };
  }

  const currentVer = getDependencyVersion(pkg, section, name);
  if (/^(workspace:|file:|link:|portal:)/.test(currentVer)) {
    return { changed: false, warning: `${name}: left ${currentVer} unchanged` };
  }
  if (currentVer.startsWith("catalog:")) {
    const rest = currentVer.slice("catalog:".length);
    const catalogName = rest.length > 0 ? rest : null;
    const yaml = path.join(path.dirname(packageJsonPath), "pnpm-workspace.yaml");
    if (!fs.existsSync(yaml)) {
      return { changed: false, warning: `${name}: catalog spec ${currentVer} but pnpm-workspace.yaml is missing` };
    }
    if (!bumpPnpmCatalog(yaml, name, catalogName, target)) {
      return { changed: false, warning: `${name}: catalog entry was not updated` };
    }
    return { changed: true, external: true, change: `${name}: catalog -> ${target}` };
  }

  if (section === "peerDependencies") {
    let changed = false;
    let change = "";
    if (!rangeAdmits(currentVer, target)) {
      const newVer = computeNewVersion(currentVer, target);
      if (newVer !== currentVer) {
        setDependencyVersion(pkg, section, name, newVer);
        changed = true;
        change = `${name}: ${currentVer} -> ${newVer}`;
      }
    }
    const pinned = writeTransitiveOverride(pkg, name, target, style);
    if (pinned.changed) {
      changed = true;
      change = change || `${name}: ${pinned.label} -> ${target}`;
    }
    if (!changed) return { changed: false };
    return { changed: true, change };
  }

  const newVer = computeNewVersion(currentVer, target);
  const raised = raiseOverridePins(pkg, name, target);
  if (newVer === currentVer && !raised) return { changed: false };
  if (newVer !== currentVer) setDependencyVersion(pkg, section, name, newVer);
  const change = newVer !== currentVer ? `${name}: ${currentVer} -> ${newVer}` : `${name}: override -> ${target}`;
  return { changed: true, change };
}

/** Find which dependency section contains a package */
function findDependencySection(pkg: PackageJsonShape, name: string): DepSection | null {
  for (const section of DEP_SECTIONS) {
    if (pkg[section]?.[name]) return section;
  }
  return null;
}

/** Get current version of a dependency */
function getDependencyVersion(pkg: PackageJsonShape, section: DepSection, name: string): string {
  return pkg[section]![name];
}

/** Set version of a dependency */
function setDependencyVersion(pkg: PackageJsonShape, section: DepSection, name: string, version: string) {
  pkg[section]![name] = version;
}

/** Keep the full operator (`>=`, `^`, `~`), not just its first character. */
function semverOperator(spec: string): string {
  const m = /^(>=|<=|~=|\^|~|>|<|=)/.exec(spec);
  return m ? m[1] : "";
}

/** `<`, `<=`, and `>` still admit or exclude the fix. A fix is a floor that includes the target. */
function inclusiveFloorOperator(op: string): string {
  if (op === "<" || op === "<=" || op === ">") return ">=";
  return op;
}

/** Parse an `npm:name@version` alias spec (null when not an alias). */
function parseNpmAlias(spec: string): { name: string; version: string } | null {
  if (!spec.startsWith("npm:")) return null;
  const rest = spec.slice(4);
  const at = rest.lastIndexOf("@");
  if (at <= 0) return null;
  return { name: rest.slice(0, at), version: rest.slice(at + 1) };
}

function computeNewVersion(currentVer: string, target: string): string {
  const alias = parseNpmAlias(currentVer);
  if (alias) return `npm:${alias.name}@${inclusiveFloorOperator(semverOperator(alias.version))}${target}`;
  return `${inclusiveFloorOperator(semverOperator(currentVer))}${target}`;
}

/** Rename dependency keys in package.json. */
export function applyRenames(packageJsonPath: string, renames: RenameRequest[]): ApplyResult {
  const bumped: string[] = [];
  const missed: string[] = [];
  const warnings: string[] = [];

  if (!fs.existsSync(packageJsonPath)) {
    warnings.push(`package.json not found: ${packageJsonPath}`);
    return { bumped, missed, warnings };
  }

  const content = fs.readFileSync(packageJsonPath, "utf-8");
  const pkg = JSON.parse(content) as PackageJsonShape;

  for (const rename of renames) {
    const result = processSingleRename(pkg, rename);
    if (result.missed) {
      missed.push(rename.fromPackage);
    } else {
      bumped.push(result.change);
    }
  }

  fs.writeFileSync(packageJsonPath, JSON.stringify(pkg, null, 2) + "\n");
  return { bumped, missed, warnings };
}

/** Process a single rename request — returns the change string or marks as missed */
function processSingleRename(
  pkg: PackageJsonShape,
  rename: RenameRequest,
): { missed: true } | { missed: false; change: string } {
  const section = findDependencySection(pkg, rename.fromPackage);
  if (!section) return { missed: true };

  const currentVer = getDependencyVersion(pkg, section, rename.fromPackage);
  const newVer = /^(workspace:|file:|link:|portal:|catalog:)/.test(currentVer)
    ? currentVer
    : computeNewVersion(currentVer, rename.targetVersion);

  delete pkg[section]![rename.fromPackage];
  pkg[section]![rename.toPackage] = newVer;

  return { missed: false, change: `${rename.fromPackage} -> ${rename.toPackage}: ${newVer}` };
}
