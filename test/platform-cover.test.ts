import { describe, expect, it } from "bun:test";
import { chooseCoveringPlatformVersion, lowestCoveringVersion } from "../src/lib/platform-cover.ts";

describe("chooseCoveringPlatformVersion", () => {
  const maps = new Map<string, Map<string, string>>([
    ["3.2.5", new Map([["org.springframework:spring-web", "6.1.5"]])],
    ["3.2.6", new Map([["org.springframework:spring-web", "6.1.8"]])],
    ["3.2.7", new Map([["org.springframework:spring-web", "6.2.0"]])],
    ["4.0.0", new Map([["org.springframework:spring-web", "6.2.1"]])],
  ]);
  const managedAt = (version: string) => maps.get(version) ?? null;
  const requirements = [{ packageName: "org.springframework:spring-web", targetVersion: "6.2.0" }];

  it("picks the lowest same-major Boot release that manages the fix", () => {
    const chosen = chooseCoveringPlatformVersion("3.2.5", ["3.2.6", "3.2.7", "4.0.0"], requirements, managedAt, false);
    expect(chosen).toBe("3.2.7");
  });

  it("stays off the next major unless majors are allowed", () => {
    const stuck = chooseCoveringPlatformVersion("3.2.5", ["4.0.0"], requirements, managedAt, false);
    expect(stuck).toBeNull();
    const jumped = chooseCoveringPlatformVersion("3.2.5", ["4.0.0"], requirements, managedAt, true);
    expect(jumped).toBe("4.0.0");
  });

  it("never picks a pre-release platform release — the covering GA wins over an earlier-sorting RC", () => {
    const withRc = new Map<string, Map<string, string>>([...maps, ["3.2.7-RC1", new Map([["org.springframework:spring-web", "6.2.0"]])]]);
    const managedAtRc = (version: string) => withRc.get(version) ?? null;
    expect(chooseCoveringPlatformVersion("3.2.5", ["3.2.7-RC1", "3.2.7"], requirements, managedAtRc, false)).toBe("3.2.7");
  });

  it("returns null when only a pre-release covers the requirement", () => {
    const rcOnly = new Map<string, Map<string, string>>([["4.0.0-RC1", new Map([["org.springframework:spring-web", "6.2.1"]])]]);
    expect(
      chooseCoveringPlatformVersion("3.2.5", ["4.0.0-RC1"], [{ packageName: "org.springframework:spring-web", targetVersion: "6.2.1" }], v => rcOnly.get(v) ?? null, true),
    ).toBeNull();
  });
});

describe("lowestCoveringVersion", () => {
  const requirement = [{ packageName: "g:a", targetVersion: "2.0.0" }];
  const versions = Array.from({ length: 40 }, (_, i) => `1.0.${i}`);

  function loader(firstCover: number | null) {
    const loaded: string[] = [];
    const load = async (version: string) => {
      loaded.push(version);
      const index = Number(version.split(".")[2]);
      if (firstCover === null || index < firstCover) return new Map([["g:a", "1.0.0"]]);
      return new Map([["g:a", "2.0.0"]]);
    };
    return { load, loaded };
  }

  it("loads only the next release when that release already covers", async () => {
    const { load, loaded } = loader(0);
    const chosen = await lowestCoveringVersion(versions, requirement, load);
    expect(chosen).toBe("1.0.0");
    expect(loaded).toEqual(["1.0.0"]);
  });

  it("finds a late cover without loading every candidate", async () => {
    const { load, loaded } = loader(20);
    const chosen = await lowestCoveringVersion(versions, requirement, load);
    expect(chosen).toBe("1.0.20");
    expect(loaded.length).toBeLessThan(versions.length);
    expect(loaded).toContain("1.0.20");
  });

  it("stops after a logarithmic probe when nothing covers", async () => {
    const { load, loaded } = loader(null);
    const chosen = await lowestCoveringVersion(versions, requirement, load);
    expect(chosen).toBeNull();
    expect(loaded.length).toBeLessThan(versions.length);
    expect(loaded.length).toBeLessThanOrEqual(8);
  });

  it("treats a null map as not covering and keeps searching", async () => {
    const loaded: string[] = [];
    const chosen = await lowestCoveringVersion(["1.0.0", "1.0.1"], requirement, async version => {
      loaded.push(version);
      if (version === "1.0.0") return null;
      return new Map([["g:a", "2.0.0"]]);
    });
    expect(chosen).toBe("1.0.1");
    expect(loaded).toEqual(["1.0.0", "1.0.1"]);
  });
});
