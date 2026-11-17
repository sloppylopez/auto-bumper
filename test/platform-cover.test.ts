import { describe, expect, it } from "bun:test";
import { chooseCoveringPlatformVersion } from "../src/lib/platform-cover.ts";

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
});
