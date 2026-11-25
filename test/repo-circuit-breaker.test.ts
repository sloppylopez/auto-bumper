import { afterEach, beforeEach, describe, expect, jest, test } from "bun:test";
import { REPROBE_WINDOW_MS, degradedRepoHosts, fetchText, resetRepoHostBreakerForTests, setFetchBodyTimeoutForTests, setSlowResponseThresholdForTests, trippedRepoHosts } from "../src/lib/repo-metadata.ts";

// Regression: a repository host whose network path is degraded (VPN/DNS black hole) must stop
// being re-probed after two consecutive failures — every planning candidate used to pay 10s per
// dead base (the v1.0.2 stall: ~27 serial calls × 2 bases × 10s ≈ 9 minutes of silence). A
// response body that stalls past its read deadline is a failure too: headers arriving does not
// prove the path is alive (observed once on a corporate JFrog — the concurrent BOM walk hung
// for over five minutes while serial requests to the same host answered in milliseconds).
// A host that answers completely but pathologically slowly (headers fast, body trickling for
// tens of seconds under load) is demoted after two slow responses; a single interleaved fast
// response does not reset the count, so a flapping host (slow, fast, slow) demotes too — with
// Bun's fetch signal tied to body reads, every such response used to fail at exactly 10s WITHOUT
// failure attribution — no trip, and a 10s penalty on every request for the whole run.

const realFetch = globalThis.fetch;
let fetchCalls = 0;

beforeEach(() => {
  resetRepoHostBreakerForTests();
  fetchCalls = 0;
});
afterEach(() => {
  globalThis.fetch = realFetch;
});

/** Stub that throws a network error on every call, counting calls. */
function stubNetworkFailure(): void {
  globalThis.fetch = (async () => {
    fetchCalls++;
    throw new TypeError("fetch failed");
  }) as typeof fetch;
}

/** A stream that enqueues `body` after `delayMs`: a complete response, just slow. */
function slowStream(body: string, delayMs: number): ReadableStream<Uint8Array> {
  return new ReadableStream({
    start(controller) {
      setTimeout(() => {
        controller.enqueue(new TextEncoder().encode(body));
        controller.close();
      }, delayMs);
    },
  });
}

const DEAD_URL = "https://deadhost.example/org/x/maven-metadata.xml";
const OTHER_URL = "https://otherhost.example/org/x/maven-metadata.xml";

describe("repo host circuit breaker", () => {
  test("two consecutive network failures trip the host; later calls skip fetch entirely", async () => {
    stubNetworkFailure();

    expect(await fetchText(DEAD_URL)).toBeNull(); // failure 1
    expect(await fetchText(DEAD_URL)).toBeNull(); // failure 2 → trips
    expect(fetchCalls).toBe(2);
    expect(trippedRepoHosts()).toContain("deadhost.example");

    expect(await fetchText(DEAD_URL)).toBeNull(); // skipped — no third network attempt
    expect(fetchCalls).toBe(2);
  });

  test("HTTP responses (even 404) never trip the breaker", async () => {
    globalThis.fetch = (async () => {
      fetchCalls++;
      return new Response("not here", { status: 404 });
    }) as typeof fetch;

    expect(await fetchText(DEAD_URL)).toBeNull();
    expect(await fetchText(DEAD_URL)).toBeNull();
    expect(fetchCalls).toBe(2); // still reaching the network — a 404 proves the path is alive
    expect(trippedRepoHosts()).toEqual([]);
  });

  test("a successful response resets the failure count", async () => {
    let mode: "fail" | "ok" = "fail";
    globalThis.fetch = (async () => {
      fetchCalls++;
      if (mode === "fail") throw new TypeError("fetch failed");
      return new Response("<metadata/>", { status: 200 });
    }) as typeof fetch;

    expect(await fetchText(DEAD_URL)).toBeNull(); // failure 1
    mode = "ok";
    expect(await fetchText(DEAD_URL)).toBe("<metadata/>"); // success → counter reset
    mode = "fail";
    expect(await fetchText(DEAD_URL)).toBeNull(); // failure 1 again — not tripped yet
    expect(trippedRepoHosts()).toEqual([]);

    expect(await fetchText(DEAD_URL)).toBeNull(); // failure 2 → trips now
    expect(trippedRepoHosts()).toContain("deadhost.example");
  });

  test("tripping one host does not affect another", async () => {
    stubNetworkFailure();

    await fetchText(DEAD_URL);
    await fetchText(DEAD_URL); // deadhost.example trips
    const callsAfterTrip = fetchCalls;

    expect(await fetchText(OTHER_URL)).toBeNull(); // other host still probed
    expect(fetchCalls).toBe(callsAfterTrip + 1);
    expect(trippedRepoHosts()).toEqual(["deadhost.example"]);
  });

  test("a tripped host is re-probed after the window elapses and rejoins on success", async () => {
    jest.useFakeTimers();
    try {
      let mode: "fail" | "ok" = "fail";
      globalThis.fetch = (async () => {
        fetchCalls++;
        if (mode === "fail") throw new TypeError("fetch failed");
        return new Response("<metadata/>", { status: 200 });
      }) as typeof fetch;

      expect(await fetchText(DEAD_URL)).toBeNull(); // failure 1
      expect(await fetchText(DEAD_URL)).toBeNull(); // failure 2 → trips
      expect(fetchCalls).toBe(2);

      jest.advanceTimersByTime(REPROBE_WINDOW_MS - 1_000);
      expect(await fetchText(DEAD_URL)).toBeNull(); // still inside the window — skipped
      expect(fetchCalls).toBe(2);

      jest.advanceTimersByTime(1_000); // full window elapsed since trip
      mode = "ok";
      expect(await fetchText(DEAD_URL)).toBe("<metadata/>"); // re-probe succeeds → host rejoins
      expect(fetchCalls).toBe(3);
      expect(trippedRepoHosts()).toEqual([]);
    } finally {
      jest.useRealTimers();
    }
  });

  test("a still-dead host is re-tripped from the failed re-probe (no fetch until the next window)", async () => {
    jest.useFakeTimers();
    try {
      stubNetworkFailure();

      await fetchText(DEAD_URL); // failure 1
      await fetchText(DEAD_URL); // failure 2 → trips
      expect(fetchCalls).toBe(2);

      jest.advanceTimersByTime(REPROBE_WINDOW_MS);
      expect(await fetchText(DEAD_URL)).toBeNull(); // re-probe fails → re-trips from now
      expect(fetchCalls).toBe(3);
      expect(trippedRepoHosts()).toContain("deadhost.example");

      jest.advanceTimersByTime(REPROBE_WINDOW_MS - 1_000);
      expect(await fetchText(DEAD_URL)).toBeNull(); // skipped — the window restarted with the failed re-probe
      expect(fetchCalls).toBe(3);
    } finally {
      jest.useRealTimers();
    }
  });

  test("a stalled body (headers sent, stream never completes) times out and trips the host", async () => {
    setFetchBodyTimeoutForTests(50);
    try {
      // A stream that never enqueues or closes: an unbounded res.text() would await forever.
      globalThis.fetch = (async () => new Response(new ReadableStream({ start() {} }), { status: 200 })) as typeof fetch;

      const started = Date.now();
      expect(await fetchText(DEAD_URL)).toBeNull(); // stall 1 → deadline, failure recorded
      expect(await fetchText(DEAD_URL)).toBeNull(); // stall 2 → trips
      // The regression assertion: bounded by the deadline, not by "forever".
      expect(Date.now() - started).toBeLessThan(5_000);
      expect(trippedRepoHosts()).toContain("deadhost.example");

      expect(await fetchText(DEAD_URL)).toBeNull(); // skipped — no third network attempt
    } finally {
      setFetchBodyTimeoutForTests(null);
    }
  });

  test("a body that arrives before the deadline is returned normally", async () => {
    setFetchBodyTimeoutForTests(200);
    try {
      globalThis.fetch = (async () => new Response("<metadata/>", { status: 200 })) as typeof fetch;
      expect(await fetchText(DEAD_URL)).toBe("<metadata/>");
      expect(trippedRepoHosts()).toEqual([]);
    } finally {
      setFetchBodyTimeoutForTests(null);
    }
  });

  test("two consecutive slow-but-successful responses demote the host; later calls skip fetch", async () => {
    setSlowResponseThresholdForTests(200);
    try {
      // A body that arrives ~400ms after the headers: complete, but slower than the threshold.
      globalThis.fetch = (async () => {
        fetchCalls++;
        return new Response(slowStream("<slow/>", 400), { status: 200 });
      }) as typeof fetch;

      expect(await fetchText(DEAD_URL)).toBe("<slow/>"); // slow 1 — still served
      expect(await fetchText(DEAD_URL)).toBe("<slow/>"); // slow 2 → demoted
      expect(fetchCalls).toBe(2);
      expect(degradedRepoHosts()).toContain("deadhost.example");

      expect(await fetchText(DEAD_URL)).toBeNull(); // skipped — no third network attempt
      expect(fetchCalls).toBe(2);
    } finally {
      setSlowResponseThresholdForTests(null);
    }
  });

  test("a single fast response does not clear slow evidence (flapping host still demotes)", async () => {
    setSlowResponseThresholdForTests(200);
    try {
      let slow = true;
      globalThis.fetch = (async () => new Response(slow ? slowStream("<slow/>", 400) : "<fast/>", { status: 200 })) as typeof fetch;

      expect(await fetchText(DEAD_URL)).toBe("<slow/>"); // slow 1
      slow = false;
      expect(await fetchText(DEAD_URL)).toBe("<fast/>"); // fast — one fast does not erase slow evidence
      slow = true;
      expect(await fetchText(DEAD_URL)).toBe("<slow/>"); // slow 2 → demoted (the flapping-host regression)
      expect(degradedRepoHosts()).toContain("deadhost.example");

      expect(await fetchText(DEAD_URL)).toBeNull(); // skipped — no network attempt
    } finally {
      setSlowResponseThresholdForTests(null);
    }
  });

  test("two consecutive fast responses clear the slow count", async () => {
    setSlowResponseThresholdForTests(200);
    try {
      let slow = true;
      globalThis.fetch = (async () => new Response(slow ? slowStream("<slow/>", 400) : "<fast/>", { status: 200 })) as typeof fetch;

      expect(await fetchText(DEAD_URL)).toBe("<slow/>"); // slow 1
      slow = false;
      expect(await fetchText(DEAD_URL)).toBe("<fast/>"); // fast 1
      expect(await fetchText(DEAD_URL)).toBe("<fast/>"); // fast 2 → sustained health, count cleared
      expect(degradedRepoHosts()).toEqual([]);

      slow = true;
      expect(await fetchText(DEAD_URL)).toBe("<slow/>"); // slow 1 again — not demoted yet
      expect(degradedRepoHosts()).toEqual([]);
      expect(await fetchText(DEAD_URL)).toBe("<slow/>"); // slow 2 → demoted now
      expect(degradedRepoHosts()).toContain("deadhost.example");
    } finally {
      setSlowResponseThresholdForTests(null);
    }
  });

  test("a demoted host is re-probed after the window and rejoins on a fast response", async () => {
    jest.useFakeTimers();
    setSlowResponseThresholdForTests(200);
    try {
      let slow = true;
      globalThis.fetch = (async () => {
        fetchCalls++;
        return new Response(slow ? slowStream("<slow/>", 400) : "<fast/>", { status: 200 });
      }) as typeof fetch;

      const p1 = fetchText(DEAD_URL);
      jest.advanceTimersByTime(500);
      expect(await p1).toBe("<slow/>"); // slow 1
      const p2 = fetchText(DEAD_URL);
      jest.advanceTimersByTime(500);
      expect(await p2).toBe("<slow/>"); // slow 2 → demoted
      expect(degradedRepoHosts()).toContain("deadhost.example");
      expect(fetchCalls).toBe(2);

      const p3 = fetchText(DEAD_URL);
      jest.advanceTimersByTime(1_000);
      expect(await p3).toBeNull(); // inside the window — skipped, no network attempt
      expect(fetchCalls).toBe(2);

      jest.advanceTimersByTime(REPROBE_WINDOW_MS);
      slow = false;
      const p4 = fetchText(DEAD_URL);
      jest.advanceTimersByTime(50);
      expect(await p4).toBe("<fast/>"); // re-probe is fast → host rejoins
      expect(fetchCalls).toBe(3);
      expect(degradedRepoHosts()).toEqual([]);
    } finally {
      setSlowResponseThresholdForTests(null);
      jest.useRealTimers();
    }
  });
});
