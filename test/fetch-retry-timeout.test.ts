import { afterEach, beforeEach, describe, expect, mock, test } from "bun:test";

// scan-cache-freshness.test.ts installs a process-wide mock.module for fetch-retry (a 404 stub);
// bun's mock.module persists across test files in the single-suite process. Reinstall the real
// implementation so this file tests it regardless of file ordering (same pattern as
// snyk-advisories.test.ts).
const actualFetchRetry = await import("../src/lib/fetch-retry.ts");
mock.module("../src/lib/fetch-retry.ts", () => ({ ...actualFetchRetry }));

import { fetchWithRetry } from "../src/lib/fetch-retry.ts";

// Regression: a request stuck in DNS/TCP (VPN black hole) must be aborted by the per-attempt
// timeout and surface as an exhausted-retries error — not hang the run forever. Before the fix,
// fetchWithRetry had no signal at all and this scenario hung indefinitely.
const realFetch = globalThis.fetch;

/** Mimics real fetch: never settles unless its signal aborts. */
function stuckFetch(init?: RequestInit): Promise<Response> {
  const { promise, reject } = Promise.withResolvers<Response>();
  const s = init?.signal;
  if (s?.aborted) return Promise.reject(new DOMException("The operation was aborted", "AbortError"));
  s?.addEventListener("abort", () => reject(new DOMException("The operation was aborted", "AbortError")));
  return promise;
}

let fetchCalls = 0;
beforeEach(() => {
  fetchCalls = 0;
});
afterEach(() => {
  globalThis.fetch = realFetch;
});

describe("fetchWithRetry per-attempt timeout", () => {
  test("a stuck request aborts and throws exhausted-retries instead of hanging", async () => {
    globalThis.fetch = (async (_input: string | URL, init?: RequestInit) => {
      fetchCalls++;
      return stuckFetch(init);
    }) as typeof fetch;

    const started = Date.now();
    await expect(
      fetchWithRetry("https://stuck.example/x", undefined, { label: "stuck", retries: 1, timeoutMs: 150 }),
    ).rejects.toThrow(/exhausted retries/);
    // Bounded wall time: two 150ms attempts + one ~400ms backoff — far under any test deadline.
    expect(Date.now() - started).toBeLessThan(5_000);
    expect(fetchCalls).toBe(2); // first attempt timed out, then exactly one retry
  });

  test("a stuck-then-recovered request succeeds on retry", async () => {
    globalThis.fetch = (async (_input: string | URL, init?: RequestInit) => {
      fetchCalls++;
      if (fetchCalls === 1) return stuckFetch(init); // first attempt hangs until aborted
      return new Response("ok", { status: 200 });
    }) as typeof fetch;

    const resp = await fetchWithRetry("https://flaky.example/x", undefined, { label: "flaky", retries: 2, timeoutMs: 150 });
    expect(resp.status).toBe(200);
    expect(fetchCalls).toBe(2);
  });

  test("a timeout signal is passed to fetch even when timeoutMs is omitted", async () => {
    let seenSignal: AbortSignal | undefined;
    globalThis.fetch = (async (_input: string | URL, init?: RequestInit) => {
      seenSignal = init?.signal;
      return new Response("ok", { status: 200 });
    }) as typeof fetch;

    await fetchWithRetry("https://x.example/y");
    expect(seenSignal).toBeInstanceOf(AbortSignal);
  });
});
