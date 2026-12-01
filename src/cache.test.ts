import { describe, it, expect, beforeEach } from "bun:test";
import {
  cacheDelete,
  cacheGet,
  cachePut,
  clearLocalCache,
  detectCacheKey,
  moderateCacheKey,
  pruneCache,
  rehydrateSpans,
  sha256Hex,
  stripSpanText,
  stripVerdict,
} from "./cache";

/** D1 mock that throws if any cache operation ever touches D1. */
function createForbiddenD1(): D1Database {
  return {
    prepare() {
      throw new Error("cache must not touch D1");
    },
  } as unknown as D1Database;
}

describe("trust result cache", () => {
  beforeEach(() => {
    clearLocalCache();
  });

  it("hashes stably to 64 hex chars", async () => {
    const a = await sha256Hex("hello");
    expect(a).toMatch(/^[0-9a-f]{64}$/);
    expect(await sha256Hex("hello")).toBe(a);
    expect(await sha256Hex("hello!")).not.toBe(a);
  });

  it("keys every behavior-affecting detect option", async () => {
    const base = await detectCacheKey("text", undefined);
    expect(await detectCacheKey("text", undefined)).toBe(base);
    expect(await detectCacheKey("other", undefined)).not.toBe(base);
    expect(await detectCacheKey("text", { enabledTypes: ["EMAIL"] })).not.toBe(base);
    expect(await detectCacheKey("text", { useLlama: false })).not.toBe(base);
    expect(await detectCacheKey("text", { useClef: false })).not.toBe(base);
    expect(await detectCacheKey("text", { clefThreshold: 0.1 })).not.toBe(base);
    expect(await detectCacheKey("text", { regexOnly: true })).not.toBe(base);
    // Equivalent options share entries.
    expect(await detectCacheKey("text", { enabledTypes: ["EMAIL", "PHONE"] })).toBe(
      await detectCacheKey("text", { enabledTypes: ["PHONE", "EMAIL"] })
    );
  });

  it("keys every behavior-affecting moderate option", async () => {
    const base = await moderateCacheKey("text", undefined);
    expect(await moderateCacheKey("text", undefined)).toBe(base);
    expect(await moderateCacheKey("other", undefined)).not.toBe(base);
    expect(await moderateCacheKey("text", { mode: "warn" })).not.toBe(base);
    expect(await moderateCacheKey("text", { heuristicOnly: true })).not.toBe(base);
    expect(await moderateCacheKey("text", { allowedCategories: ["S7"] })).not.toBe(base);
    expect(await moderateCacheKey("text", { useClef: false })).not.toBe(base);
  });

  it("round-trips values and honors TTL with zero D1 calls", async () => {
    const db = createForbiddenD1();
    expect(await cacheGet(db, "missing")).toBeNull();
    await cachePut(db, "k", "v", 60000, 1000);
    expect(await cacheGet(db, "k", 2000)).toBe("v");
    expect(await cacheGet(db, "k", 61001)).toBeNull();
  });

  it("prunes only expired rows from local cache and reports the count", async () => {
    const db = createForbiddenD1();
    await cachePut(db, "old", "v", 1000, 1000);
    await cachePut(db, "new", "v", 60000, 1000);
    expect(await pruneCache(db, 5000)).toBe(1);
    expect(await cacheGet(db, "new", 5000)).toBe("v");
    await cacheDelete(db, "new");
    expect(await cacheGet(db, "new", 5000)).toBeNull();
  });

  it("reads and writes through caches.default on cold isolates", async () => {
    const store = new Map<string, Response>();
    const prevCaches = (globalThis as any).caches;
    (globalThis as any).caches = {
      default: {
        async match(req: Request) {
          const hit = store.get(req.url);
          return hit ? hit.clone() : undefined;
        },
        async put(req: Request, res: Response) {
          store.set(req.url, res.clone());
        },
        async delete(req: Request) {
          return store.delete(req.url);
        },
      },
    };
    try {
      const db = createForbiddenD1();
      await cachePut(db, "edge-key", "{\"ok\":true}", 120_000, 1000);
      expect(store.size).toBe(1);
      const saved = [...store.values()][0]!;
      expect(saved.headers.get("cache-control")).toBe("public, max-age=120");

      // Simulate cold isolate: clear local LRU, read back from caches.default.
      clearLocalCache();
      expect(await cacheGet(db, "edge-key", 2000)).toBe("{\"ok\":true}");

      // Delete removes from both local LRU and edge cache.
      await cacheDelete(db, "edge-key");
      expect(store.size).toBe(0);
      expect(await cacheGet(db, "edge-key", 2000)).toBeNull();
    } finally {
      (globalThis as any).caches = prevCaches;
    }
  });

  it("strips span text and rehydrates offsets losslessly", () => {
    const text = "mail amy@example.com now";
    const at = text.indexOf("amy@example.com");
    const stripped = stripSpanText([
      { text: "amy@example.com", type: "EMAIL", start: at, end: at + 15, confidence: 0.99, source: "regex" },
    ]);
    expect(JSON.stringify(stripped)).not.toContain("amy@example.com");
    const spans = rehydrateSpans(text, stripped);
    expect(spans).toHaveLength(1);
    expect(spans[0]).toMatchObject({ text: "amy@example.com", type: "EMAIL", start: at, end: at + 15 });
  });

  it("rejects corrupt cached spans", () => {
    const text = "hello";
    for (const bad of [
      [{ type: "EMAIL", start: 0, end: 99, source: "regex" }],
      [{ type: "EMAIL", start: 3, end: 2, source: "regex" }],
      [{ type: "EMAIL", start: -1, end: 2, source: "regex" }],
      [{ type: 42, start: 0, end: 2, source: "regex" }],
      "not-an-array",
    ]) {
      expect(() => rehydrateSpans(text, bad as any)).toThrow();
    }
  });

  it("strips verdicts to PII-free fields", () => {
    const verdict = stripVerdict({
      safe: false,
      flagged: true,
      action: "block",
      categories: ["Hate Speech"],
      categoryCodes: ["S10"],
      findings: [{ source: "clef-flash", code: "S10", category: "Hate Speech", severity: "high" }],
      executionTimeMs: 123,
      models: ["@cf/cloudflare/clef-flash"],
    });
    expect(verdict).toEqual({
      safe: false,
      flagged: true,
      action: "block",
      categories: ["Hate Speech"],
      categoryCodes: ["S10"],
      findings: [{ source: "clef-flash", code: "S10", category: "Hate Speech", severity: "high" }],
    });
  });
});
