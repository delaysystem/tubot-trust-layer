/**
 * PII-free result cache for detect/moderate (Cloudflare Cache API + isolate-local LRU).
 *
 * Why: provider legs (Workers AI NER, guard, clef-flash) stall for seconds
 * under load, and identical texts are re-scanned across sessions, turns,
 * and lanes. A cache hit answers in milliseconds without touching inference
 * or D1 (zero D1 reads/writes/storage; automatic TTL via Cache-Control).
 *
 * Privacy: keys are one-way SHA-256 hashes of the canonical request; values
 * store span OFFSETS only (text is re-sliced from the request at lookup, so
 * a cache row is meaningless without the exact input text). Moderation values
 * hold verdicts/categories only, never input text. No tenant identifiers are
 * stored: identical text yields identical spans/verdicts regardless of tenant.
 *
 * Correctness: the key covers every option that can change the output
 * (normalized to effective values), values carry a TTL, and CACHE_VERSION
 * must be bumped whenever scoring logic, models, or default thresholds change.
 */

import { CLEF_SCREEN_THRESHOLD } from "./clef";
import type { DetectedSpan, DetectOptions, PiiType } from "./detector";
import type { ModerateOptions, ModerateResult } from "./moderator";

/** v2 (2026-10-30): marginal clef-flash flags now require Llama Guard
 * confirmation before blocking. The bump retires v1 rows, including the
 * coin-flip block verdicts that wedged sessions via cache replay. */
export const CACHE_VERSION = "v2";
export const CACHE_TTL_MS = 7 * 24 * 3600 * 1000;

export const CACHE_SCHEMA_STATEMENTS = [
  `CREATE TABLE IF NOT EXISTS trust_cache (
  key TEXT PRIMARY KEY,
  value TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL
)`,
  `CREATE INDEX IF NOT EXISTS idx_trust_cache_expires ON trust_cache(expires_at)`,
];

export async function sha256Hex(input: string): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(input));
  return [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

function sortedJoin(types: readonly string[] | undefined): string {
  return types ? [...types].sort().join(",") : "*";
}

/** Effective detect behavior, normalized so equivalent options share entries. */
export function detectCacheParts(text: string, options?: DetectOptions): unknown[] {
  return [
    CACHE_VERSION,
    "detect",
    text,
    sortedJoin(options?.enabledTypes as readonly string[] | undefined),
    !options?.regexOnly && (options?.useLlama ?? options?.useGranite ?? true),
    options?.useClef !== false,
    options?.clefThreshold ?? CLEF_SCREEN_THRESHOLD,
  ];
}

export function moderateCacheParts(text: string, options?: ModerateOptions): unknown[] {
  return [
    CACHE_VERSION,
    "moderate",
    text,
    options?.mode ?? "block",
    options?.heuristicOnly === true,
    sortedJoin(options?.allowedCategories),
    options?.useClef !== false,
  ];
}

export async function detectCacheKey(text: string, options?: DetectOptions): Promise<string> {
  return `${CACHE_VERSION}:detect:${await sha256Hex(JSON.stringify(detectCacheParts(text, options)))}`;
}

export async function moderateCacheKey(text: string, options?: ModerateOptions): Promise<string> {
  return `${CACHE_VERSION}:moderate:${await sha256Hex(JSON.stringify(moderateCacheParts(text, options)))}`;
}

interface LocalCacheEntry {
  value: string;
  expiresAt: number;
}

const LOCAL_CACHE_MAX = 512;
const LOCAL_CACHE = new Map<string, LocalCacheEntry>();

function defaultEdgeCache(): Cache | null {
  return typeof caches !== "undefined" && (caches as unknown as { default?: Cache }).default
    ? (caches as unknown as { default: Cache }).default
    : null;
}

function cacheRequest(key: string): Request {
  return new Request(`https://trust-cache.internal/${encodeURIComponent(key)}`);
}

function localCacheSet(key: string, value: string, expiresAt: number): void {
  if (LOCAL_CACHE.has(key)) {
    LOCAL_CACHE.delete(key);
  } else if (LOCAL_CACHE.size >= LOCAL_CACHE_MAX) {
    const oldest = LOCAL_CACHE.keys().next().value;
    if (oldest !== undefined) LOCAL_CACHE.delete(oldest);
  }
  LOCAL_CACHE.set(key, { value, expiresAt });
}

export function clearLocalCache(): void {
  LOCAL_CACHE.clear();
}

export async function cacheGet(_db: D1Database | undefined, key: string, now = Date.now()): Promise<string | null> {
  const local = LOCAL_CACHE.get(key);
  if (local) {
    if (local.expiresAt <= now) {
      LOCAL_CACHE.delete(key);
      const edge = defaultEdgeCache();
      if (edge) await edge.delete(cacheRequest(key)).catch(() => undefined);
      return null;
    }
    // Refresh LRU recency.
    LOCAL_CACHE.delete(key);
    LOCAL_CACHE.set(key, local);
    return local.value;
  }

  const edge = defaultEdgeCache();
  if (!edge) return null;

  const res = await edge.match(cacheRequest(key)).catch(() => undefined);
  if (!res) return null;

  const expHeader = res.headers.get("x-expires-at");
  const expiresAt = expHeader !== null ? Number(expHeader) : now + CACHE_TTL_MS;
  if (Number.isFinite(expiresAt) && expiresAt <= now) {
    await edge.delete(cacheRequest(key)).catch(() => undefined);
    return null;
  }

  const value = await res.text();
  localCacheSet(key, value, Number.isFinite(expiresAt) ? expiresAt : now + CACHE_TTL_MS);
  return value;
}

export async function cachePut(
  _db: D1Database | undefined,
  key: string,
  value: string,
  ttlMs: number = CACHE_TTL_MS,
  now = Date.now()
): Promise<void> {
  const expiresAt = now + ttlMs;
  localCacheSet(key, value, expiresAt);

  const edge = defaultEdgeCache();
  if (!edge) return;

  const maxAge = Math.max(1, Math.floor(ttlMs / 1000));
  const response = new Response(value, {
    headers: {
      "content-type": "application/json",
      "cache-control": `public, max-age=${maxAge}`,
      "x-expires-at": String(expiresAt),
    },
  });
  await edge.put(cacheRequest(key), response).catch(() => undefined);
}

export async function cacheDelete(_db: D1Database | undefined, key: string): Promise<void> {
  LOCAL_CACHE.delete(key);
  const edge = defaultEdgeCache();
  if (edge) await edge.delete(cacheRequest(key)).catch(() => undefined);
}

export async function pruneCache(_db?: D1Database, now = Date.now()): Promise<number> {
  let pruned = 0;
  for (const [k, entry] of LOCAL_CACHE) {
    if (entry.expiresAt <= now) {
      LOCAL_CACHE.delete(k);
      pruned++;
    }
  }
  return pruned;
}

export interface CachedSpan {
  type: PiiType;
  start: number;
  end: number;
  confidence?: number;
  source: DetectedSpan["source"];
}

/** Strips span text (PII) before storage; offsets rehydrate it at lookup. */
export function stripSpanText(spans: DetectedSpan[]): CachedSpan[] {
  return spans.map((s) => ({
    type: s.type,
    start: s.start,
    end: s.end,
    ...(s.confidence !== undefined ? { confidence: s.confidence } : {}),
    source: s.source,
  }));
}

/** Re-slices span text from the request; throws on corrupt entries (caller treats as miss). */
export function rehydrateSpans(text: string, cached: CachedSpan[]): DetectedSpan[] {
  if (!Array.isArray(cached)) throw new Error("corrupt cache entry");
  return cached.map((s) => {
    if (
      !s ||
      typeof s !== "object" ||
      typeof s.type !== "string" ||
      !Number.isInteger(s.start) ||
      !Number.isInteger(s.end) ||
      s.start < 0 ||
      s.end > text.length ||
      s.start >= s.end ||
      typeof s.source !== "string"
    ) {
      throw new Error("corrupt cache entry");
    }
    return {
      text: text.slice(s.start, s.end),
      type: s.type,
      start: s.start,
      end: s.end,
      ...(typeof s.confidence === "number" ? { confidence: s.confidence } : {}),
      source: s.source,
    };
  });
}

export interface CachedVerdict {
  safe: boolean;
  flagged: boolean;
  action: ModerateResult["action"];
  categories: string[];
  categoryCodes: string[];
  findings: ModerateResult["findings"];
}

/** Verdicts carry no input text; safe to store verbatim (minus timing/attribution). */
export function stripVerdict(result: ModerateResult): CachedVerdict {
  return {
    safe: result.safe,
    flagged: result.flagged,
    action: result.action,
    categories: [...result.categories],
    categoryCodes: [...result.categoryCodes],
    findings: JSON.parse(JSON.stringify(result.findings)),
  };
}
