import { createDeferred } from "openclaw/plugin-sdk/extension-shared";
import type {
  MemorySearchManager,
  MemorySearchResult,
} from "openclaw/plugin-sdk/memory-core-host-engine-storage";
import { afterEach, expect, it, vi } from "vitest";
import { executeMemorySearchToolQuery } from "./memory-search-tool-query.js";
import { filterMemorySearchHitsBySessionVisibility } from "./session-search-visibility.js";

vi.mock("./session-search-visibility.js", () => ({
  filterMemorySearchHitsBySessionVisibility: vi.fn(),
}));

afterEach(() => vi.resetAllMocks());

it.each(["abort", "session"] as const)("withholds keyword snapshots for %s", async (event) => {
  const hit: MemorySearchResult = {
    path: "memory/visible.md",
    source: event === "session" ? "sessions" : "memory",
    startLine: 1,
    endLine: 1,
    score: 1,
    snippet: "Visible keyword match",
  };
  const filtering = createDeferred<MemorySearchResult[]>();
  const finishSearch = createDeferred<MemorySearchResult[]>();
  const searchEntered = createDeferred<void>();
  const manager: MemorySearchManager = {
    search: async (_query, options) => {
      options?.onPartialResults?.([hit]);
      searchEntered.resolve();
      return await finishSearch.promise;
    },
    status: () => ({ backend: "builtin", provider: "fixture" }),
    readFile: async () => ({ status: "not_found", path: "", text: "" }),
    probeEmbeddingAvailability: async () => ({ ok: true }),
    probeVectorAvailability: async () => false,
  };
  vi.mocked(filterMemorySearchHitsBySessionVisibility)
    .mockImplementationOnce(() => filtering.promise)
    .mockResolvedValue([]);
  const caller = new AbortController();
  const snapshots = vi.fn();
  const query = executeMemorySearchToolQuery({
    initialManager: { manager },
    query: { text: "keyword", resultLimit: 1, defaultSources: ["memory"] },
    visibility: { cfg: {}, agentId: "main", sandboxed: false },
    signal: caller.signal,
    onPartialResults: snapshots,
  });
  const outcome = query.then(
    () => ({ kind: "fulfilled" as const }),
    (error: unknown) => ({ kind: "rejected" as const, error }),
  );
  try {
    await searchEntered.promise;
    expect(filterMemorySearchHitsBySessionVisibility).toHaveBeenCalledTimes(
      event === "session" ? 0 : 1,
    );
    expect(snapshots).toHaveBeenCalledWith(null);
    if (event === "abort") {
      caller.abort(new Error("caller cancelled"));
    }
    filtering.resolve([hit]);
    await filtering.promise;
    await Promise.resolve();
    await Promise.resolve();
    expect(snapshots.mock.calls.every(([result]) => result === null)).toBe(true);
  } finally {
    filtering.resolve([]);
    finishSearch.resolve([]);
    await outcome;
  }
  expect(filterMemorySearchHitsBySessionVisibility).toHaveBeenCalledWith(
    expect.objectContaining({ signal: caller.signal }),
  );
  expect(await outcome).toEqual(
    event === "abort"
      ? { kind: "rejected", error: caller.signal.reason }
      : { kind: "fulfilled" },
  );
});

it.each([false, true])(
  "preserves the correct rejection when the manager fails (caller aborted=%s)",
  async (aborted) => {
    const failure = new Error("synthetic search backend failure");
    const reason = { kind: "synthetic caller cancellation" };
    const caller = new AbortController();
    const pending = Promise.withResolvers<MemorySearchResult[]>();
    const search = vi.fn<MemorySearchManager["search"]>().mockReturnValue(pending.promise);
    const manager: MemorySearchManager = {
      search,
      status: () => ({ backend: "builtin", provider: "fixture" }),
      readFile: async () => ({ status: "not_found", path: "", text: "" }),
      probeEmbeddingAvailability: async () => ({ ok: true }),
      probeVectorAvailability: async () => false,
    };

    const outcome = executeMemorySearchToolQuery({
      initialManager: { manager },
      query: { text: "keyword", resultLimit: 1, defaultSources: ["memory"] },
      visibility: { cfg: {}, agentId: "main", sandboxed: false },
      signal: caller.signal,
    });
    const expected = expect(outcome).rejects.toBe(aborted ? reason : failure);
    pending.reject(failure);
    if (aborted) {
      caller.abort(reason);
    }
    await expected;
    expect(search).toHaveBeenCalledOnce();
    expect(filterMemorySearchHitsBySessionVisibility).not.toHaveBeenCalled();
  },
);
