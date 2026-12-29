import { setImmediate as yieldToEventLoop } from "node:timers/promises";
import { formatErrorMessage } from "openclaw/plugin-sdk/error-runtime";
import { expectDefined } from "openclaw/plugin-sdk/expect-runtime";
import {
  hasNonTextEmbeddingParts,
  type EmbeddingInput,
} from "openclaw/plugin-sdk/memory-core-host-engine-embeddings";
import { createSubsystemLogger } from "openclaw/plugin-sdk/memory-core-host-engine-foundation";
import type { MemorySource } from "openclaw/plugin-sdk/memory-core-host-engine-storage";
import { withMemoryWorkspaceLock } from "../memory-workspace-lock.js";
import type { IndexedMemoryChunk } from "./manager-chunk-writer.js";
import type { MemoryEmbeddingCacheRetireFence } from "./manager-embedding-cache-retire.js";
import { buildMemoryEmbeddingBatches } from "./manager-embedding-policy.js";
import {
  collectMemoryCachedEmbeddings,
  isValidMemoryEmbedding,
} from "./manager-embedding-vectors.js";
import type {
  MemoryEmbeddingCacheEntry,
  MemoryEmbeddingCacheMutation,
} from "./manager-publication-task.js";
import type { MemoryIndexWorkItem, MemorySemanticProviderGeneration } from "./manager-sync-base.js";
import { MemoryManagerSyncOps } from "./manager-sync-ops.js";

type MemoryIndexEntry = MemoryIndexWorkItem["entry"];
const log = createSubsystemLogger("memory");

const CACHE_READ_PAGE_BYTES = 8 * 1024 * 1024;
const CACHE_READ_DEFAULT_DIMENSIONS = 4096;

export type MemoryEmbeddingCacheCandidate = {
  chunk: IndexedMemoryChunk;
  entry: MemoryIndexEntry;
  source: MemorySource;
};

export type MemoryCachedEmbeddings = {
  embeddings: number[][];
  missing: number[];
  missingCandidates: MemoryEmbeddingCacheCandidate[];
};

export abstract class MemoryManagerEmbeddingCacheOps extends MemoryManagerSyncOps {
  protected abstract embedBatchWithRetry(
    inputs: Array<string | EmbeddingInput>,
    generation?: MemorySemanticProviderGeneration,
    cacheCandidates?: MemoryEmbeddingCacheCandidate[],
  ): Promise<number[][]>;

  protected async pruneEmbeddingCacheIfNeeded(recount = false): Promise<void> {
    const max = this.cache.maxEntries;
    if (!this.cache.enabled || !max || max <= 0) {
      return;
    }
    const database = this.database;
    const assertCurrent = () => {
      if (this.closed || !database.isOpen || this.database !== database) {
        throw new Error("Memory database owner closed or changed before write admission");
      }
    };
    const unreferencedFirst = {
      identities: this.syncProviderGeneration?.identities ?? this.resolveProviderIndexIdentities(),
    };
    // Deletion may fence new writes before close. Stop optional maintenance between
    // batches so retiring a suspended rebuild only drains and releases its resources.
    while (
      !this.closing &&
      (await database.pruneEmbeddingCache(
        { maxEntries: max, unreferencedFirst, ...(recount ? { recount: true } : {}) },
        assertCurrent,
      ))
    ) {
      await yieldToEventLoop();
    }
  }

  /**
   * After a successful publication, drop fenced cache rows whose exact vector the
   * published memory index now serves. Optional cleanup: a failure is logged and never
   * reaches publication or retry state.
   */
  protected async retirePublishedEmbeddingCacheRows(
    fence: MemoryEmbeddingCacheRetireFence,
  ): Promise<void> {
    const identity = (this.syncProviderGeneration?.identities ??
      this.resolveProviderIndexIdentities())[0];
    if (!this.cache.enabled || !identity) {
      return;
    }
    const database = this.database;
    const assertCurrent = () => {
      if (this.closed || !database.isOpen || this.database !== database) {
        throw new Error("Memory database owner closed or changed before write admission");
      }
    };
    try {
      let after: Awaited<ReturnType<typeof database.retireEmbeddingCache>> = null;
      do {
        after = await database.retireEmbeddingCache(
          { ...fence, identity, ...(after ? { after } : {}) },
          assertCurrent,
        );
        await yieldToEventLoop();
      } while (after && !this.closing);
    } catch (err) {
      log.warn(`memory embedding cache duplicate cleanup skipped: ${formatErrorMessage(err)}`);
    }
  }

  // Compatible servers can change their native width without changing the request.
  // The published width remains bound even after the last chunk is removed.
  // A shadow rebuild can learn a new width, but must not write it to the serving
  // cache or clear that identity on a conflict before a successful publication.
  private checkPublishedEmbeddingWidth(
    generation: MemorySemanticProviderGeneration,
    vectors: Iterable<number[]>,
    requirePublishedWidth = this.database === generation.database,
  ): number | undefined {
    const { database, provider, providerKey } = generation;
    if (
      provider.id !== "openai-compatible" ||
      provider.dimensions !== undefined ||
      database !== this.publishedDatabase ||
      database.isShadow
    ) {
      return undefined;
    }
    const { meta } = database.facts;
    if (
      !meta?.vectorDims ||
      meta.provider !== provider.id ||
      meta.model !== provider.model ||
      meta.providerKey !== providerKey
    ) {
      return undefined;
    }
    if (requirePublishedWidth) {
      for (const vector of vectors) {
        if (Array.isArray(vector) && vector.length > 0 && vector.length !== meta.vectorDims) {
          throw new Error(
            `Memory embedding width changed for the published index: expected ${meta.vectorDims} dimensions, got ${vector.length}. Verify the provider before rebuilding.`,
          );
        }
      }
    }
    return meta.vectorDims;
  }

  // Retirement keeps cache rows whose bytes differ from a rebuilt index. A live
  // width conflict may use an exact published row, but must never become a miss.
  private async recoverPublishedEmbeddingHits(
    generation: MemorySemanticProviderGeneration,
    candidates: MemoryEmbeddingCacheCandidate[],
    read: Map<string, number[]>,
  ): Promise<void> {
    const { database, provider, providerKey } = generation;
    if (!read.size || !this.cache.enabled) {
      return;
    }
    const dimensions = this.checkPublishedEmbeddingWidth(generation, []);
    if (
      dimensions === undefined ||
      (generation.embeddingDimensions !== undefined &&
        generation.embeddingDimensions !== dimensions)
    ) {
      return;
    }
    const stale = new Set<string>();
    for (const [hash, vector] of read) {
      if (vector.length > 0 && vector.length !== dimensions) {
        stale.add(hash);
      }
    }
    const { meta, serialized, revision } = database.facts;
    if (
      !stale.size ||
      !serialized ||
      !this.sources.has("memory") ||
      this.resolveCurrentIndexIdentityState({ meta, provider }).status !== "valid"
    ) {
      return;
    }
    const chunks: Array<{ source: "memory"; path: string; hash: string }> = [];
    const texts: Array<[string, string]> = [];
    for (const { source, entry, chunk } of candidates) {
      if (!stale.has(chunk.hash)) {
        continue;
      }
      if (source !== "memory" || chunk.embeddingInput !== undefined) {
        return;
      }
      chunks.push({ source, path: entry.path, hash: chunk.hash });
      texts.push([chunk.hash, chunk.text]);
    }
    // One-to-one references only. A single matching path cannot prove other uses.
    if (chunks.length !== stale.size) {
      return;
    }
    const assertCurrent = () => {
      if (
        !database.isOpen ||
        this.publishedDatabase !== database ||
        this.syncProviderGeneration !== generation ||
        database.facts.serialized !== serialized ||
        database.facts.revision !== revision
      ) {
        throw new Error("Memory database changed during published embedding recovery");
      }
    };
    const recovered = await database.read(
      {
        type: "cache.read",
        input: {
          providerIdentities: [{ provider: provider.id, model: provider.model, providerKey }],
          hashes: [...stale],
          cacheEnabled: false,
          published: { chunks, dimensions, exact: { serialized, revision, texts } },
        },
      },
      assertCurrent,
    );
    assertCurrent();
    for (const [hash, vector] of recovered) {
      if (stale.has(hash) && isValidMemoryEmbedding(vector, dimensions)) {
        read.set(hash, vector);
      }
    }
  }

  protected async collectCachedEmbeddings(
    candidates: MemoryEmbeddingCacheCandidate[],
    generation: MemorySemanticProviderGeneration,
  ) {
    const hashes = candidates.map((candidate) => candidate.chunk.hash);
    const meta = generation.database.facts.meta;
    // Only the published index can bind an alias to this vector space.
    const providerIdentities = generation.identities.filter(
      (identity, index) =>
        index === 0 ||
        (identity.provider === meta?.provider &&
          identity.model === meta.model &&
          identity.providerKey === meta.providerKey),
    );
    const published = new Map<
      string,
      Array<{ source: MemorySource; path: string; hash: string }>
    >();
    for (const { source, entry, chunk } of candidates) {
      const chunks = published.get(chunk.hash);
      const ref = { source, path: entry.path, hash: chunk.hash };
      if (chunks) {
        chunks.push(ref);
      } else {
        published.set(chunk.hash, [ref]);
      }
    }
    // Reserve 16 bytes per coordinate for the binary64 value and serialized array
    // overhead: Bun encodes these arrays more widely than V8. Keep rebuild reads
    // paged within the same budget instead of materializing every vector at once.
    const pageHashes = Math.max(
      1,
      Math.floor(
        CACHE_READ_PAGE_BYTES /
          (16 *
            (generation.embeddingDimensions ?? meta?.vectorDims ?? CACHE_READ_DEFAULT_DIMENSIONS)),
      ),
    );
    const uniqueHashes = [...published.keys()];
    const cached = new Map<string, number[]>();
    for (let start = 0; start < uniqueHashes.length; start += pageHashes) {
      const page = uniqueHashes.slice(start, start + pageHashes);
      const read = await generation.database.read(
        {
          type: "cache.read",
          input: {
            providerIdentities,
            hashes: page,
            cacheEnabled: this.cache.enabled,
            published: {
              chunks: page.flatMap((hash) => published.get(hash) ?? []),
              dimensions: generation.embeddingDimensions,
            },
          },
        },
        () => {
          if (!generation.database.isOpen) {
            throw new Error("Memory database owner is closed");
          }
        },
      );
      // A new SQLite shadow must not inherit a retired cache width before its
      // first embedding. Keep a different width already learned by this rebuild.
      const owner = this.database;
      if (
        owner === generation.database ||
        (owner.isShadow &&
          owner.supportsReindexSuspension &&
          (generation.embeddingDimensions === undefined ||
            generation.embeddingDimensions === meta?.vectorDims))
      ) {
        await this.recoverPublishedEmbeddingHits(generation, candidates, read);
        this.checkPublishedEmbeddingWidth(generation, read.values(), true);
      }
      // Cache hits and new batches must inhabit the same vector space during a sync.
      for (const [hash, embedding] of read) {
        if (isValidMemoryEmbedding(embedding, generation.embeddingDimensions)) {
          generation.embeddingDimensions ??= embedding.length;
          cached.set(hash, embedding);
        }
      }
    }
    const result = collectMemoryCachedEmbeddings({ hashes, cached });
    return {
      ...result,
      missingCandidates: result.missing.map((index) =>
        expectDefined(candidates[index], "missing memory embedding candidate"),
      ),
    };
  }

  protected async embedChunksInBatches(
    candidates: MemoryEmbeddingCacheCandidate[],
    generation: MemorySemanticProviderGeneration,
    maxTokens: number,
    prepared?: MemoryCachedEmbeddings,
  ): Promise<number[][]> {
    const { embeddings, missing, missingCandidates } =
      prepared ?? (await this.collectCachedEmbeddings(candidates, generation));

    if (missing.length === 0) {
      return embeddings;
    }

    const batches = buildMemoryEmbeddingBatches(
      missingCandidates.map((candidate) => candidate.chunk),
      maxTokens,
    );
    let cursor = 0;
    for (const batchChunks of batches) {
      const batchCandidates = missingCandidates.slice(cursor, cursor + batchChunks.length);
      const inputs = batchChunks.map((chunk) => chunk.embeddingInput ?? { text: chunk.text });
      const hasStructuredInputs = inputs.some((input) => hasNonTextEmbeddingParts(input));
      const batchEmbeddings = await this.embedBatchWithRetry(
        hasStructuredInputs ? inputs : batchChunks.map((chunk) => chunk.text),
        generation,
        batchCandidates,
      );
      for (let i = 0; i < batchChunks.length; i += 1) {
        const item = missing[cursor + i];
        const embedding = batchEmbeddings[i] ?? [];
        if (item !== undefined) {
          embeddings[item] = embedding;
        }
      }
      cursor += batchChunks.length;
    }
    return embeddings;
  }

  private async withGeneratedEmbeddingCacheWrite(
    generation: MemorySemanticProviderGeneration,
    mutation: MemoryEmbeddingCacheMutation,
  ): Promise<void> {
    await this.withPublishedDatabase(async () => {
      if (!this.canWriteEmbeddingCache(generation) || this.database !== generation.database) {
        return;
      }
      const assertCurrent = () => {
        if (
          this.closed ||
          generation.database.closed ||
          !generation.database.isOpen ||
          this.database !== generation.database
        ) {
          throw new Error("Memory database owner closed or changed before write admission");
        }
      };
      // Rebuilds use a shadow index; cache writes retain the captured published owner.
      await generation.database.mutateEmbeddingCache(mutation, assertCurrent, () => {
        assertCurrent();
        return this.canWriteEmbeddingCache(generation);
      });
    });
  }

  private canWriteEmbeddingCache(generation: MemorySemanticProviderGeneration): boolean {
    return (
      this.syncProviderGeneration === generation &&
      !generation.cacheWritesInvalidated &&
      !generation.database.closed
    );
  }

  protected async persistGeneratedEmbeddings(
    candidates: MemoryEmbeddingCacheCandidate[],
    embeddings: number[][],
    generation: MemorySemanticProviderGeneration,
  ): Promise<void> {
    const publishedWidth = this.checkPublishedEmbeddingWidth(generation, embeddings);
    if (candidates.length === 0 || !this.canWriteEmbeddingCache(generation)) {
      return;
    }
    // Validate the whole provider response before retaining any vectors. Index
    // insertion can fail later, but must never leave a reusable malformed batch.
    const dimensions = generation.embeddingDimensions ?? embeddings[0]?.length;
    if (
      embeddings.length !== candidates.length ||
      !embeddings.every((embedding) => isValidMemoryEmbedding(embedding, dimensions))
    ) {
      if (
        this.cache.enabled &&
        publishedWidth === undefined &&
        generation.embeddingDimensions !== undefined &&
        embeddings.some(
          (embedding) =>
            isValidMemoryEmbedding(embedding) &&
            embedding.length !== generation.embeddingDimensions,
        )
      ) {
        // Conflicting batches cannot share an identity's cache. Discard it so
        // retries can recover after restart, using the declared size when available.
        await withMemoryWorkspaceLock(this.workspaceDir, async () => {
          try {
            await this.withGeneratedEmbeddingCacheWrite(generation, {
              kind: "clear",
              identities: generation.identities,
            });
          } finally {
            // Worker admission can fail before its callback publishes this known conflict.
            generation.cacheWritesInvalidated = true;
          }
        });
      }
      const position = embeddings.findIndex(
        (embedding) => !isValidMemoryEmbedding(embedding, dimensions),
      );
      const embedding = embeddings[position];
      let condition = `expected ${candidates.length} vectors, got ${embeddings.length}`;
      if (embeddings.length === candidates.length) {
        if (!Array.isArray(embedding)) {
          condition = `missing embedding array at position ${position}`;
        } else if (embedding.length === 0) {
          condition = `empty embedding at position ${position}`;
        } else if (embedding.length !== dimensions) {
          condition = `expected ${dimensions} dimensions, got ${embedding.length} at position ${position}`;
        } else {
          condition = `non-finite or non-numeric coordinate at position ${position}`;
        }
      }
      throw new Error(
        `${generation.provider.id} embeddings failed (model: ${generation.provider.model}, batch size: ${candidates.length}): ${condition}`,
      );
    }
    generation.embeddingDimensions = dimensions;
    if (!this.cache.enabled || (publishedWidth !== undefined && dimensions !== publishedWidth)) {
      return;
    }
    await withMemoryWorkspaceLock(this.workspaceDir, async () => {
      if (!this.canWriteEmbeddingCache(generation)) {
        return;
      }
      const accepted: MemoryEmbeddingCacheEntry[] = [];
      for (const [index, candidate] of candidates.entries()) {
        if (candidate.source === "sessions" && !candidate.entry.sessionId) {
          continue;
        }
        // Changed files may leave unused content-addressed vectors; normal cache eviction
        // removes them. The publication worker still checks session tombstones.
        accepted.push({
          hash: candidate.chunk.hash,
          embedding: embeddings[index] ?? [],
          ...(candidate.source === "sessions" ? { sessionId: candidate.entry.sessionId } : {}),
        });
      }
      if (accepted.length === 0) {
        return;
      }
      const reindex = this.reindexProgress;
      if (reindex) {
        reindex.cachePrunePending = true;
      }
      await this.withGeneratedEmbeddingCacheWrite(generation, {
        kind: "upsert",
        header: {
          agentId: this.agentId,
          provider: { id: generation.provider.id, model: generation.provider.model },
          providerKey: generation.providerKey,
          // Rebuilds reserve at most 2× maxEntries. Live completion/abort trims to
          // the cap; retirement leaves this bounded cache for later admitted writes.
          maxEntries:
            this.cache.maxEntries === undefined
              ? undefined
              : this.cache.maxEntries * (this.reindexProgress ? 2 : 1),
          unreferencedFirst: { identities: generation.identities },
        },
        entries: accepted,
      });
    });
  }
}
