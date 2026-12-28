import { MEMORY_EMBEDDING_CACHE_TABLE } from "./memory-schema-base.js";
import { readGeneratedSqliteCatalog, type SqliteSchemaSource } from "./openclaw-runtime-sqlite.js";

export const LEGACY_MEMORY_CACHE_MODEL_HASH_INDEX = "idx_memory_embedding_cache_model_hash";

function requireMemorySchemaCatalog(schemaSql: string) {
  const catalog = readGeneratedSqliteCatalog(schemaSql);
  if (!catalog) {
    throw new Error("Memory schema has no generated catalog; run pnpm db:postgres:gen.");
  }
  return catalog;
}

/** Admit the exact optional index from the deployed legacy cache schema. */
export function legacyMemoryCacheSchemaSource(schemaSql: string): SqliteSchemaSource {
  const catalog = requireMemorySchemaCatalog(schemaSql);
  const cache = catalog.tables.find((table) => table.name === MEMORY_EMBEDDING_CACHE_TABLE);
  const primaryKey = cache?.indexes.find((index) => index.origin === "pk");
  if (!cache || !primaryKey) {
    throw new Error("Legacy memory schema is missing the canonical cache primary key.");
  }
  const terms: (typeof primaryKey.terms)[number][] = [];
  for (const [seqno, name] of ["model", "hash", null].entries()) {
    const term = primaryKey.terms.find((candidate) => candidate.name === name);
    if (!term) {
      throw new Error("Legacy memory schema is missing a canonical cache index term.");
    }
    terms.push({ ...term, seqno });
  }
  const index = {
    name: LEGACY_MEMORY_CACHE_MODEL_HASH_INDEX,
    origin: "c",
    partial: 0,
    unique: 0,
    sql: `CREATE INDEX ${LEGACY_MEMORY_CACHE_MODEL_HASH_INDEX} ON ${MEMORY_EMBEDDING_CACHE_TABLE}(model, hash)`,
    terms,
  };
  const tables: (typeof catalog.tables)[number][] = [];
  for (const table of catalog.tables) {
    tables.push(table === cache ? { ...table, indexes: [...table.indexes, index] } : table);
  }
  return { ...catalog, tables };
}

/** Deprecated custom cache identifiers use the same generated facts as the canonical table. */
export function memorySchemaSource(schemaSql: string, cacheTable: string): SqliteSchemaSource {
  if (cacheTable === MEMORY_EMBEDDING_CACHE_TABLE) {
    return schemaSql;
  }
  const catalog = requireMemorySchemaCatalog(schemaSql);
  // Only generated text is substituted; no persisted SQL is interpreted or normalized away.
  const rename = (text: string) => text.replaceAll(MEMORY_EMBEDDING_CACHE_TABLE, cacheTable);
  return {
    views: catalog.views,
    // eslint-disable-next-line oxc/no-map-spread -- Generated facts are shared; custom names require copy-on-write.
    tables: catalog.tables.map((table) =>
      table.name !== MEMORY_EMBEDDING_CACHE_TABLE
        ? table
        : {
            ...table,
            name: cacheTable,
            sql: table.sql === null ? null : rename(table.sql),
            indexes: table.indexes.map((index) => ({
              ...index,
              name:
                index.name === "idx_memory_embedding_cache_updated_at"
                  ? "idx_embedding_cache_updated_at"
                  : rename(index.name),
              sql:
                index.sql === null
                  ? null
                  : rename(index.sql).replace(
                      `idx_${cacheTable}_updated_at`,
                      "idx_embedding_cache_updated_at",
                    ),
            })),
          },
    ),
  };
}
