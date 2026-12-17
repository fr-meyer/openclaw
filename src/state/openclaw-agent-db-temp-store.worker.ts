import type { DatabaseSync } from "node:sqlite";
import { sql } from "kysely";
import {
  executeSqliteQuerySync,
  executeSqliteQueryTakeFirstSync,
  getNodeSqliteKysely,
} from "../infra/kysely-sync.js";

// The shared opener calls this only in its !mainThread incognito branch.
export function configureIncognitoAgentWorkerTempStore(db: DatabaseSync): void {
  // Worker-owned incognito must never spill SQLite temporary content to disk.
  executeSqliteQuerySync(db, {
    compile: () => sql`PRAGMA temp_store=MEMORY`.compile(getNodeSqliteKysely(db)),
  });
  // Admit the memory-only policy before schema work can use temporary pages.
  const tempStore = executeSqliteQueryTakeFirstSync(db, {
    compile: () => sql`PRAGMA temp_store`.compile(getNodeSqliteKysely(db)),
  });
  if (
    !tempStore ||
    typeof tempStore !== "object" ||
    !("temp_store" in tempStore) ||
    tempStore.temp_store !== 2
  ) {
    throw new Error("Incognito actor requires memory-only SQLite temporary storage");
  }
}

// Prepared leases are supplied by openClaimedWriter in openclaw-agent-execution.worker.ts.
export function configureDurableAgentWorkerTempStore(db: DatabaseSync): void {
  // Worker TEMP policy precedes schema/session caches and any exposed connection.
  executeSqliteQuerySync(db, {
    compile: () => sql`PRAGMA temp_store = FILE`.compile(getNodeSqliteKysely(db)),
  });
}
