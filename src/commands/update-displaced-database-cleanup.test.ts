import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { expect, it } from "vitest";
import {
  displacedDatabasePath,
  displacedDatabaseReceiptPath,
  writeDisplacedDatabaseReceipts,
} from "../infra/update-displaced-database-receipt.js";
import {
  classifyDisplacedDatabases,
  retireDisplacedDatabases,
  scanDisplacedDatabases,
} from "./update-displaced-database-cleanup.js";

async function selectFamily(partial = false) {
  const root = fs.realpathSync.native(fs.mkdtempSync(path.join(os.tmpdir(), "displaced-")));
  try {
    const dir = path.join(root, "state");
    fs.mkdirSync(dir);
    const databasePath = path.join(dir, "history.db");
    const runId = "prior";
    const main = displacedDatabasePath(databasePath, runId);
    const wal = main + "-wal";
    const shm = main + "-shm";
    const receipt = displacedDatabaseReceiptPath(databasePath, runId);
    fs.writeFileSync(databasePath, "current");
    for (const p of [main, wal, shm]) {
      fs.writeFileSync(p, path.basename(p));
    }
    await writeDisplacedDatabaseReceipts(
      runId,
      [main, wal, shm].map((target) => ({
        databasePath,
        target,
        identity: fs.lstatSync(target, { bigint: true }),
      })),
    );
    if (partial) {
      fs.unlinkSync(main);
    }
    const classify = () =>
      classifyDisplacedDatabases(scanDisplacedDatabases(root), {
        classify: () => ({ outcome: "candidate", reason: "superseded-by-verified-update" }),
      });
    const { artifacts, retirement } = classify();
    expect(artifacts.map((a) => a.outcome)).toEqual(["candidate"]);
    const contents = () =>
      fs
        .readdirSync(dir)
        .toSorted()
        .map((name) => [name, fs.readFileSync(path.join(dir, name))]);
    return {
      root,
      main,
      wal,
      shm,
      databasePath,
      receipt,
      contents,
      classify,
      async retire(assertCurrent: () => void = () => {}) {
        await retireDisplacedDatabases({
          selected: artifacts,
          retirement,
          assertCurrent,
        });
        return artifacts[0];
      },
    };
  } catch (error) {
    fs.rmSync(root, { recursive: true, force: true });
    throw error;
  }
}

it.each([
  "changed WAL",
  "replaced SHM",
  "missing WAL",
  "added journal",
  "replaced current",
  "replaced receipt",
])("preserves the entire family on %s after cleanup selection", async (change) => {
  const family = await selectFamily();
  try {
    if (change === "changed WAL") {
      fs.appendFileSync(family.wal, "new commit");
    } else if (change === "replaced SHM") {
      fs.renameSync(family.shm, family.shm + ".previous");
      fs.copyFileSync(family.shm + ".previous", family.shm);
    } else if (change === "missing WAL") {
      fs.unlinkSync(family.wal);
    } else if (change === "replaced current" || change === "replaced receipt") {
      const original = change === "replaced receipt" ? family.receipt : family.databasePath;
      fs.renameSync(original, original + ".previous");
      fs.copyFileSync(original + ".previous", original);
    } else {
      fs.writeFileSync(family.main + "-journal", "recovery");
    }
    const before = family.contents();
    const result = await family.retire();
    expect(family.contents().map(([name]) => name)).toEqual(before.map(([name]) => name));
    expect(family.contents()).toEqual(before);
    expect(result).toMatchObject({
      outcome: "failed",
      reason: "displaced-database-retirement-failed",
    });
    expect(result?.removedBytes).toBeUndefined();
  } finally {
    fs.rmSync(family.root, { recursive: true, force: true });
  }
});

it.each([false, true])(
  "retires the selected files and receipt with partial=%s",
  async (partial) => {
    const family = await selectFamily(partial);
    try {
      expect((await family.retire())?.outcome).toBe("removed");
      expect(family.contents()).toEqual([["history.db", Buffer.from("current")]]);
    } finally {
      fs.rmSync(family.root, { recursive: true, force: true });
    }
  },
);

it("preserves the rest when the receipt changes after the first removal", async () => {
  const family = await selectFamily();
  try {
    const removedBytes = fs.statSync(family.main).size;
    const result = await family.retire(() => {
      if (!fs.existsSync(family.main) && fs.existsSync(family.wal)) {
        fs.writeFileSync(family.receipt, "replacement");
      }
    });
    expect(result).toMatchObject({ outcome: "failed", removedBytes });
    expect(fs.existsSync(family.wal)).toBe(true);
    expect(fs.existsSync(family.shm)).toBe(true);
    expect(fs.readFileSync(family.receipt, "utf8")).toBe("replacement");
  } finally {
    fs.rmSync(family.root, { recursive: true, force: true });
  }
});

it("tolerates ordinary writes to the same live database", async () => {
  const family = await selectFamily();
  try {
    fs.appendFileSync(family.databasePath, " row");
    expect((await family.retire())?.outcome).toBe("removed");
    expect(family.contents()).toEqual([["history.db", Buffer.from("current row")]]);
  } finally {
    fs.rmSync(family.root, { recursive: true, force: true });
  }
});

it.each(["wal", "shm"] as const)(
  "blocks a pre-existing %s gap after a surviving main file",
  async (member) => {
    const family = await selectFamily();
    try {
      fs.unlinkSync(family[member]);
      const { artifacts, retirement } = family.classify();
      expect(artifacts).toMatchObject([
        { outcome: "blocked", reason: "displaced-database-changed" },
      ]);
      expect(retirement.size).toBe(0);
      expect(fs.existsSync(family.main)).toBe(true);
    } finally {
      fs.rmSync(family.root, { recursive: true, force: true });
    }
  },
);
