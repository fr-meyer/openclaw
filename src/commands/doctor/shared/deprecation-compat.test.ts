// Deprecation compatibility tests cover doctor warnings and repairs for deprecated config.
import fs from "node:fs";
import { describe, expect, it } from "vitest";
import { listDoctorDeprecationCompatRecords } from "./deprecation-compat.js";

const datePattern = /^\d{4}-\d{2}-\d{2}$/u;

function addUtcMonths(date: string, months: number): string {
  const next = new Date(`${date}T00:00:00Z`);
  next.setUTCMonth(next.getUTCMonth() + months);
  return next.toISOString().slice(0, 10);
}

describe("doctor deprecation compatibility inventory", () => {
  it("keeps compatibility codes unique", () => {
    const records = listDoctorDeprecationCompatRecords();
    const codes = new Set(records.map((record) => record.code));

    expect(codes.size).toBe(records.length);
  });

  it("keeps original and renewed deprecation windows in chronological order", () => {
    const records = listDoctorDeprecationCompatRecords();
    for (const record of records) {
      expect(record.introduced, record.code).toMatch(datePattern);
      expect(record.deprecated, record.code).toMatch(datePattern);
      expect(record.warningStarts, record.code).toMatch(datePattern);
      expect(record.removeAfter, record.code).toMatch(datePattern);
      if (!record.deprecated || !record.warningStarts || !record.removeAfter) {
        throw new Error(`${record.code} is missing deprecation window dates`);
      }
      expect(record.introduced <= record.deprecated, record.code).toBe(true);
      expect(record.deprecated <= record.warningStarts, record.code).toBe(true);
      expect(record.warningStarts <= record.removeAfter, record.code).toBe(true);

      if (record.renewedAt === undefined && record.previousRemoveAfter === undefined) {
        expect(record.removeAfter <= addUtcMonths(record.warningStarts, 3), record.code).toBe(true);
        continue;
      }
      if (!record.renewedAt || !record.previousRemoveAfter) {
        throw new Error(`${record.code} has incomplete renewal metadata`);
      }

      expect(record.previousRemoveAfter, record.code).toMatch(datePattern);
      expect(record.renewedAt, record.code).toMatch(datePattern);
      expect(record.previousRemoveAfter <= addUtcMonths(record.warningStarts, 3), record.code).toBe(
        true,
      );
      expect(record.warningStarts <= record.renewedAt, record.code).toBe(true);
      expect(record.previousRemoveAfter <= record.removeAfter, record.code).toBe(true);
      expect(record.renewedAt <= record.removeAfter, record.code).toBe(true);
      expect(record.removeAfter <= addUtcMonths(record.renewedAt, 3), record.code).toBe(true);
    }
  });

  it("keeps the Codex bootstrap repair queued with its specific removal blocker", () => {
    const record = listDoctorDeprecationCompatRecords().find(
      ({ code }) => code === "doctor-codex-supervisor-plugin-config",
    );

    expect(record?.status).toBe("removal-pending");
    expect(record?.notes).toContain(
      "The core bootstrap migration must remain available when the external Codex plugin is not installed yet.",
    );
    expect(record?.notes).toContain("Next:");
    expect(record?.notes).toContain("last-writer publication");
    expect(record?.notes).toContain("supported plugin-absent upgrade path");
  });

  it("keeps the actual expired repairs queued with concrete next actions", () => {
    const historical = JSON.parse(
      fs.readFileSync(
        new URL(
          "../../../../test/fixtures/doctor-deprecation-registry-2026-11-29.json",
          import.meta.url,
        ),
        "utf8",
      ),
    ) as { records: { code: string; removeAfter: string }[] };
    const current = new Map(
      listDoctorDeprecationCompatRecords().map((record) => [record.code, record]),
    );

    expect(historical.records).toHaveLength(20);
    for (const original of historical.records) {
      const record = current.get(original.code);

      expect(record, original.code).toMatchObject({
        status: "removal-pending",
        removeAfter: original.removeAfter,
      });
      expect(record?.notes, original.code).toMatch(/^Blocker: /u);
      expect(record?.notes, original.code).toContain("Next:");
    }
  });

  it("keeps every record actionable", () => {
    for (const record of listDoctorDeprecationCompatRecords()) {
      expect(record.introduced, record.code).toMatch(datePattern);
      expect(record.source, record.code).toMatch(/\S/u);
      expect(record.migration, record.code).toMatch(/\S/u);
      expect(record.replacement, record.code).toMatch(/\S/u);
      expect(record.docsPath, record.code).toMatch(/^\//u);
      expect(fs.existsSync(record.migration), `${record.code}: ${record.migration}`).toBe(true);
      expect(record.tests.length, record.code).toBeGreaterThan(0);
      for (const testPath of record.tests) {
        expect(fs.existsSync(testPath), `${record.code}: ${testPath}`).toBe(true);
      }
    }
  });
});
