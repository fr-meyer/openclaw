import fs from "node:fs";
import { describe, expect, it } from "vitest";
import {
  checkDoctorDeprecationRegistry,
  findExpiredDeprecatedDoctorRecords,
  main,
} from "../../scripts/check-doctor-deprecation-registry.js";
import {
  listDoctorDeprecationCompatRecords,
  type DoctorDeprecationCompatRecord,
} from "../../src/commands/doctor/shared/deprecation-compat.js";
import { createCapturedIo } from "../helpers/captured-io.js";

// Real989bf9c registry preimages, corroborated by native run46232515078/job141251477567.
// Keep negative coverage when the current registry has no overdue deprecated records.
const historical = JSON.parse(
  fs.readFileSync(
    new URL("../fixtures/doctor-deprecation-registry-2026-11-29.json", import.meta.url),
    "utf8",
  ),
) as {
  sourceHead: string;
  asOf: string;
  records: Pick<DoctorDeprecationCompatRecord, "code" | "status" | "removeAfter">[];
};

describe("doctor deprecation registry guard", () => {
  it.each([
    ["before", "2026-11-28", 0],
    ["on", "2026-11-29", 20],
    ["after", "2026-11-30", 20],
  ])("handles the %s-deadline date", (_label, asOf, expectedCount) => {
    expect(findExpiredDeprecatedDoctorRecords(historical.records, asOf)).toHaveLength(
      expectedCount,
    );
  });

  it("leaves removal-pending records in the explicit review queue", () => {
    const pendingRecords = listDoctorDeprecationCompatRecords().filter(
      (record) => record.status === "removal-pending",
    );

    expect(pendingRecords.length).toBeGreaterThan(0);
    expect(findExpiredDeprecatedDoctorRecords(pendingRecords, "9999-12-31")).toEqual([]);
  });

  it("prints every offending code and date with actionable guidance", () => {
    const asOf = historical.asOf;
    const offenders = findExpiredDeprecatedDoctorRecords(historical.records, asOf);
    const { io, readStderr } = createCapturedIo();
    const exitCode = checkDoctorDeprecationRegistry(historical.records, asOf, io);
    const stderr = readStderr();

    expect(historical.sourceHead).toBe("989bf9c7a19bd276cc174e86b0e71e69e5568ca3");
    expect(historical.records).toHaveLength(20);
    expect(offenders.length).toBeGreaterThan(0);
    expect(offenders).toHaveLength(20);
    expect(exitCode).toBe(1);
    expect(stderr).toContain("20 deprecated record(s) reached removeAfter by 2026-11-29:");
    for (const offender of offenders) {
      expect(stderr).toContain(`${offender.code}: removeAfter ${offender.removeAfter}`);
    }
    expect(stderr).toContain("Remove each migration after supported-upgrade proof");
    expect(stderr).toContain("move it to removal-pending with a documented blocker");
  });

  it("checks the actual current registry through main", () => {
    const { io, readStderr } = createCapturedIo();

    expect(
      findExpiredDeprecatedDoctorRecords(listDoctorDeprecationCompatRecords(), historical.asOf),
    ).toEqual([]);
    expect(main(["--as-of", historical.asOf], io)).toBe(0);
    expect(readStderr()).toBe("");
  });
});
