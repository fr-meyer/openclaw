import { describe, expect, it } from "vitest";
import { validateRasterBuffer } from "./image-ops.js";

const image = Buffer.from(
  "iVBORw0KGgoAAAANSUhEUgAAAAgAAAAICAIAAABLbSncAAAAEUlEQVR4nGMwSJiAFTEMLQkACmxIAasRElQAAAAASUVORK5CYII=",
  "base64",
);

describe("bounded raster validation", () => {
  it("fully decodes a valid synthetic raster while preserving its original bytes", async () => {
    const original = Buffer.from(image);
    await expect(validateRasterBuffer(image)).resolves.toBeUndefined();
    expect(image).toEqual(original);
  });

  it("rejects a PNG signature and an incomplete pixel payload", async () => {
    await expect(validateRasterBuffer(image.subarray(0, 8))).rejects.toThrow();
    await expect(validateRasterBuffer(image.subarray(0, 45))).rejects.toThrow();
  });

  it("does not queue image work after caller cancellation", async () => {
    const controller = new AbortController();
    controller.abort(new Error("image validation cancelled"));
    await expect(validateRasterBuffer(image, controller.signal)).rejects.toThrow(
      "image validation cancelled",
    );
  });
});
