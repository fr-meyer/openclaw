import { describe, expect, it } from "vitest";
import { validateImageBuffer } from "./image-ops.js";

const image = Buffer.from(
  "iVBORw0KGgoAAAANSUhEUgAAAAgAAAAICAIAAABLbSncAAAAEUlEQVR4nGMwSJiAFTEMLQkACmxIAasRElQAAAAASUVORK5CYII=",
  "base64",
);

describe("bounded raster validation", () => {
  it("fully decodes a valid synthetic raster while preserving its original bytes", async () => {
    const original = Buffer.from(image);
    await expect(validateImageBuffer(image)).resolves.toBeUndefined();
    expect(image).toEqual(original);
  });

  it("rejects a PNG signature and an incomplete pixel payload", async () => {
    await expect(validateImageBuffer(image.subarray(0, 8))).rejects.toThrow();
    await expect(validateImageBuffer(image.subarray(0, 45))).rejects.toThrow();
  });

  it("does not queue image work after caller cancellation", async () => {
    const controller = new AbortController();
    controller.abort(new Error("image validation cancelled"));
    await expect(validateImageBuffer(image, controller.signal)).rejects.toThrow(
      "image validation cancelled",
    );
  });
});
