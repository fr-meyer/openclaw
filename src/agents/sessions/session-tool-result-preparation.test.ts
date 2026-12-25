import { describe, expect, it } from "vitest";
import { guardSessionManager } from "../session-tool-result-guard-wrapper.js";
import { SessionManager } from "./session-manager.js";
import { mapToolOutputText, projectSessionToolOutput } from "./session-tool-result-preparation.js";

describe("session tool output projection", () => {
  it("uses the current guard only and preserves frozen records and mirrored text", () => {
    const manager = guardSessionManager(SessionManager.inMemory(), {
      config: { logging: { redactPatterns: [String.raw`/opaque\(([^)]+)\)/g`] } },
    });
    const source = "opaque(abcdefghijklmnopqrst) token = timeObserverToken";
    const visible = "opaque(abcdef…qrst) token = timeObserverToken";
    const block = { type: "text" as const, text: source };
    const message = {
      role: "toolResult" as const,
      toolCallId: "call",
      toolName: "lookup",
      content: [block],
      details: { content: source, tail: source, aggregated: source, code: 0 },
      isError: false,
      timestamp: 1,
    };
    Object.freeze(block);
    Object.freeze(message.content);
    Object.freeze(message.details);
    Object.freeze(message);
    const view = projectSessionToolOutput(manager, message);
    expect(view.content[0]?.text).toBe(visible);
    expect(view.details).toEqual({ content: visible, tail: visible, aggregated: visible, code: 0 });
    expect(block.text).toBe(source);
    expect(message.details.tail).toBe(source);
    expect(projectSessionToolOutput(guardSessionManager(SessionManager.inMemory()), message)).toBe(
      message,
    );
    guardSessionManager(manager, { config: {} });
    expect(projectSessionToolOutput(manager, message)).toBe(message);
  });

  it("keeps unrelated blocks and does not change source identifiers", () => {
    const image = { type: "image", data: "original", mimeType: "image/png" };
    const code = { type: "text", text: "API_TOKEN = computeToken()" };
    const result = { content: [image, code, { type: "text", text: "mask this" }] };
    const masked = mapToolOutputText(result, (text) => text.replace("mask this", "***"));
    expect(masked.content[0]).toBe(image);
    expect(masked.content[1]).toBe(code);
    expect(masked.content[2]).toEqual({ type: "text", text: "***" });
    expect(result.content[2]).toEqual({ type: "text", text: "mask this" });
  });
});
