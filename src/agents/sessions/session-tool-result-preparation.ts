import { isRecord } from "@openclaw/normalization-core/record-coerce";
import { copyInternalToolResultState } from "../../../packages/agent-core/src/internal-hooks.js";
import type { OpenClawConfig } from "../../config/types.openclaw.js";
import { redactToolOutputText } from "../../logging/redact.js";
import { freezeJsonSnapshot } from "../../shared/immutable-data.js";
import { createSessionManagerRuntimeRegistry } from "../agent-hooks/session-manager-runtime-registry.js";
import { isToolResultTextBlock } from "../embedded-agent-runner/tool-result-text-budget.js";
import type { AgentEvent, AgentMessage } from "../runtime/index.js";
import type { SessionManager } from "./session-manager.js";
import type { PrivateTempFileOptions } from "./tools/private-temp-file.js";

type BoundableToolResult = { content: unknown[]; details?: unknown };
type ToolResultPreparation = {
  bound: <T extends BoundableToolResult>(result: T, spill?: PrivateTempFileOptions) => Promise<T>;
  /** Where the current run's reader can open a full output; set per attempt. */
  spill?: PrivateTempFileOptions;
  logging?: () => OpenClawConfig["logging"];
};
const preparers = createSessionManagerRuntimeRegistry<ToolResultPreparation>();

/** Bind the guard's size bound without extending the public SessionManager contract. */
export function setSessionToolResultPreparer(
  sessionManager: SessionManager,
  preparation: ToolResultPreparation,
): void {
  preparers.set(sessionManager, preparation);
}

/** Full outputs of this session's results go where the current run's reader can open them. */
export function setSessionToolResultSpill(
  sessionManager: SessionManager,
  spill: PrivateTempFileOptions,
): void {
  const preparation = preparers.get(sessionManager);
  if (preparation) {
    preparation.spill = spill;
  }
}

/** Copy changed blocks only. A committed message can be frozen and shared with the store. */
export function mapToolOutputText<T extends BoundableToolResult>(
  result: T,
  redact: (text: string) => string,
): T {
  let content = result.content;
  for (const [index, block] of (Array.isArray(content) ? content : []).entries()) {
    if (!isToolResultTextBlock(block)) {
      continue;
    }
    const text = redact(block.text);
    if (text !== block.text) {
      if (content === result.content) {
        content = content.slice();
      }
      content[index] = { ...block, text };
    }
  }
  // Read and exec can also retain copies of the displayed text in their UI metadata.
  let details = result.details;
  if (isRecord(result.details)) {
    let projected = result.details;
    for (const key of ["content", "aggregated", "tail"]) {
      const value = result.details[key];
      if (typeof value === "string") {
        const text = redact(value);
        if (text !== value) {
          if (projected === result.details) {
            projected = { ...result.details };
          }
          projected[key] = text;
        }
      }
    }
    details = projected;
  }
  return content === result.content && details === result.details
    ? result
    : copyInternalToolResultState(result, { ...result, content, details });
}

/** Policy belongs to the guarded session and can change between publication and replay. */
export function projectSessionToolOutput<T extends AgentMessage>(
  sessionManager: SessionManager,
  message: T,
): T;
export function projectSessionToolOutput(
  sessionManager: SessionManager,
  message: AgentMessage,
): AgentMessage {
  if (message.role !== "toolResult") {
    return message;
  }
  const preparation = preparers.get(sessionManager);
  if (!preparation) {
    return message;
  }
  const logging = preparation.logging?.();
  return mapToolOutputText(message, (text) => redactToolOutputText(text, logging));
}

/** Bounds a result with the guard's budget; unguarded managers keep it as is. */
export function boundSessionToolResult<T extends BoundableToolResult>(
  sessionManager: SessionManager,
  result: T,
): Promise<T> {
  const preparation = preparers.get(sessionManager);
  return preparation
    ? preparation.bound(mapToolOutputText(result, redactToolOutputText), preparation.spill)
    : Promise.resolve(result);
}

/**
 * Every tool result of the run reaches the session as `message_end`: executed results, failures
 * before execution, hook errors and hook replacements. Bound the final message there, so the
 * model and the transcript get the same bounded bytes. Other events have nothing to prepare.
 */
export function createSessionToolResultPreparer(
  sessionManager: SessionManager,
  event: AgentEvent,
): (() => Promise<boolean>) | undefined {
  if (event.type !== "message_end" || event.message.role !== "toolResult") {
    return undefined;
  }
  return async () => {
    if (event.message.role !== "toolResult") {
      return false;
    }
    const message = event.message;
    const bounded = await boundSessionToolResult(sessionManager, message);
    if (bounded === message) {
      return false;
    }
    if (Object.isFrozen(message)) {
      event.message = copyInternalToolResultState(message, freezeJsonSnapshot(bounded));
    } else {
      message.content = bounded.content;
      message.details = bounded.details;
    }
    return true;
  };
}
