import type { SessionEntry } from "../../config/sessions.js";
import type { TypingMode } from "../../config/types.js";
import type { GatewayContextResolver } from "../../gateway/server-methods/shared-types.js";
import type { InternalGetReplyOptions } from "./get-reply.types.js";
import type { TypingController } from "./typing.js";

/** Runner inputs shared with source custody without importing follow-up execution. */
export type FollowupRunnerParams = {
  resolveGatewayContext?: GatewayContextResolver;
  opts?: InternalGetReplyOptions;
  typing: TypingController;
  typingMode: TypingMode;
  sessionEntry?: SessionEntry;
  sessionStore?: Record<string, SessionEntry>;
  sessionKey?: string;
  storePath?: string;
  defaultModel: string;
  toolProgressDetail?: "explain" | "raw";
};
