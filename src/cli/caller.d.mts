import type { ManagedTaskPublisherOwner } from "../gateway/managed-task-publisher-lifecycle.js";
import type { ManagedTaskWebhookTransport } from "../tasks/managed-task-flow-ingress.js";

type PublisherRelease1212 = Readonly<{
  sourceCommit: string;
  imageDigest: string;
}>;

type ReleaseHost = {
  /** A fresh frozen copy of the approval from the independent release verifier. */
  readonly approvedRelease: PublisherRelease1212;
  /** Check live image admission on every call. Return the same frozen record until revoked. */
  readonly readVerifiedRelease: () => PublisherRelease1212 & Readonly<{ imageRoot: string }>;
  readonly imageRoot: string;
  readonly signal: AbortSignal;
  readonly assertCurrent: () => void;
};

export type PublisherHost1212 = ReleaseHost & {
  readonly owner: ManagedTaskPublisherOwner;
  readonly mode?: never;
};

export type PromptDeployment = ReleaseHost & {
  readonly sourceDigest: string;
  readonly reportFailure: ReturnType<ManagedTaskPublisherOwner>["reportFailure"];
  readonly webhook?: ManagedTaskWebhookTransport;
  readonly owner?: never;
};

/** A fresh host request to start paused. It cannot carry a publisher owner. */
export type PromptHost = Readonly<{
  mode: "prompt";
  deployment: PromptDeployment;
  policy: Readonly<{ enabled: true; agentId: string; sessionKey: string }>;
  intent: Readonly<{
    idempotencyKey: string;
    profileId: string;
    agentId: string;
    sessionKey: string;
  }>;
  bindEnrolled: (
    deployment: PromptDeployment,
    provider: Readonly<{ currentEnrollment(): unknown }>,
  ) => Readonly<{ host: PublisherHost1212; close: () => void }>;
  owner?: never;
}>;

export declare function runPublisherDeploymentHost1212(
  host: PublisherHost1212 | PromptHost,
): Promise<void>;
