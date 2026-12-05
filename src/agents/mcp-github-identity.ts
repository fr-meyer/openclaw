import type { OpenClawConfig } from "../config/types.openclaw.js";
import type {
  SessionMcpNativeCallerScope,
  SessionMcpRequesterScope,
} from "./agent-bundle-mcp-types.js";
import { resolveSessionAgentId } from "./agent-scope.js";
import {
  GITHUB_EXEC_CREDENTIAL_UNAVAILABLE,
  inspectGitHubExecCredentialGeneration,
} from "./github-exec-credential.js";
import { buildGitHubStdioLaunchArgv } from "./github-exec-launch.js";
import { prepareGitHubToolEnvironment, resolveGitHubToolIdentity } from "./github-tool-identity.js";

export type McpGitHubIdentityScope = {
  agentId?: string;
  sessionKey?: string;
  requesterSenderId?: string | null;
  agentAccountId?: string | null;
  messageChannel?: string | null;
  requesterScope?: SessionMcpRequesterScope;
  nativeCallerScope?: SessionMcpNativeCallerScope;
};

/** Selection stays with the existing GitHub owner; personal requester credentials are never used. */
function selectedIdentity(cfg: OpenClawConfig | undefined, scope: McpGitHubIdentityScope) {
  try {
    const config = cfg ?? {};
    const agentId = resolveSessionAgentId({
      config,
      agentId: scope.agentId,
      sessionKey: scope.sessionKey,
    });
    const environment = prepareGitHubToolEnvironment({ config, agentId });
    const selected = resolveGitHubToolIdentity({ config, agentId });
    const identity =
      selected.source === "system-detected"
        ? [selected.source]
        : [selected.source, selected.config.profileId, selected.config.kind];
    return { agentId, environment, identity };
  } catch {
    throw new Error(GITHUB_EXEC_CREDENTIAL_UNAVAILABLE);
  }
}

/** Non-secret facts only. Distinct callers must not share a credential-bearing process. */
export function mcpGitHubIdentityFingerprint(
  cfg: OpenClawConfig | undefined,
  scope: McpGitHubIdentityScope,
): string {
  const requester = scope.requesterScope ?? scope.nativeCallerScope ?? scope;
  const caller = [
    requester.requesterSenderId?.trim() ?? "",
    requester.agentAccountId?.trim() ?? "",
    requester.messageChannel?.trim() ?? "",
  ];
  let identity: ReturnType<typeof selectedIdentity>;
  try {
    identity = selectedIdentity(cfg, scope);
  } catch {
    // Admission failure belongs to this server, not its unrelated siblings' discovery.
    return JSON.stringify(["unavailable", scope.agentId, scope.sessionKey, ...caller]);
  }
  const { agentId, environment } = identity;
  return JSON.stringify([
    agentId,
    ...caller,
    identity.identity,
    environment.managedLocalIdentity,
    environment.localIdentityEnv,
  ]);
}

export type McpGitHubIdentityBinding = {
  prepareLaunch: (
    argv: string[],
    env: NodeJS.ProcessEnv,
  ) => Promise<{ argv: string[]; env: NodeJS.ProcessEnv }>;
  assertCurrent: () => Promise<void>;
  assertSelected: () => void;
};

/** Holds no token. The shared private exec resolver reads it only inside the launch bootstrap. */
export function createMcpGitHubIdentityBinding(params: {
  getConfig: () => OpenClawConfig | undefined;
  scope: McpGitHubIdentityScope;
  assertActive?: () => void;
}): McpGitHubIdentityBinding {
  let launch: { selection: string; profileDir: string; generation: string } | undefined;
  const selection = () => {
    params.assertActive?.();
    const cfg = params.getConfig();
    const { environment } = selectedIdentity(cfg, params.scope);
    const profileDir = environment.localIdentityEnv.GH_CONFIG_DIR;
    if (!environment.managedLocalIdentity || !profileDir) {
      throw new Error(GITHUB_EXEC_CREDENTIAL_UNAVAILABLE);
    }
    return { environment, profileDir, key: mcpGitHubIdentityFingerprint(cfg, params.scope) };
  };
  const assertSelected = () => {
    if (!launch || selection().key !== launch.selection) {
      throw new Error(GITHUB_EXEC_CREDENTIAL_UNAVAILABLE);
    }
  };
  const assertCurrent = async () => {
    const current = selection();
    if (
      !launch ||
      current.key !== launch.selection ||
      (await inspectGitHubExecCredentialGeneration(launch.profileDir)) !== launch.generation
    ) {
      throw new Error(GITHUB_EXEC_CREDENTIAL_UNAVAILABLE);
    }
    // Config publication / runtime retirement may cross the asynchronous filesystem inspection.
    if (selection().key !== launch.selection) {
      throw new Error(GITHUB_EXEC_CREDENTIAL_UNAVAILABLE);
    }
  };
  return {
    async prepareLaunch(argv, env) {
      const current = selection();
      const generation = await inspectGitHubExecCredentialGeneration(current.profileDir);
      launch = { selection: current.key, profileDir: current.profileDir, generation };
      await assertCurrent();
      const scrubbed = Object.fromEntries(
        Object.entries(env).filter(
          ([key]) =>
            ![
              "GH_TOKEN",
              "GITHUB_TOKEN",
              "GH_ENTERPRISE_TOKEN",
              "GITHUB_ENTERPRISE_TOKEN",
              "GH_CONFIG_DIR",
              "GH_HOST",
            ].includes(key.toUpperCase()),
        ),
      );
      return {
        argv: buildGitHubStdioLaunchArgv(argv, current.profileDir, generation),
        env: {
          ...scrubbed,
          ...current.environment.credentialScrubEnv,
          ...current.environment.localIdentityEnv,
          GH_TOKEN: "",
          GITHUB_TOKEN: "",
          GH_ENTERPRISE_TOKEN: "",
          GITHUB_ENTERPRISE_TOKEN: "",
          GH_HOST: "github.com",
          GH_PROMPT_DISABLED: "1",
        },
      };
    },
    assertCurrent,
    assertSelected,
  };
}
