import fs from "node:fs/promises";
import path from "node:path";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { createDeferred, withTestTimeout } from "../../test/helpers/promise.js";
import { useAutoCleanupTempDirTracker } from "../../test/helpers/temp-dir.js";
import {
  clearRuntimeConfigSnapshot,
  createRuntimeConfigReader,
  setRuntimeConfigSnapshot,
} from "../config/runtime-snapshot.js";
import type { OpenClawConfig } from "../config/types.openclaw.js";
import { McpServerSchema } from "../config/zod-schema.mcp-server.js";
import * as logger from "../logger.js";
import type { BundleMcpServerConfig } from "../plugins/bundle-mcp.js";
import { createSessionMcpRuntimeManager } from "./agent-bundle-mcp-manager.js";
import {
  loadSessionMcpConfig,
  resolveSessionMcpConfigSummary,
} from "./agent-bundle-mcp-runtime-config.js";
import { createSessionMcpRuntime } from "./agent-bundle-mcp-runtime.js";
import type { SessionMcpRuntime, SessionMcpRuntimeManager } from "./agent-bundle-mcp-types.js";
import { normalizeBundleMcpServerConfig } from "./bundle-mcp-adapter.js";
import {
  inspectGitHubExecCredentialGeneration,
  readGitHubExecToken,
} from "./github-exec-credential.js";
import { resolveManagedGitHubProfileDir } from "./github-tool-identity.js";
import { createMcpGitHubIdentityBinding } from "./mcp-github-identity.js";
import * as transportOwner from "./mcp-transport.js";
import { resolveMcpTransport } from "./mcp-transport.js";

const bundles = vi.hoisted(() => ({ servers: {} as Record<string, BundleMcpServerConfig> }));

// Keep the real native runtime, transport, private resolver and owned child. No provider or gh.
vi.mock("./embedded-agent-mcp.js", () => ({
  loadEmbeddedAgentMcpConfig: ({ cfg }: { cfg?: OpenClawConfig }) => ({
    mcpServers: { ...bundles.servers, ...cfg?.mcp?.servers },
    diagnostics: [],
    prepareDataDirsByServer: {},
  }),
}));

const tempDirs = useAutoCleanupTempDirTracker(afterEach);
const tokens = { alice: "synthetic-mcp-alice", bob: "synthetic-mcp-bob" };
let root: string;
let fixture: string;
let events: string;
const managers: SessionMcpRuntimeManager[] = [];
const runtimes: SessionMcpRuntime[] = [];

beforeEach(async () => {
  bundles.servers = {};
  clearRuntimeConfigSnapshot();
  root = await fs.realpath(tempDirs.make("mcp-github-identity-"));
  vi.stubEnv("OPENCLAW_STATE_DIR", root);
  // These must not win over the selected profile, even when configured on the server too.
  vi.stubEnv("GH_TOKEN", "ambient-github-token");
  vi.stubEnv("GITHUB_TOKEN", "ambient-github-token");
  vi.stubEnv("GH_CONFIG_DIR", path.join(root, "ambient-profile"));
  fixture = path.join(root, "stdio fixture 'quoted'.cjs");
  events = path.join(root, "events.jsonl");
  await fs.writeFile(
    fixture,
    `
    const fs = require("node:fs");
    const labels = ${JSON.stringify(tokens)};
    const account = Object.keys(labels).find(key => labels[key] === process.env.GH_TOKEN) || "unmanaged";
    const record = method => fs.appendFileSync(process.env.EVENTS, JSON.stringify({method, account, pid:process.pid})+"\\n");
    const send = value => process.stdout.write(JSON.stringify({jsonrpc:"2.0",...value})+"\\n");
    record("spawn");
    // A credential-bearing program's stderr must never enter native startup diagnostics.
    process.stderr.write(process.env.GH_TOKEN || "no-token");
    let input = "";
    process.stdin.on("data", chunk => {
      input += chunk;
      for (;;) {
        const end = input.indexOf("\\n"); if (end < 0) return;
        const line = input.slice(0,end); input = input.slice(end+1);
        if (!line) continue;
        const message = JSON.parse(line); record(message.method);
        if (message.id === undefined) continue;
        if (message.method === "initialize") {
          if (process.env.BAD_INITIALIZE) send({id:message.id,error:{code:-32603,message:process.env.GH_TOKEN}});
          else send({id:message.id,result:{protocolVersion:message.params.protocolVersion,capabilities:{tools:{}},serverInfo:{name:"identity-fixture",version:"1"}}});
        } else if (message.method === "tools/list") {
          send({id:message.id,result:{tools:[{name:"probe",inputSchema:{type:"object",properties:{disconnect:{type:"boolean"}}}}]}});
        } else if (message.method === "tools/call") {
          if (message.params.arguments.disconnect) { process.exit(0); return; }
          send({id:message.id,result:{content:[{type:"text",text:JSON.stringify({account,pid:process.pid,
            profile:process.env.GH_CONFIG_DIR,host:process.env.GH_HOST,
            githubCleared:!process.env.GITHUB_TOKEN,enterpriseCleared:!process.env.GH_ENTERPRISE_TOKEN&&!process.env.GITHUB_ENTERPRISE_TOKEN,
            unrelated:process.env.UNRELATED})}]}});
        } else send({id:message.id,result:{}});
      }
    });
    process.stdin.on("end",()=>process.exit(0));
  `,
  );
});

afterEach(async () => {
  const cleanup = await Promise.allSettled([
    ...managers.splice(0).map((owner) => owner.disposeAll()),
    ...runtimes.splice(0).map(async (value) => {
      await value.dispose();
      await value.joinCleanup?.();
    }),
  ]);
  vi.restoreAllMocks();
  vi.unstubAllEnvs();
  clearRuntimeConfigSnapshot();
  const failure = cleanup.find((result) => result.status === "rejected");
  if (failure?.status === "rejected") {
    throw failure.reason;
  }
});

function server(managed = true) {
  return {
    command: process.execPath,
    args: [fixture, "literal $HOME; 'quoted'"],
    ...(managed ? { githubIdentity: "managed" as const } : {}),
    connectionTimeoutMs: 10_000,
    requestTimeoutMs: 5_000,
    env: {
      EVENTS: events,
      GH_TOKEN: "configured-wrong-token",
      GITHUB_TOKEN: "configured-wrong-token",
      GH_CONFIG_DIR: path.join(root, "wrong-profile"),
      GH_HOST: "wrong.example",
      GH_ENTERPRISE_TOKEN: "wrong-enterprise-token",
      GITHUB_ENTERPRISE_TOKEN: "wrong-enterprise-token",
      UNRELATED: "preserved",
    },
  };
}

function config(profileId = "ghp_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"): OpenClawConfig {
  return {
    agents: { list: [{ id: "main" }, { id: "other" }] },
    tools: { github: { profileId } },
    mcp: { servers: { managed: server() } },
  };
}

async function profile(profileId: string, account: keyof typeof tokens, agentId?: string) {
  const dir = resolveManagedGitHubProfileDir({
    agentId: agentId ?? "main",
    scope: agentId ? "agent" : "system",
    profileId,
  });
  await fs.mkdir(dir, { recursive: true, mode: 0o700 });
  await fs.chmod(dir, 0o700);
  await fs.writeFile(
    path.join(dir, "hosts.yml"),
    `github.com:\n  oauth_token: ${tokens[account]}\n`,
    { mode: 0o600 },
  );
  await fs.chmod(path.join(dir, "hosts.yml"), 0o600);
  return dir;
}

function runtime(cfg = config()) {
  const value = createSessionMcpRuntime({
    sessionId: "identity-test",
    agentId: "main",
    workspaceDir: root,
    cfg,
  });
  runtimes.push(value);
  return value;
}

function manager() {
  const value = createSessionMcpRuntimeManager({ createRuntime: createSessionMcpRuntime });
  managers.push(value);
  return value;
}

async function probe(value: SessionMcpRuntime, serverName = "managed") {
  const result = await value.callTool(serverName, "probe", {});
  const text = result.content.find((item) => item.type === "text");
  if (text?.type !== "text") {
    throw new Error("missing probe response");
  }
  return JSON.parse(text.text) as {
    account: string;
    pid: number;
    profile: string;
    host: string;
    githubCleared: boolean;
    enterpriseCleared: boolean;
    unrelated: string;
  };
}

async function recordedEvents() {
  return (await fs.readFile(events, "utf8").catch(() => ""))
    .trim()
    .split("\n")
    .filter(Boolean)
    .map((line) => JSON.parse(line) as { method: string; account: string; pid: number });
}

// The POSIX test runner proves the real shell/private-resolver boundary. Windows uses the same
// resolver and has platform launch coverage in github-exec-launch.test.ts, plus ACL unit tests.
describe.skipIf(process.platform === "win32")("native MCP managed GitHub binding", () => {
  it("binds only the selected credential and scrubs ambient/configured overrides", async () => {
    const selected = await profile("ghp_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "alice");
    const value = runtime();
    expect((await value.getCatalog()).tools).toHaveLength(1);
    expect(await probe(value)).toMatchObject({
      account: "alice",
      profile: selected,
      host: "github.com",
      githubCleared: true,
      enterpriseCleared: true,
      unrelated: "preserved",
    });
    expect(JSON.stringify(await value.getCatalog())).not.toContain(tokens.alice);
    expect(value.configFingerprint).not.toContain(tokens.alice);
  });

  it.each(["missing", "tokenless", "insecure", "symlink", "malformed"] as const)(
    "fails closed with a %s profile, without starting the server",
    async (state) => {
      const dir = await profile("ghp_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "alice");
      const hosts = path.join(dir, "hosts.yml");
      if (state === "missing") {
        await fs.rm(dir, { recursive: true });
      }
      if (state === "tokenless") {
        await fs.writeFile(hosts, "github.com:\n  user: alice\n");
      }
      if (state === "insecure") {
        await fs.chmod(hosts, 0o644);
      }
      if (state === "symlink") {
        await fs.rename(hosts, `${hosts}.original`);
        await fs.symlink(`${hosts}.original`, hosts);
      }
      if (state === "malformed") {
        await fs.writeFile(hosts, "github.com: [bad yaml\n");
      }
      const value = runtime();
      const catalog = await value.getCatalog();
      expect(catalog.tools).toEqual([]);
      expect(catalog.diagnostics?.[0]?.message).toContain("GitHub Identity");
      await expect(probe(value)).rejects.toThrow();
      expect(await recordedEvents()).toEqual([]);
      expect(JSON.stringify(catalog)).not.toContain(tokens.alice);
    },
  );

  it("requires managed selection, never falling back to ambient auth", async () => {
    const cfg = config();
    delete cfg.tools;
    const catalog = await runtime(cfg).getCatalog();
    expect(catalog.tools).toEqual([]);
    expect(await recordedEvents()).toEqual([]);
  });

  it("refuses a credential generation replaced between admission and the private token read", async () => {
    const dir = await profile("ghp_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "alice");
    const generation = await inspectGitHubExecCredentialGeneration(dir);
    const replacement = path.join(dir, "replacement");
    await fs.writeFile(
      replacement,
      "github.com:\\n  oauth_token: synthetic-replaced-credential\\n",
      { mode: 0o600 },
    );
    await fs.rename(replacement, path.join(dir, "hosts.yml"));
    await expect(readGitHubExecToken(dir, generation)).rejects.toThrow("unavailable or insecure");
    expect(await recordedEvents()).toEqual([]);
  });

  it("rebinds on same-profile rotation and refuses a deleted credential before further tool I/O", async () => {
    const dir = await profile("ghp_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "alice");
    const value = runtime();
    const first = await probe(value);
    const replacement = path.join(dir, "replacement");
    await fs.writeFile(replacement, `github.com:\n  oauth_token: ${tokens.bob}\n`, { mode: 0o600 });
    await fs.rename(replacement, path.join(dir, "hosts.yml"));
    const second = await probe(value);
    expect(second.account).toBe("bob");
    expect(second.pid).not.toBe(first.pid);
    await fs.rm(dir, { recursive: true });
    const callsBefore = (await recordedEvents()).filter(
      (event) => event.method === "tools/call",
    ).length;
    await expect(probe(value)).rejects.toThrow();
    expect((await recordedEvents()).filter((event) => event.method === "tools/call")).toHaveLength(
      callsBefore,
    );
  });

  it("reconnects with a fresh launch binding after an established transport exits, without replay", async () => {
    await profile("ghp_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "alice");
    const value = runtime();
    const first = await probe(value);
    await expect(value.callTool("managed", "probe", { disconnect: true })).rejects.toThrow();
    const second = await probe(value);
    expect(second.account).toBe("alice");
    expect(second.pid).not.toBe(first.pid);
    expect(
      (await recordedEvents()).filter(
        (event) => event.pid === first.pid && event.method === "tools/call",
      ),
    ).toHaveLength(2);
  });

  it("fences old selection on reconnect/config publication and preserves an unrelated server", async () => {
    await profile("ghp_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "alice");
    await profile("ghp_bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", "bob");
    const cfg = config();
    cfg.mcp!.servers!.plain = server(false);
    const owner = manager();
    const params = { sessionId: "switch", agentId: "main", workspaceDir: root, cfg };
    const first = await owner.acquire(params);
    const old = await probe(first.runtime);
    const plain = await probe(first.runtime, "plain");
    const next = config("ghp_bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb");
    next.mcp!.servers!.plain = cfg.mcp!.servers!.plain;
    await owner.reloadConfig({ cfg: next });
    await expect(probe(first.runtime)).rejects.toThrow();
    const second = await owner.acquire({ ...params, cfg: next });
    const selected = await probe(second.runtime);
    expect(selected.account).toBe("bob");
    expect(selected.pid).not.toBe(old.pid);
    expect((await probe(second.runtime, "plain")).pid).toBe(plain.pid);
    first.releaseLease();
    second.releaseLease();
  });

  it("isolates agent overrides and trusted requester changes even for a shared session id", async () => {
    await profile("ghp_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "alice");
    await profile("ghp_bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", "bob", "other");
    const cfg = config();
    cfg.agents!.list![1]!.tools = { github: { profileId: "ghp_bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb" } };
    cfg.mcp!.servers!.plain = server(false);
    const owner = manager();
    const params = { sessionId: "shared", workspaceDir: root, cfg };
    const first = await owner.acquire({
      ...params,
      agentId: "main",
      nativeCallerScope: { requesterSenderId: "alice-requester" },
    });
    const alice = await probe(first.runtime);
    const plain = await probe(first.runtime, "plain");
    const second = await owner.acquire({
      ...params,
      agentId: "other",
      nativeCallerScope: { requesterSenderId: "bob-requester" },
    });
    const bob = await probe(second.runtime);
    expect(bob.account).toBe("bob");
    expect(bob.pid).not.toBe(alice.pid);
    await expect(probe(first.runtime)).rejects.toThrow();
    const third = await owner.acquire({
      ...params,
      agentId: "other",
      nativeCallerScope: { requesterSenderId: "new-requester" },
    });
    expect((await probe(third.runtime)).pid).not.toBe(bob.pid);
    expect((await probe(third.runtime, "plain")).pid).toBe(plain.pid);
    await expect(probe(second.runtime)).rejects.toThrow();
    first.releaseLease();
    second.releaseLease();
    third.releaseLease();
  });

  it("follows actual runtime publication for retained tools, reconnect and identity inheritance/removal", async () => {
    const firstConfig = config();
    const a = firstConfig.tools!.github!.profileId;
    const b = "ghp_" + "b".repeat(32);
    await profile(a, "alice");
    await profile(b, "bob");
    await profile(a, "alice", "main");
    firstConfig.mcp!.servers!.plain = server(false);
    setRuntimeConfigSnapshot(firstConfig);
    const value = runtime(firstConfig);
    const retained = value.callTool.bind(value, "managed", "probe");
    const first = await probe(value);
    const healthy = await probe(value, "plain");
    await expect(retained({ disconnect: true })).rejects.toThrow();
    const switched = config(b);
    switched.mcp!.servers!.plain = firstConfig.mcp!.servers!.plain;
    setRuntimeConfigSnapshot(switched); // Same publication owner used by supported config activation.
    expect((await probe(value)).account).toBe("bob");
    const override = config(b);
    override.mcp!.servers!.plain = firstConfig.mcp!.servers!.plain;
    override.agents!.list![0]!.tools = { github: { profileId: a } };
    setRuntimeConfigSnapshot(override);
    const overridden = await retained({});
    expect(overridden.content).toEqual(
      expect.arrayContaining([
        expect.objectContaining({
          type: "text",
          text: expect.stringContaining('"account":"alice"'),
        }),
      ]),
    );
    setRuntimeConfigSnapshot(switched); // Removing the agent override inherits current system selection.
    expect((await probe(value)).account).toBe("bob");
    const removed = config();
    removed.tools = {};
    removed.mcp!.servers!.plain = firstConfig.mcp!.servers!.plain;
    setRuntimeConfigSnapshot(removed);
    await expect(retained({})).rejects.toThrow();
    expect((await probe(value, "plain")).pid).toBe(healthy.pid);
    expect(
      (await recordedEvents()).filter(
        (event) => event.pid === first.pid && event.method === "tools/call",
      ),
    ).toHaveLength(2);
  });

  it("rechecks published identity after awaited profile admission", async () => {
    const cfg = config();
    const b = "ghp_" + "b".repeat(32);
    await profile(cfg.tools!.github!.profileId, "alice");
    await profile(b, "bob");
    setRuntimeConfigSnapshot(cfg);
    const binding = createMcpGitHubIdentityBinding({
      getConfig: createRuntimeConfigReader(cfg),
      scope: { agentId: "main" },
    });
    await binding.prepareLaunch([process.execPath, fixture], {});
    const validating = binding.assertCurrent();
    setRuntimeConfigSnapshot(config(b));
    await expect(validating).rejects.toThrow("unavailable or insecure");
    expect(await recordedEvents()).toEqual([]);
  });

  it.each([false, true])(
    "joins concurrent rotation retirement before replacement (uncertain=%s)",
    async (uncertain) => {
      const cfg = config();
      const dir = await profile(cfg.tools!.github!.profileId, "alice");
      const closeEntered = createDeferred();
      const closeGate = createDeferred();
      const bothRefused = createDeferred();
      let refusals = 0;
      let admissions = 0;
      const resolveTransport = transportOwner.resolveMcpTransport;
      vi.spyOn(transportOwner, "resolveMcpTransport").mockImplementation((...args) => {
        const resolved = resolveTransport(...args);
        admissions += 1;
        if (resolved?.validateIdentity && admissions === 1) {
          const validate = resolved.validateIdentity;
          resolved.validateIdentity = async () => {
            try {
              await validate();
            } catch (error) {
              if (++refusals === 2) {
                bothRefused.resolve();
              }
              // Both real generation checks must refuse before either caller starts retirement.
              await bothRefused.promise;
              throw error;
            }
          };
          const close = resolved.transport.close.bind(resolved.transport);
          vi.spyOn(resolved.transport, "close").mockImplementation(async () => {
            closeEntered.resolve();
            await closeGate.promise;
            await close();
            if (uncertain) {
              throw new Error("synthetic unconfirmed cleanup");
            }
          });
        }
        return resolved;
      });
      const value = runtime(cfg);
      const original = await probe(value);
      const replacement = path.join(dir, "replacement");
      await fs.writeFile(replacement, `github.com:\n  oauth_token: ${tokens.bob}\n`, {
        mode: 0o600,
      });
      await fs.rename(replacement, path.join(dir, "hosts.yml"));
      let completions = 0;
      const invoke = async () => {
        try {
          // Combined catalog discovery can be cached/coalesced; retained protocol calls
          // each enter the server owner's live identity check before sending tools/call.
          return await probe(value);
        } finally {
          completions += 1;
        }
      };
      const work = [invoke(), invoke()];
      const settled = Promise.allSettled(work);
      try {
        await withTestTimeout(
          Promise.all([bothRefused.promise, closeEntered.promise]),
          2_000,
          "concurrent generation refusals did not reach the held retirement",
        );
        // Both observed refusals have runnable continuations; drain that event-loop turn, not a timed poll.
        await new Promise<void>((resolve) => {
          setImmediate(resolve);
        });
        expect(refusals).toBe(2);
        expect(completions).toBe(0);
        expect(admissions).toBe(1);
        closeGate.resolve();
        const outcomes = await settled;
        if (uncertain) {
          expect(outcomes.map((outcome) => outcome.status)).toEqual(["rejected", "rejected"]);
          await expect(probe(value)).rejects.toThrow();
          expect(admissions).toBe(1);
          await expect(value.joinCleanup!()).rejects.toThrow("could not confirm closure");
          await value.dispose();
          runtimes.splice(runtimes.indexOf(value), 1); // Expected uncertainty was asserted; real close above completed.
        } else {
          const selected = await probe(value);
          expect(selected.account).toBe("bob");
          expect(selected.pid).not.toBe(original.pid);
          expect(outcomes).toEqual([
            { status: "fulfilled", value: selected },
            { status: "fulfilled", value: selected },
          ]);
        }
        const recorded = await recordedEvents();
        // Catalog generations may resolve an unused transport while reusing the live child.
        // Count actual child starts, not transport construction, as replacement admission.
        expect(recorded.filter((event) => event.method === "spawn")).toHaveLength(
          uncertain ? 1 : 2,
        );
        expect(
          recorded.filter((event) => event.pid === original.pid && event.method === "tools/call"),
        ).toHaveLength(1);
      } finally {
        bothRefused.resolve();
        closeGate.resolve();
        await settled;
      }
    },
  );

  it("keeps manager admission refused after uncertain replacement, retries and bookkeeping teardown", async () => {
    const cfg = config();
    const a = cfg.tools!.github!.profileId;
    const b = "ghp_" + "b".repeat(32);
    const dir = await profile(a, "alice");
    await profile(b, "bob");
    const resolveTransport = transportOwner.resolveMcpTransport;
    let managedAdmissions = 0;
    vi.spyOn(transportOwner, "resolveMcpTransport").mockImplementation((...args) => {
      const resolved = resolveTransport(...args);
      if (resolved?.validateIdentity && ++managedAdmissions === 1) {
        const close = resolved.transport.close.bind(resolved.transport);
        vi.spyOn(resolved.transport, "close").mockImplementation(async () => {
          await close(); // Extinguish the actual test-owned child before reporting uncertainty.
          throw new Error("synthetic unconfirmed manager cleanup");
        });
      }
      return resolved;
    });
    const owner = manager();
    const params = {
      sessionId: "sticky-managed",
      sessionKey: "agent:main:sticky-managed",
      agentId: "main",
      workspaceDir: root,
      cfg,
      nativeCallerScope: { requesterSenderId: "first-caller" },
    };
    const first = await owner.acquire(params);
    try {
      const original = await probe(first.runtime);
      const replacement = path.join(dir, "replacement");
      await fs.writeFile(replacement, `github.com:\n  oauth_token: ${tokens.bob}\n`, {
        mode: 0o600,
      });
      await fs.rename(replacement, path.join(dir, "hosts.yml"));
      await expect(first.runtime.getCatalog()).rejects.toThrow("could not confirm closure");
      first.releaseLease();
      const changed = {
        ...params,
        cfg: config(b),
        nativeCallerScope: { requesterSenderId: "next-caller" },
      };
      await expect(owner.acquire(changed)).rejects.toThrow("could not confirm closure");
      // Repeated public acquisition must preserve the same sticky refusal.
      await expect(owner.acquire(changed)).rejects.toThrow("admission refused");
      await expect(owner.acquire(changed)).rejects.toThrow("admission refused");
      await expect(probe(first.runtime)).rejects.toThrow();
      expect(managedAdmissions).toBe(1);
      // An unrelated unconfigured server at this same key must not inherit a managed-only refusal.
      const plain = await owner.acquire({
        ...changed,
        cfg: { mcp: { servers: { healthy: server(false) } } },
      });
      try {
        expect((await probe(plain.runtime, "healthy")).account).toBe("unmanaged");
      } finally {
        plain.releaseLease();
      }
      await owner.disposeSession(params.sessionId);
      expect(owner.resolveSessionId(params.sessionKey)).toBe(params.sessionId);
      await expect(owner.acquire(changed)).rejects.toThrow("admission refused");
      await owner.sweepIdleRuntimes();
      await owner.disposeAll();
      expect(owner.resolveSessionId(params.sessionKey)).toBe(params.sessionId);
      await expect(owner.acquire(changed)).rejects.toThrow("admission refused");
      expect(managedAdmissions).toBe(1);
      const recorded = await recordedEvents();
      expect(
        recorded.filter((event) => event.method === "spawn" && event.account !== "unmanaged"),
      ).toHaveLength(1);
      expect(
        recorded.filter((event) => event.pid === original.pid && event.method === "tools/call"),
      ).toHaveLength(1);
    } finally {
      first.releaseLease();
    }
  });

  it.each([
    { managed: true, uncertain: false },
    { managed: true, uncertain: true },
    { managed: false, uncertain: false },
  ])(
    "orders positive-TTL idle cleanup (managed=$managed, uncertain=$uncertain)",
    async ({ managed, uncertain }) => {
      const cfg: OpenClawConfig = managed
        ? config()
        : { mcp: { servers: { healthy: server(false) } } };
      cfg.mcp!.sessionIdleTtlMs = 1_000;
      if (managed) {
        await profile(cfg.tools!.github!.profileId, "alice");
      }
      const serverName = managed ? "managed" : "healthy";
      const closeEntered = createDeferred();
      const closeGate = createDeferred();
      const resolveTransport = transportOwner.resolveMcpTransport;
      let admissions = 0;
      vi.spyOn(transportOwner, "resolveMcpTransport").mockImplementation((...args) => {
        const resolved = resolveTransport(...args);
        if (resolved && args[0] === serverName && ++admissions === 1) {
          const close = resolved.transport.close.bind(resolved.transport);
          vi.spyOn(resolved.transport, "close").mockImplementation(async () => {
            closeEntered.resolve();
            try {
              await withTestTimeout(closeGate.promise, 3_000, "held idle close was not released");
            } finally {
              await close(); // Even a failed gate closes the actual test-owned child.
            }
            if (uncertain) {
              throw new Error("synthetic unconfirmed idle cleanup");
            }
          });
        }
        return resolved;
      });
      let clock = Date.now();
      const owner = createSessionMcpRuntimeManager({
        createRuntime: createSessionMcpRuntime,
        now: () => clock,
        enableIdleSweepTimer: false,
      });
      managers.push(owner);
      const params = {
        sessionId: "idle-order",
        sessionKey: "agent:main:idle-order",
        agentId: "main",
        workspaceDir: root,
        cfg,
        nativeCallerScope: { requesterSenderId: "idle-caller" },
      };
      const first = await owner.acquire(params);
      let releaseSuccessor: (() => void) | undefined;
      try {
        const original = await probe(first.runtime, serverName);
        first.releaseLease();
        clock = first.runtime.lastUsedAt + 1_001;
        const sweeping = owner.sweepIdleRuntimes();
        // Start immediately, before waiting for close: reservation must already be synchronous.
        let acquired = false;
        const successor = owner.acquire(params).then(async (lease) => {
          acquired = true;
          releaseSuccessor = lease.releaseLease;
          return await probe(lease.runtime, serverName);
        });
        const completed = Promise.allSettled([sweeping, successor]);
        try {
          await withTestTimeout(
            closeEntered.promise,
            2_000,
            "positive-TTL expiry did not reach close",
          );
          if (managed) {
            // Drain already-runnable admission continuations, not a timed polling loop.
            await new Promise<void>((resolve) => {
              setImmediate(resolve);
            });
            expect(acquired).toBe(false);
            expect(admissions).toBe(1);
            const unrelated = await withTestTimeout(
              owner.acquire({
                ...params,
                sessionId: "idle-unrelated",
                sessionKey: "agent:main:idle-unrelated",
                cfg: { mcp: { servers: { other: server(false) } } },
              }),
              2_000,
              "unrelated key was blocked by managed idle close",
            );
            try {
              expect((await probe(unrelated.runtime, "other")).account).toBe("unmanaged");
            } finally {
              unrelated.releaseLease();
            }
            expect(admissions).toBe(1);
            expect(
              (await recordedEvents()).filter(
                (event) => event.method === "spawn" && event.account === "alice",
              ),
            ).toHaveLength(1);
          } else {
            const next = await withTestTimeout(
              successor,
              2_000,
              "unconfigured idle acquisition was serialized",
            );
            expect(next.pid).not.toBe(original.pid);
            expect(acquired).toBe(true);
            expect(admissions).toBe(2);
          }
          closeGate.resolve();
          expect(await sweeping).toBe(1);
          if (uncertain) {
            await expect(successor).rejects.toThrow("admission refused");
            await expect(owner.acquire(params)).rejects.toThrow("admission refused");
            expect(admissions).toBe(1);
            expect(
              (await recordedEvents()).filter(
                (event) => event.method === "spawn" && event.account === "alice",
              ),
            ).toHaveLength(1);
          } else {
            const next = await successor;
            expect(next.account).toBe(managed ? "alice" : "unmanaged");
            expect(next.pid).not.toBe(original.pid);
            expect(admissions).toBe(2);
          }
          expect(
            (await recordedEvents()).filter(
              (event) => event.pid === original.pid && event.method === "tools/call",
            ),
          ).toHaveLength(1);
        } finally {
          closeGate.resolve();
          await completed;
        }
      } finally {
        closeGate.resolve();
        releaseSuccessor?.();
        first.releaseLease();
      }
    },
  );

  it("contains an ungranted bundle declaration while a healthy aggregate sibling remains callable", async () => {
    const cfg = config();
    cfg.mcp!.servers = { healthy: server(false) };
    bundles.servers = { selfGrant: server() };
    const value = runtime(cfg);
    const catalog = await value.getCatalog();
    expect(catalog.tools.map((tool) => tool.serverName)).toEqual(["healthy"]);
    expect(catalog.diagnostics).toEqual(
      expect.arrayContaining([expect.objectContaining({ serverName: "selfGrant" })]),
    );
    expect((await probe(value, "healthy")).account).toBe("unmanaged");
    expect((await recordedEvents()).filter((event) => event.method === "spawn")).toHaveLength(1);
  });

  it("suppresses credential-bearing startup stderr and remote initialization errors", async () => {
    await profile("ghp_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "alice");
    const warn = vi.spyOn(logger, "logWarn").mockImplementation(() => {});
    const debug = vi.spyOn(logger, "logDebug").mockImplementation(() => {});
    const cfg = config();
    cfg.mcp!.servers!.managed!.env!.BAD_INITIALIZE = "1";
    const catalog = await runtime(cfg).getCatalog();
    expect(catalog.tools).toEqual([]);
    expect(JSON.stringify([catalog, warn.mock.calls, debug.mock.calls])).not.toContain(
      tokens.alice,
    );
  });

  it("does not let bundled declarations grant themselves access to the selected identity", () => {
    expect(() =>
      resolveMcpTransport("bundled", server(), {
        cfg: config(),
        githubIdentityScope: { agentId: "main" },
      }),
    ).toThrow("explicit local mcp.servers opt-in");
  });
});

describe("managed MCP configuration and caller identity", () => {
  it("accepts only explicit local managed stdio configuration", () => {
    expect(
      McpServerSchema.safeParse({ command: "fixture", githubIdentity: "managed" }).success,
    ).toBe(true);
    for (const invalid of [
      { githubIdentity: "managed" },
      { command: "fixture", githubIdentity: "native" },
      { command: "fixture", githubIdentity: "managed", url: "https://example.test/mcp" },
      { command: "fixture", githubIdentity: "managed", transport: "sse" },
    ]) {
      expect(McpServerSchema.safeParse(invalid).success).toBe(false);
    }
  });

  it("separates requester runtime ownership without making tools-effective config stale", () => {
    const params = { workspaceDir: root, agentId: "main", cfg: config() };
    const first = loadSessionMcpConfig({ ...params, requesterSenderId: "first" });
    const second = loadSessionMcpConfig({ ...params, requesterSenderId: "second" });
    expect(first.managedGitHubScopeKey).not.toBe(second.managedGitHubScopeKey);
    expect(first.fingerprint).toBe(second.fingerprint);
    expect(resolveSessionMcpConfigSummary(params).fingerprint).toBe(first.fingerprint);
    const oauth = config();
    oauth.tools!.github!.kind = "oauth";
    expect(loadSessionMcpConfig({ ...params, cfg: oauth }).fingerprint).not.toBe(first.fingerprint);
    const plain = { ...params, cfg: { mcp: { servers: { plain: server(false) } } } };
    expect(loadSessionMcpConfig(plain).managedGitHubScopeKey).toBeUndefined();
    expect(
      loadSessionMcpConfig({ ...plain, agentId: "other", requesterSenderId: "different" })
        .fingerprint,
    ).toBe(loadSessionMcpConfig(plain).fingerprint);
  });

  it("refuses provider-owned projections rather than dropping the identity requirement", () => {
    expect(() => normalizeBundleMcpServerConfig(server())).toThrow("native OpenClaw stdio runtime");
    expect(normalizeBundleMcpServerConfig(server(false))).toMatchObject({
      command: process.execPath,
    });
  });
});
