import fs from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { afterEach, expect, test } from "vitest";
import { registerExecResultCollector, withExecRequestTurn } from "../infra/exec-request-context.js";
import { waitForExecScope } from "./bash-process-registry.js";
import { resetProcessRegistryForTests } from "./bash-process-registry.test-support.js";
import { createExecTool } from "./bash-tools.exec-run.js";
import { createProcessTool } from "./bash-tools.process.js";
import { acknowledgeInternalToolResult } from "./runtime/internal-hooks.js";

afterEach(resetProcessRegistryForTests);

function nodeCommand(source: string): string {
  const quote = (value: string) =>
    `'${value.replaceAll("'", process.platform === "win32" ? "''" : "'\\''")}'`;
  const command = `${quote(process.execPath)} -e ${quote(source)}`;
  return process.platform === "win32" ? `& ${command}` : command;
}

test.each([
  { label: "explicit background", args: { background: true } },
  { label: "elapsed yield window", args: { yieldMs: 10 } },
])("provides a usable structured follow-up route after $label", async ({ label, args }) => {
  const directory = await fs.realpath(await fs.mkdtemp(path.join(os.tmpdir(), "exec-followup-")));
  const releasePath = path.join(directory, "release");
  const scopeKey = `agent:main:followup-${label}`;
  const exec = createExecTool({
    host: "gateway",
    security: "full",
    ask: "off",
    allowBackground: true,
    notifyOnExit: false,
    timeoutSec: 5,
    scopeKey,
  });
  const processTool = createProcessTool({ scopeKey });
  // A parent-owned file releases the child only after the background result is observed.
  const command = nodeCommand(
    `const fs = require("node:fs"); const timer = setInterval(() => {
      if (fs.existsSync(${JSON.stringify(releasePath)})) {
        clearInterval(timer); process.stdout.write("FOLLOWUP_COMPLETE");
      }
    }, 10);`,
  );
  try {
    const started = await exec.execute("followup-start", { command, ...args });
    expect(started.details.status).toBe("running");
    if (started.details.status !== "running") {
      throw new Error("Expected a background process handle");
    }
    expect(started.details).toMatchObject({ followUp: expect.stringContaining("Use process") });
    const followUp = started.details.followUp;
    expect(followUp).toContain("poll");
    if (!followUp) {
      throw new Error("Expected a structured follow-up route");
    }
    expect(started.content).toContainEqual({
      type: "text",
      text: expect.stringContaining(followUp),
    });

    await fs.writeFile(releasePath, "release");
    await waitForExecScope(scopeKey);
    const completed = await processTool.execute("followup-poll", {
      action: "poll",
      sessionId: started.details.sessionId,
    });
    expect(completed.details).toMatchObject({
      status: "completed",
      sessionId: started.details.sessionId,
      aggregated: "FOLLOWUP_COMPLETE",
    });
  } finally {
    await fs.writeFile(releasePath, "release");
    await waitForExecScope(scopeKey);
    await fs.rm(directory, { recursive: true, force: true });
  }
});

test("does not advertise detached continuation when process is unavailable", async () => {
  const exec = createExecTool({
    host: "gateway",
    security: "full",
    ask: "off",
    processToolAvailabilityRef: { value: false },
    notifyOnExit: false,
  });
  const result = await exec.execute("followup-foreground", {
    command: nodeCommand('process.stdout.write("FOREGROUND_COMPLETE")'),
    background: true,
  });
  expect(result.details).toMatchObject({ status: "completed", aggregated: "FOREGROUND_COMPLETE" });
  expect(result.details).not.toHaveProperty("followUp");
});

type RequiredFixture = {
  collector: ReturnType<typeof registerExecResultCollector>;
  exec: ReturnType<typeof createExecTool>;
  processTool: ReturnType<typeof createProcessTool>;
  command: string;
  releaseAndJoin: () => Promise<void>;
};

async function withRequiredFixture<T>(
  label: string,
  run: (fixture: RequiredFixture) => Promise<T>,
): Promise<T> {
  const directory = await fs.realpath(await fs.mkdtemp(path.join(os.tmpdir(), "required-exec-")));
  const releasePath = path.join(directory, "release");
  const scopeKey = "agent:main:required-" + label;
  const identity = { runId: scopeKey, sessionId: scopeKey, sessionKey: scopeKey, agentId: "main" };
  const command = nodeCommand(
    'const fs = require("node:fs"); const timer = setInterval(() => {' +
      " if (fs.existsSync(" +
      JSON.stringify(releasePath) +
      ")) {" +
      ' clearInterval(timer); process.stdout.write("REQUIRED_DONE"); } }, 10);',
  );
  let collector: RequiredFixture["collector"] | undefined;
  const releaseAndJoin = async () => {
    await fs.writeFile(releasePath, "release");
    await waitForExecScope(scopeKey);
  };
  try {
    return await withExecRequestTurn({ identity }, async () => {
      collector = registerExecResultCollector();
      const exec = createExecTool({
        host: "gateway",
        security: "full",
        ask: "off",
        allowBackground: true,
        notifyOnExit: false,
        scopeKey,
        runId: identity.runId,
        sessionId: identity.sessionId,
      });
      const processTool = createProcessTool({ scopeKey });
      return await run({ collector, exec, processTool, command, releaseAndJoin });
    });
  } finally {
    try {
      await releaseAndJoin();
    } finally {
      for (const pending of collector?.pending() ?? []) {
        pending.abandon();
      }
      collector?.close();
      await fs.rm(directory, { recursive: true, force: true });
    }
  }
}

async function startRequired(fixture: RequiredFixture) {
  const result = await fixture.exec.execute("required-start", {
    command: fixture.command,
    awaitResults: true,
    timeoutSeconds: 0,
    yieldMs: 10,
  });
  expect(result.details.status).toBe("running");
  if (result.details.status !== "running") {
    throw new Error("Expected a required-result running handle");
  }
  acknowledgeInternalToolResult(result);
  expect(fixture.collector.pending()).toHaveLength(1);
  return { result, details: result.details };
}

test("explains mandatory terminal collection in a required running response", async () => {
  await withRequiredFixture("guidance", async (f) => {
    const { result, details } = await startRequired(f);
    await f.releaseAndJoin();
    const completed = await f.processTool.execute("required-poll", {
      action: "poll",
      sessionId: details.sessionId,
    });
    acknowledgeInternalToolResult(completed);

    const saysMandatoryTerminalPoll = (s: string) =>
      /\bterminal\b/i.test(s) && /\bpoll\b/i.test(s) && /required|must|before completi/i.test(s);
    const visible = result.content
      .flatMap((part) => (part.type === "text" ? [part.text] : []))
      .join(" ");
    expect(saysMandatoryTerminalPoll(visible)).toBe(true);
    expect(
      ("terminalResultRequired" in details && details.terminalResultRequired === true) ||
        saysMandatoryTerminalPoll(details.followUp ?? ""),
    ).toBe(true);
  });
});

test("refuses successful turn return with a delivered running handle still uncollected", async () => {
  await expect(
    withRequiredFixture("early-return", async (f) => {
      await startRequired(f);
      return "premature success";
    }),
  ).rejects.toThrow(/required exec results have not been collected/i);
});

test("the same exec turn can finish after terminal poll is delivered", async () => {
  await expect(
    withRequiredFixture("same-turn", async (f) => {
      const { details } = await startRequired(f);
      const running = await f.processTool.execute("running-poll", {
        action: "poll",
        sessionId: details.sessionId,
      });
      expect(running.details).toMatchObject({ status: "running", sessionId: details.sessionId });
      acknowledgeInternalToolResult(running);
      expect(f.collector.pending()).toHaveLength(1);

      await f.releaseAndJoin();
      const terminal = await f.processTool.execute("terminal-poll", {
        action: "poll",
        sessionId: details.sessionId,
      });
      expect(terminal.details).toMatchObject({
        status: "completed",
        sessionId: details.sessionId,
        aggregated: "REQUIRED_DONE",
      });
      expect(f.collector.pending()).toHaveLength(1);
      acknowledgeInternalToolResult(terminal);
      expect(f.collector.pending()).toHaveLength(0);
      return "same turn complete";
    }),
  ).resolves.toBe("same turn complete");
});

test("acknowledged terminal log is not the required terminal poll", async () => {
  await withRequiredFixture("poll-only", async (f) => {
    const { details } = await startRequired(f);
    await f.releaseAndJoin();
    const log = await f.processTool.execute("terminal-log", {
      action: "log",
      sessionId: details.sessionId,
    });
    expect(log.details).toMatchObject({ status: "completed", sessionId: details.sessionId });
    acknowledgeInternalToolResult(log);
    expect(f.collector.pending()).toHaveLength(1);
    const terminal = await f.processTool.execute("terminal-poll", {
      action: "poll",
      sessionId: details.sessionId,
    });
    acknowledgeInternalToolResult(terminal);
    expect(f.collector.pending()).toHaveLength(0);
  });
});
