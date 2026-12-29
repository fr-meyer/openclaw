import fs from "node:fs";
import path from "node:path";
import { DatabaseSync } from "node:sqlite";
import { expect, it } from "vitest";
import { SqliteBoardStore } from "../boards/sqlite-board-store.js";
import {
  captureDeletedAgentDatabaseFences,
  installDeletedAgentDatabaseFences,
} from "../infra/agent-database-readers.js";
import { listExistingAgentDatabaseTargets } from "../infra/session-sqlite-migration-readers.js";
import { withOpenClawAgentDatabaseReadOnly } from "../state/openclaw-agent-db-readonly.js";
import {
  closeOpenClawAgentDatabasesAsync,
  openOpenClawAgentDatabase,
} from "../state/openclaw-agent-db.js";
import { createOpenClawDatabaseMaintenanceScope } from "../state/openclaw-state-db-async-lifecycle.js";
import { resolveOpenClawStateSqlitePath } from "../state/openclaw-state-db.paths.js";
import { withOpenClawTestState } from "../test-utils/openclaw-test-state.js";
import { checkDoctorA2uiWidgetsPending, retireDoctorA2uiWidgets } from "./doctor-a2ui-widgets.js";
import { backupDoctorMigrationDatabases } from "./doctor-migration-backup.js";
import { sessionSqlFixture } from "./doctor-session-sqlite.sql.test-support.js";

it("backs up legacy widgets, retires A2UI, and preserves other retired renderers as readable source", async () => {
  await withOpenClawTestState({ scenario: "minimal" }, async (state) => {
    const sessionKey = "agent:main:dashboard:migration";
    const work = { sessionKey: "agent:work:dashboard:migration", agentId: "work" };
    const source = '<script>alert("source")</script>\nDiagram source';
    const registeredManifest = {
      contentOwner: "registered",
      registeredContentKind: "diagram",
      registeredInstanceId: "a".repeat(32),
      netOrigins: ["https://example.com"],
      tools: ["exec"],
      presentation: "full-bleed",
      heightMode: "auto",
      nameIdentity: { kind: "generated", source: "show_widget", key: "b".repeat(64) },
      unrelatedMetadata: "kept verbatim",
    };
    const maintenance = createOpenClawDatabaseMaintenanceScope({
      schemaMaintenance: true,
      assertOwnerCurrent: () => {},
    });
    try {
      await maintenance.run(async () => {
        const database = openOpenClawAgentDatabase({ agentId: "main", env: state.env });
        const databasePath = database.path;
        const directory = path.dirname(databasePath);
        const sql = sessionSqlFixture(database.db);
        sql`INSERT INTO session_nodes (session_key, current_session_id, entry_json, updated_at)
      VALUES (${sessionKey}, 'session-migration', '{"sessionId":"session-migration","updatedAt":1}', 1)`.run();
        sql`INSERT INTO board_tabs (session_key, tab_id, title, position, created_by, revision)
      VALUES (${sessionKey}, 'main', 'Main', 0, 'user', 0)`.run();
        // A prior Doctor run must not cause retirement to reuse an image without these widgets.
        await backupDoctorMigrationDatabases({
          env: state.env,
          pendingDatabasePaths: [databasePath],
          databasePaths: [databasePath],
        });
        const previousFiles = new Set(fs.readdirSync(directory));
        for (const [name, pluginKind, manifest, widgetSource] of [
          ["legacy-plugin", "canvas:a2ui", {}],
          [
            "legacy-registered",
            "canvas:retired",
            { contentOwner: "registered", registeredContentKind: "a2ui" },
          ],
          ["current-plugin", "test:chart", { contentOwner: "plugin" }],
          ["converted", "example:diagram", registeredManifest, source],
          ["converted-pre-owner", "example:legacy", {}, source],
        ] as const) {
          sql`INSERT INTO board_widgets
        (session_key, name, tab_id, content_kind, descriptor_json, sha256, revision, size_w, size_h, position, manifest, created_by, created_at, updated_at)
        VALUES (${sessionKey}, ${name}, 'main', 'plugin', ${JSON.stringify({ pluginKind, ...(widgetSource === undefined ? {} : { source: widgetSource, extra: "preserved" }) })}, 'hash', 1, 1, 1, 0, ${JSON.stringify(manifest)}, 'user', 1, 1)`.run();
        }
        sql`UPDATE board_widgets SET grant_state = 'granted', granted_sha = 'hash' WHERE name = 'converted'`.run();
        sql`INSERT INTO board_widgets
      (session_key, name, tab_id, content_kind, html, sha256, view_generation, revision, size_w, size_h, position, created_by, created_at, updated_at)
      VALUES (${sessionKey}, 'html', 'main', 'html', X'3C703E48656C6C6F3C2F703E', 'hash-html', ${"d".repeat(32)}, 1, 1, 1, 1, 'user', 1, 1)`.run();
        sql`INSERT INTO board_widgets
      (session_key, name, tab_id, content_kind, descriptor_json, sha256, revision, size_w, size_h, position, manifest, created_by, created_at, updated_at)
      VALUES (${sessionKey}, 'mcp-app', 'main', 'mcp-app', '{"serverId":"test","resourceUri":"ui://test"}', 'hash-mcp', 1, 1, 1, 2, ${JSON.stringify({ mcpAppInteractive: false, mcpAppInstanceId: "c".repeat(32) })}, 'user', 1, 1)`.run();
        const original = sql`SELECT * FROM board_widgets ORDER BY name`.all();
        const registeredOnly = openOpenClawAgentDatabase({ agentId: "work", env: state.env });
        const otherSql = sessionSqlFixture(registeredOnly.db);
        otherSql`INSERT INTO session_nodes (session_key, current_session_id, entry_json, updated_at)
          VALUES (${work.sessionKey}, 'session-work', '{"sessionId":"session-work","updatedAt":1}', 1)`.run();
        otherSql`INSERT INTO board_tabs (session_key, tab_id, title, position, created_by, revision)
          VALUES (${work.sessionKey}, 'main', 'Main', 0, 'user', 0)`.run();
        otherSql`INSERT INTO board_widgets
          (session_key, name, tab_id, content_kind, descriptor_json, sha256, revision, size_w, size_h, position, manifest, created_by, created_at, updated_at)
          VALUES (${work.sessionKey}, 'malformed-source', 'main', 'plugin', 'unparseable <source>', 'hash', 1, 1, 1, 0, ${JSON.stringify({ contentOwner: "registered" })}, 'user', 1, 1)`.run();
        await closeOpenClawAgentDatabasesAsync();

        const result = await retireDoctorA2uiWidgets({ cfg: {}, env: state.env });
        expect(result.warnings).toEqual([
          expect.stringContaining("Deleted 2 stored widget(s) after backup"),
          expect.stringContaining("Converted 3 other retired widget(s) to inert HTML"),
        ]);
        const backupNames = fs
          .readdirSync(directory)
          .filter(
            (name) =>
              name.startsWith(`${path.basename(databasePath)}.pre-startup-migration-`) &&
              name.endsWith(".bak") &&
              !previousFiles.has(name),
          );
        expect(backupNames).toHaveLength(1);
        const backupPath = path.join(directory, backupNames[0]!);
        expect(result.changes.some((change) => change.includes(backupPath))).toBe(true);
        using backup = new DatabaseSync(backupPath, { readOnly: true });
        expect(backup.prepare("SELECT * FROM board_widgets ORDER BY name").all()).toEqual(original);

        using repaired = new DatabaseSync(databasePath, { readOnly: true });
        const query = sessionSqlFixture(repaired);
        expect(
          query`SELECT * FROM board_widgets WHERE name NOT LIKE 'converted%' ORDER BY name`.all(),
        ).toEqual(
          original.filter(
            (row) =>
              !String(row.name).startsWith("legacy-") && !String(row.name).startsWith("converted"),
          ),
        );
        const converted = query`SELECT * FROM board_widgets WHERE name = 'converted'`.get();
        expect(converted).toMatchObject({
          descriptor_json: null,
          granted_sha: null,
          revision: 2,
        });
        expect(JSON.parse(String(converted?.manifest))).toMatchObject({
          contentOwner: "html",
          nameIdentity: registeredManifest.nameIdentity,
        });
        expect(query`SELECT title FROM board_tabs`.get()?.title).toBe("Main");
        expect(await retireDoctorA2uiWidgets({ cfg: {}, env: state.env })).toMatchObject({
          changes: [],
          warnings: [],
        });
      });
    } finally {
      await maintenance.close();
    }
    const store = new SqliteBoardStore({
      env: state.env,
      resolveSession: ({ sessionKey: requestedSessionKey, agentId }) => ({
        sessionKey: requestedSessionKey,
        agentId: agentId ?? "main",
      }),
    });
    const snapshot = await store.getSnapshot({ sessionKey });
    expect(snapshot.widgets).toHaveLength(5);
    expect(snapshot.widgets.find((widget) => widget.name === "converted")).toMatchObject({
      contentKind: "html",
      contentOwner: "html",
      grantState: "none",
      presentation: "full-bleed",
      heightMode: "auto",
    });
    const preview = await store.useWidgetDocument({ sessionKey }, "converted", (document) =>
      document && "html" in document ? document : undefined,
    );
    expect(preview?.declared).toBeUndefined();
    expect(preview?.html).toContain(
      "&lt;script&gt;alert(&quot;source&quot;)&lt;/script&gt;\nDiagram source",
    );
    expect(preview?.html).toContain("&quot;extra&quot;:&quot;preserved&quot;");
    expect(preview?.html).toContain("&quot;unrelatedMetadata&quot;:&quot;kept verbatim&quot;");
    expect(preview?.html).not.toContain("<script>");
    const registeredOnlySnapshot = await store.getSnapshot(work);
    expect(registeredOnlySnapshot.widgets).toHaveLength(1);
    expect(registeredOnlySnapshot.widgets[0]).toMatchObject({
      contentKind: "html",
      contentOwner: "html",
    });
    const malformedPreview = await store.useWidgetDocument(work, "malformed-source", (document) =>
      document && "html" in document ? document.html : undefined,
    );
    expect(malformedPreview).toContain("unparseable &lt;source&gt;");
  });
});

it("preserves a widget changed after the SQLite backup even when its revision is unchanged", async () => {
  await withOpenClawTestState({ scenario: "minimal" }, async (state) => {
    const sessionKey = "agent:main:dashboard:retirement";
    const initial = JSON.stringify({ pluginKind: "canvas:a2ui", source: "before" });
    const changed = JSON.stringify({ pluginKind: "canvas:a2ui", source: "after" });
    let databasePath = "";
    let firstBackup = "";
    const maintenance = createOpenClawDatabaseMaintenanceScope({
      schemaMaintenance: true,
      assertOwnerCurrent: () => {
        if (!databasePath || firstBackup) {
          return;
        }
        const dir = path.dirname(databasePath);
        const filename = fs
          .readdirSync(dir)
          .find(
            (name) =>
              name.startsWith(`${path.basename(databasePath)}.pre-startup-migration-`) &&
              name.endsWith(".bak"),
          );
        if (!filename || fs.existsSync(path.join(dir, filename + ".capturing"))) {
          return;
        }
        // Inject a committed write once publication finishes, before writer admission.
        firstBackup = path.join(dir, filename);
        using other = new DatabaseSync(databasePath);
        sessionSqlFixture(other)`UPDATE board_widgets SET descriptor_json = ${changed}
          WHERE session_key = ${sessionKey} AND name = 'legacy'`.run();
      },
    });
    try {
      await maintenance.run(async () => {
        const database = openOpenClawAgentDatabase({ agentId: "main", env: state.env });
        const sql = sessionSqlFixture(database.db);
        sql`INSERT INTO session_nodes (session_key, current_session_id, entry_json, updated_at)
          VALUES (${sessionKey}, 'widget-1', '{"sessionId":"widget-1","updatedAt":1}', 1)`.run();
        sql`INSERT INTO board_tabs (session_key, tab_id, title, position, created_by, revision)
          VALUES (${sessionKey}, 'main', 'Main', 0, 'user', 0)`.run();
        sql`INSERT INTO board_widgets
          (session_key, name, tab_id, content_kind, descriptor_json, sha256, revision, size_w, size_h, position, manifest, created_by, created_at, updated_at)
          VALUES (${sessionKey}, 'legacy', 'main', 'plugin', ${initial}, 'hash', 1, 1, 1, 0, '{}', 'user', 1, 1)`.run();
        const target = database.path;
        await closeOpenClawAgentDatabasesAsync();
        databasePath = target;
        await expect(retireDoctorA2uiWidgets({ cfg: {}, env: state.env })).rejects.toThrow(
          "Widget retirement refused because the SQLite backup does not match",
        );
        function readWidget(file: string) {
          using db = new DatabaseSync(file, { readOnly: true });
          return sessionSqlFixture(db)`SELECT descriptor_json, revision FROM board_widgets
            WHERE session_key = ${sessionKey} AND name = 'legacy'`.get();
        }
        expect(firstBackup).not.toBe("");
        expect(readWidget(firstBackup)).toMatchObject({ descriptor_json: initial, revision: 1 });
        expect(readWidget(target)).toMatchObject({ descriptor_json: changed, revision: 1 });
        const retried = await retireDoctorA2uiWidgets({ cfg: {}, env: state.env });
        expect(retried.warnings).toContainEqual(expect.stringContaining("Deleted 1 stored widget"));
        expect(readWidget(target)).toBeUndefined();
        const other = fs
          .readdirSync(path.dirname(target))
          .filter(
            (name) =>
              name.startsWith(`${path.basename(target)}.pre-startup-migration-`) &&
              name.endsWith(".bak") &&
              name !== path.basename(firstBackup),
          );
        expect(other).toHaveLength(1);
        expect(readWidget(path.join(path.dirname(target), other[0]!))).toMatchObject({
          descriptor_json: changed,
          revision: 1,
        });
      });
    } finally {
      await maintenance.close();
    }
  });
});

it("defers widget retirement before backup when a listed agent is withheld", async () => {
  await withOpenClawTestState({ scenario: "minimal" }, async (state) => {
    const params = { cfg: {}, env: state.env };
    const maintenance = createOpenClawDatabaseMaintenanceScope({
      schemaMaintenance: true,
      assertOwnerCurrent: () => {},
    });
    try {
      await maintenance.run(async () => {
        function seed(agentId: string, pluginKind: string) {
          const database = openOpenClawAgentDatabase({ agentId, env: state.env });
          const sql = sessionSqlFixture(database.db);
          const sessionKey = `agent:${agentId}:dashboard:withheld`;
          const sessionId = `widget-${agentId}`;
          sql`INSERT INTO session_nodes (session_key, current_session_id, entry_json, updated_at)
            VALUES (${sessionKey}, ${sessionId}, ${JSON.stringify({ sessionId, updatedAt: 1 })}, 1)`.run();
          sql`INSERT INTO board_tabs (session_key, tab_id, title, position, created_by, revision)
            VALUES (${sessionKey}, 'main', 'Main', 0, 'user', 0)`.run();
          sql`INSERT INTO board_widgets
            (session_key, name, tab_id, content_kind, descriptor_json, sha256, revision, size_w, size_h, position, manifest, created_by, created_at, updated_at)
            VALUES (${sessionKey}, 'card', 'main', 'plugin', ${JSON.stringify({ pluginKind })}, 'hash', 1, 1, 1, 0, '{}', 'user', 1, 1)`.run();
          return database.path;
        }
        const main = seed("main", "canvas:a2ui");
        const work = seed("work", "test:chart");
        await closeOpenClawAgentDatabasesAsync();
        function widgets(file: string) {
          using db = new DatabaseSync(file, { readOnly: true });
          return sessionSqlFixture(
            db,
          )`SELECT * FROM board_widgets ORDER BY session_key, name`.all();
        }
        const backups = () =>
          [main, work, resolveOpenClawStateSqlitePath(state.env)]
            .flatMap((file) =>
              fs
                .readdirSync(path.dirname(file))
                .filter((name) => name.startsWith(`${path.basename(file)}.pre-startup-migration-`))
                .map((name) => path.join(path.dirname(file), name)),
            )
            .toSorted();
        const before = [widgets(main), widgets(work)];
        const previous = backups();
        const fences = captureDeletedAgentDatabaseFences();
        try {
          installDeletedAgentDatabaseFences([
            ...fences,
            [path.resolve(main), "main"],
            [path.resolve(work), "work"],
          ]);
          expect(checkDoctorA2uiWidgetsPending(params)).toBe("undecidable");

          // The work database still exists and participates in full-group backup discovery.
          installDeletedAgentDatabaseFences([...fences, [path.resolve(work), "work"]]);
          expect(listExistingAgentDatabaseTargets(params.cfg, state.env)).toEqual(
            expect.arrayContaining([
              expect.objectContaining({ agentId: "main", sqlitePath: main }),
              expect.objectContaining({ agentId: "work", sqlitePath: work }),
            ]),
          );
          expect(
            withOpenClawAgentDatabaseReadOnly(() => true, {
              agentId: "work",
              env: state.env,
              path: work,
            }),
          ).toEqual({
            found: false,
            reason: "database-missing",
          });
          const deferred = await retireDoctorA2uiWidgets(params);
          expect(deferred).toMatchObject({ outcome: "deferred", changes: [] });
          expect(deferred.warnings).toContainEqual(expect.stringContaining("work"));
          expect(backups()).toEqual(previous);
        } finally {
          installDeletedAgentDatabaseFences(fences);
        }
        expect([widgets(main), widgets(work)]).toEqual(before);
        expect(checkDoctorA2uiWidgetsPending(params)).toBe("work");
        const retried = await retireDoctorA2uiWidgets(params);
        expect(retried.warnings).toContainEqual(expect.stringContaining("Deleted 1 stored widget"));
        expect(widgets(main)).toEqual([]);
        expect(widgets(work)).toEqual(before[1]);
        expect(checkDoctorA2uiWidgetsPending(params)).toBe("none");
        expect(await retireDoctorA2uiWidgets(params)).toMatchObject({ changes: [], warnings: [] });
      });
    } finally {
      await maintenance.close();
    }
  });
});

it("refuses a change to a nonpending agent's retained image before deleting widgets", async () => {
  await withOpenClawTestState({ scenario: "minimal" }, async (state) => {
    const params = { cfg: {}, env: state.env };
    let disturb: (() => void) | undefined;
    const maintenance = createOpenClawDatabaseMaintenanceScope({
      schemaMaintenance: true,
      assertOwnerCurrent: () => disturb?.(),
    });
    try {
      await maintenance.run(async () => {
        function seed(agentId: string, pluginKind: string) {
          const database = openOpenClawAgentDatabase({ agentId, env: state.env });
          const sql = sessionSqlFixture(database.db);
          const sessionKey = `agent:${agentId}:dashboard:retained`;
          const sessionId = `widget-${agentId}`;
          sql`INSERT INTO session_nodes (session_key, current_session_id, entry_json, updated_at)
            VALUES (${sessionKey}, ${sessionId}, ${JSON.stringify({ sessionId, updatedAt: 1 })}, 1)`.run();
          sql`INSERT INTO board_tabs (session_key, tab_id, title, position, created_by, revision)
            VALUES (${sessionKey}, 'main', 'Main', 0, 'user', 0)`.run();
          sql`INSERT INTO board_widgets
            (session_key, name, tab_id, content_kind, descriptor_json, sha256, revision, size_w, size_h, position, manifest, created_by, created_at, updated_at)
            VALUES (${sessionKey}, 'card', 'main', 'plugin', ${JSON.stringify({ pluginKind })}, 'hash', 1, 1, 1, 0, '{}', 'user', 1, 1)`.run();
          return database.path;
        }
        const main = seed("main", "canvas:a2ui");
        const work = seed("work", "test:chart");
        await closeOpenClawAgentDatabasesAsync();
        function widgets(file: string) {
          using db = new DatabaseSync(file, { readOnly: true });
          return sessionSqlFixture(
            db,
          )`SELECT * FROM board_widgets ORDER BY session_key, name`.all();
        }
        function backups(file: string) {
          const dir = path.dirname(file);
          const prefix = `${path.basename(file)}.pre-startup-migration-`;
          return fs
            .readdirSync(dir)
            .filter((name) => name.startsWith(prefix) && name.endsWith(".bak"))
            .map((name) => path.join(dir, name));
        }
        const original = widgets(main);
        const other = widgets(work);
        expect(original).toHaveLength(1);
        const shared = resolveOpenClawStateSqlitePath(state.env);
        let changed = "";
        disturb = () => {
          const [anchor] = backups(shared);
          const [image] = backups(work);
          if (!anchor || !image || !backups(main).length || fs.existsSync(anchor + ".capturing")) {
            return;
          }
          // Only the nonpending backup changes, after the group marker is removed.
          disturb = undefined;
          using db = new DatabaseSync(image);
          const sql = sessionSqlFixture(db);
          const update = sql`UPDATE board_tabs SET title = 'changed' WHERE title = 'Main'`.run();
          expect(update.changes).toBe(1);
          changed = image;
        };
        await expect(retireDoctorA2uiWidgets(params)).rejects.toThrow("retained backup group");
        expect(changed).not.toBe("");
        expect(widgets(changed)).toEqual(other);
        expect(widgets(main)).toEqual(original);
        expect(widgets(work)).toEqual(other);
        const [first] = backups(main);
        expect(widgets(first!)).toEqual(original);
        const retried = await retireDoctorA2uiWidgets(params);
        expect(retried.warnings).toContainEqual(expect.stringContaining("Deleted 1 stored widget"));
        expect(widgets(main)).toEqual([]);
        expect(widgets(work)).toEqual(other);
        const fresh = backups(main).filter((file) => file !== first);
        expect(fresh).toHaveLength(1);
        expect(widgets(fresh[0]!)).toEqual(original);
      });
    } finally {
      await maintenance.close();
    }
  });
});
