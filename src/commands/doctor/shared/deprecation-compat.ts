// Inventory of doctor compatibility migrations that outlive deprecated runtime/config paths.
type DoctorDeprecationCompatStatus = "active" | "deprecated" | "removal-pending" | "removed";

type DoctorDeprecationCompatOwner =
  | "agent-runtime"
  | "audio"
  | "browser"
  | "channel"
  | "config"
  | "gateway"
  | "plugin"
  | "provider"
  | "tools"
  | "tts";

export type DoctorDeprecationCompatRecord = {
  /** Stable inventory code for a doctor compatibility surface. */
  code: string;
  /** Current lifecycle state for the compatibility surface. */
  status: DoctorDeprecationCompatStatus;
  /** Area that owns the deprecated input or migration. */
  owner: DoctorDeprecationCompatOwner;
  /** Date or release window when the compatibility surface first shipped. */
  introduced: string;
  deprecated?: string;
  warningStarts?: string;
  removeAfter?: string;
  previousRemoveAfter?: string;
  renewedAt?: string;
  source: string;
  migration: string;
  replacement: string;
  docsPath: string;
  tests: readonly string[];
  notes?: string;
};

const DEFAULT_TESTS = ["src/commands/doctor/shared/legacy-config-migrate.test.ts"] as const;

const DOCTOR_COMPAT_RENEWED_AT = "2026-08-29";
const DOCTOR_COMPAT_RENEWED_REMOVE_AFTER = "2026-11-29";

type CompatRecordInput = Omit<
  DoctorDeprecationCompatRecord,
  "code" | "status" | "tests" | "removeAfter" | "renewedAt"
> & { tests?: readonly string[] };

function compatRecord(
  code: string,
  status: DoctorDeprecationCompatStatus,
  record: CompatRecordInput,
): DoctorDeprecationCompatRecord {
  return {
    code,
    status,
    deprecated: record.introduced,
    warningStarts: record.introduced,
    tests: DEFAULT_TESTS,
    previousRemoveAfter: "2026-07-26",
    ...record,
    renewedAt: DOCTOR_COMPAT_RENEWED_AT,
    removeAfter: DOCTOR_COMPAT_RENEWED_REMOVE_AFTER,
  };
}

// Doctor migrations and repair shims can outlive the runtime/config compatibility
// path they repair. Release removals must check this inventory before deleting
// doctor fixes, and replacement notes should be revalidated against the current
// architecture because ownership and config footprint can shift during rollout.
const DOCTOR_DEPRECATION_COMPAT_RECORDS = [
  compatRecord("doctor-context-budget-one-knob", "removal-pending", {
    previousRemoveAfter: "2026-11-16",
    owner: "config",
    introduced: "2026-08-16",
    source:
      "models.providers.* context defaults and agents.defaults/entries/list contextTokens caps",
    migration: "src/commands/doctor/shared/legacy-context-budget.ts",
    replacement:
      "models.providers.<provider>.models[].contextTokens active-input caps and per-model contextWindow metadata",
    docsPath: "/concepts/model-providers",
    tests: [
      "src/commands/doctor/shared/legacy-context-budget.test.ts",
      "src/config/io.compat.test.ts",
      "src/commands/doctor-config-flow.test.ts",
    ],
    notes:
      "Blocker: Provider context budgets require baking into model entries, but agent contextTokens caps " +
      "cannot be represented per model and still need the explicit warning; removing the repair would lose " +
      "this distinction. Last-writer publication: unknown. Next: The config owner must bind released " +
      "writers and supported-upgrade evidence for per-model precedence and unrepresentable agent caps " +
      "before removing the provider/agent bridge.",
  }),
  compatRecord("doctor-cli-backends-plugin-registration", "removal-pending", {
    previousRemoveAfter: "2026-09-22",
    owner: "agent-runtime",
    introduced: "2026-07-21",
    source: "agents.defaults.cliBackends adapter DSL",
    migration: "src/commands/doctor/shared/legacy-config-migrations.runtime.cli-backends.ts",
    replacement: "registerCliBackend plugin registrations and model-scoped agentRuntime.id",
    docsPath: "/plugins/cli-backend-plugins",
    tests: [
      "src/commands/doctor/shared/legacy-config-migrations.runtime.cli-backends.test.ts",
      "src/config/dead-config-keys.test.ts",
    ],
    notes:
      "Blocker: agents.defaults.cliBackends contains arbitrary launch policy; its Doctor path deliberately " +
      "refuses to synthesize executable plugin code, so registerCliBackend is not an automatic data " +
      "replacement. Last-writer publication: unknown. Next: The agent-runtime owner must document the last " +
      "adapter-DSL writer and a supported manual plugin-registration upgrade without generating executable " +
      "policy.",
  }),
  compatRecord("doctor-model-compat-catalog-ownership", "removal-pending", {
    previousRemoveAfter: "2026-09-22",
    owner: "provider",
    introduced: "2026-07-21",
    source: "model compat capability ownership moved from known-model config to provider catalogs",
    migration: "src/commands/doctor/shared/legacy-config-migrations.runtime.models.ts",
    replacement: "provider catalog compat metadata, with config compat reserved for custom routes",
    docsPath: "/gateway/config-tools",
    tests: [
      "src/commands/doctor/shared/legacy-config-migrations.runtime.models.test.ts",
      "src/config/dead-config-keys.test.ts",
    ],
    notes:
      "Blocker: Known-model catalog matches can be pruned, but divergent compat stays for review and custom " +
      "routes remain config-owned; removing this repair would conflate those ownership cases. Last-writer " +
      "publication: unknown. Next: The provider owner must record writer history and a supported " +
      "catalog/custom-route upgrade preserving divergent overrides before retiring the compat " +
      "reconciliation.",
  }),
  compatRecord("doctor-tier-eval-tranche", "removal-pending", {
    previousRemoveAfter: "2026-09-18",
    owner: "config",
    introduced: "2026-07-20",
    source: "approved tier-eval tranche 6a and small hookify retirements",
    migration: "src/commands/doctor/shared/legacy-config-migrations.runtime.retired.ts",
    replacement:
      "canonical config owners, shared SQLite state, built-in defaults, and plugin hooks",
    docsPath: "/gateway/doctor",
    tests: [
      "src/commands/doctor/shared/legacy-config-migrations.runtime.retired.test.ts",
      "src/config/dead-config-keys.test.ts",
    ],
    notes:
      "Blocker: The tier-eval repair still converts root and agent security/ask only when an exact " +
      "exec.mode exists and retains unrepresentable policy; it also moves session idle settings before " +
      "stripping retired fields. Last-writer publication: unknown. Next: The config owner must bind each " +
      "tranche writer and prove the supported upgrade preserves exact/inherited exec policy and canonical " +
      "session settings before retiring this grouped repair.",
  }),
  compatRecord("doctor-final-layout-polish", "removal-pending", {
    previousRemoveAfter: "2026-09-18",
    owner: "config",
    introduced: "2026-07-19",
    source: "final layout renames, removed knobs, and agents.list",
    migration: "src/commands/doctor/shared/legacy-config-migrations.runtime.retired.ts",
    replacement: "canonical final layout and built-in defaults",
    docsPath: "/gateway/doctor",
    tests: [
      "src/commands/doctor/shared/legacy-config-migrate.e2e.test.ts",
      "src/config/dead-config-keys.test.ts",
    ],
    notes:
      "Blocker: Final-layout repairs still move media/audit/env and tool aliases while preserving canonical " +
      "values; agents.list is a separate roster concern, not proof that these transformations can be " +
      "deleted together. Last-writer publication: unknown. Next: The config owner must separate roster " +
      "ownership from the final-layout transforms and record writer/upgrade evidence preserving env, audit " +
      "and tool/default precedence.",
  }),
  compatRecord("doctor-phase4-product-config-retirements", "removal-pending", {
    previousRemoveAfter: "2026-09-18",
    owner: "config",
    introduced: "2026-07-19",
    source:
      "root systemAgent; crestodian; root marketplaces; cli.banner.taglineMode; root commitments",
    migration: "src/commands/doctor/shared/legacy-config-migrations.runtime.retired-media.ts",
    replacement: "built-in rescue, marketplace, banner, and retired commitments behavior",
    docsPath: "/gateway/doctor",
    tests: [
      "src/commands/doctor/shared/legacy-config-migrations.runtime.retired.test.ts",
      "src/config/dead-config-keys.test.ts",
      "src/commands/doctor/shared/legacy-config-migrations.runtime.system-agent.test.ts",
    ],
    notes:
      "Blocker: Root systemAgent, marketplaces, cli.banner.taglineMode and commitments are stripped by " +
      "retired-media.ts, while crestodian is owned by runtime.system-agent.ts; the supported " +
      "agents.defaults.systemAgent owner must not be removed with these root keys. Last-writer publication: " +
      "unknown. Next: The config owner must reconcile released writers and supported built-in-policy " +
      "upgrades for the root keys and crestodian separately before deleting either cleanup owner.",
  }),
  compatRecord("doctor-media-models-consolidation", "removal-pending", {
    previousRemoveAfter: "2026-09-18",
    owner: "tools",
    introduced: "2026-07-19",
    source: "tools.media.image/audio/video models",
    migration: "src/commands/doctor/shared/legacy-config-migrations.runtime.retired.ts",
    replacement: "capability-tagged tools.media.models plus per-capability policy and defaults",
    docsPath: "/nodes/media-understanding",
    tests: [
      "src/commands/doctor/shared/legacy-config-migrations.runtime.retired.test.ts",
      "src/config/dead-config-keys.test.ts",
    ],
    notes:
      "Blocker: Image/audio/video model arrays still require capability tagging and deduplication without " +
      "losing capability-specific filters or explicit canonical models. Last-writer publication: unknown. " +
      "Next: The tools owner must bind the per-capability array writers and show the supported upgrade " +
      "preserves filtering, capabilities and canonical model precedence before removing consolidation.",
  }),
  compatRecord("doctor-runtime-tuning-knobs-purge", "removal-pending", {
    previousRemoveAfter: "2026-09-18",
    owner: "config",
    introduced: "2026-07-19",
    source: "retired runtime and bundled-channel numeric tuning knobs",
    migration: "src/commands/doctor/shared/legacy-config-migrations.runtime.retired.ts",
    replacement: "built-in runtime and channel defaults",
    docsPath: "/gateway/doctor",
    tests: [
      "src/commands/doctor/shared/legacy-config-migrations.runtime.retired.test.ts",
      "src/config/dead-config-keys.test.ts",
    ],
    notes:
      "Blocker: The shared stripper owns distinct root, agent and bundled-channel knob sets, including " +
      "agent context/compaction and memory tuning; removing the aggregate repair without its scoped " +
      "inventory can drop unrelated upgrade cleanup. Last-writer publication: unknown. Next: The config " +
      "owner must record the actual retired-media.ts knob sets, their released writers and supported " +
      "built-in-default upgrade behavior before retiring this shared cleanup.",
  }),
  compatRecord("doctor-phase2-channel-dm-aliases", "removal-pending", {
    previousRemoveAfter: "2026-09-18",
    owner: "channel",
    introduced: "2026-07-18",
    source: "Discord, Slack, and Google Chat dm.policy and dm.allowFrom",
    migration: "src/config/channel-alias-migration.ts",
    replacement: "dmPolicy and allowFrom at the same channel or account level",
    docsPath: "/cli/doctor",
    tests: ["src/config/channel-alias-migration.test.ts", "src/config/dead-config-keys.test.ts"],
    notes:
      "Blocker: Discord, Slack and Google Chat DM aliases are opt-in per channel/account scope; " +
      "dmPolicy/allowFrom authorization and inherited account values must not be changed by removing a " +
      "shared alias front. Last-writer publication: unknown. Next: The channel owner must bind the channel " +
      "registrations and last alias writers and prove the supported root/account upgrade preserves " +
      "authorization and canonical precedence.",
  }),
  compatRecord("doctor-phase1-retired-runtime-config", "removal-pending", {
    previousRemoveAfter: "2026-09-18",
    owner: "config",
    introduced: "2026-07-18",
    source:
      "tui; commands.modelsWrite; messages.messagePrefix; tools media/message aliases; realtime voice aliases",
    migration: "src/commands/doctor/shared/legacy-config-migrations.runtime.retired.ts",
    replacement:
      "canonical channel, media providerOptions, crossContext, and speakerVoice settings",
    docsPath: "/cli/doctor",
    tests: ["src/commands/doctor/shared/legacy-config-migrations.runtime.retired.test.ts"],
    notes:
      "Blocker: This repair includes cross-context policy conversion before changing a global bypass, plus " +
      "realtime voice and media aliases; blind key deletion could change effective message authorization. " +
      "Last-writer publication: unknown. Next: The config owner must separate no-op stripping from " +
      "policy/value moves and record writer/upgrade evidence preserving cross-context, providerOptions and " +
      "speakerVoice semantics.",
  }),
  compatRecord("doctor-root-default-model", "removal-pending", {
    previousRemoveAfter: "2026-09-18",
    owner: "config",
    introduced: "2026-07-18",
    source: "defaultModel",
    migration: "src/commands/doctor/shared/legacy-config-migrations.runtime.models.ts",
    replacement: "agents.defaults.model",
    docsPath: "/gateway/doctor",
    tests: ["src/commands/doctor/shared/legacy-config-migrations.runtime.retired.test.ts"],
    notes:
      "Blocker: defaultModel is copied only when agents.defaults.model is absent; deleting the bridge " +
      "without an intermediate upgrade can lose the selected model or reverse canonical precedence. " +
      "Last-writer publication: unknown. Next: The config owner must record the last defaultModel writer " +
      "and a supported upgrade preserving existing agents.defaults.model before retiring this alias.",
  }),
  compatRecord("doctor-session-prune-reset-aliases", "removal-pending", {
    previousRemoveAfter: "2026-09-18",
    owner: "config",
    introduced: "2026-07-18",
    source: "session.maintenance.pruneDays; session.resetByType.dm",
    migration: "src/commands/doctor/shared/legacy-config-migrations.runtime.session.ts",
    replacement: "session.maintenance.pruneAfter; session.resetByType.direct",
    docsPath: "/gateway/configuration-reference",
    tests: ["src/commands/doctor/shared/legacy-config-migrations.runtime.retired.test.ts"],
    notes:
      "Blocker: pruneDays and resetByType.dm still require retention/reset translation, and canonical " +
      "pruneAfter:false must win; losing that precedence can alter retention behavior. Last-writer " +
      "publication: unknown. Next: The config owner must bind both alias writers and prove the supported " +
      "upgrade preserves false/duration retention and direct-session reset settings.",
  }),
  compatRecord("doctor-mcp-timeout-aliases", "removal-pending", {
    previousRemoveAfter: "2026-09-18",
    owner: "config",
    introduced: "2026-07-18",
    source: "mcp.servers.*.connectTimeout; connect_timeout; timeout",
    migration: "src/commands/doctor/shared/legacy-config-migrations.runtime.mcp.ts",
    replacement: "connectionTimeoutMs; requestTimeoutMs",
    docsPath: "/cli/mcp",
    tests: ["src/commands/doctor/shared/legacy-config-migrations.runtime.retired.test.ts"],
    notes:
      "Blocker: connectTimeout/connect_timeout/timeout are positive seconds, but canonical MCP fields are " +
      "milliseconds; both gateway and nodeHost scopes need conversion without overwriting explicit values " +
      "or multiplying invalid/overflow values. Last-writer publication: unknown. Next: The config owner " +
      "must bind the three alias writers in both scopes and record supported-upgrade proof for units, " +
      "canonical precedence and invalid-value handling.",
  }),
  compatRecord("doctor-cron-webhook-fallback", "removal-pending", {
    previousRemoveAfter: "2026-09-18",
    owner: "config",
    introduced: "2026-07-18",
    source: "cron.webhook",
    migration: "src/commands/doctor/shared/legacy-config-migrations.runtime.cron.ts",
    replacement: "per-job delivery.to or delivery.completionDestination",
    docsPath: "/automation/cron-jobs",
    tests: ["src/commands/doctor/shared/legacy-config-migrations.runtime.retired.test.ts"],
    notes:
      "Blocker: Removing cron.webhook assumes stored jobs already gained per-job delivery destinations; a " +
      "config-only alias deletion is not evidence that persisted jobs retained their webhook delivery. " +
      "Last-writer publication: unknown. Next: The config owner must bind the global webhook writer and the " +
      "stored-job migration/recovery contract, proving delivery.to or completionDestination preservation " +
      "before retiring this fallback cleanup.",
  }),
  compatRecord("doctor-canvas-host-root", "removal-pending", {
    previousRemoveAfter: "2026-09-18",
    owner: "plugin",
    introduced: "2026-07-18",
    source: "canvasHost",
    migration: "extensions/canvas/setup-api.ts",
    replacement: "plugins.entries.canvas.config.host",
    docsPath: "/plugins",
    tests: ["src/plugins/setup-registry.migrations.test.ts"],
    notes:
      "Blocker: Canvas retains host.root when templates are unresolved or source documents are " +
      "unreadable/nonempty so migration can retry; removing the setup bridge could discard the only " +
      "document locator. Last-writer publication: unknown. Next: The plugin owner must prove supported " +
      "document migration/recovery for retained roots, preserve plugin-over-legacy precedence and " +
      "host.enabled, and record the last canvasHost writer before removing the bridge.",
  }),
  compatRecord("doctor-phase1-channel-noops-aliases", "removal-pending", {
    previousRemoveAfter: "2026-09-18",
    owner: "channel",
    introduced: "2026-07-18",
    source: "session and channel/account threadBindings.spawnSubagentSessions/spawnAcpSessions",
    migration: "src/commands/doctor/shared/legacy-config-migrations.channels.ts",
    replacement: "threadBindings.spawnSessions; unrelated retired channel settings remain rejected",
    docsPath: "/channels/channel-routing",
    tests: [
      "src/config/dead-config-keys.test.ts",
      "src/commands/doctor/shared/legacy-config-migrate.test.ts",
    ],
    notes:
      "Blocker: Only session/channel/account thread-binding spawn aliases remain owned here; conflicting " +
      "booleans intentionally collapse with false winning. The former channel no-ops are not live repairs " +
      "in this owner. Last-writer publication: unknown. Next: The channel owner must bind " +
      "spawnSubagentSessions/spawnAcpSessions writers and prove canonical spawnSessions/conflict behavior " +
      "before retiring this bridge. WhatsApp exposeErrorText and Telegram DM inputs retain the existing " +
      "2026.9.5 refusal path; Slack DM reply mode and Google Chat reactions remain rejected, not " +
      "reinstated.",
  }),
  compatRecord("doctor-agent-llm-timeout", "removed", {
    owner: "agent-runtime",
    introduced: "2026-04-27",
    source: "agents.defaults.llm.idleTimeoutSeconds",
    migration: "src/commands/doctor/shared/legacy-config-migrations.runtime.agents.ts",
    replacement: "models.providers.<id>.timeoutSeconds",
    docsPath: "/gateway/config-agents",
    notes:
      "Pre-June configs must pass through OpenClaw 2026.9.5 Doctor before upgrading; current Doctor no longer migrates this key.",
  }),
  compatRecord("doctor-memory-search-owner-consolidation", "removal-pending", {
    previousRemoveAfter: "2026-09-18",
    owner: "config",
    introduced: "2026-07-19",
    source: "memorySearch; agents.defaults.memorySearch; agents.list[].memorySearch",
    migration: "src/commands/doctor/shared/legacy-config-migrations.runtime.agents.ts",
    replacement: "memory.search; agents.list[].memory.search",
    docsPath: "/reference/memory-config",
    notes:
      "Blocker: Root/default memorySearch and each agent memorySearch still merge into the corresponding " +
      "memory.search owner while preserving explicit canonical values and authored include/env boundaries. " +
      "Last-writer publication: unknown. Next: The config owner must bind root/default/per-agent writers " +
      "and prove the supported keyed/list/include upgrade preserves canonical memory ownership and authored " +
      "references.",
  }),
  compatRecord("doctor-session-typing-mode-owner", "removal-pending", {
    previousRemoveAfter: "2026-09-18",
    owner: "agent-runtime",
    introduced: "2026-07-19",
    source: "session.typingMode",
    migration: "src/commands/doctor/shared/legacy-config-migrations.runtime.agents.ts",
    replacement: "agents.defaults.typingMode or agents.list[].typingMode",
    docsPath: "/concepts/typing-indicators",
    notes:
      "Blocker: session.typingMode is the legacy effective value and intentionally replaces a previously " +
      "shadowed agents.defaults.typingMode; canonical-wins deletion would reverse actual typing behavior. " +
      "Last-writer publication: unknown. Next: The agent-runtime owner must record the last " +
      "session.typingMode writer and a supported upgrade preserving legacy-effective precedence before " +
      "retiring the move.",
  }),
  compatRecord("doctor-top-level-heartbeat", "removed", {
    owner: "config",
    introduced: "2026-04-26",
    source: "heartbeat",
    migration: "src/commands/doctor/shared/legacy-config-migrations.runtime.agents.ts",
    replacement: "agents.defaults.heartbeat and channels.defaults.heartbeat",
    docsPath: "/automation",
    notes:
      "Pre-June configs must pass through OpenClaw 2026.9.5 Doctor before upgrading; current Doctor no longer migrates this key.",
  }),
  compatRecord("doctor-mcp-server-type-alias", "removal-pending", {
    owner: "config",
    introduced: "2026-04-27",
    source: "mcp.servers.*.type",
    migration: "src/commands/doctor/shared/legacy-config-migrations.runtime.mcp.ts",
    replacement: "mcp.servers.*.transport",
    docsPath: "/cli/mcp",
    notes:
      "OpenClaw stores transport names; CLI backends receive their own type fields through runtime adapters.",
  }),
  compatRecord("doctor-gateway-bind-host-aliases", "removal-pending", {
    owner: "gateway",
    introduced: "2026-04-26",
    source: "gateway.bind host aliases such as 0.0.0.0 and localhost",
    migration: "src/commands/doctor/shared/legacy-config-migrations.runtime.gateway.ts",
    replacement: "gateway.bind.mode values such as lan, loopback, custom, tailnet, and auto",
    docsPath: "/gateway/configuration",
  }),
  compatRecord("doctor-audio-transcription-command", "removal-pending", {
    owner: "audio",
    introduced: "2026-04-26",
    source: "audio.transcription",
    migration: "src/commands/doctor/shared/legacy-config-migrations.audio.ts",
    replacement: "capability-tagged tools.media.models",
    docsPath: "/tools/media-overview",
  }),
  compatRecord("doctor-channel-thread-binding-ttl", "removal-pending", {
    owner: "channel",
    introduced: "2026-04-26",
    source: "threadBindings.ttlHours",
    migration: "src/commands/doctor/shared/legacy-config-migrations.channels.ts",
    replacement: "threadBindings.idleHours",
    docsPath: "/channels/channel-routing",
  }),
  compatRecord("doctor-channel-dm-aliases", "removal-pending", {
    owner: "channel",
    introduced: "2026-04-26",
    source: "channels.<id>.dm.policy and channels.<id>.dm.allowFrom",
    migration: "src/config/channel-compat-normalization.ts",
    replacement: "channels.<id>.dmPolicy and channels.<id>.allowFrom",
    docsPath: "/channels/channel-routing",
    tests: ["src/commands/doctor/shared/channel-legacy-config-migrate.test.ts"],
  }),
  compatRecord("doctor-channel-streaming-aliases", "removal-pending", {
    owner: "channel",
    introduced: "2026-04-26",
    source: "streamMode, scalar streaming, chunkMode, blockStreaming, draftChunk, nativeStreaming",
    migration: "src/config/channel-compat-normalization.ts",
    replacement: "channels.<id>.streaming.*",
    docsPath: "/channels/channel-routing",
    tests: ["src/commands/doctor/shared/channel-legacy-config-migrate.test.ts"],
    notes:
      "Runtime reads are nested-only; doctor keeps this migration to move shipped configs during upgrade.",
  }),
  compatRecord("doctor-webchat-channel-config", "removed", {
    owner: "channel",
    introduced: "2026-05-18",
    deprecated: "2026-05-31",
    warningStarts: "2026-05-31",
    previousRemoveAfter: "2026-08-31",
    source: "channels.webchat",
    migration: "src/commands/doctor/shared/legacy-config-migrations.channels.ts",
    replacement: "chat.history maxChars per-request override when a custom client needs it",
    docsPath: "/web/webchat",
    notes:
      "WebChat is an internal control surface, not a configurable outbound channel. Doctor refuses this retired key with an intermediate-upgrade path.",
  }),
  compatRecord("doctor-tts-top-level-owner", "removal-pending", {
    previousRemoveAfter: "2026-09-18",
    owner: "tts",
    introduced: "2026-07-19",
    source: "messages.tts",
    migration: "src/commands/doctor/shared/legacy-config-migrations.runtime.tts.ts",
    replacement: "top-level tts",
    docsPath: "/tools/tts",
    tests: ["src/commands/doctor/shared/legacy-config-migrate.provider-shapes.test.ts"],
    notes:
      "Blocker: messages.tts must move before retired TTS fields are stripped, routing realtime voice into " +
      "talk.realtime and preserving canonical top-level tts and persisted preference handling. Last-writer " +
      "publication: unknown. Next: The TTS owner must bind messages.tts writers and prove supported upgrade " +
      "ordering preserves voice, canonical settings and preference paths before retiring this owner move.",
  }),
  compatRecord("doctor-tts-provider-aliases", "removal-pending", {
    owner: "tts",
    introduced: "2026-04-26",
    source: "messages.tts.openai/elevenlabs/edge and plugins.entries.voice-call.config.tts aliases",
    migration: "src/commands/doctor/shared/legacy-config-migrations.runtime.tts.ts",
    replacement: "tts.providers.<provider> and microsoft instead of edge",
    docsPath: "/tools/tts",
  }),
  compatRecord("doctor-tts-enabled-auto-mode", "removal-pending", {
    owner: "tts",
    introduced: "2026-04-29",
    source:
      "messages.tts.enabled, agents.list[].tts.enabled, supported channel TTS enabled fields, and voice-call plugin tts.enabled",
    migration: "src/commands/doctor/shared/legacy-config-migrations.runtime.tts.ts",
    replacement:
      'supported top-level/agents/channels/plugins TTS auto mode, for example auto: "always" or auto: "off"',
    docsPath: "/tools/tts",
    tests: ["src/commands/doctor/shared/legacy-config-migrate.provider-shapes.test.ts"],
  }),
  compatRecord("doctor-tts-speaker-selection-fields", "removal-pending", {
    owner: "tts",
    introduced: "2026-05-28",
    source: "TTS provider speaker selection fields named voice, voiceName, and voiceId",
    migration: "src/commands/doctor/shared/legacy-config-migrations.runtime.tts.ts",
    replacement: "speakerVoice and speakerVoiceId",
    docsPath: "/tools/tts",
    tests: ["src/commands/doctor/shared/legacy-config-migrate.provider-shapes.test.ts"],
  }),
  compatRecord("doctor-bundled-plugin-load-paths", "removal-pending", {
    owner: "plugin",
    introduced: "2026-04-25",
    deprecated: "2026-04-26",
    warningStarts: "2026-04-26",
    source: "plugins.load.paths entries that point at bundled plugin source/dist locations",
    migration: "src/commands/doctor/shared/bundled-plugin-load-paths.ts",
    replacement: "packaged bundled plugins and the persisted plugin registry",
    docsPath: "/cli/plugins#registry",
    tests: ["src/commands/doctor/shared/bundled-plugin-load-paths.test.ts"],
  }),
  compatRecord("doctor-bundled-provider-discovery-allowlist", "removal-pending", {
    owner: "plugin",
    introduced: "2026-04-25",
    deprecated: "2026-04-26",
    warningStarts: "2026-04-26",
    source: "plugins.allow configs created before bundled provider discovery was explicit",
    migration: "src/commands/doctor/shared/legacy-config-migrations.runtime.providers.ts",
    replacement: "plugins.bundledDiscovery allowlist mode plus explicit plugin/provider entries",
    docsPath: "/cli/plugins#registry",
    notes:
      "Doctor preserves the shipped upgrade path only; runtime compatibility should stay behind explicit bundledDiscovery config.",
  }),
  compatRecord("doctor-codex-supervisor-plugin-config", "removal-pending", {
    owner: "plugin",
    introduced: "2026-05-29",
    deprecated: "2026-07-09",
    warningStarts: "2026-07-09",
    previousRemoveAfter: "2026-10-09",
    source: "plugins.entries.codex-supervisor and codex-supervisor plugin policy references",
    migration: "src/commands/doctor/shared/legacy-config-migrations.runtime.providers.ts",
    replacement: "plugins.entries.codex.config.supervision",
    docsPath: "/plugins/codex-supervision",
    notes:
      "Blocker: The core bootstrap migration must remain available when the external Codex plugin is not installed yet. " +
      "Next: the plugin owner must record last-writer publication and a supported plugin-absent upgrade path " +
      "preserving supervision enablement, deny policy, and canonical settings before removal.",
  }),
  compatRecord("doctor-web-search-plugin-config", "removal-pending", {
    owner: "provider",
    introduced: "2026-04-26",
    source: "tools.web.search.apiKey and tools.web.search.<provider>",
    migration: "src/commands/doctor/shared/legacy-web-tools-migrate.ts",
    replacement: "plugins.entries.<plugin>.config.webSearch",
    docsPath: "/tools/web",
    tests: ["src/commands/doctor/shared/legacy-web-tools-migrate.test.ts"],
    notes:
      "Provider/plugin ownership can move as bundled providers externalize; verify the current manifest owner before deleting migration support.",
  }),
  compatRecord("doctor-web-fetch-plugin-config", "removal-pending", {
    owner: "provider",
    introduced: "2026-04-26",
    source: "tools.web.fetch.firecrawl",
    migration: "src/commands/doctor/shared/legacy-web-tools-migrate.ts",
    replacement: "plugins.entries.firecrawl.config.webFetch",
    docsPath: "/tools/web-fetch",
    tests: ["src/commands/doctor/shared/legacy-web-tools-migrate.test.ts"],
  }),
  compatRecord("doctor-x-search-plugin-config", "removal-pending", {
    owner: "provider",
    introduced: "2026-04-26",
    source: "tools.web.x_search.apiKey",
    migration: "src/commands/doctor/shared/legacy-web-tools-migrate.ts",
    replacement: "plugins.entries.xai.config.webSearch.apiKey",
    docsPath: "/tools/grok-search",
    tests: [
      "src/commands/doctor/shared/legacy-web-tools-migrate.test.ts",
      "src/commands/doctor/shared/legacy-config-migrate.test.ts",
    ],
  }),
  compatRecord("doctor-talk-provider-shape", "removal-pending", {
    owner: "tts",
    introduced: "2026-04-26",
    source: "legacy talk provider scalar fields and provider/provider ids",
    migration: "src/commands/doctor/shared/legacy-talk-config-normalizer.ts",
    replacement: "talk.providers.<provider>",
    docsPath: "/tools/tts",
  }),
  compatRecord("doctor-legacy-tools-by-sender", "removal-pending", {
    owner: "tools",
    introduced: "2026-04-26",
    source: "untyped toolsBySender keys",
    migration: "src/commands/doctor/shared/legacy-tools-by-sender.ts",
    replacement: "typed id:, e164:, username:, or name: sender keys",
    docsPath: "/tools/exec-approvals",
    tests: ["src/commands/doctor/shared/legacy-tools-by-sender.test.ts"],
  }),
] as const satisfies readonly DoctorDeprecationCompatRecord[];

/** List every doctor compatibility record, including removed or still-active entries. */
export function listDoctorDeprecationCompatRecords(): readonly DoctorDeprecationCompatRecord[] {
  return DOCTOR_DEPRECATION_COMPAT_RECORDS;
}
