---
summary: "Bind modes, reaching host providers, the Claude CLI backend, Bonjour, and what persists"
read_when:
  - The container cannot reach a provider running on your host
  - You are deciding what to mount and back up
  - You want the Claude CLI backend inside the container
title: "Docker networking, providers, and storage"
sidebarTitle: "Networking and storage"
---

Bind modes, host-provider URLs, the Claude CLI backend, Bonjour/mDNS, and mounted state. Part of the [Docker](/install/docker) guide.

## LAN vs loopback

`scripts/docker/setup.sh` defaults `OPENCLAW_GATEWAY_BIND=lan` so `http://127.0.0.1:18789` on the host works with Docker port publishing.

- `lan` (default): host browser and host CLI can reach the published gateway port.
- `loopback`: only processes inside the container network namespace can reach the gateway directly.

<Note>
Use bind mode values in `gateway.bind` (`lan` / `loopback` / `custom` / `tailnet` / `auto`), not host aliases like `0.0.0.0` or `127.0.0.1`. Also note `loopback` and `tailnet` are host-centric: inside a container network namespace there is no Tailscale interface, and both modes leave published ports unable to reach the gateway (`tailnet` falls back to loopback-only). Containerized gateways should keep `lan` (the setup default) or use `custom` with `customBindHost: "0.0.0.0"`.
</Note>

## Host local providers

Inside the container, `127.0.0.1` is the container itself, not the host. Use `host.docker.internal` for providers running on the host:

| Provider  | Host default URL         | Docker setup URL                    |
| --------- | ------------------------ | ----------------------------------- |
| LM Studio | `http://127.0.0.1:1234`  | `http://host.docker.internal:1234`  |
| Ollama    | `http://127.0.0.1:11434` | `http://host.docker.internal:11434` |

The bundled setup uses those URLs as LM Studio/Ollama onboarding defaults, and `docker-compose.yml` maps `host.docker.internal` to the host gateway on Linux Docker Engine (Docker Desktop provides the same alias on macOS/Windows). Host services must listen on an address Docker can reach:

```bash
lms server start --port 1234 --bind 0.0.0.0
OLLAMA_HOST=0.0.0.0:11434 ollama serve
```

Using your own Compose file or `docker run`? Add the same mapping yourself, e.g. `--add-host=host.docker.internal:host-gateway`.

## Claude CLI backend in Docker

The official image does not pre-install Claude Code. Install and log in inside the container's `node` user, then persist that container home so image upgrades don't erase the binary or auth state.

For a new install, enable a persistent `/home/node` volume before running setup:

```bash
export OPENCLAW_IMAGE="ghcr.io/openclaw/openclaw:latest"
export OPENCLAW_HOME_VOLUME="openclaw_home"
./scripts/docker/setup.sh
```

For an existing install, preserve the current approved image, complete mount
list, ports and Compose selection. When setup manages the [protected runtime](/install/docker#protected-external-runtimes-linux-opt-in), it reloads saved settings unless you override them. Otherwise re-export those settings first. Never source an unreviewed `.env` as a shell script.

A new home volume does **not** import the old container's writable-layer files.
Prepare the private backing through the application's supported installer or an
approved consistent migration before replacing the container. An empty bind can
hide existing tools or credentials. Keep the separate state, workspace and
legacy auth-profile mounts at their existing destinations.

```bash
# After the backing and all current deployment settings are prepared:
: "${OPENCLAW_HOME_VOLUME:?set the approved home volume or bind path}"
./scripts/docker/setup.sh
```

The generated overlay mounts the selected home for gateway and CLI. Keep the
complete existing Compose file set and override order for subsequent commands.

```bash
docker compose -f docker-compose.yml -f docker-compose.extra.yml run --rm \
  --entrypoint sh openclaw-cli -lc \
  'curl -fsSL https://claude.ai/install.sh | bash'
```

The native installer writes `claude` to `/home/node/.local/bin/claude`. The
OpenClaw image includes `/home/node/.local/bin` on `PATH`, so the bundled
Anthropic plugin resolves it without an adapter config override.

Log in and verify from the same persisted home:

```bash
docker compose -f docker-compose.yml -f docker-compose.extra.yml run --rm \
  --entrypoint /home/node/.local/bin/claude openclaw-cli auth login
docker compose -f docker-compose.yml -f docker-compose.extra.yml run --rm \
  --entrypoint /home/node/.local/bin/claude openclaw-cli auth status --text
docker compose -f docker-compose.yml -f docker-compose.extra.yml run --rm \
  openclaw-cli models auth login \
  --provider anthropic --method cli --set-default
docker compose -f docker-compose.yml -f docker-compose.extra.yml run --rm \
  openclaw-cli models list --provider anthropic
```

The login keeps `anthropic/*` model refs and runs them through the bundled `claude-cli` backend:

```bash
docker compose -f docker-compose.yml -f docker-compose.extra.yml run --rm \
  openclaw-cli agent \
  --agent main \
  --model anthropic/claude-sonnet-4-6 \
  --message "Say hello from Docker Claude CLI"
```

`OPENCLAW_HOME_VOLUME` persists the native install under `/home/node/.local/bin` and `/home/node/.local/share/claude`, plus Claude Code settings/auth under `/home/node/.claude` and `/home/node/.claude.json`. Persisting only `/home/node/.openclaw` is not enough; if you use `OPENCLAW_EXTRA_MOUNTS` instead of a home volume, mount all of those Claude paths into both services.

<Note>
For shared production automation or predictable Anthropic billing, prefer the Anthropic API-key path. Claude CLI reuse follows Claude Code's installed version, account login, billing, and update behavior.
</Note>

## Bonjour / mDNS

Docker bridge networking usually doesn't forward Bonjour/mDNS multicast (`224.0.0.251:5353`) reliably. When `OPENCLAW_DISABLE_BONJOUR` is unset, the bundled Bonjour plugin auto-disables LAN advertising once it detects it's running in a container, so it won't crash-loop retrying multicast the bridge drops. Set `OPENCLAW_DISABLE_BONJOUR=1` to force it off regardless of detection, or `0` to force it on (only on host networking, macvlan, or another network where mDNS multicast is known to work).

Use the published Gateway URL, Tailscale, or wide-area DNS-SD for Docker hosts otherwise. See [Bonjour discovery](/gateway/bonjour) for gotchas and troubleshooting.

## Storage and persistence

Docker Compose bind-mounts `OPENCLAW_CONFIG_DIR` to `/home/node/.openclaw`, `OPENCLAW_WORKSPACE_DIR` to `/home/node/.openclaw/workspace`, and `OPENCLAW_AUTH_PROFILE_SECRET_DIR` to `/home/node/.config/openclaw`, so those paths survive container replacement. When a variable is unset, `docker-compose.yml` falls back under `${HOME}`, or `/tmp` if `HOME` itself is missing, so `docker compose up` never emits an empty-source volume spec on bare environments.

Keep SQLite state on a persistent local filesystem on the Docker host, including
any custom database paths. Use a local bind mount or a Docker volume backed by
local storage; a named volume can still use a network-backed driver. Avoid NAS
mounts over NFS, SMB, or CIFS: they do not provide the shared-memory coordination
SQLite WAL requires, which can cause corruption.

OpenClaw automatically uses rollback journaling (`journal_mode=DELETE`) on
detected NFS/SMB/CIFS mounts. This protection does not make network storage the
recommended deployment or remove its locking requirements. [Doctor](/gateway/doctor/checks)
warns about confirmed network-backed SQLite paths without blocking updates. To
relocate, stop the Gateway, back up the state, and move the whole state directory
and any custom database paths to local storage before restarting. Keep one
Gateway replica per state volume and follow the
[stop-first upgrade sequence](/install/docker#upgrading-container-images).

That mounted config directory holds:

- `openclaw.json` for behavior config
- `state/openclaw.sqlite` for shared provider auth and `agents/<agentId>/agent/openclaw-agent.sqlite` for agent-local OAuth/API-key profiles
- `.env` for env-backed runtime secrets such as `OPENCLAW_GATEWAY_TOKEN`

The auth-profile secret directory stores the local encryption key used to recover legacy encrypted OAuth sidecar credentials. Keep it with your Docker host state, but separate from `OPENCLAW_CONFIG_DIR`.

Current OAuth token material is stored as plaintext in SQLite under `OPENCLAW_CONFIG_DIR`, including access, refresh, and ID-token values. The separate key mount does not encrypt current SQLite rows or protect these tokens from a state-only backup or copy. Treat the config directory and its backups as credentials.

Installed downloadable plugins store package state under the mounted OpenClaw home, so install records and package roots survive container replacement; gateway startup does not regenerate bundled-plugin dependency trees.

For full VM persistence details, see [Docker VM Runtime - What persists where](/install/docker-vm-runtime#what-persists-where).

**Disk growth hotspots:** `media/`, per-agent SQLite databases, legacy session JSONL transcripts, the shared SQLite state database, installed plugin package roots, and rolling file logs under the selected state directory's `logs/` directory.

### Other native tools and private runtime homes

State/workspace mounts do not persist arbitrary files elsewhere under
`/home/node`. A `~/.local/bin` alias is separate from its target: preserving the
target under `~/.openclaw` does not preserve the alias. Do not assume moving a
launcher into `~/.openclaw/bin` automatically puts it on the image's `PATH`.

For a small set of paths, use existing `OPENCLAW_EXTRA_MOUNTS`, not a new launcher
service or a global `PATH` change:

| Existing tool path            | What needs preserving                                                          |
| ----------------------------- | ------------------------------------------------------------------------------ |
| `/home/node/.local/bin`       | App-installed launcher aliases and their separately retained targets.          |
| `/home/node/.vibe-kanban/bin` | Versioned executable cache, not the app's private databases or all its state.  |
| Selected Codex home           | Private native runtime state, only if this deployment actually uses that home. |

These shell inputs must identify prepared private persistent host directories.
The complete current extra-mount list must already be exported, even if empty;
do not discard existing mounts. Source names cannot contain commas, colons or
control characters under the existing comma-separated mount grammar.

```bash
: "${OPENCLAW_EXTRA_MOUNTS?export the complete current extra-mount list, empty if none}"
: "${TOOL_LAUNCHER_HOST_DIR:?set the prepared persistent launcher directory}"
: "${VIBE_BIN_CACHE_HOST_DIR:?set the prepared persistent executable-cache directory}"
export OPENCLAW_EXTRA_MOUNTS="${OPENCLAW_EXTRA_MOUNTS:+${OPENCLAW_EXTRA_MOUNTS},}${TOOL_LAUNCHER_HOST_DIR}:/home/node/.local/bin:rw,${VIBE_BIN_CACHE_HOST_DIR}:/home/node/.vibe-kanban/bin:rw"
```

Keep private launcher targets and runtime/data paths in the private deployment,
not in source. Cache persistence does not replace the application's existing
version, architecture and integrity checks or required image packages. Prepare
permissions for the image user. Apply only through the approved setup/recreate
flow with the existing image, full settings and Compose selection. This fragment
neither installs tools nor migrates a live writable layer.

For Codex, keep the **already selected** home and scope. The native CLI resolver
uses `CODEX_HOME` or the OS user's `~/.codex`; relocating OpenClaw state does not
automatically relocate that external CLI home. Agent-scoped Codex homes may
already be inside persistent OpenClaw state. Do not change `homeScope` or share
user credentials merely to solve persistence. See
[Codex home scope](/plugins/codex-harness-reference/app-server-transport).

Only if the default user-scoped container home is actually used:

```bash
: "${CODEX_USER_HOME_HOST_DIR:?set the prepared private Codex home backing}"
export OPENCLAW_EXTRA_MOUNTS="${OPENCLAW_EXTRA_MOUNTS:+${OPENCLAW_EXTRA_MOUNTS},}${CODEX_USER_HOME_HOST_DIR}:/home/node/.codex:rw"
```

For a custom `CODEX_HOME`, preserve its actual container destination instead.
A host `.env` variable is not automatically forwarded into the container. Never
commit Codex credentials, sessions or private state.

If the deployment uses the legacy OpenClaw auth-profile key directory, preserve
its existing private `OPENCLAW_AUTH_PROFILE_SECRET_DIR` backing. Base Compose
already maps it to `/home/node/.config/openclaw` for gateway and CLI: do not add a
duplicate mount or assume an unused directory contains credentials. This is not
Codex's home or every OAuth backend. See
[secrets and storage](/gateway/security/secrets-and-storage).

`OPENCLAW_HOME_VOLUME` is an existing broader alternative covering these paths
under the selected home, while retaining the nested mounts. It still needs an
approved migration; an empty volume is not a preservation step.
