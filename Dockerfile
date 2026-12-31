# Opt-in plugin dependencies and supported runtime builds (space- or comma-separated ids).
# Manifest ids and existing source-directory names are accepted.
# Example: docker build --build-arg OPENCLAW_EXTENSIONS="diagnostics-otel,matrix" .
#
# Multi-stage build produces a minimal runtime image without build tools,
# source code, or Bun. Works with Docker, Buildx, and Podman.
# The dependency manifest stages extract only package.json files, so the main
# build layer is not invalidated by unrelated source changes.
#
# Build stages use full trixie; the runtime image is always trixie-slim.
ARG OPENCLAW_RUNTIME_ASSETS=runtime-assets
ARG OPENCLAW_INSTALLED_RUNTIME_INPUT=installed-runtime-directory-input
ARG OPENCLAW_EXTENSIONS=""
ARG OPENCLAW_BUNDLED_PLUGIN_DIR=extensions
ARG OPENCLAW_DOCKER_BUILD_NODE_OPTIONS="--max-old-space-size=8192"
ARG OPENCLAW_DOCKER_BUILD_TSDOWN_MAX_OLD_SPACE_MB=""
ARG OPENCLAW_DOCKER_BUILD_SKIP_DTS=1
ARG OPENCLAW_NODE_TRIXIE_IMAGE="docker.io/library/node:24.22.1-trixie@sha256:e8bc2eedd0e82fb45a4d9a68aff03d1fbe478fc5794a67d7dc06b72a2caaa2ec"
ARG OPENCLAW_NODE_TRIXIE_SLIM_IMAGE="docker.io/library/node:24.22.1-trixie-slim@sha256:43b9ba1142b8dcf33fa8f922ca1be85714adc444e0586c7cf7726daaeabc1bea"
ARG OPENCLAW_NODE_TRIXIE_SLIM_DIGEST="sha256:43b9ba1142b8dcf33fa8f922ca1be85714adc444e0586c7cf7726daaeabc1bea"
# Keep in sync with .github/actions/setup-node-env/action.yml and seed-bun-from-image.mjs.
# To update: docker buildx imagetools inspect docker.io/oven/bun:<version> and use the manifest-list digest.
ARG OPENCLAW_BUN_IMAGE="docker.io/oven/bun:1.4.4@sha256:1d22548f177f4ff38e0c15baa3c2c46c6c2060ba2d1bc573bb4720b407548f1d"

# Base images are pinned to SHA256 digests for reproducible builds.
# Dependabot refreshes these reviewed base snapshots; runtime stages apply
# current Debian security updates separately.
# To update, run: docker buildx imagetools inspect docker.io/library/node:24-trixie and
# docker.io/library/node:24-trixie-slim (or podman) and replace the digests above with the
# current multi-arch manifest list entries.

FROM ${OPENCLAW_NODE_TRIXIE_IMAGE} AS workspace-deps
ARG OPENCLAW_EXTENSIONS
ARG OPENCLAW_BUNDLED_PLUGIN_DIR
# Frozen installs validate every lockfile importer's manifest, including unselected plugins.
# Stage all workspace manifests, then filter dependency installation separately.
# Manifest-only bundled plugins remain valid selections but need no workspace metadata.
# Use COPY because build-context bind mounts are unreliable across supported
# Podman/Buildah hosts. Full trees stay in this disposable stage; later stages
# receive only extracted manifests.
COPY scripts/lib/docker-plugin-selection.mjs /tmp/docker-plugin-selection.mjs
COPY scripts/lib/root-package-bundled-plugin-excludes.mjs /tmp/root-package-bundled-plugin-excludes.mjs
COPY package.json /tmp/package.json
COPY packages /tmp/packages
COPY examples /tmp/examples
COPY ${OPENCLAW_BUNDLED_PLUGIN_DIR} /tmp/${OPENCLAW_BUNDLED_PLUGIN_DIR}
RUN --network=none mkdir -p /out/packages /out/examples "/out/${OPENCLAW_BUNDLED_PLUGIN_DIR}" && \
    for manifest in /tmp/packages/*/package.json /tmp/examples/*/package.json "/tmp/${OPENCLAW_BUNDLED_PLUGIN_DIR}"/*/package.json; do \
      [ -f "$manifest" ] || continue; \
      manifest_path="${manifest#/tmp/}"; \
      mkdir -p "/out/${manifest_path%/package.json}" && \
      cp "$manifest" "/out/$manifest_path"; \
    done && \
    node /tmp/docker-plugin-selection.mjs "/tmp/${OPENCLAW_BUNDLED_PLUGIN_DIR}" "$OPENCLAW_EXTENSIONS" \
      > /out/openclaw-selected-plugin-dirs && \
    node /tmp/docker-plugin-selection.mjs "/tmp/${OPENCLAW_BUNDLED_PLUGIN_DIR}" "$OPENCLAW_EXTENSIONS" \
      --required-platform-packages > /out/openclaw-required-platform-packages && \
    node /tmp/docker-plugin-selection.mjs "/tmp/${OPENCLAW_BUNDLED_PLUGIN_DIR}" "$OPENCLAW_EXTENSIONS" \
      --required-bundled /tmp/package.json > /out/openclaw-workspace-plugin-dirs

# ── Runtime base image ──────────────────────────────────────────
FROM ${OPENCLAW_NODE_TRIXIE_SLIM_IMAGE} AS base-runtime
ARG OPENCLAW_NODE_TRIXIE_SLIM_DIGEST
LABEL org.opencontainers.image.base.name="docker.io/library/node:24.22.1-trixie-slim" \
  org.opencontainers.image.base.digest="${OPENCLAW_NODE_TRIXIE_SLIM_DIGEST}"

# Install runtime utilities, SQLite NOCOW repair tools, and llama-server OpenMP.
# `ca-certificates` ships in `trixie` (full) but not in `trixie-slim`,
# so it must be installed explicitly here. Without it `/etc/ssl/certs/`
# stays empty and every HTTPS outbound dies at TLS handshake with
# `error setting certificate file`.
# The runtime image must include the SSH client because the sandbox backend
# spawns `ssh` directly, and trixie-slim does not provide it.
# Apply current Debian point-release security fixes even when the pinned base
# digest predates them, without waiting for a base-digest refresh.
RUN --network=default --mount=type=cache,id=openclaw-trixie-apt-cache,target=/var/cache/apt,sharing=locked \
    --mount=type=cache,id=openclaw-trixie-apt-lists,target=/var/lib/apt,sharing=locked \
    apt-get update && \
    DEBIAN_FRONTEND=noninteractive apt-get dist-upgrade -y && \
    DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      acl ca-certificates curl e2fsprogs git hostname libgomp1 lsof openssh-client openssl procps psmisc python3 tini && \
    update-ca-certificates

# Acquire one pinned pnpm distribution for both runtime inputs. This stage has
# no source files, private tools, installed assets or candidate lifecycle hooks.
# Corepack installs only the wrapper. Pin the same native archives as the CI seed.
WORKDIR /app
ENV COREPACK_HOME=/usr/local/share/corepack
RUN --network=default set -eu; \
    install -d -m 0755 "$COREPACK_HOME"; \
    corepack enable; \
    pnpm_spec="pnpm@12.15.0+sha512.b3951d6d6ff4a9f13dc7cf56cd28d2b8eb37dbcc9c68e52e1e1191873ea9f82a017287ab50baadc5ccc494f036c67c0e47eb13608c2fa36f47711b61ea128e61"; \
    for attempt in 1 2 3 4 5; do \
      if corepack prepare "$pnpm_spec" --activate; then \
        break; \
      fi; \
      if [ "$attempt" -eq 5 ]; then \
        exit 1; \
      fi; \
      sleep $((attempt * 2)); \
    done; \
    pnpm_arch="$(node -p 'process.arch')"; \
    case "$pnpm_arch" in \
      x64) pnpm_sha512=c9cf9095947ef7e9ebdbd2787d1ce13286a98314c10e776affea5eca8ab55d4b9f9d01677db5d4305b9d0c82b31e2e78e658a71aa98e9977e7d0da2e7cd81c3a ;; \
      arm64) pnpm_sha512=a8c2fff1a097b2587cb5dff0e14f8724da94719dbe9ba11f4db592708cd9466c8fb1114dfb10782cfd54fe1ca6c5cd6248988ab46e7a1c9c767ef504ad61481b ;; \
      *) echo "Unsupported pnpm architecture: $pnpm_arch" >&2; exit 1 ;; \
    esac; \
    pnpm_platform="exe.linux-${pnpm_arch}"; \
    pnpm_dest="$COREPACK_HOME/v1/pnpm/12.15.0/node_modules/@pnpm/$pnpm_platform"; \
    curl --fail --location --proto '=https' --tlsv1.2 --connect-timeout 10 --max-time 120 --retry 3 \
      "https://registry.npmjs.org/@pnpm/$pnpm_platform/-/$pnpm_platform-12.15.0.tgz" \
      --output /tmp/pnpm-native.tgz; \
    printf '%s  %s\n' "$pnpm_sha512" /tmp/pnpm-native.tgz | sha512sum -c -; \
    install -d -m 0755 "$pnpm_dest"; \
    tar -xzf /tmp/pnpm-native.tgz --no-same-owner --strip-components=1 -C "$pnpm_dest"; \
    rm /tmp/pnpm-native.tgz; \
    test -x "$pnpm_dest/pnpm"; \
    COREPACK_ENABLE_NETWORK=0 corepack "$pnpm_spec" --version; \
    chmod -R a+rX "$COREPACK_HOME"; \
    npm install --global npm@latest --ignore-scripts && \
    npm_dir="$(npm root --global)/npm" && \
    cp "$npm_dir/package.json" /tmp/npm-package.json && \
    node -e 'const fs = require("node:fs"); const file = process.argv[1]; const packageJson = JSON.parse(fs.readFileSync(file, "utf8")); delete packageJson.devDependencies; fs.writeFileSync(file, `${JSON.stringify(packageJson, null, 2)}\n`);' "$npm_dir/package.json" && \
    npm update --prefix "$npm_dir" --omit=dev --ignore-scripts --no-audit --no-fund && \
    mv /tmp/npm-package.json "$npm_dir/package.json" && \
    npm cache clean --force

# The full source route inherits only the prewarmed toolchain from the slim base.
FROM ${OPENCLAW_NODE_TRIXIE_IMAGE} AS dependency-toolchain
ENV COREPACK_HOME=/usr/local/share/corepack COREPACK_ENABLE_NETWORK=0
COPY --from=base-runtime /usr/local/share/corepack /usr/local/share/corepack
RUN --network=none corepack enable

# The worker deployment bundle includes both lock-pinned Darwin native archives.
# Seed the cache keyed by integrity before disabling network access.
# Fetch from locked, manifest-only inputs. Native lifecycle code arrives only
# after acquisition. No later step can gain network access from the builder.
FROM dependency-toolchain AS dependency-inputs
ARG OPENCLAW_BUNDLED_PLUGIN_DIR
WORKDIR /app

COPY package.json pnpm-lock.yaml pnpm-workspace.yaml .npmrc ./
COPY vendor/npm/npm-12.2.3-local-ghsa-g3hv-75wg-m249.tgz vendor/npm/PROVENANCE.json ./vendor/npm/
COPY ui/package.json ./ui/package.json
COPY tools/solid-lint/package.json ./tools/solid-lint/package.json
COPY patches ./patches
COPY --from=workspace-deps /out/packages/ ./packages/
COPY --from=workspace-deps /out/examples/ ./examples/
COPY --from=workspace-deps /out/${OPENCLAW_BUNDLED_PLUGIN_DIR}/ ./${OPENCLAW_BUNDLED_PLUGIN_DIR}/
COPY --from=workspace-deps /out/openclaw-workspace-plugin-dirs /tmp/openclaw-workspace-plugin-dirs
COPY --from=workspace-deps /out/openclaw-selected-plugin-dirs /tmp/openclaw-selected-plugin-dirs
COPY --from=workspace-deps /out/openclaw-required-platform-packages /tmp/openclaw-required-platform-packages
RUN --network=default --mount=type=cache,id=openclaw-pnpm-store,target=/root/.local/share/pnpm/store,sharing=locked \
    set -eu; \
    test "$(node -p "require('./package.json').packageManager")" = "pnpm@12.15.0+sha512.b3951d6d6ff4a9f13dc7cf56cd28d2b8eb37dbcc9c68e52e1e1191873ea9f82a017287ab50baadc5ccc494f036c67c0e47eb13608c2fa36f47711b61ea128e61"; \
    printf '%s  %s\n' '011eae277f98de740a9601ccc5da1230e70ab48a474763487410d815d231b25d' \
      vendor/npm/npm-12.2.3-local-ghsa-g3hv-75wg-m249.tgz | sha256sum -c -; \
    sha256sum pnpm-lock.yaml pnpm-workspace.yaml > /tmp/openclaw-fetch-inputs.sha256; \
    NODE_OPTIONS=--max-old-space-size=2048 pnpm fetch --ignore-pnpmfile --config.ignoreScripts=true \
      --config.supportedArchitectures.os=linux \
      --config.supportedArchitectures.cpu="$(node -p 'process.arch')" \
      --config.supportedArchitectures.libc=glibc; \
    sha256sum -c /tmp/openclaw-fetch-inputs.sha256; \
    worker_cache=/app/.artifacts/worker-native-assets; \
    install -d -m 0700 "$worker_cache"; \
    worker_version="$(node -p "require('./package.json').dependencies['@openclaw/fs-safe']")"; \
    test "$worker_version" = "0.28.2"; \
    for worker_arch in arm64 x64; do \
      case "$worker_arch" in \
        arm64) integrity='sha512-cixGTQu9nZkX1AdnII4MZzoywINyH7/BG9Pix0AJoE22U7lak3VVEeGKrJ7G9/8Os3SYSvtzk6eipVqNcX087Q==' ;; \
        x64) integrity='sha512-+eGmrPB0xysts7HrPDi62Fu6gi69uNLNhJLYOXl/iJQxE2U9ubZWixSaY5bjlXjVSTGQii3qUU7+iDaKPIARVw==' ;; \
      esac; \
      worker_slug="fs-safe-darwin-$worker_arch"; \
      worker_key="$(printf '%s' "$integrity" | sha256sum | cut -d' ' -f1)"; \
      worker_archive="$worker_cache/darwin-$worker_arch-$worker_version-$worker_key.tgz"; \
      curl --fail --proto '=https' --tlsv1.2 --connect-timeout 10 --max-time 60 --max-filesize 33554432 --retry 3 \
        "https://registry.npmjs.org/@openclaw/$worker_slug/-/$worker_slug-$worker_version.tgz" \
        --output "$worker_archive"; \
      test "sha512-$(openssl dgst -sha512 -binary "$worker_archive" | openssl base64 -A)" = "$integrity"; \
    done; \
    matrix_arch="$(node -p 'process.arch')"; \
    case "$matrix_arch" in \
      x64) matrix_sha256=aeb21029ac6bb29cd06493f67b19a5a75b3d0371a1ab452fe59f78249350f0f7 ;; \
      arm64) matrix_sha256=c43c347f39786ee9f2d11b5ae3088d182c1a81636f2b68dc2297fe6716be2891 ;; \
      *) echo "Unsupported Matrix crypto acquisition architecture: $matrix_arch" >&2; exit 1 ;; \
    esac; \
    matrix_asset="matrix-sdk-crypto.linux-${matrix_arch}-gnu.node"; \
    install -d -m 0755 /opt/openclaw-native-assets; \
    curl --fail --location --proto '=https' --tlsv1.2 --connect-timeout 10 --max-time 120 --retry 3 \
      "https://github.com/matrix-org/matrix-rust-sdk-crypto-nodejs/releases/download/v0.6.6/$matrix_asset" \
      --output "/opt/openclaw-native-assets/$matrix_asset"; \
    printf '%s  %s\n' "$matrix_sha256" "/opt/openclaw-native-assets/$matrix_asset" | sha256sum -c -; \
    rm -rf node_modules

# Both offline installs start without inherited node_modules. The unchanged
# Matrix installer receives the verified native asset via loopback only.
COPY node-version.mjs ./
COPY node-sqlite.mjs ./
COPY node-sqlite-capabilities.mjs ./
COPY runtime-process-bootstrap.generated.mjs ./
COPY runtime-process-scripts.generated.mjs ./
COPY node-runtime-update.mjs ./
COPY node-runtime-recovery.mjs ./
COPY cli-parent-lifetime.mjs ./
COPY node-runtime-env.mjs ./
COPY cli-invocation.mjs ./
COPY cli-root-options.mjs gateway-run-argv.mjs gateway-shutdown-budget.mjs ./
COPY node-host-launcher.mjs ./
COPY node-compile-cache.mjs ./
COPY docker-entrypoint.mjs ./
COPY openclaw.mjs release-launcher-forward.mjs ./
COPY scripts/postinstall-bundled-plugins.mjs scripts/preinstall-package-manager-warning.mjs scripts/windows-cmd-helpers.mjs scripts/prepare-git-hooks.mjs scripts/check-install-dependency-ownership.mjs ./scripts/
COPY scripts/lib/package-dist-imports.mjs ./scripts/lib/package-dist-imports.mjs
COPY scripts/lib/javascript-statements.mjs ./scripts/lib/javascript-statements.mjs
COPY scripts/lib/package-lifecycle-marker.mjs ./scripts/lib/package-lifecycle-marker.mjs
COPY scripts/lib/fs-safe-prebuild.mjs ./scripts/lib/fs-safe-prebuild.mjs
COPY scripts/lib/fs-safe-npm-cli-preload.generated.mjs ./scripts/lib/fs-safe-npm-cli-preload.generated.mjs
COPY scripts/lib/fs-safe-npm-cli-protocol.mjs ./scripts/lib/fs-safe-npm-cli-protocol.mjs
COPY scripts/docker/verify-fs-safe-native.mjs ./scripts/docker/verify-fs-safe-native.mjs
COPY scripts/docker/verify-native-addons.sh ./scripts/docker/verify-native-addons.sh
COPY scripts/docker/run-with-matrix-crypto-cache.mjs ./scripts/docker/run-with-matrix-crypto-cache.mjs

# ── Production dependencies ────────────────────────────────────
FROM dependency-inputs AS production-deps
ARG OPENCLAW_BUNDLED_PLUGIN_DIR
RUN --network=none --mount=type=cache,id=openclaw-pnpm-store,target=/root/.local/share/pnpm/store,sharing=locked \
    set -eu; set -- --filter . --filter ./ui --filter './packages/*'; \
    while IFS= read -r ext; do \
      set -- "$@" --filter "./${OPENCLAW_BUNDLED_PLUGIN_DIR}/$ext"; \
    done < /tmp/openclaw-workspace-plugin-dirs; \
    NODE_OPTIONS=--max-old-space-size=2048 node scripts/docker/run-with-matrix-crypto-cache.mjs \
      "/opt/openclaw-native-assets/matrix-sdk-crypto.linux-$(node -p 'process.arch')-gnu.node" -- \
      pnpm install --frozen-lockfile --offline --prod "$@" \
      --config.supportedArchitectures.os=linux \
      --config.supportedArchitectures.cpu="$(node -p 'process.arch')" \
      --config.supportedArchitectures.libc=glibc
RUN --network=none sh scripts/docker/verify-native-addons.sh

# ── Build ──────────────────────────────────────────────────────
FROM ${OPENCLAW_BUN_IMAGE} AS bun-binary
FROM dependency-inputs AS build
ARG OPENCLAW_DOCKER_BUILD_NODE_OPTIONS
ARG OPENCLAW_DOCKER_BUILD_TSDOWN_MAX_OLD_SPACE_MB
ARG OPENCLAW_DOCKER_BUILD_SKIP_DTS
# Build checks inherit CI severity without changing the runtime image environment.
ARG GITHUB_ACTIONS=false

# Copy pinned Bun binary from the official image instead of fetching via curl.
COPY --from=bun-binary /usr/local/bin/bun /usr/local/bin/bun

# Reduce OOM risk on low-memory hosts during dependency installation.
# Docker builds on small VMs may otherwise fail with "Killed" (exit 137).
# Source asset preparation builds external plugins before runtime pruning.
# Its build dependencies stay in this disposable stage; production remains filtered.
RUN --network=none --mount=type=cache,id=openclaw-pnpm-store,target=/root/.local/share/pnpm/store,sharing=locked \
    NODE_OPTIONS=--max-old-space-size=2048 node scripts/docker/run-with-matrix-crypto-cache.mjs \
      "/opt/openclaw-native-assets/matrix-sdk-crypto.linux-$(node -p 'process.arch')-gnu.node" -- \
      pnpm install --frozen-lockfile --offline \
      --config.supportedArchitectures.os=linux \
      --config.supportedArchitectures.cpu="$(node -p 'process.arch')" \
      --config.supportedArchitectures.libc=glibc

RUN --network=none sh scripts/docker/verify-native-addons.sh

# Public source provenance supplied by release automation or local setup. Keep
# these after the dependency layer so a new timestamp does not invalidate install.
ARG GIT_COMMIT=""
ARG OPENCLAW_BUILD_TIMESTAMP=""
ARG OPENCLAW_DOCKER_BUILD_VERSION=""
ENV GIT_COMMIT=${GIT_COMMIT} \
    OPENCLAW_BUILD_TIMESTAMP=${OPENCLAW_BUILD_TIMESTAMP}

COPY . .

# The build stage also backs non-root live-test containers. Build contexts preserve
# host modes, so normalize copied source readability without re-walking installed deps.
RUN --network=none find /app -path /app/node_modules -prune -o -exec chmod a+rX {} +

# Normalize extension paths now so runtime COPY preserves safe modes
# without adding a second full extensions layer.
RUN --network=none for dir in /app/${OPENCLAW_BUNDLED_PLUGIN_DIR} /app/.agent /app/.agents; do \
      if [ -d "$dir" ]; then \
        find "$dir" -type d -exec chmod 755 {} +; \
        find "$dir" -type f -exec chmod 644 {} +; \
      fi; \
    done

# Force pnpm for UI build (Bun may fail on ARM/Synology architectures)
ENV OPENCLAW_PREFER_PNPM=1
# Correction-release sources keep the base package version; official images
# stamp the complete release version before generating their build metadata.
RUN --network=none set -eu; \
    selected_plugin_dirs="$(cat /tmp/openclaw-selected-plugin-dirs)"; \
    if [ -n "$OPENCLAW_DOCKER_BUILD_VERSION" ]; then \
      pnpm pkg set "version=$OPENCLAW_DOCKER_BUILD_VERSION"; \
    fi; \
    if [ -z "$OPENCLAW_BUILD_TIMESTAMP" ]; then \
      OPENCLAW_BUILD_TIMESTAMP="$(date -u +%Y-%m-%dT%H:%M:%SZ)"; \
      export OPENCLAW_BUILD_TIMESTAMP; \
    fi; \
    if grep -qx 'qa-lab' /tmp/openclaw-selected-plugin-dirs; then \
      export OPENCLAW_BUILD_PRIVATE_QA=1 OPENCLAW_ENABLE_PRIVATE_QA_CLI=1; \
    fi; \
    OPENCLAW_INTERNAL_DOCKER_BUILD=1 OPENCLAW_INTERNAL_DOCKER_BUILD_PLUGIN_IDS="$selected_plugin_dirs" OPENCLAW_RUN_NODE_SKIP_DTS_BUILD="$OPENCLAW_DOCKER_BUILD_SKIP_DTS" OPENCLAW_TSDOWN_MAX_OLD_SPACE_MB="$OPENCLAW_DOCKER_BUILD_TSDOWN_MAX_OLD_SPACE_MB" NODE_OPTIONS="$OPENCLAW_DOCKER_BUILD_NODE_OPTIONS" pnpm_config_verify_deps_before_run=false pnpm build:docker; \
    pnpm_config_verify_deps_before_run=false pnpm ui:build
RUN --network=none if grep -qx 'qa-lab' /tmp/openclaw-selected-plugin-dirs; then \
      pnpm_config_verify_deps_before_run=false pnpm qa:lab:build && \
      mkdir -p dist/extensions/qa-lab/web && \
      rm -rf dist/extensions/qa-lab/web/dist && \
      cp -R extensions/qa-lab/web/dist dist/extensions/qa-lab/web/dist; \
    fi

# Keep compiled workspaces and generated plugin assets, but omit development
# dependency trees before merging the build output into the production install.
FROM build AS runtime-build-output
ARG OPENCLAW_BUNDLED_PLUGIN_DIR
RUN --network=none rm -rf node_modules ui/node_modules && \
    find packages "${OPENCLAW_BUNDLED_PLUGIN_DIR}" -name node_modules -prune -exec rm -rf {} +
# Private QA scenarios execute plugin test sources; normal runtime images do not.
# Prune only this runtime overlay so the build stage remains usable for tests.
RUN --network=none if ! grep -qx 'qa-lab' /tmp/openclaw-selected-plugin-dirs; then \
      find "${OPENCLAW_BUNDLED_PLUGIN_DIR}" -type f -name '*.test.ts' -delete; \
    fi

# Inherit production dependencies instead of copying their full tree again.
# The build overlay also carries the stamped release package.json.
FROM production-deps AS runtime-assets
ARG OPENCLAW_BUNDLED_PLUGIN_DIR
COPY --from=runtime-build-output /app/ ./

# Prune omitted plugins and build metadata, then link the selected plugins'
# plugin-local dependencies under dist/extensions/<id> after package lifecycle
# cleanup so the packaged roots keep them. Keep SDK-native binaries only for
# selected plugins that explicitly require them.
RUN --network=none node scripts/postinstall-bundled-plugins.mjs && \
    OPENCLAW_EXTENSIONS="$(cat /tmp/openclaw-selected-plugin-dirs)" OPENCLAW_BUNDLED_PLUGIN_DIR="$OPENCLAW_BUNDLED_PLUGIN_DIR" node scripts/prune-docker-plugin-dist.mjs && \
    find dist -type f \( -name '*.d.ts' -o -name '*.d.mts' -o -name '*.d.cts' -o -name '*.map' \) -delete && \
    node scripts/docker/write-control-ui-asset-manifest.mjs && \
    if [ -L /app/node_modules/@openclaw/ai ]; then \
      ai_runtime_target="$(readlink -f /app/node_modules/@openclaw/ai)" && \
      ai_runtime_tmp="$(mktemp -d)" && \
      cp -a "$ai_runtime_target" "$ai_runtime_tmp/ai" && \
      rm /app/node_modules/@openclaw/ai && \
      mv "$ai_runtime_tmp/ai" /app/node_modules/@openclaw/ai && \
      rmdir "$ai_runtime_tmp"; \
    fi && \
    rm -rf \
      /app/node_modules/openclaw \
      /app/node_modules/.bin/openclaw \
      /app/node_modules/.pnpm/openclaw@*/node_modules/openclaw && \
    if ! grep -q '^@anthropic-ai/claude-agent-sdk-' /tmp/openclaw-required-platform-packages; then \
      find /app/node_modules/@anthropic-ai -maxdepth 1 -type d \
        -name 'claude-agent-sdk-linux-*' -exec rm -rf {} +; \
    fi && \
    node --input-type=module -e 'await import("grammy")' && \
    node scripts/check-package-dist-imports.mjs /app && \
    node scripts/docker/copy-bootstrap-scripts.mjs /app/.runtime-bootstrap && \
    mkdir -p /app/.runtime-bootstrap/scripts/docker && \
    cp scripts/docker/verify-fs-safe-native.mjs /app/.runtime-bootstrap/scripts/docker/ && \
    cp scripts/lib/guard-inventory-utils.mjs /app/.runtime-bootstrap/scripts/lib/

ARG GIT_COMMIT=""
RUN --network=none node scripts/docker/package-current-publisher.mjs \
    --out /app/.runtime-bootstrap/runtime-plugins --commit "$GIT_COMMIT"

# Omit only two byte-pinned dependency files from the source-built runtime.
# Verify both before removal in this disposable stage, before any final image COPY.
RUN --network=none node --input-type=module <<'NODE'
import * as fs from "node:fs";
import { createHash } from "node:crypto";
import { join } from "node:path";

const app = "/app";
const files = [
  ["@postalsys+vmc@1.1.5/node_modules/@postalsys/vmc/test/fixtures/postal_vmc.key",
    1704n, "0e86ee16ad888e7cfe44f8becd4d83558dcb72280fcdd97654f253fc1fbe3bba"],
  ["bottleneck@2.19.5/node_modules/bottleneck/.env",
    37n, "9a71de52ef575866ca37dce0fe306c2571ed84f780ae2e8a263a6135fc42ac74"],
];
const check = (ok) => { if (!ok) throw new Error("Unexpected runtime dependency fixture"); };
const same = (a, b) => a.dev === b.dev && a.ino === b.ino;
const { O_RDONLY, O_NOFOLLOW, O_NONBLOCK } = fs.constants;
const targets = files.map(([relative, size, digest]) => {
  const path = join(app, "node_modules/.pnpm", relative);
  check(fs.realpathSync.native(path) === path);
  const entry = fs.lstatSync(path, { bigint: true });
  check(entry.isFile() && entry.nlink === 1n && entry.size === size);
  const fd = fs.openSync(path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK);
  try {
    check(same(fs.fstatSync(fd, { bigint: true }), entry));
    check(createHash("sha256").update(fs.readFileSync(fd)).digest("hex") === digest);
  } finally {
    fs.closeSync(fd);
  }
  return { path, entry };
});
// Reject extra links to either file. Do not traverse pnpm's package directory symlinks.
function checkLinks(dir) {
  for (const item of fs.readdirSync(dir, { withFileTypes: true })) {
    const path = join(dir, item.name);
    if (item.isDirectory()) checkLinks(path);
    if (!item.isSymbolicLink()) continue;
    const file = fs.statSync(path, { bigint: true, throwIfNoEntry: false });
    check(!file || !targets.some(({ entry }) => same(file, entry)));
  }
}
checkLinks(app);
for (const { path, entry } of targets) {
  const current = fs.lstatSync(path, { bigint: true });
  check(fs.realpathSync.native(path) === path && same(current, entry) && current.nlink === 1n &&
    current.size === entry.size && current.ctimeNs === entry.ctimeNs);
}
for (const { path } of targets) fs.unlinkSync(path);
NODE

# Only installed assets and pinned helpers feed this route, never source builds.
FROM ${OPENCLAW_NODE_TRIXIE_IMAGE} AS installed-runtime-directory-input
WORKDIR /app
COPY --from=openclaw_installed_runtime /app/ /app/

# Archive recipes admit the exact artifact here, after Docker snapshots the context.
FROM ${OPENCLAW_NODE_TRIXIE_IMAGE} AS installed-runtime-archive-input
ARG OPENCLAW_INSTALLED_RUNTIME_SHA256
WORKDIR /app
COPY --from=openclaw_installed_runtime /installed-runtime.tgz /tmp/installed-runtime.tgz
RUN --network=none test "${#OPENCLAW_INSTALLED_RUNTIME_SHA256}" -eq 64 && \
    case "$OPENCLAW_INSTALLED_RUNTIME_SHA256" in *[!0-9a-f]*) exit 1;; esac && \
    printf "%s  /tmp/installed-runtime.tgz\n" "$OPENCLAW_INSTALLED_RUNTIME_SHA256" | sha256sum -c - && \
    tar -xzf /tmp/installed-runtime.tgz -C / && rm /tmp/installed-runtime.tgz

FROM ${OPENCLAW_INSTALLED_RUNTIME_INPUT} AS installed-runtime-assets
ARG OPENCLAW_EXTENSIONS
COPY pnpm-lock.yaml docker-entrypoint.mjs /app/
RUN --network=none cp -R .runtime-bootstrap/scripts/. scripts/ && \
    mkdir .runtime-bootstrap/runtime-plugins && \
    mkdir -p qa && \
    node .runtime-bootstrap/scripts/finalize-installed-runtime.mjs /app

FROM ${OPENCLAW_RUNTIME_ASSETS} AS selected-runtime-assets

FROM base-runtime AS protected-tools
ARG OPENCLAW_INSTALL_PROTECTED_TOOLS=0
ARG OPENCLAW_PROTECTED_TOOLS_ARCHIVE_SHA256=""
ARG TARGETARCH
COPY scripts/docker/install-protected-tools.py /tmp/install-protected-tools.py
COPY scripts/docker/protected-runtime-assets/ /tmp/protected-runtime-assets/
RUN --network=none mkdir -p /out && \
    case "$OPENCLAW_INSTALL_PROTECTED_TOOLS" in \
      0|"") ;; \
      1) python3 -I -S -B /tmp/install-protected-tools.py install \
           --archive /tmp/protected-runtime-assets/composefs-tools.tar \
           --sha256 "$OPENCLAW_PROTECTED_TOOLS_ARCHIVE_SHA256" \
           --arch "$TARGETARCH" \
           --destination /out/opt/openclaw/protected-runtime-tools ;; \
      *) echo "OPENCLAW_INSTALL_PROTECTED_TOOLS must be 0 or 1" >&2; exit 1 ;; \
    esac

# ── Stage 3: Runtime ────────────────────────────────────────────
FROM base-runtime AS openclaw-runtime
ARG OPENCLAW_BUNDLED_PLUGIN_DIR

# OCI base-image metadata for downstream image consumers.
# If you change these annotations, also update:
# - docs/install/docker/compose-operations.md ("Base image metadata" section)
# - https://docs.openclaw.ai/install/docker
LABEL org.opencontainers.image.source="https://github.com/openclaw/openclaw" \
  org.opencontainers.image.url="https://openclaw.ai" \
  org.opencontainers.image.documentation="https://docs.openclaw.ai/install/docker" \
  org.opencontainers.image.licenses="MIT" \
  org.opencontainers.image.title="OpenClaw" \
  org.opencontainers.image.description="OpenClaw gateway and CLI runtime container image"

WORKDIR /app

COPY --from=protected-tools /out/ /

RUN --network=none chown node:node /app
# The image owns this installation: `openclaw update` names the image update instead of
# replacing code in a container layer that recreation discards.
RUN --network=none printf '%s\n' '{"schemaVersion":1,"owner":"container-image","displayName":"the OpenClaw container image","updateHint":"Pull the new image and recreate the container to update this Gateway."}' > /app/openclaw-install-owner.json && \
    chown node:node /app/openclaw-install-owner.json

COPY --from=selected-runtime-assets --chown=node:node /app/dist ./dist
COPY --from=selected-runtime-assets --chown=node:node /app/node_modules ./node_modules
COPY --from=selected-runtime-assets --chown=node:node /app/package.json .
COPY --from=selected-runtime-assets --chown=node:node /app/pnpm-lock.yaml .
COPY --from=selected-runtime-assets --chown=node:node /app/pnpm-workspace.yaml .
COPY --from=selected-runtime-assets --chown=node:node /app/patches ./patches
COPY --from=selected-runtime-assets --chown=node:node /app/node-version.mjs .
COPY --from=selected-runtime-assets --chown=node:node /app/node-sqlite.mjs .
COPY --from=selected-runtime-assets --chown=node:node /app/node-sqlite-capabilities.mjs .
COPY --from=selected-runtime-assets --chown=node:node /app/runtime-process-bootstrap.generated.mjs .
COPY --from=selected-runtime-assets --chown=node:node /app/runtime-process-scripts.generated.mjs .
COPY --from=selected-runtime-assets --chown=node:node /app/node-runtime-update.mjs .
COPY --from=selected-runtime-assets --chown=node:node /app/node-runtime-recovery.mjs .
COPY --from=selected-runtime-assets --chown=node:node /app/cli-parent-lifetime.mjs .
COPY --from=selected-runtime-assets --chown=node:node /app/node-runtime-env.mjs .
COPY --from=selected-runtime-assets --chown=node:node /app/cli-invocation.mjs .
COPY --from=selected-runtime-assets --chown=node:node /app/cli-root-options.mjs /app/gateway-run-argv.mjs /app/gateway-shutdown-budget.mjs ./
COPY --from=selected-runtime-assets --chown=node:node /app/node-host-launcher.mjs .
COPY --from=selected-runtime-assets --chown=node:node /app/node-compile-cache.mjs .
COPY --from=selected-runtime-assets --chown=node:node /app/docker-entrypoint.mjs .
COPY --from=selected-runtime-assets --chown=node:node /app/openclaw.mjs /app/release-launcher-forward.mjs ./
COPY --from=selected-runtime-assets --chown=node:node /app/.runtime-bootstrap/scripts ./scripts
COPY --from=selected-runtime-assets /app/.runtime-bootstrap/runtime-plugins ./runtime-plugins
COPY --from=selected-runtime-assets --chown=node:node /app/${OPENCLAW_BUNDLED_PLUGIN_DIR} ./${OPENCLAW_BUNDLED_PLUGIN_DIR}
COPY --from=selected-runtime-assets --chown=node:node /app/skills ./skills
COPY --from=selected-runtime-assets --chown=node:node /app/docs ./docs
COPY --from=selected-runtime-assets --chown=node:node /app/qa ./qa
RUN --network=none node /app/scripts/docker/verify-fs-safe-native.mjs --package-root /app --mode require

ARG OPENCLAW_RUNTIME_ASSETS
ARG GIT_COMMIT=""
RUN --network=none if [ "$OPENCLAW_RUNTIME_ASSETS" = "runtime-assets" ]; then \
      node runtime-plugins/verify-package.mjs --verify-installed "$GIT_COMMIT"; \
    fi

# Validate the three version surfaces in every release-built runtime variant.
ARG OPENCLAW_DOCKER_BUILD_VERSION
RUN --network=none if [ -n "$OPENCLAW_DOCKER_BUILD_VERSION" ]; then \
      test "$(node -p "require(\"/app/package.json\").version")" = "$OPENCLAW_DOCKER_BUILD_VERSION"; \
      test "$(node -p "require(\"/app/dist/build-info.json\").version")" = "$OPENCLAW_DOCKER_BUILD_VERSION"; \
      test "$(node /app/openclaw.mjs --version | cut -d ' ' -f 2)" = "$OPENCLAW_DOCKER_BUILD_VERSION"; \
    fi

# Verify the actual packaged manifest against the prewarmed toolchain offline.
RUN --network=none \
    pnpm_spec="$(node -p "require('./package.json').packageManager")" && \
    test "$pnpm_spec" = "pnpm@12.15.0+sha512.b3951d6d6ff4a9f13dc7cf56cd28d2b8eb37dbcc9c68e52e1e1191873ea9f82a017287ab50baadc5ccc494f036c67c0e47eb13608c2fa36f47711b61ea128e61" && \
    COREPACK_ENABLE_NETWORK=0 corepack "$pnpm_spec" --version && \
    chmod a+r /app/pnpm-lock.yaml && \
    chmod -R a+rX "$COREPACK_HOME"

# Install additional system packages needed by your skills or extensions.
# Example: docker build --build-arg OPENCLAW_IMAGE_APT_PACKAGES="python3 wget" .
# Legacy alias: OPENCLAW_DOCKER_APT_PACKAGES is still accepted as a fallback.
ARG OPENCLAW_IMAGE_APT_PACKAGES
ARG OPENCLAW_DOCKER_APT_PACKAGES=""
ENV PATH="/home/node/.local/bin:${PATH}"
RUN --network=none --mount=type=cache,id=openclaw-trixie-apt-cache,target=/var/cache/apt,sharing=locked \
    --mount=type=cache,id=openclaw-trixie-apt-lists,target=/var/lib/apt,sharing=locked \
    packages="${OPENCLAW_IMAGE_APT_PACKAGES:-$OPENCLAW_DOCKER_APT_PACKAGES}"; \
    if [ -n "$packages" ]; then \
      apt-get update && \
      DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends $packages; \
    fi

# Install additional Python packages needed by your plugins or skills.
# Example: docker build --build-arg OPENCLAW_IMAGE_PIP_PACKAGES="requests humanize" .
ARG OPENCLAW_IMAGE_PIP_PACKAGES=""
RUN --network=none --mount=type=cache,id=openclaw-trixie-apt-cache,target=/var/cache/apt,sharing=locked \
    --mount=type=cache,id=openclaw-trixie-apt-lists,target=/var/lib/apt,sharing=locked \
    if [ -n "$OPENCLAW_IMAGE_PIP_PACKAGES" ]; then \
      if ! python3 -m pip --version >/dev/null 2>&1; then \
        apt-get update && \
        DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends python3-pip; \
      fi && \
      python3 -m pip install --no-cache-dir --break-system-packages $OPENCLAW_IMAGE_PIP_PACKAGES; \
    fi

# Optionally install Chromium distributions for browser automation.
# Legacy 1 keeps full Chromium and headless shell; explicit chromium or
# headless-shell installs only that distribution; managed shell use requires an
# explicit executablePath on a separate headless browser profile.
# Must run after node_modules COPY so playwright-core is available.
ARG OPENCLAW_INSTALL_BROWSER=""
ENV PLAYWRIGHT_BROWSERS_PATH=/home/node/.cache/ms-playwright
RUN --network=none --mount=type=cache,id=openclaw-trixie-apt-cache,target=/var/cache/apt,sharing=locked \
    --mount=type=cache,id=openclaw-trixie-apt-lists,target=/var/lib/apt,sharing=locked \
    set -eu; \
    case "$OPENCLAW_INSTALL_BROWSER" in \
      ""|0) exit 0 ;; \
      1) set -- ;; \
      chromium) set -- --no-shell ;; \
      headless-shell) set -- --only-shell ;; \
      *) echo 'OPENCLAW_INSTALL_BROWSER must be empty, 0, 1, chromium, or headless-shell' >&2; exit 1 ;; \
    esac; \
    install -d -m 0755 -o node -g node "$(dirname "$PLAYWRIGHT_BROWSERS_PATH")" && \
    mkdir -p "$PLAYWRIGHT_BROWSERS_PATH" && \
    node /app/node_modules/playwright-core/cli.js install --with-deps "$@" chromium && \
    chown -R node:node "$PLAYWRIGHT_BROWSERS_PATH"

# Optionally install Docker CLI for sandbox container management.
# Build with: docker build --build-arg OPENCLAW_INSTALL_DOCKER_CLI=1 ...
# Adds ~50MB. Only the CLI is installed — no Docker daemon.
# Required for agents.defaults.sandbox to function in Docker deployments.
ARG OPENCLAW_INSTALL_DOCKER_CLI=""
ARG OPENCLAW_DOCKER_GPG_FINGERPRINT="9DC858229FC7DD38854AE2D88D81803C0EBFCD88"
RUN --network=none --mount=type=cache,id=openclaw-trixie-apt-cache,target=/var/cache/apt,sharing=locked \
    --mount=type=cache,id=openclaw-trixie-apt-lists,target=/var/lib/apt,sharing=locked \
    if [ -n "$OPENCLAW_INSTALL_DOCKER_CLI" ]; then \
      apt-get update && \
      DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
        ca-certificates curl gnupg && \
      install -m 0755 -d /etc/apt/keyrings && \
      # Verify Docker apt signing key fingerprint before trusting it as a root key.
      # Require exactly one primary key (`pub` in --with-colons; subkeys use `sub`) so we
      # never pin the first fingerprint while apt trusts extra keys from the same file.
      # Update OPENCLAW_DOCKER_GPG_FINGERPRINT when Docker rotates release keys.
      curl -fsSL --connect-timeout 10 --max-time 120 \
        https://download.docker.com/linux/debian/gpg -o /tmp/docker.gpg.asc && \
      expected_fingerprint="$(printf '%s' "$OPENCLAW_DOCKER_GPG_FINGERPRINT" | tr '[:lower:]' '[:upper:]' | tr -d '[:space:]')" && \
      docker_gpg_pub_count="$(gpg --batch --show-keys --with-colons /tmp/docker.gpg.asc | awk -F: '$1 == "pub" { c++ } END { print c+0 }')" && \
      if [ "$docker_gpg_pub_count" != "1" ]; then \
        echo "ERROR: Docker apt key must contain exactly one public key (found $docker_gpg_pub_count); refusing a multi-key file." >&2; \
        exit 1; \
      fi && \
      actual_fingerprint="$(gpg --batch --show-keys --with-colons /tmp/docker.gpg.asc | awk -F: '$1 == "fpr" { print toupper($10); exit }')" && \
      if [ -z "$actual_fingerprint" ] || [ "$actual_fingerprint" != "$expected_fingerprint" ]; then \
        echo "ERROR: Docker apt key fingerprint mismatch (expected $expected_fingerprint, got ${actual_fingerprint:-<empty>})" >&2; \
        exit 1; \
      fi && \
      gpg --dearmor -o /etc/apt/keyrings/docker.gpg /tmp/docker.gpg.asc && \
      rm -f /tmp/docker.gpg.asc && \
      chmod a+r /etc/apt/keyrings/docker.gpg && \
      printf 'deb [arch=%s signed-by=/etc/apt/keyrings/docker.gpg] https://download.docker.com/linux/debian trixie stable\n' \
        "$(dpkg --print-architecture)" > /etc/apt/sources.list.d/docker.list && \
      apt-get update && \
      DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
        docker-ce-cli docker-compose-plugin; \
    fi

# Expose the CLI binary without requiring npm global writes as non-root.
RUN --network=none ln -sf /app/openclaw.mjs /usr/local/bin/openclaw \
 && chmod 755 /app/openclaw.mjs

# Pre-create default named-volume mount points so first-run Docker volumes copy
# node ownership from the image instead of starting as root-owned directories.
# NOTE: /home/node/.config must be created with node ownership first so that
# the leaf /home/node/.config/openclaw inherits the correct parent permissions.
# Without this, install -d leaves /home/node/.config as root:root.
RUN --network=none chmod 0755 /home/node
RUN --network=none install -d -m 0755 -o node -g node /home/node/.config && \
    install -d -m 0700 -o node -g node \
      /home/node/.openclaw \
      /home/node/.openclaw/workspace \
      /home/node/.config/openclaw && \
    stat -c '%U:%G %a' /home/node/.openclaw | grep -qx 'node:node 700' && \
    stat -c '%U:%G %a' /home/node/.openclaw/workspace | grep -qx 'node:node 700' && \
    stat -c '%U:%G %a' /home/node/.config | grep -qx 'node:node 755' && \
    stat -c '%U:%G %a' /home/node/.config/openclaw | grep -qx 'node:node 700'

ENV NODE_ENV=production
# Limit glibc arena fragmentation; container environment overrides remain authoritative.
ENV MALLOC_ARENA_MAX=2

# Security hardening: Run as non-root user
# The node:24-trixie image includes a 'node' user (uid 1000)
# This reduces the attack surface by preventing container escape via root privileges
USER node

# Verify the shipped toolchain needs no privileged writes or first-run downloads.
RUN --network=none COREPACK_ENABLE_NETWORK=0 PNPM_CONFIG_OFFLINE=true pnpm --version

# Start gateway server with default config.
# In a detected container, an unset gateway.bind defaults to auto (0.0.0.0)
# so port forwarding and container-network ingress can reach it; Tailscale
# Serve/Funnel instead forces loopback. Non-loopback startup still requires
# configured authentication. The image defines no host port publication;
# actual reachability depends on the runtime and network
# topology. Peers on the same container network and hosts with a route to its
# address can reach the listener. Set gateway.bind to loopback explicitly for a
# loopback-only listener; host networking changes what that interface represents.
#
# Built-in probe endpoints for container health checks:
#   - GET /healthz (liveness), GET /startupz (startup/traffic admission),
#     and GET /readyz (channel-aware readiness)
#   - aliases: /health, /startup, and /ready
HEALTHCHECK --interval=3m --timeout=10s --start-period=15s --retries=3 \
  CMD ["node", "dist/docker-healthcheck.js"]
ENTRYPOINT ["tini", "-s", "--", "node", "/app/docker-entrypoint.mjs"]
CMD ["node", "openclaw.mjs", "gateway"]
