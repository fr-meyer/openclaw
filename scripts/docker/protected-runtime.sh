#!/usr/bin/env bash
# Literal setup-state adapter. No Docker, device, kernel or authority operations.
# This array is the single owner of setup.sh's existing persisted settings.
OPENCLAW_DOCKER_SETUP_ENV_KEYS=(
  OPENCLAW_CONFIG_DIR
  OPENCLAW_WORKSPACE_DIR
  OPENCLAW_AUTH_PROFILE_SECRET_DIR
  OPENCLAW_GATEWAY_PORT
  OPENCLAW_BRIDGE_PORT
  OPENCLAW_GATEWAY_BIND
  OPENCLAW_DISABLE_BONJOUR
  OPENCLAW_GATEWAY_TOKEN
  OPENCLAW_IMAGE
  OPENCLAW_EXTRA_MOUNTS
  OPENCLAW_HOME_VOLUME
  OPENCLAW_IMAGE_APT_PACKAGES
  OPENCLAW_IMAGE_PIP_PACKAGES
  OPENCLAW_EXTENSIONS
  OPENCLAW_DOCKER_BUILD_NODE_OPTIONS
  OPENCLAW_DOCKER_BUILD_TSDOWN_MAX_OLD_SPACE_MB
  OPENCLAW_DOCKER_BUILD_SKIP_DTS
  OPENCLAW_INSTALL_BROWSER
  OPENCLAW_SANDBOX
  OPENCLAW_DOCKER_SOCKET
  DOCKER_GID
  OPENCLAW_INSTALL_DOCKER_CLI
  OPENCLAW_ALLOW_INSECURE_PRIVATE_WS
  OPENCLAW_TZ
  OTEL_EXPORTER_OTLP_ENDPOINT
  OTEL_EXPORTER_OTLP_TRACES_ENDPOINT
  OTEL_EXPORTER_OTLP_METRICS_ENDPOINT
  OTEL_EXPORTER_OTLP_LOGS_ENDPOINT
  OTEL_EXPORTER_OTLP_PROTOCOL
  OTEL_EXPORTER_OTLP_TRACES_PROTOCOL
  OTEL_EXPORTER_OTLP_METRICS_PROTOCOL
  OTEL_EXPORTER_OTLP_LOGS_PROTOCOL
  OTEL_SERVICE_NAME
  OTEL_SEMCONV_STABILITY_OPT_IN
  OPENCLAW_OTEL_PRELOADED
  OPENCLAW_SKIP_ONBOARDING
)

OPENCLAW_PROTECTED_SETUP_KEYS=(
  OPENCLAW_PROTECTED_RUNTIME
  OPENCLAW_PROTECTED_LOOP_DEVICE
  OPENCLAW_INSTALL_PROTECTED_TOOLS
  OPENCLAW_PROTECTED_TOOLS_ARCHIVE
  OPENCLAW_PROTECTED_TOOLS_ARCHIVE_SHA256
)

protected_runtime_read_saved() {
  local file="$1" key="$2" line value="" found=""
  [[ -f "$file" ]] || return 1
  while IFS= read -r line || [[ -n "$line" ]]; do
    line="${line%$'\r'}"
    if [[ "${line%%=*}" == "$key" && "$line" == *=* ]]; then
      value="${line#*=}"
      found=1
    fi
  done <"$file"
  [[ -n "$found" ]] || return 1
  # Setup writes literal values. Accept one matching outer quote pair, never eval.
  case "$value" in
    \"*\") value="${value#\"}"; value="${value%\"}" ;;
    \'*\') value="${value#\'}"; value="${value%\'}" ;;
  esac
  printf '%s' "$value"
}

protected_runtime_load_key() {
  local file="$1" key="$2" value
  # An explicitly empty shell value also overrides saved configuration.
  if declare -p "$key" >/dev/null 2>&1; then return; fi
  if value="$(protected_runtime_read_saved "$file" "$key")"; then
    printf -v "$key" '%s' "$value"
    export "$key"
  fi
}

protected_runtime_load() {
  local file="$1" key
  OPENCLAW_PROTECTED_SETUP_MANAGED=""
  for key in "${OPENCLAW_PROTECTED_SETUP_KEYS[@]}"; do
    protected_runtime_load_key "$file" "$key"
  done
  if [[ -n "${OPENCLAW_PROTECTED_RUNTIME:-}${OPENCLAW_INSTALL_PROTECTED_TOOLS:-}" ]]; then
    OPENCLAW_PROTECTED_SETUP_MANAGED=1
    for key in "${OPENCLAW_DOCKER_SETUP_ENV_KEYS[@]}"; do
      # Token resolution stays with setup.sh's existing config/token owner.
      [[ "$key" == OPENCLAW_GATEWAY_TOKEN ]] && continue
      if [[ "$key" == OPENCLAW_SANDBOX && "${OPENCLAW_PROTECTED_RUNTIME:-}" != 1 && "${OPENCLAW_INSTALL_PROTECTED_TOOLS:-}" != 1 ]]; then
        continue
      fi
      protected_runtime_load_key "$file" "$key"
    done
    protected_runtime_load_key "$file" COMPOSE_FILE
  fi
}

protected_runtime_validate() {
  case "${OPENCLAW_PROTECTED_RUNTIME:-}" in ""|0|1) ;; *)
    echo "ERROR: OPENCLAW_PROTECTED_RUNTIME must be 0 or 1" >&2; return 1 ;; esac
  case "${OPENCLAW_INSTALL_PROTECTED_TOOLS:-}" in ""|0|1) ;; *)
    echo "ERROR: OPENCLAW_INSTALL_PROTECTED_TOOLS must be 0 or 1" >&2; return 1 ;; esac
  if [[ "${OPENCLAW_PROTECTED_RUNTIME:-}" == 1 || "${OPENCLAW_INSTALL_PROTECTED_TOOLS:-}" == 1 ]]; then
    if is_truthy_value "${OPENCLAW_SANDBOX:-}"; then
      echo "ERROR: Protected runtime support does not enable the Docker-socket sandbox" >&2
      return 1
    fi
  fi
  if [[ "${OPENCLAW_PROTECTED_RUNTIME:-}" == 1 ]]; then
    [[ "${OPENCLAW_PROTECTED_LOOP_DEVICE:-}" =~ ^/dev/loop[0-9]+$ ]] || {
      echo "ERROR: Select exactly one independently approved /dev/loopN" >&2; return 1;
    }
  elif [[ "${OPENCLAW_PROTECTED_RUNTIME:-}" == 0 ]]; then
    # An explicit disable must not retain a device selector in generated state.
    OPENCLAW_PROTECTED_LOOP_DEVICE=""
  elif [[ -n "${OPENCLAW_PROTECTED_LOOP_DEVICE:-}" ]]; then
    echo "ERROR: Explicit OPENCLAW_PROTECTED_RUNTIME=1 is required for a device mapping" >&2
    return 1
  fi
  if [[ "${OPENCLAW_INSTALL_PROTECTED_TOOLS:-}" == 1 ]]; then
    [[ "${OPENCLAW_PROTECTED_TOOLS_ARCHIVE_SHA256:-}" =~ ^[0-9a-f]{64}$ ]] || {
      echo "ERROR: Set the exact OPENCLAW_PROTECTED_TOOLS_ARCHIVE_SHA256" >&2; return 1;
    }
  fi
  export OPENCLAW_PROTECTED_RUNTIME OPENCLAW_PROTECTED_LOOP_DEVICE
  export OPENCLAW_INSTALL_PROTECTED_TOOLS OPENCLAW_PROTECTED_TOOLS_ARCHIVE OPENCLAW_PROTECTED_TOOLS_ARCHIVE_SHA256
}

protected_runtime_compose() {
  [[ -n "$OPENCLAW_PROTECTED_SETUP_MANAGED" ]] || return 0
  local root="$1" file known index value=""
  local -a selected=("${COMPOSE_FILES[0]}") saved
  # Preserve operator overrides; setup's generated extra mounts remain last,
  # followed only by the versioned device-only profile. No fixed live selector.
  if [[ -n "${COMPOSE_FILE:-}" ]]; then
    IFS=':' read -r -a saved <<<"$COMPOSE_FILE"
    for file in "${saved[@]}"; do
      [[ -n "$file" ]] || continue
      known="${file#"$root/"}"
      case "$known" in
        docker-compose.yml|docker-compose.extra.yml|docker-compose.protected-runtime.yml) continue ;;
        docker-compose.sandbox.yml)
          [[ "${OPENCLAW_PROTECTED_RUNTIME:-}" != 1 ]] || {
            echo "ERROR: Remove the Docker-socket sandbox overlay before enabling protected runtime support" >&2; return 1;
          }
          continue ;;
      esac
      if [[ "$file" != /* ]]; then file="$root/$file"; fi
      selected+=("$file")
    done
  elif [[ -f "$root/docker-compose.override.yml" ]]; then
    selected+=("$root/docker-compose.override.yml")
  fi
  for ((index=1; index<${#COMPOSE_FILES[@]}; index++)); do
    selected+=("${COMPOSE_FILES[index]}")
  done
  if [[ "${OPENCLAW_PROTECTED_RUNTIME:-}" == 1 ]]; then
    selected+=("$root/docker-compose.protected-runtime.yml")
  fi
  COMPOSE_FILES=("${selected[@]}")
  for file in "${COMPOSE_FILES[@]}"; do
    file="${file#"$root/"}"
    value="${value:+$value:}$file"
  done
  export COMPOSE_FILE="$value"
}
