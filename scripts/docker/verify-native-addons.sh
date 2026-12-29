#!/bin/sh
set -eu

echo "==> Verifying fs-safe native addon..."
node scripts/docker/verify-fs-safe-native.mjs --package-root /app --mode require

# Matrix's downloader can exit successfully after a transient CDN failure.
# Check both fresh installs, including the build target used by live tests.
# Resolve the dependency from the Matrix workspace to support isolated pnpm installs.
if grep -x 'matrix' /tmp/openclaw-selected-plugin-dirs >/dev/null; then
  echo "==> Verifying matrix-sdk-crypto native addon..."
  binding="$(node --input-type=commonjs <<'NODE'
const fs = require("node:fs");
const path = require("node:path");
const sdk = "@matrix-org/matrix-sdk-crypto-nodejs";
const root = fs.realpathSync(process.cwd());
const plugin = path.join(root, process.env.OPENCLAW_BUNDLED_PLUGIN_DIR || "extensions", "matrix");
const entry = fs.realpathSync(require.resolve(sdk, { paths: [plugin] }));
const folder = path.dirname(entry);
const read = (dir) => JSON.parse(fs.readFileSync(path.join(dir, "package.json"), "utf8"));
const pkg = read(folder);
if (
  !folder.startsWith(root + path.sep) ||
  pkg.name !== sdk ||
  !pkg.version ||
  pkg.version !== read(plugin).dependencies[sdk]
) {
  throw new Error("Matrix native SDK does not match the installed workspace dependency");
}
process.stdout.write(path.join(folder, `matrix-sdk-crypto.linux-${process.arch}-gnu.node`));
NODE
)"
  matrix_binding_present() {
    if [ -L "$binding" ] || { [ -e "$binding" ] && [ ! -f "$binding" ]; }; then
      echo "ERROR: unexpected Matrix native addon file type" >&2
      exit 1
    fi
    [ -f "$binding" ] && [ -s "$binding" ]
  }
  for attempt in 1 2 3 4 5; do
    if matrix_binding_present; then
      exit 0
    fi
    echo "::warning::matrix-sdk-crypto native addon missing; retrying download (${attempt}/5)"
    node "${binding%/*}/download-lib.js" || true
    sleep $((attempt * 2))
  done
  matrix_binding_present || {
    echo "ERROR: matrix-sdk-crypto native addon missing after retries" >&2
    exit 1
  }
elif [ "$?" -eq 1 ]; then
  echo "==> matrix not bundled, skipping matrix-sdk-crypto check"
else
  echo "ERROR: cannot read selected plugin directories" >&2
  exit 1
fi
