# Optional local build input

No binaries, product code, runtime installation, authority receipts or secrets
belong in Git here. Setup stages `composefs-tools.tar` only for an explicitly
requested local tools image build; it is ignored by Git, not by Docker.

The uncompressed tar must contain the three exact Linux/amd64 static composefs
1.0.8 executables pinned in `../install-protected-tools.py`, at `bin/mkcomposefs`,
`bin/composefs-info` and `sbin/mount.composefs`, plus their upstream licenses and
public source provenance under `share/licenses/` or `licenses/` (root COPYING,
LICENSE, NOTICE and PROVENANCE files are also accepted). Export the existing
qualified tool prefix, not a runtime/credential/workspace directory. Supply the
archive SHA256 independently; setup and the image build both verify it and each
executable. No download, rebuild or substitute binary is performed. The validator
requires at least one accepted-name license/provenance entry; it does not prove
license completeness. The operator must supply and verify all required upstream
notices and public provenance.

## Durable input and clean rebuilds

An enabled clean build is **not self-contained from the Git checkout**: no tool
archive or download endpoint is supplied here. Before depending on this opt-in,
retain the approved uncompressed tar in an operator-owned durable artifact store
outside the disposable container/build context. Record its immutable storage
locator, independent archive SHA256, the three executable pins, public source
versions/digests, build provenance and all required licenses with that artifact.
Keep the approved recovery copy; do not rely on a running container or the local
Git-ignored staging copy as the only source.

For each new checkout/build host, retrieve that same approved archive from the
recorded store into an operator-owned regular local file (not a symlink). Verify
its independently retained SHA256, then set `OPENCLAW_PROTECTED_TOOLS_ARCHIVE` to
that local file, `OPENCLAW_PROTECTED_TOOLS_ARCHIVE_SHA256` to the retained hash and
`OPENCLAW_INSTALL_PROTECTED_TOOLS=1` before running `scripts/docker/setup.sh`.
Setup validates and stages it as `composefs-tools.tar` here; the Docker image
validates it again. Retain/restore the source archive path on later source
rebuilds. A direct Compose build needs this staging step first, and the saved
build-argument values. Only validated tool/license output reaches the final
image, not the input tar or installer.

This source does not establish an existing artifact-store location or a
reconstruction recipe. If the recorded artifact/provenance is unavailable, stop
the enabled build and restore the qualified input; do not fetch a floating
release, substitute distro tools or invent a rebuild. With the opt-in disabled,
no archive is required and no protected tools are installed.

These are the operation-qualified artifacts built with the corrected private
OpenSSL 3.5.10, source archive SHA256
`809c73022dfbda5dc7c6c6908cb838d59cbbace61c02f4e6b5cbf0b3c456ca03`.
The build dependency is not copied into or substituted for system OpenSSL.
Availability of these bytes is not kernel, mount or runtime admission proof.
