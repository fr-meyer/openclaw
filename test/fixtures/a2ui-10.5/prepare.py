import base64
import hashlib
import http.client
import io
import json
import os
import pathlib
import re
import subprocess
import sys
import tarfile
import tempfile

REVISION = "30786562e236aab6a924981c62aa61b920132c76"
if not __debug__ or not sys.flags.isolated:
    raise RuntimeError("Run with python3 -ISB")


def fetch(host, route):
    conn = http.client.HTTPSConnection(host, timeout=30)
    try:
        conn.request("GET", route, headers={"User-Agent": "openclaw-widget-test"})
        response = conn.getresponse()
        if response.status != 200:
            raise RuntimeError(f"{host} {route}: HTTP {response.status}")
        data = response.read(12 * 1024**2 + 1)
        assert 0 < len(data) <= 12 * 1024**2
        return data
    finally:
        conn.close()


pins = {
    "package.json": "d710a29089d273e1fd7395447ce7af29a01a0c47238c3b23993d68549b4ee06f",
    "patches/@a2ui__lit@0.12.0.patch": "1cc07844aae2cd1a6ebe80bdb5feb1aedf89f84f0c74bcd170cc4d34046b6fcd",
    "patches/@a2ui__web_core@0.12.0.patch": "37c06a8d997b50dc9127c55c23176f0b722455d7a0fa223bcdea3013b738f583",
    "patches/zod@4.6.6.patch": "9fe4b383c96309498941cafec0f003951e8c68447c668202dc6f122cc4029be2",
    "pnpm-lock.yaml": "251877f1497a222979df6b166212da1a3c61c3e45426a9bb22bb04d86b5063ed",
    "pnpm-workspace.yaml": "d34dce5064d8114504da5acf0b430f64a51033a907fd1490d3c60ca1233ea78c"
}


def materialize(root):
    for file, digest in pins.items():
        data = fetch("raw.githubusercontent.com", f"/fr-meyer/openclaw/{REVISION}/{file}")
        assert hashlib.sha256(data).hexdigest() == digest, file
        (root / file).parent.mkdir(parents=True, exist_ok=True)
        (root / file).write_bytes(data)
    lock = (root / "pnpm-lock.yaml").read_text()
    packages = """@a2ui/lit@0.12.0 @a2ui/web_core@0.12.0 @lit/context@1.1.6
    @lit/reactive-element@2.1.2 @lit-labs/ssr-dom-shim@1.6.0 @preact/signals-core@1.14.4
    lit@3.3.3 lit-element@4.2.2 lit-html@3.3.3
    @types/trusted-types@2.0.7 validate-color@2.2.4 zod@4.6.6
    @lit-labs/signals@0.3.0 signal-polyfill@0.2.2 signal-utils@0.21.1""".split()
    assert len(set(packages)) == len(packages) == 15
    for spec in packages:
        name, version = spec.rsplit("@", 1)
        match = re.findall(r"^  '?" + re.escape(spec) + r"'?:\n    resolution: \{integrity: sha512-([a-zA-Z0-9+/=]+)\}", lock, re.M)
        assert len(match) == 1, spec
        data = fetch("registry.npmjs.org", f"/{name}/-/{name.split('/')[-1]}-{version}.tgz")
        assert hashlib.sha512(data).digest() == base64.b64decode(match[0], validate=True), spec
        dest = root / "node_modules" / name
        prefix = "trusted-types" if name == "@types/trusted-types" else "package"
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as archive:
            for member in archive:
                parts = member.name.split("/")
                assert "\\" not in member.name and ":" not in member.name
                assert parts[0] == prefix and not set(parts) & {"", ".", "..", ".git", "node_modules"}
                if member.isdir():
                    continue
                assert len(parts) > 1 and member.isreg() and not member.linkname and member.size <= 2 * 1024**2
                out = dest.joinpath(*parts[1:])
                out.parent.mkdir(parents=True, exist_ok=True)
                with out.open("xb") as stream:
                    stream.write(archive.extractfile(member).read())
        manifest = json.loads((dest / "package.json").read_bytes())
        assert (manifest["name"], manifest["version"]) == (name, version)
        patch = root / "patches" / (spec.replace("/", "__") + ".patch")
        if patch.is_file():
            subprocess.run(
                ["git", "apply", "--no-index", "--whitespace=nowarn", patch],
                cwd=dest,
                env={**os.environ, "GIT_CEILING_DIRECTORIES": str(root)},
                check=True,
            )


def main():
    modules = pathlib.Path(__file__).resolve().parents[3] / "node_modules"
    parent = modules / ".openclaw-test-fixtures"
    fixture = parent / "a2ui-10.5"
    if modules.is_symlink() or not modules.is_dir() or parent.is_symlink() or fixture.is_symlink():
        raise RuntimeError("Expected an isolated local installation")
    parent.mkdir(exist_ok=True)
    if fixture.exists():
        raise FileExistsError(fixture)
    with tempfile.TemporaryDirectory(dir=parent) as work:
        staged = pathlib.Path(work) / "archived"
        staged.mkdir()
        materialize(staged)
        staged.rename(fixture)


if __name__ == "__main__":
    main()
