#!/usr/bin/env python3
"""Stage/install an operator-supplied, hash-pinned userspace tool bundle only.

No downloads, tool execution, mounts, devices, kernel setup or runtime admission.
The three executable pins identify the previously qualified Linux/amd64 static
composefs 1.0.8 artifacts, built with the corrected private OpenSSL 3.5.10.
"""

import argparse
import hashlib
import os
from pathlib import Path, PurePosixPath
import platform
import shutil
import stat
import struct
import tarfile
import tempfile


PINS = {
    "bin/composefs-info": "777308e64ea04fff484942ccd43b62d9e1c879f292e0080e37073d576a3a0dde",
    "bin/mkcomposefs": "04e89ac1ef489a5f665b17db3d1b63c97c22a2950bcc08cad811ec19dcb714e4",
    "sbin/mount.composefs": "eac0dc99bf6df8c3eed9897f15e449a3fad9eb60f05b66e33f70b6cd8a69f4a4",
}
MAX_BYTES = 32 * 1024 * 1024


def require(condition, message):
    if not condition:
        raise ValueError(message)


def identity(value):
    return (value.st_dev, value.st_ino, value.st_mode, value.st_nlink,
            value.st_uid, value.st_gid, value.st_size, value.st_atime_ns,
            value.st_mtime_ns, value.st_ctime_ns)


def open_bundle(path, expected):
    require(len(expected) == 64 and all(c in "0123456789abcdef" for c in expected),
            "set the exact tools archive SHA256")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NOATIME)
    stream = os.fdopen(fd, "rb")
    try:
        before = os.fstat(fd)
        require(stat.S_ISREG(before.st_mode) and 0 < before.st_size <= MAX_BYTES,
                "tools archive must be a bounded regular file")
        digest = hashlib.sha256()
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
        require(digest.hexdigest() == expected, "tools archive SHA256 mismatch")
        require(identity(os.fstat(fd)) == identity(before), "tools archive changed")
        stream.seek(0)
        return stream, identity(before)
    except BaseException:
        stream.close()
        raise


def static_amd64(raw):
    require(raw[:6] == b"\x7fELF\x02\x01" and len(raw) >= 64,
            "expected little-endian ELF64")
    require(struct.unpack_from("<HH", raw, 16) == (2, 62),
            "only the qualified static Linux/amd64 ET_EXEC artifacts are supported")
    offset = struct.unpack_from("<Q", raw, 32)[0]
    width, count = struct.unpack_from("<HH", raw, 54)
    require(width >= 56 and 0 < count < 1024 and offset + width * count <= len(raw),
            "invalid ELF program headers")
    require(all(struct.unpack_from("<I", raw, offset + width * i)[0] not in (2, 3)
                for i in range(count)), "dynamic/interpreter ELF is not qualified")


def members(stream):
    files = {}
    total = 0
    count = 0
    # Uncompressed tar only: no decompression or uncontrolled extractall.
    with tarfile.open(fileobj=stream, mode="r:") as archive:
        for member in archive:
            count += 1
            require(count <= 128, "too many tools archive members")
            if member.isdir() and member.name in (".", "./"):
                continue
            name = member.name.removeprefix("./").rstrip("/")
            parts = name.split("/")
            require(name and not name.startswith("/") and "\\" not in name
                    and all(part not in ("", ".", "..") for part in parts),
                    "unsafe tools archive path")
            if member.isdir():
                continue
            require(member.isfile() and name not in files, "links/special/duplicate files refused")
            license_file = (name.startswith("share/licenses/") or name.startswith("licenses/")
                            or (len(parts) == 1 and any(token in name.casefold()
                                for token in ("copying", "license", "notice", "provenance"))))
            require(name in PINS or license_file, "unexpected tools archive file: " + name)
            total += member.size
            require(0 <= member.size <= MAX_BYTES and total <= MAX_BYTES,
                    "tools archive payload exceeds limit")
            with archive.extractfile(member) as source:
                raw = source.read(MAX_BYTES + 1)
            require(len(raw) == member.size, "truncated tools archive file")
            if name in PINS:
                require(hashlib.sha256(raw).hexdigest() == PINS[name], "unqualified executable: " + name)
                static_amd64(raw)
            else:
                require(member.size <= 1024 * 1024, "oversized license/provenance file")
            files[name] = raw
    require(set(PINS) <= files.keys(), "tools archive must contain all three pinned executables")
    require(len(files) > len(PINS), "include upstream licenses and public source provenance")
    return files


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("stage", "install"))
    parser.add_argument("--archive", required=True)
    parser.add_argument("--sha256", required=True)
    parser.add_argument("--destination", required=True)
    parser.add_argument("--arch", default="")
    args = parser.parse_args()
    source, before = open_bundle(args.archive, args.sha256)
    with source:
        require(identity(os.fstat(source.fileno())) == before, "tools archive changed before validation")
        payload = members(source)
        require(identity(os.fstat(source.fileno())) == before, "tools archive changed during validation")
        destination = Path(args.destination)
        if args.action == "stage":
            require(identity(os.fstat(source.fileno())) == before, "tools archive changed before staging")
            destination.parent.mkdir(parents=True, exist_ok=True)
            require(not destination.is_symlink(), "staging destination must not be a symlink")
            if destination.exists() and os.path.samefile(args.archive, destination):
                print("Hash-pinned tools already staged; input left unchanged")
                return
            source.seek(0)
            require(identity(os.fstat(source.fileno())) == before, "tools archive changed before copy")
            with tempfile.NamedTemporaryFile(dir=destination.parent, delete=False) as staged:
                temporary = Path(staged.name)
                try:
                    shutil.copyfileobj(source, staged)
                    staged.flush()
                    os.fsync(staged.fileno())
                    require(identity(os.fstat(source.fileno())) == before, "tools archive changed during staging")
                    os.chmod(temporary, 0o600)
                    os.replace(temporary, destination)
                finally:
                    temporary.unlink(missing_ok=True)
        else:
            arch = args.arch or platform.machine()
            require(arch in ("amd64", "x86_64"), "qualified tools are Linux/amd64 only")
            require(os.geteuid() == 0, "image tool installation must be root-owned")
            require(not destination.exists(), "tools destination must be new")
            destination.mkdir(parents=True, mode=0o755)
            for name, raw in payload.items():
                target = destination / PurePosixPath(name)
                target.parent.mkdir(parents=True, exist_ok=True, mode=0o755)
                target.write_bytes(raw)
                target.chmod(0o755 if name in PINS else 0o644)
    print("Hash-pinned tools " + ("staged" if args.action == "stage" else "installed") + "; no tools executed")


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, tarfile.TarError) as error:
        raise SystemExit("Protected tools refused: " + str(error)) from error
