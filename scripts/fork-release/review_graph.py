"""Offline source review for v2026.12.12. The output cannot admit a release."""

import functools
import hashlib
import json
import os
import subprocess
from contextlib import contextmanager

from release import SHA, matches, need, sha256

DRAFT_SHA256 = "a64c7e41058381e351765251787bf45609cf18634c2dc7fbb6ffd28bf03f34b4"
PREFIX = "scripts/fork-release/"


@contextmanager
def objects(repository):
    args = ["git", "--no-lazy-fetch", "--no-replace-objects", "-C", str(repository),
            "-c", "core.commitGraph=false", "-c", "advice.graftFileDeprecated=false"]
    env = dict(PATH=os.environ["PATH"], TMPDIR=os.environ.get("TMPDIR", "/tmp"), LC_ALL="C",
               GIT_OPTIONAL_LOCKS="0", GIT_NO_LAZY_FETCH="1",
               GIT_ALLOW_PROTOCOL="", GIT_TERMINAL_PROMPT="0", GIT_CONFIG_GLOBAL=os.devnull,
               GIT_CONFIG_NOSYSTEM="1", GIT_GRAFT_FILE=os.devnull)

    def git(*command):
        return subprocess.check_output([*args, *command], env=env)

    need(git("rev-parse", "--is-shallow-repository") == b"false\n", "complete ancestry required")
    with subprocess.Popen([*args, "cat-file", "--batch"], env=env,
                          stdin=subprocess.PIPE, stdout=subprocess.PIPE) as process:
        def read(oid, kind):
            process.stdin.write((oid + "\n").encode("ascii"))
            process.stdin.flush()
            header = process.stdout.readline().split()
            need(len(header) == 3 and header[:2] == [oid.encode(), kind], "wrong or missing object " + oid)
            size = int(header[2])
            need(0 <= size <= 200_000_000, "invalid object size")
            data = process.stdout.read(size)
            need(len(data) == size and process.stdout.read(1) == b"\n", "truncated Git object")
            digest = hashlib.sha1(kind + b" " + str(size).encode() + b"\x00")
            digest.update(data)
            need(digest.hexdigest() == oid, "Git object identity mismatch")
            return data

        yield git, read
        process.stdin.close()
        need(process.stdout.read(1) == b"" and process.wait() == 0, "incomplete object verification")


def history(git, read, draft):
    source, main, expected = draft["upstream"], draft["main"], draft["history"]
    tag = read(source["tagObject"], b"tag")
    need(tag.startswith(f"object {source['commit']}\ntype commit\ntag {source['tag']}\n".encode()),
         "upstream tag binding changed")
    listing = git("rev-list", "--max-count=1312", "--parents", "--boundary",
                  source["commit"] + ".." + main["commit"]).decode("ascii").splitlines()
    rows, boundary = {}, set()
    for line in listing:
        key, *parents = line.split()
        oid = key.removeprefix("-")
        need(matches(SHA, oid) and oid not in rows, "invalid graph row")
        rows[oid] = parents
        if key.startswith("-"):
            boundary.add(oid)
    need(sorted(boundary) == expected["boundaries"] and len(rows) - len(boundary) == expected["commits"],
         "incomplete or changed fork graph")
    roots, digest = {}, hashlib.sha256()
    for oid in sorted(rows):
        raw = read(oid, b"commit")
        header = raw.split(b"\n\n", 1)[0].splitlines()
        trees = [line[5:].decode("ascii") for line in header if line.startswith(b"tree ")]
        parents = [line[7:].decode("ascii") for line in header if line.startswith(b"parent ")]
        need(len(trees) == 1 and matches(SHA, trees[0]) and parents == rows[oid], "commit structure changed")
        roots[oid] = trees[0]
        digest.update(f"{oid} {sha256(raw)}\n".encode())
    need(digest.hexdigest() == expected["orderedCommitDigests"], "commit history changed")
    for point in (source, main, draft["predecessor"]):
        need(roots.get(point["commit"]) == point["tree"], "source or predecessor tree changed")
    for oid in boundary - {source["commit"]}:
        git("merge-base", "--is-ancestor", oid, source["commit"])
    for oid in boundary:
        rows.pop(oid)
    seen, todo = set(), [main["commit"]]
    while todo:
        oid = todo.pop()
        if oid not in seen and oid not in boundary:
            need(oid in rows, "missing parent")
            seen.add(oid)
            todo.extend(rows[oid])
    need(seen == rows.keys() and sum(len(ps) > 1 for ps in rows.values()) == expected["merges"],
         "disconnected or incomplete merge history")
    return roots, rows


def changes(git, before, after):
    raw = git("diff-tree", "--raw", "--no-abbrev", "--no-renames", "--no-commit-id",
              "--no-ext-diff", "-r", "-z", before, after).split(b"\0")
    need(raw.pop() == b"" and len(raw) % 2 == 0, "incomplete change listing")
    result = {}
    for header, name in zip(raw[::2], raw[1::2]):
        old, new, left, right, kind = header.decode("ascii").split()
        path = name.decode("utf8")
        need(path and path not in result and old.startswith(":") and kind in ("A", "M", "D", "T")
             and matches(SHA, left) and matches(SHA, right), "invalid change")
        result[path] = {"before": None if kind == "A" else [old[1:], left],
                        "after": None if kind == "D" else [new, right], "decision": "pending"}
    return result


def trace_origins(read, roots, parents, main, delta):
    segments = {part for path in delta for part in path.encode().split(b"/")}

    @functools.lru_cache(maxsize=None)
    def entries(oid):
        raw, offset, result = read(oid, b"tree"), 0, {}
        while offset < len(raw):
            end = raw.index(b"\x00", offset)
            mode, key = raw[offset:end].split(b" ", 1)
            need(len(raw) >= end + 21 and key not in result, "invalid tree entry")
            if key in segments:
                result[key] = [mode.decode("ascii"), raw[end + 1:end + 21].hex()]
            offset = end + 21
        return result

    def at(commit, parts):
        tree = roots[commit]
        for part in parts[:-1]:
            item = entries(tree).get(part)
            if not item or item[0] != "40000":
                return None
            tree = item[1]
        return entries(tree).get(parts[-1])

    for name, row in delta.items():
        todo, seen, origins = [main], set(), set()
        parts = name.encode().split(b"/")
        need(at(main, parts) == row["after"], "main change identity differs")
        while todo:
            oid = todo.pop()
            if oid in seen:
                continue
            seen.add(oid)
            same = [p for p in parents.get(oid, ()) if at(p, parts) == row["after"]]
            if same:
                todo.extend(same)
            else:
                origins.add(oid)
        row["origins"] = sorted(origins)


def verified_tree(git, read, tree):
    listing = git("ls-tree", "-r", "-t", "-z", tree).split(b"\0")
    need(listing.pop() == b"", "truncated candidate tree")
    files, kinds = {}, {tree: b"tree"}
    for row in listing:
        header, raw = row.split(b"\t", 1)
        mode, kind, key = header.split()
        oid, name = key.decode("ascii"), raw.decode("utf8")
        need(matches(SHA, oid) and kinds.setdefault(oid, kind) == kind, "invalid candidate object")
        if kind == b"tree" and mode == b"040000":
            continue
        need(kind == b"blob" and mode in (b"100644", b"100755", b"120000") and name not in files,
             "invalid candidate path")
        files[name] = [mode.decode("ascii"), oid]
    digest = hashlib.sha256()
    for oid in sorted(kinds):
        digest.update(f"{oid} {sha256(read(oid, kinds[oid]))}\n".encode())
    return files, digest.hexdigest()


def historical_checks(read, files, expected, inventory_bytes):
    for name, key in (("manifest.json", "manifestSha256"), ("patch-inventory.json", "inventorySha256")):
        entry = files.get(PREFIX + name)
        need(entry and entry[0] == "100644" and sha256(read(entry[1], b"blob")) == expected[key],
             "candidate must preserve historical " + name)
    manifest = json.loads(read(files[PREFIX + "manifest.json"][1], b"blob"))
    inventory = json.loads(inventory_bytes)
    need(inventory["manifestSha256"] == expected["manifestSha256"] and
         manifest["source"]["commit"] == expected["commit"] and manifest["source"]["tree"] == expected["tree"],
         "predecessor identity mismatch")
    direct = {test: lane for lane, names in manifest["gates"].items() for test in names}
    tests = set(direct) | {test for patch in inventory["patches"] for test in patch["regressionTests"]}
    need(len(direct) == expected["directTests"] and len(tests) == expected["allTests"],
         "historical obligations changed")
    checks = {test: {"lane": direct.get(test, "inventory"), "candidate": files.get(test), "decision": "pending"}
              for test in sorted(tests)}
    return manifest["source"], checks


def audit(manifest_path, inventory_path, repository, candidate):
    need(matches(SHA, candidate), "supply an immutable candidate tree")
    raw = manifest_path.read_bytes()
    need(sha256(raw) == DRAFT_SHA256, "unknown or modified source-review draft")
    draft = json.loads(raw)
    old, main, expected = draft["predecessor"], draft["main"], draft["history"]
    inventory_bytes = inventory_path.read_bytes()
    need(sha256(inventory_bytes) == old["inventorySha256"], "historical inventory changed")
    with objects(repository) as (git, read):
        need(git("cat-file", "-t", candidate) == b"tree\n", "expected a tree, not a commit or tag")
        roots, parents = history(git, read, draft)
        delta = changes(git, draft["upstream"]["tree"], main["tree"])
        need(len(delta) == expected["changedPaths"], "source path count changed")
        trace_origins(read, roots, parents, main["commit"], delta)
        links = [oid for row in delta.values() for oid in row["origins"]]
        need(len(links) == expected["originLinks"] and len(set(links)) == expected["originCommits"],
             "incomplete source origins")
        files, digest = verified_tree(git, read, candidate)
        previous, tests = historical_checks(read, files, old, inventory_bytes)
        production = changes(git, previous["baseTree"], old["tree"])
        need(len(production) == old["changedPaths"], "predecessor path count changed")
        proposed = changes(git, main["tree"], candidate)
        need(files.get("package.json", [None])[0] == "100644", "missing candidate package")
        package = json.loads(read(files["package.json"][1], b"blob"))
        need(type(package) is dict and package.get("version") == draft["upstream"]["tag"][1:],
             "candidate version differs from upstream")
        for paths in (delta, production):
            for name, row in paths.items():
                row["candidate"] = files.get(name)
                if row["after"]:
                    read(row["after"][1], b"blob")
        for row in delta.values():
            if row["before"]:
                read(row["before"][1], b"blob")
    return {"schema": "openclaw.fork-source-review-report.v1", "productionEligible": False,
            "status": "review_required", "manifestSha256": DRAFT_SHA256, "candidateTree": candidate,
            "candidateCommit": None, "candidateObjectsSha256": digest, "candidatePaths": len(files),
            "signatureTrustVerified": False, "source": draft, "mainDelta": delta, "proposedDelta": proposed,
            "predecessorDelta": production, "predecessorUpstreamComparison": "mode-and-object-id",
            "predecessorImageVerified": False, "testObligations": tests}
