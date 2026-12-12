"""Read genuine pinned historical caller source, never current CI evidence.

No archive is executable by GitHub. Consumers use verified text, not a callable
workflow/action path. Running historical assertions is not product acceptance.
"""
import hashlib
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
ARCHIVE = Path(__file__).with_name("test-data") / "historical-v105"


def historical_text(name):
    names = {"workflow": "fork-release-pipeline.yml.txt",
             "action": "retain-private-oci.action.yml.txt",
             "dispatcher": "clawsweeper-dispatch.yml.txt",
             "pr": "pr.reviewed.py.txt"}
    filename = names[name]
    pins = json.loads((ARCHIVE / "PINS.json").read_text())
    if (pins.get("schema") != "openclaw.inert-historical-source.v1" or
            pins.get("repository") != "fr-meyer/openclaw" or
            pins.get("repositoryId") != 1309456040 or pins.get("executable") is not False):
        raise ValueError("invalid inert historical source declaration")
    entries = [item for item in pins["files"] if item["file"] == filename]
    if len(entries) != 1:
        raise ValueError("ambiguous historical source pin")
    raw = (ARCHIVE / filename).read_bytes()
    blob = hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()
    if (len(raw) != entries[0]["bytes"] or
            hashlib.sha256(raw).hexdigest() != entries[0]["sha256"] or
            blob != entries[0]["gitBlob"]):
        raise ValueError("historical source differs from original pinned Git artifact")
    return raw.decode("utf-8")


def stage_historical_action_owner(temporary_root):
    """Give archived Bash its original path geometry using REAL current source.

    Only test-owned scratch is written; no .github file/action is installed.
    The symlink is to the actual current scripts directory, not a stub helper.
    """
    root = Path(temporary_root) / "historical-action-owner"
    action_path = root / ".github/actions/archived-private-oci"
    action_path.mkdir(parents=True, exist_ok=True)
    scripts = root / "scripts"
    if not scripts.exists():
        scripts.symlink_to(ROOT / "scripts", target_is_directory=True)
    if scripts.resolve() != (ROOT / "scripts").resolve():
        raise ValueError("historical action scratch source changed")
    return action_path


def historical_pr_module():
    """Test-only archived owner, never imported by product commands.

    The original synthetic component suites are kept against their original
    historical implementation. They do not manufacture native CI or Pullfrog
    evidence for the current product.
    """
    import types
    owner = types.ModuleType("inert_historical_pr")
    owner.__file__ = str(ARCHIVE / "pr.reviewed.py.txt")
    exec(compile(historical_text("pr"), owner.__file__, "exec"), owner.__dict__)
    return owner
