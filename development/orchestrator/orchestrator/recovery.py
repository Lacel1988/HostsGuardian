"""G4 preimages and operator-authorized restoration in the existing run evidence.

The Git-dir marker is a trusted-parent quarantine pointer, not an approval or ledger.
Callers must hold exclusive_managed_run for every mutation.
"""
import argparse
import base64
from dataclasses import asdict
import hashlib
import json
import os
from pathlib import Path
import subprocess
import uuid

from .budget import ExecutionBudget, bounded_timeout, checkpoint
from .decisions import ExecutionFailure
from .development import (assert_windows_edit_identity, evidence_directory, prepare_edits,
                          remove_windows_edit, windows_edit_identity, write_edit)
from .governance import Profile, digest, scoped_path, exclusive_managed_run
from .ledger import Ledger, canonical, strict_json
from .workbench import git_read, snapshot


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def safe_file(path):
    path = Path(path)
    cursor = path
    while True:
        if cursor.is_symlink() or (cursor.exists() and getattr(cursor.lstat(), "st_file_attributes", 0) & 0x400):
            raise ValueError("Recovery link/reparse path rejected")
        if cursor.parent == cursor:
            break
        cursor = cursor.parent
    if path.exists() and (not path.is_file() or path.stat().st_nlink != 1):
        raise ValueError("Recovery file must be a single-link regular file")
    return path


def durable(path, raw):
    path = safe_file(path)
    temporary = path.with_name(path.name + "." + uuid.uuid4().hex + ".tmp")
    try:
        with temporary.open("xb") as stream:
            stream.write(raw)
            stream.flush()
            os.fsync(stream.fileno())
        safe_file(path)
        os.replace(temporary, path)
    finally:
        if temporary.exists():
            temporary.unlink()


def git_path(root, name):
    raw = git_read(root, "rev-parse", "--path-format=absolute", "--git-path", name)
    return Path(raw.decode().strip())


def marker_path(root):
    return safe_file(git_path(root, "hostsguardian-quarantine.json"))


def check_clear(root):
    if marker_path(root).exists():
        raise ValueError("WORKSPACE_QUARANTINED: inspect the existing run and authorize exact recovery")


def index_bytes(root):
    path = safe_file(git_path(root, "index"))
    return path.read_bytes() if path.exists() else None


def state(root, targets=()):
    raw = index_bytes(root)
    target_hashes = {}
    for name in targets:
        path = scoped_path(root, name)
        target_hashes[name] = sha(path.read_bytes()) if path.is_file() else None
    return {"source": snapshot(root), "index_sha256": sha(raw) if raw is not None else None,
            "target_sha256": target_hashes}


def encoded(raw):
    return base64.b64encode(raw).decode() if raw is not None else None


def decoded(value):
    return base64.b64decode(value, validate=True) if value is not None else None


def begin(root, operation, profile, task_id, run):
    """Persist and verify preimage before publishing the quarantine marker."""
    check_clear(root)
    run = evidence_directory(root, run)
    targets = {}
    if operation.argv[:1] == ("owned-edits",):
        edits = strict_json(Path(operation.argv[1]).read_text(encoding="utf-8"))
        for path, expected in prepare_edits(root, edits, scoped_path):
            raw = path.read_bytes() if path.exists() else None
            targets[path.relative_to(root).as_posix()] = {
                "before": encoded(raw), "before_sha256": sha(raw) if raw is not None else None,
                "expected_sha256": sha(expected)}
    before = state(root, targets)
    if any(before["target_sha256"][name] != item["before_sha256"] for name, item in targets.items()):
        raise ValueError("Target changed while capturing preimage")
    record = {"schema": "hg-g4-preimage-v1", "task_id": task_id,
              "profile": asdict(profile), "operation": asdict(operation),
              "before": before, "index": encoded(index_bytes(root)), "targets": targets}
    path = run / "preimage.json"
    if path.exists():
        raise ValueError("Preimage cannot be overwritten")
    raw = canonical(record).encode()
    durable(path, raw)
    if safe_file(path).read_bytes() != raw or state(root, targets) != before:
        raise ValueError("Source drift or invalid durable preimage")
    pointer = {"schema": "hg-g4-quarantine-v1", "root": str(root), "task_id": task_id,
               "run": str(run), "preimage_sha256": sha(raw),
               "reason": "EXECUTION_IN_PROGRESS_OR_INTERRUPTED"}
    durable(marker_path(root), canonical(pointer).encode())
    return pointer


def load(root, *, evidence_parent=None):
    pointer = strict_json(marker_path(root).read_text(encoding="utf-8"))
    if set(pointer) != {"schema", "root", "task_id", "run", "preimage_sha256", "reason"} or (
            pointer["schema"] != "hg-g4-quarantine-v1" or pointer["root"] != str(root)):
        raise ValueError("Invalid quarantine binding")
    run = evidence_directory(root, Path(pointer["run"]))
    if evidence_parent is not None and run.parent != evidence_parent:
        raise ValueError("Recovery evidence is outside the protected directory")
    raw = safe_file(run / "preimage.json").read_bytes()
    if sha(raw) != pointer["preimage_sha256"]:
        raise ValueError("Preimage integrity failure")
    record = strict_json(raw.decode())
    if record["task_id"] != pointer["task_id"] or record["profile"]["root"] != str(root):
        raise ValueError("Task/root mismatch")
    for item in record["targets"].values():
        raw = decoded(item["before"])
        if (sha(raw) if raw is not None else None) != item["before_sha256"]:
            raise ValueError("Invalid preimage bytes")
    if (sha(decoded(record["index"])) if record["index"] is not None else None) != record["before"]["index_sha256"]:
        raise ValueError("Invalid saved index")
    ledger = safe_file(run / "events.jsonl")
    if ledger.exists():
        events = Ledger._events(ledger.read_bytes())
        for event in events:
            binding = event.get("run_binding", {})
            if (event.get("task_id") != pointer["task_id"] or
                    binding.get("workspace", {}).get("root") != str(root) or
                    binding.get("operation") != record["operation"]):
                raise ValueError("Recovery ledger task/root/operation mismatch")
    post = run / "postimage.json"
    if post.exists():
        outcome = strict_json(safe_file(post).read_text(encoding="utf-8"))
        ledger = safe_file(run / "events.jsonl")
        actual = sha(ledger.read_bytes()) if ledger.exists() else None
        if (outcome["task_id"] != pointer["task_id"] or
                outcome["preimage_sha256"] != pointer["preimage_sha256"] or
                outcome["ledger_sha256"] != actual):
            raise ValueError("Postimage/ledger binding mismatch")
    return pointer, record, run


def finish(root, success=False, reason="EXECUTION_FAILED_OR_INTERRUPTED", *, on_verified=None):
    """Best-effort observed post-state; failure keeps the pre-write marker."""
    pointer, record, run = load(root)
    observed = state(root, record["targets"])
    drift = False
    if success:
        before_source = record["before"]["source"]
        source = observed["source"]
        targets = record["targets"]
        drift = (observed["index_sha256"] != record["before"]["index_sha256"] or
                 any(source[k] != before_source[k] for k in ("root", "head", "branch", "origin")) or
                 {k:v for k,v in source["files"].items() if k not in targets} !=
                 {k:v for k,v in before_source["files"].items() if k not in targets})
        for name, item in targets.items():
            path = scoped_path(root, name)
            if not path.is_file() or sha(path.read_bytes()) != item["expected_sha256"]:
                drift = True
        if not targets and observed != record["before"]:
            drift = True
        if drift:
            success = False
            reason = "POST_COMPLETION_SOURCE_DRIFT"
    ledger = safe_file(run / "events.jsonl")
    outcome = {"task_id": pointer["task_id"], "preimage_sha256": pointer["preimage_sha256"],
               "observed": observed, "changed": observed != record["before"],
               "technical_completion": success, "reason": reason,
               "ledger_sha256": sha(ledger.read_bytes()) if ledger.exists() else None}
    durable(run / "postimage.json", canonical(outcome).encode())
    if success and on_verified is not None:
        on_verified(run, observed)
    if success or (not drift and observed == record["before"]):
        marker_path(root).unlink()
    else:
        pointer["reason"] = reason
        durable(marker_path(root), canonical(pointer).encode())
    if drift:
        raise ValueError("Post-completion source drift; quarantine retained")
    return outcome


def inspect(root, *, evidence_parent=None):
    pointer, record, run = load(root, evidence_parent=evidence_parent)
    observed = state(root, record["targets"])
    ledger = safe_file(run / "events.jsonl")
    return {"schema": "hg-recovery-authorization-v1", "id": "",
            "operator_ref": "", "root": str(root), "task_id": pointer["task_id"],
            "preimage_sha256": pointer["preimage_sha256"],
            "observed_sha256": digest(observed),
            "ledger_sha256": sha(ledger.read_bytes()) if ledger.exists() else None,
            "timeout_seconds": 60}


def restore_progress(original, wanted, observed):
    """Recognize a contiguous overwrite before the final truncate."""
    prefix = 0
    for actual, desired in zip(observed, wanted):
        if actual != desired:
            break
        prefix += 1
    return observed == wanted[:prefix] + original[prefix:]


def record_edit_intent(run, name, stream, content):
    record = {"path": name, "wanted": encoded(content), "identity": windows_edit_identity(stream)}
    durable(run / ("edit-intent-" + sha(name.encode()) + ".json"), canonical(record).encode())


def interrupted_target(run, name, observed, wanted, item, intent):
    if os.name != 'nt' or observed is None:
        raise ValueError("Target differs from both authorized preimage and postimage")
    if intent.exists() and wanted is not None:
        previous = strict_json(intent.read_text(encoding="utf-8"))
        if (previous["path"] == name and previous["wanted_sha256"] == item["before_sha256"]
                and restore_progress(decoded(previous["original"]), wanted, observed)):
            return previous["identity"]
    edit_intent = safe_file(run / ("edit-intent-" + sha(name.encode()) + ".json"))
    if edit_intent.exists():
        previous = strict_json(edit_intent.read_text(encoding="utf-8"))
        prospective = decoded(previous["wanted"])
        if (previous["path"] == name and sha(prospective) == item["expected_sha256"]
                and restore_progress(wanted or b"", prospective, observed)):
            return previous["identity"]
    raise ValueError("Target is outside the recorded write progress")


def recorded_identity(run, name, item, intent):
    if intent.exists():
        previous = strict_json(intent.read_text(encoding="utf-8"))
        if previous["path"] != name or previous["wanted_sha256"] != item["before_sha256"]:
            raise ValueError("Restore intent differs from the approved target")
        return previous["identity"]
    forward = safe_file(run / ("edit-intent-" + sha(name.encode()) + ".json"))
    if forward.exists():
        previous = strict_json(forward.read_text(encoding="utf-8"))
        if previous["path"] != name or sha(decoded(previous["wanted"])) != item["expected_sha256"]:
            raise ValueError("Edit intent differs from the approved target")
        return previous["identity"]
    return None


def restore_target(root, path, observed, wanted, *, intent=None, prior_identity=None):
    if os.name == 'nt':
        if wanted is None:
            remove_windows_edit(root, path, sha(observed), identity=prior_identity)
        else:
            def before_write(stream):
                identity = windows_edit_identity(stream)
                if prior_identity is not None and identity != prior_identity:
                    raise ValueError("Interrupted recovery target identity or ACL changed")
                durable(intent, canonical({"path": path.relative_to(root).as_posix(),
                                            "original": encoded(observed),
                                            "wanted_sha256": sha(wanted),
                                            "identity": identity}).encode())

            write_edit(root, path, sha(observed) if observed is not None else None, wanted,
                       before_write=before_write if intent is not None else None)
    elif wanted is None:
        path.unlink()
    else:
        durable(path, wanted)


def restore(approval, expected_approval, *, evidence_parent=None, before_restore=None, on_restored=None):
    """Restore only approved targets from authenticated bytes under the existing lock."""
    if sha(canonical(approval).encode()) != expected_approval:
        raise ValueError("Recovery authorization digest mismatch")
    required = {"schema", "id", "operator_ref", "root", "task_id", "preimage_sha256",
                "observed_sha256", "ledger_sha256", "timeout_seconds"}
    if set(approval) != required or approval["schema"] != "hg-recovery-authorization-v1":
        raise ValueError("Invalid recovery authorization")
    if not all(isinstance(approval[k], str) and approval[k].strip() for k in ("id", "operator_ref")):
        raise ValueError("Explicit operator recovery decision required")
    root = Path(approval["root"])
    pointer, record, run = load(root, evidence_parent=evidence_parent)
    profile = dict(record["profile"])
    profile["components"] = dict(profile["components"])
    profile["requirements"] = dict(profile["requirements"])
    with ExecutionBudget(approval["timeout_seconds"], max_attempts=1).activate():
        with exclusive_managed_run(Profile.load(profile)):
            pointer, record, run = load(root, evidence_parent=evidence_parent)
            expected = inspect(root, evidence_parent=evidence_parent)
            for key in ("root", "task_id", "preimage_sha256", "observed_sha256", "ledger_sha256"):
                if approval[key] != expected[key]:
                    raise ValueError("Recovery binding or observed state changed")
            current = state(root, record["targets"])
            before = record["before"]
            targets = record["targets"]
            if current["index_sha256"] != before["index_sha256"]:
                raise ValueError("Index drift requires manual review; index will not be overwritten")
            source, original = current["source"], before["source"]
            if any(source[k] != original[k] for k in ("root", "head", "branch", "origin")):
                raise ValueError("Workspace drift")
            if {k:v for k,v in source["files"].items() if k not in targets} != {
                    k:v for k,v in original["files"].items() if k not in targets}:
                raise ValueError("External source drift requires manual review")
            if before_restore is not None:
                before_restore(current, before)
            prepared = []
            for name, item in targets.items():
                path = scoped_path(root, name)
                raw = path.read_bytes() if path.exists() else None
                actual = sha(raw) if raw is not None else None
                wanted = decoded(item["before"])
                intent = safe_file(run / ("restore-intent-" + sha(name.encode()) + ".json"))
                prior_identity = None
                if actual not in (item["before_sha256"], item["expected_sha256"]):
                    prior_identity = interrupted_target(run, name, raw, wanted, item, intent)
                elif os.name == 'nt' and raw is not None:
                    prior_identity = recorded_identity(run, name, item, intent)
                if prior_identity is not None:
                    assert_windows_edit_identity(root, path, actual, prior_identity)
                prepared.append((path, raw, wanted, intent, prior_identity))
            receipt = run / ("recovery-" + sha(approval["id"].encode()) + ".json")
            if receipt.exists():
                raise ValueError("Recovery authorization already consumed; inspect and authorize a new attempt")
            durable(receipt, canonical({"status": "STARTED", "authorization": approval,
                                       "authorization_sha256": expected_approval}).encode())
            # Recheck the full observed state after receipt publication and before writes.
            if state(root, targets) != current:
                raise ValueError("Source changed before recovery writes")
            for path, observed, wanted, intent, prior_identity in prepared:
                checkpoint()
                scoped_path(root, path.relative_to(root).as_posix())
                if (path.read_bytes() if path.exists() else None) != observed:
                    raise ValueError("Target changed during recovery")
                if wanted != observed:
                    restore_target(root, path, observed, wanted, intent=intent, prior_identity=prior_identity)
                elif prior_identity is not None:
                    assert_windows_edit_identity(root, path, sha(observed), prior_identity)
            if state(root, targets) != before:
                raise ValueError("Recovery postcondition failed; quarantine retained")
            if on_restored is not None:
                on_restored(current, before)
            durable(receipt, canonical({"status": "RESTORED", "authorization": approval,
                                       "authorization_sha256": expected_approval,
                                       "final_state": before}).encode())
            marker_path(root).unlink()
            return {"status": "PASS", "scope": "exact preimage restored", "g5": "UNCHANGED", "g6": "PENDING"}


def main(argv):
    parser = argparse.ArgumentParser()
    parser.add_argument("--recovery-inspect", type=Path)
    parser.add_argument("--recover", type=Path)
    parser.add_argument("--authorization-sha256")
    args = parser.parse_args(argv)
    try:
        if bool(args.recovery_inspect) == bool(args.recover):
            raise ValueError("Choose exactly one recovery mode")
        if args.recovery_inspect:
            root = args.recovery_inspect.resolve(strict=True)
            pointer, record, run = load(root)
            print(canonical({"authorization_template": inspect(root), "quarantine": pointer,
                             "worktree_changed": state(root, record["targets"]) != record["before"],
                             "operator_decision_required": True}))
        else:
            approval = strict_json(args.recover.read_text(encoding="utf-8"))
            print(canonical(restore(approval, args.authorization_sha256)))
        return 0
    except (ExecutionFailure, ValueError, OSError, KeyError, TypeError, subprocess.SubprocessError) as exc:
        print(canonical({"status": "BLOCK", "reason": str(exc) if isinstance(exc, (ValueError, ExecutionFailure)) else type(exc).__name__,
                         "next_action": "Inspect preserved run, verify preimage and exact current state; issue fresh recovery authorization."}))
        return 1
