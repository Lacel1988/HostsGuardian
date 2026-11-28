"""Load the sealed Orchestrator package from verified bytes."""
import argparse
from contextlib import ExitStack, contextmanager, nullcontext
import hashlib
import importlib.abc
import importlib.util
import json
from pathlib import Path
import sys


def verified_bytes(path, expected):
    if path.is_symlink() or getattr(path.lstat(), "st_file_attributes", 0) & 0x400:
        raise ValueError(f"Linked runtime file: {path.name}")
    value = path.read_bytes()
    if hashlib.sha256(value).hexdigest() != expected:
        raise ValueError(f"Runtime hash mismatch: {path.name}")
    return value


class SealedModules(importlib.abc.MetaPathFinder, importlib.abc.Loader):
    def __init__(self, root, files):
        self.root = root
        self.modules = {}
        for name, value in files.items():
            if not name.startswith("orchestrator/") or not name.endswith(".py"):
                continue
            path = Path(name)
            package = path.name == "__init__.py"
            module = "orchestrator" if package else "orchestrator." + path.stem
            self.modules[module] = (root / path, value, package)

    def find_spec(self, fullname, path=None, target=None):
        if fullname != "orchestrator" and not fullname.startswith("orchestrator."):
            return None
        if fullname not in self.modules:
            raise ModuleNotFoundError(f"Unlisted runtime module: {fullname}")
        _, _, package = self.modules[fullname]
        return importlib.util.spec_from_loader(fullname, self, is_package=package)

    def create_module(self, spec):
        return None

    def exec_module(self, module):
        path, raw, _ = self.modules[module.__name__]
        module.__file__ = str(path)
        exec(compile(raw, str(path), "exec", dont_inherit=True), module.__dict__)


def load_bundle(root, expected):
    for path in (root, *root.parents, root / "orchestrator"):
        if path.is_symlink() or getattr(path.lstat(), "st_file_attributes", 0) & 0x400:
            raise ValueError("Linked runtime directory")
    manifest = json.loads(verified_bytes(root / "runtime-code.json", expected))
    if manifest["schema"] != "hg-runtime-code-v1":
        raise ValueError("Unsupported runtime manifest")
    pins = manifest["files"]
    module_names = {name for name in pins if name.startswith("orchestrator/")
                    and name.endswith(".py") and name.count("/") == 1}
    required = {"Start-HostsGuardian.ps1", "runtime-entry.py", "orchestrator/reviewer.schema.json"}
    expected_modules = 22 + ("orchestrator/project_checks.py" in module_names)
    if len(module_names) != expected_modules or set(pins) != module_names | required:
        raise ValueError("Unexpected runtime file set")
    for name in module_names:
        if not Path(name).stem.isidentifier():
            raise ValueError("Invalid module name")
    if {path.name for path in root.iterdir()} != {
        "Start-HostsGuardian.ps1", "runtime-entry.py", "runtime-code.json", "orchestrator", "git"
    } or {path.name for path in (root / "orchestrator").iterdir()} != {
        Path(name).name for name in module_names | {"orchestrator/reviewer.schema.json"}
    }:
        raise ValueError("Runtime directory contains unlisted objects")
    files = {name: verified_bytes(root / name, pin) for name, pin in pins.items()}
    return manifest, SealedModules(root, files)


@contextmanager
def runtime_mutex():
    import ctypes as c
    from ctypes import wintypes as w

    kernel = c.WinDLL("kernel32", use_last_error=True)
    create = kernel.CreateMutexW
    create.argtypes, create.restype = (w.LPVOID, w.BOOL, w.LPCWSTR), w.HANDLE
    close = kernel.CloseHandle
    close.argtypes, close.restype = (w.HANDLE,), w.BOOL
    c.set_last_error(0)
    handle = create(None, False, r"Global\HostsGuardianManagedOrchestrator")
    error = c.get_last_error()
    if not handle:
        raise c.WinError(error)
    try:
        if error == 183:
            raise PermissionError("An Orchestrator or migration is already running")
        yield
    finally:
        close(handle)


def selected_release(root):
    """Bind direct Python entry to the same machine selector as the stable host."""
    import re
    import winreg

    releases = Path(r"C:\ProgramData\HostsGuardianGovernancePilot\runtime\releases")
    if root.name != "runtime" or root.parent.parent != releases:
        raise PermissionError("Operator-protected release path required")
    with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\HostsGuardianGovernancePilot",
                        0, winreg.KEY_QUERY_VALUE | winreg.KEY_WOW64_64KEY) as key:
        value, kind = winreg.QueryValueEx(key, "ActiveRelease")
    if kind != winreg.REG_SZ or not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,47}:[0-9a-f]{64}", value):
        raise PermissionError("Invalid protected release selector")
    release_id, pin = value.split(":")
    if root.parent.name != release_id:
        raise PermissionError("Only the selected release may run")
    release = json.loads(verified_bytes(root.parent / "release.json", pin).decode("utf-8"))
    if release.get("schema") != "hg-release-v1" or release.get("id") != release_id:
        raise ValueError("Selected release manifest differs")
    return release


def main():
    root = Path(__file__).absolute().parent
    configuration = root.parent / "policy" / "supervision.json"
    return run_installed(root, configuration, sys.argv[1:])


def run_installed(root, configuration, argv):
    expected, configuration_pin, *args = argv
    if not (sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode):
        raise ValueError("Isolated Python without site or bytecode is required")
    status_only = args[:1] == ["--task-status"]
    mutating = (args not in (["--snapshot-only"], ["--workspace-status"])
                and args[:1] != ["--verify-human-acceptance"] and not status_only)
    # Match the same kernel exclusion used by migration. The lock is acquired
    # by the process that holds it through dispatch and G6, including direct calls.
    with (nullcontext() if status_only else runtime_mutex()), ExitStack() as locks:
        release_files = selected_release(root)["files"]
        if (release_files["runtime/runtime-code.json"] != expected
                or release_files["policy/supervision.json"] != configuration_pin):
            raise ValueError("Selected release, runtime and policy differ")
        verified_bytes(configuration.parent / "protected-objects.json",
                       release_files["policy/protected-objects.json"])
        cfg = json.loads(verified_bytes(configuration, configuration_pin).decode("utf-8-sig"))
        if (not valid_runtime_mode(cfg) or cfg["execution_manifest_sha256"] != expected):
            raise ValueError("Protected configuration and runtime binding differ")
        if cfg["schema"] == "hg-codex-orchestrator-v2":
            inventory = configuration.parent / "protected-objects.json"
            if Path(cfg["acl_manifest"]) != inventory or Path(cfg["acl_manifest_source"]) != inventory:
                raise ValueError("Protected object inventory path differs")
            verified_bytes(inventory, cfg["acl_manifest_sha256"])
        manifest, loader = load_bundle(root, expected)
        workspace_git_binding(manifest, cfg)
        if not mutating:
            return invoke_bundle(manifest, loader, args, configuration=cfg)

        sys.meta_path.insert(0, loader)
        from orchestrator.windows_operator import LEGACY_READERS, OPERATOR_SID, operator_owned, require_operator
        from orchestrator.workers import locked_windows_path

        require_operator()
        for directory in (configuration.parent.parent, configuration.parent, root.parent):
            operator_owned(directory, readers=LEGACY_READERS)
            locks.enter_context(locked_windows_path(directory, directory=True))
        for directory in (root, root / "orchestrator"):
            operator_owned(directory)
            locks.enter_context(locked_windows_path(directory, directory=True))
        operator_owned(configuration, readers=LEGACY_READERS)
        locks.enter_context(locked_windows_path(configuration))
        verified_bytes(configuration, configuration_pin)
        for name, pin in {"runtime-code.json": expected, **manifest["files"]}.items():
            path = root / name
            operator_owned(path)
            locks.enter_context(locked_windows_path(path))
            verified_bytes(path, pin)
        python = Path(cfg["python"])
        if python != Path(sys.executable) or cfg["bootstrap_python"] != str(python):
            raise ValueError("Protected Python executable required")
        operator_owned(python.parent, readers=LEGACY_READERS)
        locks.enter_context(locked_windows_path(python.parent, directory=True))
        inventory = json.loads(verified_bytes(Path(cfg["runtime_manifest"]),
                                              cfg["runtime_manifest_sha256"]).decode("utf-8-sig"))
        pins = {python.parent / row["relative"]: row["sha256"]
                for row in inventory if row["runtime"] == "python"}
        if pins.get(python) != cfg["python_sha256"]:
            raise ValueError("Protected Python inventory differs")
        for path in python.parent.rglob("*"):
            operator_owned(path, readers=LEGACY_READERS, owners=(OPERATOR_SID, "S-1-5-32-544"))
            directory = path.is_dir()
            locks.enter_context(locked_windows_path(path, directory=directory))
            if not directory:
                verified_bytes(path, pins.pop(path))
        if pins:
            raise ValueError("Protected Python inventory incomplete")
        from orchestrator.managed import _protected_dispatch
        token = _protected_dispatch.set(True)
        try:
            return invoke_bundle(manifest, loader, args, configuration=cfg)
        finally:
            _protected_dispatch.reset(token)


def valid_runtime_mode(cfg):
    """The legacy inspection policy and the explicit development policy are distinct."""
    return (
        (cfg.get("schema") == "hg-codex-orchestrator-v1" and cfg.get("allow_development") is False
         and cfg.get("allow_recovery") is False)
        or (cfg.get("schema") == "hg-codex-orchestrator-v2" and cfg.get("allow_development") is True
            and type(cfg.get("allow_recovery")) is bool)
    )


def workspace_git_binding(manifest, cfg):
    original = manifest["git"]
    selected = cfg.get("workspace_git", original)
    # The runtime inventory continues to pin the executable and its DLLs.
    # The protected policy can select a different reviewed linked-worktree binding.
    if (not isinstance(selected, dict) or selected.keys() != original.keys()
            or (cfg["schema"] != "hg-codex-orchestrator-v2" and selected != original)
            or any(selected[key] != original[key] for key in ("git", "git_sha256", "git_libraries"))
            or selected["root"] != cfg["root"]):
        raise ValueError("Protected configuration and worktree binding differ")
    return selected


def managed_payload(cfg, root, profile, request):
    """Check the protected envelope before the existing per-operation G1/G2 gate."""
    if not valid_runtime_mode(cfg):
        raise ValueError("Unsupported protected runtime mode")
    if profile["root"] != str(root) or request["cwd"] != str(root):
        raise ValueError("Managed request belongs to a different worktree")
    argv = request["argv"]
    if argv == ["git", "--no-optional-locks", "diff", "--check"]:
        if (set(profile["components"]) != set(cfg["allowed_components"])
                or set(profile["requirements"]) != set(cfg["required_requirements"])
                or profile["operations"] != ["diff-check"]):
            raise ValueError("Managed diff-check profile exceeds protected scope")
        return None
    if cfg["allow_development"] is not True or not isinstance(argv, list) or not argv:
        raise ValueError("Operation is outside the protected runtime scope")

    from orchestrator.governance import Profile, scoped_path

    payload = None
    if argv[0] == "project-check":
        from orchestrator.project_checks import check_policy, project_limits

        if not isinstance(cfg.get("development_checks"), dict):
            raise ValueError("Project checks are outside the protected runtime scope")
        kind, target = check_policy(cfg, argv)
        project_limits(cfg)
        scoped_path(root, target)
    elif len(argv) == 2 and argv[0] == "owned-edits" and isinstance(argv[1], str):
        kind, payload = "edit", Path(argv[1])
    else:
        raise ValueError("Operation is outside the protected runtime scope")
    if profile["operations"] != [kind]:
        raise ValueError("Profile must authorize the exact requested operation kind")

    requested = Profile.load(profile)
    allowed = cfg["development_components"]
    required = cfg["development_requirements"]
    if not isinstance(allowed, dict) or not allowed:
        raise ValueError("Protected development component paths required")
    if not isinstance(required, dict) or not required or any(
        not isinstance(components, list) or not components or not set(components) <= allowed.keys()
        for components in required.values()
    ):
        raise ValueError("Protected development requirement applicability is invalid")
    names = {name for name, _ in requested.components}
    expected = {name: set(components) & names for name, components in required.items()
                if set(components) & names}
    if ({name: set(components) for name, components in requested.requirements} != expected
            or not names <= set().union(*expected.values())):
        raise ValueError("Task requirements differ from protected development applicability")
    for component, prefixes in requested.components:
        bounds = allowed.get(component)
        if not isinstance(bounds, list) or not bounds:
            raise ValueError("Component is outside the protected development scope")
        for bound in bounds:
            scoped_path(root, bound)
        for prefix in prefixes:
            # Use the case-sensitive canonical names used by the G1/G2 component check.
            scoped_path(root, prefix)
            if not any(prefix == bound or prefix.startswith(bound + "/") for bound in bounds):
                raise ValueError("Component path is outside the protected development scope")
    return payload


STEP_INPUTS = ("profile", "request", "authorization", "budget", "review_plan")


def task_name(value):
    import re

    if not isinstance(value, str) or not re.fullmatch(r"[a-z0-9][a-z0-9_-]{0,63}", value):
        raise ValueError("Invalid task identifier")
    return value


def development_task(plan, cfg, root):
    """Validate all reviewed input identities before native authentication."""
    import re
    from orchestrator.governance import digest

    fields = {"schema", "id", "goal", "root", "policy_identity", "initial_source_identity",
              "expires_utc", "steps"}
    if (type(plan) is not dict or set(plan) != fields or plan["schema"] != "hg-development-task-v1"
            or plan["root"] != str(root) or plan["policy_identity"] != digest(cfg)):
        raise ValueError("Task schema, worktree or protected policy differs")
    task_name(plan["id"])
    goal = plan["goal"]
    if not isinstance(goal, str) or not goal.strip() or len(goal) > 240 or not goal.isprintable():
        raise ValueError("A bounded printable task goal is required")
    if (not isinstance(plan["initial_source_identity"], str)
            or not re.fullmatch("[0-9a-f]{64}", plan["initial_source_identity"])
            or type(plan["expires_utc"]) is not int or type(plan["steps"]) is not list or not plan["steps"]):
        raise ValueError("Task source, expiration and exact steps are required")
    for step in plan["steps"]:
        if type(step) is not dict or set(step) != set(STEP_INPUTS):
            raise ValueError("Each task step needs all managed inputs")
        for reference in step.values():
            if (type(reference) is not dict or set(reference) != {"name", "sha256"}
                    or not isinstance(reference["name"], str)
                    or not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_.-]*\.json", reference["name"])
                    or not isinstance(reference["sha256"], str)
                    or not re.fullmatch("[0-9a-f]{64}", reference["sha256"])):
                raise ValueError("Invalid task step input reference")
    return plan


def latest_task_status(directory):
    import re

    paths = [path for path in directory.iterdir() if re.fullmatch(r"[0-9]{12}\.json", path.name)]
    if not paths:
        raise ValueError("Task receipt is pending")
    return max(paths, key=lambda path: path.name)


def source_checkpoint_path(cfg, root):
    key = hashlib.sha256(str(root).encode("utf-8")).hexdigest()
    return Path(cfg["artifacts"]) / ("workspace-" + key + ".json")


def read_source_checkpoint(cfg, root):
    import re
    from orchestrator.managed import read_json
    from orchestrator.recovery import safe_file
    from orchestrator.windows_operator import operator_owned
    from orchestrator.workers import locked_windows_path

    path = safe_file(source_checkpoint_path(cfg, root))
    if not path.exists():
        identity = cfg.get("development_initial_source_identity")
        index = cfg.get("development_initial_index_identity")
    else:
        with locked_windows_path(path):
            operator_owned(path)
            value = read_json(path)
            if value["root"] != str(root):
                raise ValueError("Workspace checkpoint belongs to a different root")
            identity = value["source_identity"]
            index = value["index_identity"]
    if any(not isinstance(pin, str) or not re.fullmatch("[0-9a-f]{64}", pin) for pin in (identity, index)):
        raise ValueError("Protected source checkpoint is missing or invalid")
    return identity, index


def current_index_identity(root):
    from orchestrator.workbench import git_read

    return hashlib.sha256(git_read(root, "ls-files", "--stage", "-z")).hexdigest()


def run_development_task(plan_path, cfg, root, lock_input):
    import time
    from orchestrator.governance import scoped_path, source_identity
    from orchestrator.ledger import Ledger, canonical
    from orchestrator.managed import read_json
    from orchestrator.windows_operator import Credential, LEGACY_READERS, OPERATOR_SID, operator_owned, write_sealed_file
    from orchestrator.workers import locked_windows_path

    control, artifacts = Path(cfg["control"]), Path(cfg["artifacts"])
    with ExitStack() as locks:
        for parent in (control, artifacts):
            locks.enter_context(locked_windows_path(parent, directory=True))
            operator_owned(parent, readers=LEGACY_READERS)
        lock_input(plan_path, locks)
        plan = development_task(read_json(plan_path), cfg, root)
        plan_hash = hashlib.sha256(plan_path.read_bytes()).hexdigest()
        status_dir = artifacts / ("task-" + plan["id"] + ".status")
        if status_dir.exists():
            raise ValueError("Task identifier was consumed; inspect the original task")
        expected = plan["initial_source_identity"]
        anchored_source, anchored_index = read_source_checkpoint(cfg, root)
        if anchored_source != expected or current_index_identity(root) != anchored_index:
            raise ValueError("Task does not start from the protected workspace checkpoint")
        if source_identity(root) != expected or time.time() >= plan["expires_utc"]:
            raise ValueError("Task source changed or authorization expired")
        steps = []
        for index, step in enumerate(plan["steps"], 1):
            inputs = {name: scoped_path(control, step[name]["name"]) for name in STEP_INPUTS}
            for name, path in inputs.items():
                lock_input(path, locks)
                verified_bytes(path, step[name]["sha256"])
            managed_payload(cfg, root, read_json(inputs["profile"]), read_json(inputs["request"]))
            output = artifacts / f"task-{plan['id']}-{index:04d}"
            if output.exists():
                raise ValueError("Task step evidence already exists")
            steps.append((inputs, output))
        purpose = (f"HostsGuardian task authorization\n{plan['id']}: {plan['goal']}\n"
                   f"{root}\nReviewed task SHA-256: {plan_hash}")
        with Credential(purpose) as credential:
            remaining = plan["expires_utc"] - time.time()
            deadline = time.monotonic() + remaining
            if (remaining <= 0 or source_identity(root) != expected
                    or current_index_identity(root) != anchored_index):
                raise ValueError("Task source changed or authorization expired during authentication")
            status = {"task": plan["id"], "goal": plan["goal"], "operator_sid": OPERATOR_SID,
                      "expires_utc": plan["expires_utc"], "root": str(root), "authorization_sha256": plan_hash,
                      "source_identity": expected, "index_identity": anchored_index,
                      "state": "RUNNING_OR_INTERRUPTED", "steps": [], "g6": "PENDING"}
            status_dir.mkdir(exist_ok=False)
            operator_owned(status_dir, readers=LEGACY_READERS)
            revision = 0

            def publish():
                nonlocal revision
                revision += 1
                write_sealed_file(status_dir / f"{revision:012d}.json", canonical(status).encode("utf-8"))

            publish()
            try:
                for index, (inputs, output) in enumerate(steps, 1):
                    status["active_step"] = index
                    publish()
                    if (time.time() >= plan["expires_utc"] or time.monotonic() >= deadline
                            or read_json(inputs["authorization"])["source_identity"] != expected
                            or source_identity(root) != expected or current_index_identity(root) != anchored_index):
                        raise ValueError("Task expired or step preimage differs from the verified chain")
                    argv = ["--managed", "--artifacts", str(output)]
                    for name, path in inputs.items():
                        argv.extend(("--" + name.replace("_", "-"), str(path)))
                    def checkpoint_step(run, observed):
                        from orchestrator.governance import digest

                        post = digest(observed["source"])
                        if current_index_identity(root) != anchored_index:
                            raise ValueError("Task step changed the protected Git index")
                        certificate = hashlib.sha256((run / "completion.json").read_bytes()).hexdigest()
                        write_sealed_file(source_checkpoint_path(cfg, root), canonical({
                            "root": str(root), "task": plan["id"], "source_identity": post,
                            "index_identity": anchored_index,
                            "previous_source_identity": expected, "certificate_sha256": certificate,
                        }).encode("utf-8"))

                    if invoke_managed(argv, cfg, root, task_credential=credential, deadline=deadline,
                                      checkpoint_step=checkpoint_step):
                        raise ValueError("Task step stopped; inspect its sealed evidence")
                    certificate = output / "completion.json"
                    sealed = hashlib.sha256(certificate.read_bytes()).hexdigest()
                    report = Ledger.verify_managed(output, expected_certificate=sealed)
                    summary = read_json(output / "summary.json")
                    if report["status"] != "PASS":
                        raise ValueError("Task step has no verified G5 completion")
                    expected = summary["revalidation"]["source_identity"]
                    if source_identity(root) != expected:
                        raise ValueError("Task step postimage differs from the live source")
                    status["source_identity"] = expected
                    status["steps"].append({"task_id": report["task_id"], "evidence": str(output),
                                            "certificate_sha256": sealed, "source_identity": expected})
                    publish()
                status["state"] = "G5_COMPLETE"
                status["active_step"] = None
                publish()
            except BaseException:
                status["state"] = "BLOCK"
                publish()
                raise
        return 0


def invoke_managed(args, cfg, root, *, task_credential=None, deadline=None, checkpoint_step=None):
    from orchestrator.managed import main, read_json
    from orchestrator.windows_operator import LEGACY_READERS, OPERATOR_SID, operator_owned, require_operator
    from orchestrator.workers import locked_windows_path

    require_operator()
    parser = argparse.ArgumentParser(allow_abbrev=False)
    modes = parser.add_mutually_exclusive_group(required=True)
    modes.add_argument("--managed", action="store_true")
    modes.add_argument("--managed-task", type=Path)
    modes.add_argument("--task-status", type=task_name)
    modes.add_argument("--workspace-status", action="store_true")
    modes.add_argument("--task-decision", choices=("ACCEPT", "REJECT"))
    modes.add_argument("--recovery-inspect", action="store_true")
    modes.add_argument("--recover", type=Path)
    modes.add_argument("--operator-decision", choices=("ACCEPT", "REJECT"))
    modes.add_argument("--verify-human-acceptance", action="store_true")
    for name in ("profile", "request", "authorization", "budget", "review-plan",
                 "artifacts", "evidence", "acceptance-record"):
        parser.add_argument("--" + name, type=Path)
    parser.add_argument("--expected-certificate")
    parser.add_argument("--expected-acceptance")
    parser.add_argument("--authorization-sha256")
    parser.add_argument("--task-id", type=task_name)
    parser.add_argument("--expected-task-receipt")
    options = vars(parser.parse_args(args))

    def required(*names):
        actual = {name for name, value in options.items() if value is not None and value is not False}
        if actual != set(names):
            raise ValueError("Wrong inputs for the selected runtime operation")

    def under(path, parent):
        if not path.is_absolute() or path.resolve() != path or Path(parent) not in path.parents:
            raise ValueError("Runtime input or evidence outside its protected directory")
        return path

    def cli(*names):
        return [part for name in names for part in ("--" + name.replace("_", "-"), str(options[name]))]

    def lock_approved_input(path, locks):
        from orchestrator.recovery import safe_file

        control = Path(cfg["control"])
        if under(path, control).parent != control:
            raise ValueError("Managed input must be directly in the approved directory")
        safe_file(path)
        locks.enter_context(locked_windows_path(path))
        operator_owned(path, readers=LEGACY_READERS)
        safe_file(path)

    if options["workspace_status"]:
        from orchestrator.governance import digest
        from orchestrator.recovery import marker_path
        from orchestrator.workbench import snapshot

        required("workspace_status")
        current = snapshot(root)
        actual = digest(current)
        anchor, index_anchor = None, None
        actual_index = current_index_identity(root)
        if cfg["allow_development"] is True:
            artifacts = Path(cfg["artifacts"])
            with locked_windows_path(artifacts, directory=True):
                operator_owned(artifacts, readers=LEGACY_READERS)
                anchor, index_anchor = read_source_checkpoint(cfg, root)
        print(json.dumps({"root": str(root), "branch": current["branch"], "head": current["head"],
                          "development_enabled": cfg["allow_development"],
                          "source_identity": actual, "protected_checkpoint": anchor,
                          "index_identity": actual_index, "protected_index_checkpoint": index_anchor,
                          "checkpoint_matches": (anchor, index_anchor) == (actual, actual_index)
                          if anchor is not None else None,
                          "quarantined": marker_path(root).exists()}, ensure_ascii=True))
        return 0

    if options["recovery_inspect"] or options["recover"]:
        from orchestrator.recovery import inspect, load, restore
        from orchestrator.ledger import canonical
        from orchestrator.windows_operator import Credential

        if options["recover"]:
            required("recover", "authorization_sha256")
            if cfg["allow_recovery"] is not True:
                raise PermissionError("Protected recovery is disabled by policy")
        else:
            required("recovery_inspect")
        with ExitStack() as locks:
            artifacts = Path(cfg["artifacts"])
            locks.enter_context(locked_windows_path(artifacts, directory=True))
            operator_owned(artifacts, readers=LEGACY_READERS)
            _, _, run = load(root, evidence_parent=artifacts)
            if under(run, artifacts).parent != artifacts:
                raise ValueError("Recovery evidence must be directly in the protected directory")
            locks.enter_context(locked_windows_path(run, directory=True))
            operator_owned(run, readers=LEGACY_READERS)
            for name in ("preimage.json", "events.jsonl", "postimage.json"):
                path = run / name
                if path.exists() or name == "preimage.json":
                    locks.enter_context(locked_windows_path(path))
                    operator_owned(path, readers=LEGACY_READERS)
            if options["recovery_inspect"]:
                print(canonical(inspect(root, evidence_parent=artifacts)))
                return 0
            control = Path(cfg["control"])
            locks.enter_context(locked_windows_path(control, directory=True))
            operator_owned(control, readers=LEGACY_READERS)
            lock_approved_input(options["recover"], locks)
            approval = read_json(options["recover"])
            anchor = hashlib.sha256(canonical(approval).encode()).hexdigest()
            if anchor != options["authorization_sha256"] or approval["root"] != str(root):
                raise ValueError("Recovery approval or source binding differs")
            from orchestrator.governance import digest
            from orchestrator.windows_operator import write_sealed_file

            def validate_recovery_checkpoint(observed, before):
                previous, restored = digest(observed["source"]), digest(before["source"])
                current, index = read_source_checkpoint(cfg, root)
                if current_index_identity(root) != index:
                    raise ValueError("Recovery Git index differs from the protected checkpoint")
                if current not in (restored, previous):
                    postimage = read_json(run / "postimage.json")
                    if (postimage["technical_completion"] is not True
                            or digest(postimage["observed"]["source"]) != current):
                        raise ValueError("Recovery does not connect to the protected source checkpoint")
                return current, restored, index

            def checkpoint_recovery(observed, before):
                current, restored, index = validate_recovery_checkpoint(observed, before)
                if current == restored:
                    return
                write_sealed_file(source_checkpoint_path(cfg, root), canonical({
                    "root": str(root), "task": approval["task_id"], "source_identity": restored,
                    "index_identity": index,
                    "previous_source_identity": current, "recovery_authorization_sha256": anchor,
                }).encode("utf-8"))

            with Credential(f"HostsGuardian protected recovery\n{root}\nAuthorization SHA-256: {anchor}"):
                print(canonical(restore(approval, anchor, evidence_parent=artifacts,
                                        before_restore=validate_recovery_checkpoint,
                                        on_restored=checkpoint_recovery)))
            return 0

    if options["task_status"] or options["task_decision"]:
        from orchestrator.ledger import Ledger, canonical, strict_json
        from orchestrator.recovery import safe_file

        if options["task_status"]:
            required("task_status")
        else:
            required("task_decision", "task_id", "expected_task_receipt")
        identifier = options["task_status"] or options["task_id"]
        directory = Path(cfg["artifacts"]) / ("task-" + identifier + ".status")
        with locked_windows_path(directory.parent, directory=True), locked_windows_path(directory, directory=True):
            operator_owned(directory.parent, readers=LEGACY_READERS)
            operator_owned(directory, readers=LEGACY_READERS)
            target = safe_file(latest_task_status(directory))
            with locked_windows_path(target):
                operator_owned(target)
                raw = target.read_bytes()
                status = strict_json(raw.decode("utf-8"))
            if status["task"] != identifier or status["root"] != str(root):
                raise ValueError("Task status binding differs")
            pin = hashlib.sha256(raw).hexdigest()
            if options["task_status"]:
                print(json.dumps({**status, "receipt_sha256": pin}, ensure_ascii=True))
                return 0
            if (pin != options["expected_task_receipt"] or status["state"] != "G5_COMPLETE"
                    or status["g6"] != "PENDING" or not status["steps"]):
                raise ValueError("Task receipt differs or task is ineligible for G6")
            from orchestrator.human_acceptance import issue_interactive_acceptance
            from orchestrator.windows_operator import write_sealed_file

            def verify_steps():
                if latest_task_status(directory) != target or hashlib.sha256(target.read_bytes()).hexdigest() != pin:
                    raise ValueError("Task receipt changed during acceptance")
                if (current_index_identity(root) != status["index_identity"]
                        or read_source_checkpoint(cfg, root) != (status["source_identity"], status["index_identity"])):
                    raise ValueError("Task source checkpoint or protected Git index changed before acceptance")
                for index, step in enumerate(status["steps"], 1):
                    expected = directory.parent / f"task-{identifier}-{index:04d}"
                    if step["evidence"] != str(expected):
                        raise ValueError("Unexpected task step evidence path")
                    verified = Ledger.verify_managed(expected, expected_certificate=step["certificate_sha256"])
                    if verified["status"] != "PASS" or verified["task_id"] != step["task_id"]:
                        raise ValueError("Task G5 step evidence changed")

            final = status["steps"][-1]
            report = issue_interactive_acceptance(Path(final["evidence"]), final["certificate_sha256"],
                                                  options["task_decision"], task_pin=pin, recheck_task=verify_steps)
            status.update(g6=report["decision"], acceptance=report, accepted_receipt_sha256=pin)
            revision = int(target.stem) + 1
            write_sealed_file(directory / f"{revision:012d}.json", canonical(status).encode("utf-8"))
            print(json.dumps(status, ensure_ascii=True))
        return 0
    if options["managed_task"]:
        required("managed_task")
        if cfg["allow_development"] is not True:
            raise PermissionError("Task development is disabled by the protected policy")
        return run_development_task(options["managed_task"], cfg, root, lock_approved_input)
    if options["managed"]:
        names = (*STEP_INPUTS, "artifacts")
        required("managed", *names)
        with ExitStack() as locks:
            control = Path(cfg["control"])
            locks.enter_context(locked_windows_path(control, directory=True))
            operator_owned(control, readers=LEGACY_READERS)
            for name in names[:-1]:
                lock_approved_input(options[name], locks)
            profile, request, review = (read_json(options[n]) for n in ("profile", "request", "review_plan"))
            output = under(options["artifacts"], cfg["artifacts"])
            if output.parent != Path(cfg["artifacts"]):
                raise ValueError("Managed evidence must be directly in the sealed directory")
            payload = managed_payload(cfg, root, profile, request)
            if cfg["allow_development"] is True and task_credential is None:
                raise PermissionError("Use a natively authenticated development task")
            if payload is not None:
                lock_approved_input(payload, locks)
                from orchestrator.governance import scoped_path
                from orchestrator.workbench import git_read

                # Git control files and ignored outputs are outside this edit route.
                # G1/G2 below still checks every before hash and the exact payload digest.
                edits = read_json(payload)
                if not isinstance(edits, list) or not edits:
                    raise ValueError("A nonempty edit manifest is required")
                for edit in edits:
                    relative = scoped_path(root, edit["path"]).relative_to(root)
                    if (any(part.casefold().startswith(".git") for part in relative.parts)
                            or is_ignored(root, relative, git_read)):
                        raise ValueError("Git control files and ignored paths cannot be edited")
            if (review["executable"] != cfg["codex"] or review["executable_sha256"] != cfg["codex_sha256"]
                    or Path(review["codex_home"]) != Path(cfg["packets"]).parent / "reviewer-home"):
                raise ValueError("Managed review must use the configured Codex and Reviewer profile")
            packet = under(Path(review["package"]), cfg["packets"])
            operator_owned(packet.parent, readers=LEGACY_READERS)
            operator_owned(packet, readers=LEGACY_READERS)
            locks.enter_context(locked_windows_path(packet, directory=True))
            for item in packet.iterdir():
                operator_owned(item, readers=LEGACY_READERS)
                locks.enter_context(locked_windows_path(item))
            codex = Path(cfg["codex"])
            operator_owned(codex.parent, readers=LEGACY_READERS)
            locks.enter_context(locked_windows_path(codex.parent, directory=True))
            inventory = json.loads(verified_bytes(Path(cfg["runtime_manifest"]),
                                                  cfg["runtime_manifest_sha256"]).decode("utf-8-sig"))
            pins = {row["relative"]: row["sha256"] for row in inventory if row["runtime"] == "codex"}
            if cfg["codex_sha256"] != pins[codex.name] or {item.name for item in codex.parent.iterdir()} != set(pins):
                raise ValueError("Protected Codex installation differs from its inventory")
            for name, pin in pins.items():
                item = codex.parent / name
                operator_owned(item, readers=LEGACY_READERS, owners=(OPERATOR_SID, "S-1-5-32-544"))
                locks.enter_context(locked_windows_path(item))
                verified_bytes(item, pin)
            config = Path(review["codex_home"]) / "config.toml"
            locks.enter_context(locked_windows_path(config))
            if request["argv"][:1] == ["project-check"]:
                from orchestrator.project_checks import WindowsProjectChecks, protected_project_checks

                staging = Path(cfg["staging"])
                if staging.resolve(strict=True) != staging or staging != control.parent / "staging":
                    raise ValueError("Canonical protected staging directory required")
                locks.enter_context(locked_windows_path(staging, directory=True))
                operator_owned(staging, readers=LEGACY_READERS)
                token = protected_project_checks.set(WindowsProjectChecks(cfg, root))
                locks.callback(protected_project_checks.reset, token)
            if task_credential is not None:
                return main(cli(*names), task_credential=task_credential, task_deadline=deadline,
                            checkpoint_step=checkpoint_step)
            return main(cli(*names))

    evidence = under(options["evidence"], cfg["artifacts"]) if options["evidence"] else None
    if evidence is None:
        raise ValueError("Protected run evidence is required")
    from orchestrator.ledger import read_evidence, strict_json
    certificate = strict_json(read_evidence(evidence / "completion.json").decode("utf-8"))
    if certificate["binding"]["workspace"]["root"] != str(root):
        raise ValueError("G6 evidence belongs to a different worktree")
    if options["operator_decision"]:
        required("operator_decision", "evidence", "expected_certificate")
        import re
        if re.fullmatch(r"task-[a-z0-9][a-z0-9_-]{0,63}-[0-9]{4,}", evidence.name):
            raise ValueError("Task step certificates cannot be accepted independently of their task")
        return main(cli("operator_decision", "evidence", "expected_certificate"))
    names = ("expected_certificate",)
    if options["acceptance_record"] is not None or options["expected_acceptance"] is not None:
        names += ("acceptance_record", "expected_acceptance")
    required("verify_human_acceptance", "evidence", *names)
    return main(["--verify-human-acceptance", str(evidence), *cli(*names)])


def is_ignored(root, relative, git_read):
    from subprocess import CalledProcessError

    try:
        git_read(root, "check-ignore", "--quiet", "--no-index", "--", relative.as_posix())
    except CalledProcessError as error:
        if error.returncode == 1:
            return False
        raise
    return True


def invoke_bundle(manifest, loader, args, staged_git=False, configuration=None):
    if args != ["--snapshot-only"] and (staged_git or configuration is None):
        raise ValueError("Protected configuration required for managed execution")
    sys.meta_path.insert(0, loader)
    from orchestrator.workers import WindowsGitPolicy, git_process_policy
    spec = workspace_git_binding(manifest, configuration) if configuration is not None else manifest["git"]
    if loader.root.parent.parent == Path(r"C:\ProgramData\HostsGuardianGovernancePilot\runtime\releases"):
        WindowsGitPolicy.executable = loader.root / "git" / "git.exe"
    if staged_git:
        installed = WindowsGitPolicy.executable
        WindowsGitPolicy.executable = installed.parents[2] / "protected-orchestrator.staged" / "git" / "git.exe"
        spec = dict(spec, git=str(WindowsGitPolicy.executable))
    with git_process_policy(WindowsGitPolicy(spec)):
        if args != ["--snapshot-only"]:
            return invoke_managed(args, configuration, Path(spec["root"]))
        from orchestrator.workbench import git_read, snapshot
        from orchestrator.governance import digest
        from orchestrator.workers import locked_windows_path
        import os
        import re
        root = Path(spec["root"])
        state = snapshot(root)
        identity = digest(state)
        def git(*args):
            return git_read(root, *args)
        def git_path(*args):
            return Path(os.fsdecode(git("rev-parse", "--path-format=absolute", *args).rstrip(b"\r\n")))
        index = git_path("--git-path", "index")
        gitdir = git_path("--absolute-git-dir")
        common = git_path("--git-common-dir")
        with locked_windows_path(index):
            state["index"] = hashlib.sha256(index.read_bytes()).hexdigest()
        uuid = r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}"
        transient = re.compile(
            rf"refs/codex/turn-diffs/(?:captures/[0-9]{{13}}/{uuid}/base|checkpoints/[0-9a-f]{{32}}/[0-9a-f]{{32}}/[0-9]{{13}}/{uuid})")
        refs = []
        for line in git("for-each-ref", "--sort=refname", "--format=%(refname)%09%(objectname)%09%(symref)").decode().splitlines():
            ref, oid, symref = line.split("\t")
            if not ref.startswith("refs/") or not re.fullmatch("[0-9a-f]{40}", oid):
                raise ValueError("Invalid Git ref")
            if transient.fullmatch(ref):
                if symref:
                    raise ValueError("Symbolic Codex ref")
            else:
                refs.append(line)
        state["refs"] = hashlib.sha256("\n".join(refs).encode()).hexdigest()
        state["git_layout"] = digest({
            "gitdir": str(gitdir), "common": str(common), "index_path": str(index),
            "head_pointer": (gitdir / "HEAD").read_bytes().hex(),
            "gitdir_pointer": (gitdir / "gitdir").read_bytes().hex(),
            "commondir_pointer": (gitdir / "commondir").read_bytes().hex(),
            "worktrees": git("worktree", "list", "--porcelain", "-z").hex(),
        })
        state["status"] = git("status", "--porcelain=v1", "--untracked-files=all").decode().rstrip("\n")
        def fail(error):
            raise error
        for folder, dirs, names in os.walk(root, followlinks=False, onerror=fail):
            for name in (*dirs, *names):
                path = Path(folder) / name
                info = path.lstat()
                if path.is_symlink() or getattr(info, "st_file_attributes", 0) & 0x400:
                    raise ValueError("Linked source object")
                if name in names:
                    relative = path.relative_to(root).as_posix()
                    if relative not in state["files"]:
                        state["files"][relative] = hashlib.sha256(path.read_bytes()).hexdigest()
        print(json.dumps({"snapshot": state, "identity": identity, "transition_identity": digest(state),
                          "index_identity": current_index_identity(root)}))
        return 0


if __name__ == "__main__":
    raise SystemExit(main())
