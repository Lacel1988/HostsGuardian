"""Load the sealed Orchestrator package from verified bytes."""
import argparse
from contextlib import ExitStack, contextmanager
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
    if len(module_names) != 22 or set(pins) != module_names | required:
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


def main():
    root = Path(__file__).absolute().parent
    protected = Path(r"C:\ProgramData\HostsGuardianGovernancePilot\runtime\protected-orchestrator")
    configuration = Path(r"C:\ProgramData\HostsGuardianGovernancePilot\policy\supervision.json")
    if root != protected:
        raise ValueError("Operator-protected runtime path required")
    return run_installed(root, configuration, sys.argv[1:])


def run_installed(root, configuration, argv):
    expected, configuration_pin, *args = argv
    if not (sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode):
        raise ValueError("Isolated Python without site or bytecode is required")
    mutating = args != ["--snapshot-only"] and args[:1] != ["--verify-human-acceptance"]
    # Match the same kernel exclusion used by migration. The lock is acquired
    # by the process that holds it through dispatch and G6, including direct calls.
    with runtime_mutex(), ExitStack() as locks:
        cfg = json.loads(verified_bytes(configuration, configuration_pin).decode("utf-8-sig"))
        if (cfg["schema"] != "hg-codex-orchestrator-v1"
                or cfg["allow_development"] is not False or cfg["allow_recovery"] is not False
                or cfg["execution_manifest_sha256"] != expected):
            raise ValueError("Protected configuration and runtime binding differ")
        manifest, loader = load_bundle(root, expected)
        if cfg["root"] != manifest["git"]["root"]:
            raise ValueError("Protected configuration and worktree binding differ")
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


def invoke_managed(args, cfg, root):
    from orchestrator.managed import main, read_json
    from orchestrator.windows_operator import LEGACY_READERS, OPERATOR_SID, operator_owned, require_operator
    from orchestrator.workers import locked_windows_path

    require_operator()
    parser = argparse.ArgumentParser(allow_abbrev=False)
    modes = parser.add_mutually_exclusive_group(required=True)
    modes.add_argument("--managed", action="store_true")
    modes.add_argument("--operator-decision", choices=("ACCEPT", "REJECT"))
    modes.add_argument("--verify-human-acceptance", action="store_true")
    for name in ("profile", "request", "authorization", "budget", "review-plan",
                 "artifacts", "evidence", "acceptance-record"):
        parser.add_argument("--" + name, type=Path)
    parser.add_argument("--expected-certificate")
    parser.add_argument("--expected-acceptance")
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

    if options["managed"]:
        names = ("profile", "request", "authorization", "budget", "review_plan", "artifacts")
        required("managed", *names)
        with ExitStack() as locks:
            for name in names[:-1]:
                path = under(options[name], cfg["control"])
                if path.parent != Path(cfg["control"]):
                    raise ValueError("Managed input must be directly in the approved directory")
                operator_owned(path.parent, readers=LEGACY_READERS)
                operator_owned(path, readers=LEGACY_READERS)
                locks.enter_context(locked_windows_path(path))
            profile, request, review = (read_json(options[n]) for n in ("profile", "request", "review_plan"))
            output = under(options["artifacts"], cfg["artifacts"])
            if output.parent != Path(cfg["artifacts"]):
                raise ValueError("Managed evidence must be directly in the sealed directory")
            if (profile["root"] != str(root) or request["cwd"] != str(root)
                    or request["argv"] != ["git", "--no-optional-locks", "diff", "--check"]):
                raise ValueError("Protected runtime allows only the authorized diff-check on the configured worktree")
            if (set(profile["components"]) != set(cfg["allowed_components"])
                    or set(profile["requirements"]) != set(cfg["required_requirements"])
                    or profile["operations"] != ["diff-check"]):
                raise ValueError("Managed profile exceeds the protected operation scope")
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
        return main(cli("operator_decision", "evidence", "expected_certificate"))
    names = ("expected_certificate",)
    if options["acceptance_record"] is not None or options["expected_acceptance"] is not None:
        names += ("acceptance_record", "expected_acceptance")
    required("verify_human_acceptance", "evidence", *names)
    return main(["--verify-human-acceptance", str(evidence), *cli(*names)])


def invoke_bundle(manifest, loader, args, staged_git=False, configuration=None):
    if args != ["--snapshot-only"] and (staged_git or configuration is None):
        raise ValueError("Protected configuration required for managed execution")
    sys.meta_path.insert(0, loader)
    from orchestrator.workers import WindowsGitPolicy, git_process_policy
    spec = manifest["git"]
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
        root = Path(manifest["git"]["root"])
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
        print(json.dumps({"snapshot": state, "identity": identity, "transition_identity": digest(state)}))
        return 0


if __name__ == "__main__":
    raise SystemExit(main())
