"""Bounded subprocess execution and configured capability-based workers."""
from dataclasses import asdict
from contextvars import ContextVar
from contextlib import ExitStack, contextmanager
import hashlib
from pathlib import Path
import os
import shlex
import subprocess
import threading
from tempfile import TemporaryDirectory, gettempdir
import time
import uuid
import sys
import errno
from .budget import active_budget, bounded_timeout, checkpoint
from .model import Outcome, Result, WorkerState
from .snapshot import script

# Trusted runner observations, separate from worker stdout/claimed success.
# Process-local evidence only; this does not authenticate hostile Python code.
process_receipts = ContextVar('managed_process_receipts', default=None)
protected_git = ContextVar('protected_git', default=None)


@contextmanager
def locked_windows_path(path, directory=False, *, exclude_writers=False):
    """Keep a Windows object in place and exclude writers to an opened file."""
    import ctypes as c
    from ctypes import wintypes as w
    kernel = c.WinDLL('kernel32', use_last_error=True)
    open_file = kernel.CreateFileW
    open_file.argtypes = (w.LPCWSTR, w.DWORD, w.DWORD, w.LPVOID,
                          w.DWORD, w.DWORD, w.HANDLE)
    open_file.restype = w.HANDLE
    close = kernel.CloseHandle
    close.argtypes = (w.HANDLE,)
    flags = 0x200000 | (0x02000000 if directory else 0)
    share = 3 if directory and not exclude_writers else 1
    handle = open_file(str(path), 1 if directory else 0x80000000, share, None, 3, flags, None)
    if handle == c.c_void_p(-1).value:
        raise OSError(0, 'Cannot lock protected Git path', str(path), c.get_last_error())
    try:
        info = path.lstat()
        if getattr(info, 'st_file_attributes', 0) & 0x400:
            raise ValueError('Reparse object in the protected execution path')
        yield
    finally:
        close(handle)


def assert_private_git_directory(path):
    from ctypes import byref, c_void_p, c_ubyte, c_ushort, c_wchar_p
    from ctypes import wintypes as w
    from .windows_operator import api, checked, process_sid

    owner, dacl, descriptor = c_void_p(), c_void_p(), c_void_p()
    result = api('advapi32', 'GetNamedSecurityInfoW', w.DWORD, w.LPWSTR, w.DWORD,
                 w.DWORD, c_void_p, c_void_p, c_void_p, c_void_p, c_void_p)(
                     str(path), 1, 5, byref(owner), None, byref(dacl), None, byref(descriptor))
    if result:
        raise OSError(result, 'Cannot read private Git directory ACL')
    free = api('kernel32', 'LocalFree', c_void_p, c_void_p)

    def sid_text(sid):
        text = c_wchar_p()
        checked(api('advapi32', 'ConvertSidToStringSidW', w.BOOL, c_void_p,
                    c_void_p)(sid, byref(text)))
        try:
            return text.value
        finally:
            free(text)

    try:
        owners = {process_sid(), 'S-1-5-32-544', 'S-1-5-18'}
        allowed = owners | {'S-1-3-4'}  # OWNER RIGHTS refers to the checked owner.
        control, revision = w.WORD(), w.DWORD()
        checked(api('advapi32', 'GetSecurityDescriptorControl', w.BOOL,
                    c_void_p, c_void_p, c_void_p)(descriptor, byref(control), byref(revision)))
        if not dacl or sid_text(owner) not in owners or not control.value & 0x1000:
            raise ValueError('Git directory requires a private, protected DACL')
        for i in range(c_ushort.from_address(dacl.value + 4).value):
            ace = c_void_p()
            checked(api('advapi32', 'GetAce', w.BOOL, c_void_p, w.DWORD,
                        c_void_p)(dacl, i, byref(ace)))
            kind = c_ubyte.from_address(ace.value).value
            if kind not in (0, 1) or (kind == 0 and sid_text(ace.value + 8) not in allowed):
                raise ValueError('Unexpected grant on private Git directory')
    finally:
        free(descriptor)


class WindowsGitPolicy:
    """Allow fixed Git operations against one repository and sealed config bytes."""
    executable = Path(r'C:\ProgramData\HostsGuardianGovernancePilot\runtime\protected-orchestrator\git\git.exe')

    def __init__(self, spec):
        self.spec = spec
        self.root = Path(spec['root'])
        self.common = Path(spec['common'])
        self.gitdir = Path(spec['gitdir'])
        self.exe = Path(spec['git'])
        if any(not path.is_absolute() for path in (self.root, self.common, self.gitdir, self.exe)):
            raise ValueError('Absolute protected Git paths required')
        if self.gitdir.parent != self.common / 'worktrees':
            raise ValueError('Unexpected linked Git directory')
        if self.exe != self.executable:
            raise ValueError('Git executable must come from the reviewed protected Git installation')
        self.libraries = self.spec['git_libraries']
        if set(self.libraries) != {'libintl-8.dll', 'libiconv-2.dll', 'libpcre2-8-0.dll', 'zlib1.dll'}:
            raise ValueError('Incomplete protected Git dependency set')

    def check_config(self, name, raw):
        if hashlib.sha256(raw).hexdigest() != self.spec[name]:
            raise ValueError('Unreviewed Git configuration: ' + name)
        # The reviewed bytes still have to fit a closed, inert configuration.
        # Exclude includes, hooks, filters, executable extensions and submodules.
        import re
        section = ''
        text = raw.decode('utf-8')
        if any(ord(char) < 32 and char not in '\r\n\t' for char in text):
            raise ValueError('Unsupported Git configuration control character')
        for line in text.split('\n'):
            line = line.removesuffix('\r')
            if '\r' in line or line.endswith('\\'):
                raise ValueError('Unsupported Git configuration line continuation')
            line = line.strip()
            if not line or line.startswith(('#', ';')):
                continue
            if re.fullmatch(r'\[(?:core|extensions|remote "origin"|diff|merge|(?:diff|merge)tool(?: "[a-zA-Z0-9._-]+")?|branch "[a-zA-Z0-9._/-]+")\]', line, re.I | re.ASCII):
                section = line[1:-1].lower()
                continue
            match = re.fullmatch(r'([a-zA-Z-]+)\s*=\s*(.+)', line)
            if not match:
                raise ValueError('Unsupported Git configuration syntax')
            key, value = match[1].lower(), match[2].strip()
            if section == 'core':
                allowed = (key == 'repositoryformatversion' and value == '0'
                           or key in {'bare', 'filemode', 'logallrefupdates', 'symlinks',
                                      'ignorecase', 'autocrlf'} and value in {'true', 'false'}
                           and (key != 'bare' or value == 'false'))
            elif section == 'extensions':
                allowed = key == 'worktreeconfig' and value in {'true', 'false'} and name == 'config'
            elif section == 'remote "origin"':
                allowed = (key == 'url' and re.fullmatch(r'https://[^"\\\s]+', value)
                           or key == 'fetch' and value == '+refs/heads/*:refs/remotes/origin/*')
            elif section.startswith('branch '):
                allowed = key in {'remote', 'merge', 'vscode-merge-base'} and re.fullmatch(r'[\w./-]+', value)
            elif section in {'diff', 'merge'}:
                allowed = key == 'tool' and re.fullmatch(r'[\w.-]+', value)
            elif section.startswith(('difftool', 'mergetool')):
                # These settings are inert for the allowed subcommands. Never
                # allow a continuation to introduce another physical setting.
                allowed = (key in {'prompt', 'keepbackup', 'trustexitcode'} and value in {'true', 'false'}
                           or key == 'cmd' and not value.endswith('\\'))
            else:
                allowed = False
            if not allowed:
                raise ValueError('Executable or unsupported Git setting: ' + key)

    @contextmanager
    def __call__(self, argv, cwd):
        args = tuple(argv)
        if args[:2] != ('git', '--no-optional-locks'):
            raise ValueError('Unexpected executable on protected Git path')
        args = args[2:]
        if args[:2] == ('-C', str(self.root)):
            args = args[2:]
        if cwd != self.root and cwd != self.exe.parent:
            raise ValueError('Unbound Git worktree')
        fixed = {'branch', 'rev-parse', 'remote', 'status', 'ls-files', 'worktree',
                 'for-each-ref', 'check-ignore', 'hash-object', 'diff'}
        if not args or args[0] not in fixed:
            raise ValueError('Unsupported protected Git operation')
        if (args[0] == 'branch' and args != ('branch', '--show-current')
                or args[0] == 'remote' and args != ('remote', 'get-url', 'origin')
                or args[0] == 'worktree' and args not in {
                    ('worktree', 'list', '--porcelain'), ('worktree', 'list', '--porcelain', '-z')}):
            raise ValueError('Unsupported protected Git arguments')
        if args[0] == 'hash-object' and args != ('hash-object', '--no-filters', '--stdin'):
            raise ValueError('Git object hashing requires raw bytes')
        if args[0] == 'diff':
            if args != ('diff', '--check'):
                raise ValueError('Unsupported protected diff')
            args += ('--no-ext-diff', '--no-textconv', '--ignore-submodules=all')
        if args[0] == 'status':
            args += ('--ignore-submodules=all',)
        with ExitStack() as locks:
            folders = {parent for path in (self.root, self.common, self.gitdir, self.exe)
                       for parent in path.parents}
            folders.update((self.root, self.common, self.gitdir))
            for path in sorted(folders, key=lambda p: (len(p.parts), str(p))):
                locks.enter_context(locked_windows_path(path, directory=True))
            from .windows_operator import LEGACY_READERS, operator_owned
            runtime = self.exe.parent.parent
            operator_owned(runtime.parent.parent, readers=LEGACY_READERS)
            operator_owned(runtime.parent, readers=LEGACY_READERS)
            operator_owned(runtime)
            operator_owned(self.exe.parent)
            bound = {'config': self.common / 'config',
                     'worktree_pointer': self.root / '.git',
                     'gitdir_pointer': self.gitdir / 'gitdir',
                     'commondir_pointer': self.gitdir / 'commondir',
                     'git_sha256': self.exe}
            if {path.name for path in self.exe.parent.iterdir()} != {self.exe.name, *self.libraries}:
                raise ValueError('Unexpected objects in protected Git installation')
            bound.update({name: self.exe.parent / name for name in self.libraries})
            worktree_config = self.gitdir / 'config.worktree'
            if self.spec['config_worktree'] is not None:
                bound['config_worktree'] = worktree_config
            for name, path in bound.items():
                locks.enter_context(locked_windows_path(path))
                if path.parent == self.exe.parent:
                    operator_owned(path)
                raw = path.read_bytes()
                if name in {'config', 'config_worktree'}:
                    self.check_config(name, raw)
                elif hashlib.sha256(raw).hexdigest() != (self.libraries[name] if name in self.libraries else self.spec[name]):
                    raise ValueError('Protected Git binding changed: ' + name)
            gitdir = self.gitdir
            if self.spec['config_worktree'] is None:
                self.check_absent_config()
                self.check_projectable_gitdir()
                if sys.version_info < (3, 12, 4):
                    raise ValueError('Private Windows Git directory requires Python 3.12.4 or later')
                # Git loads config.worktree from GIT_DIR during setup. Give it
                # a private GIT_DIR so the absence is stable throughout the probe.
                temp = Path(gettempdir()).absolute()
                for path in reversed((temp, *temp.parents)):
                    if path not in folders:
                        locks.enter_context(locked_windows_path(path, directory=True))
                gitdir = Path(locks.enter_context(TemporaryDirectory(prefix='hg-git-', dir=temp)))
                locks.enter_context(locked_windows_path(gitdir, directory=True))
                assert_private_git_directory(gitdir)
                if any(gitdir.iterdir()):
                    raise ValueError('Private Git directory is not empty')
                head = self.gitdir / 'HEAD'
                locks.enter_context(locked_windows_path(head))
                for name, raw in (('HEAD', head.read_bytes()),
                                  ('commondir', (self.common.as_posix() + '\n').encode())):
                    with (gitdir / name).open('xb') as stream:
                        stream.write(raw)
            system = os.environ['SYSTEMROOT']
            env = {'SystemRoot': system, 'WINDIR': system,
                   'PATH': str(self.exe.parent) + os.pathsep + str(Path(system) / 'System32'),
                   'GIT_CONFIG_NOSYSTEM': '1', 'GIT_CONFIG_GLOBAL': os.devnull,
                   'GIT_ATTR_NOSYSTEM': '1', 'GIT_NO_REPLACE_OBJECTS': '1',
                   'GIT_NO_LAZY_FETCH': '1', 'GIT_TERMINAL_PROMPT': '0',
                   'GIT_OPTIONAL_LOCKS': '0', 'GIT_DIR': str(gitdir),
                   'GIT_INDEX_FILE': str(self.gitdir / 'index'),
                   'GIT_COMMON_DIR': str(self.common), 'GIT_WORK_TREE': str(self.root)}
            checkpoint()
            command = (str(self.exe), '--no-pager', '--no-optional-locks',
                       '-c', 'safe.directory=' + self.root.as_posix(),
                       '-c', 'core.fsmonitor=false', '-c', 'core.hooksPath=NUL',
                       '-c', 'core.attributesFile=NUL', *args)
            yield command, {'cwd': self.exe.parent, 'env': env}
            if self.spec['config_worktree'] is None:
                self.check_absent_config()
                self.check_projectable_gitdir()

    def check_absent_config(self):
        try:
            (self.gitdir / 'config.worktree').lstat()
        except FileNotFoundError:
            return
        raise ValueError('Unexpected config.worktree')

    def check_projectable_gitdir(self):
        # Per-worktree refs and operation state cannot be silently omitted.
        supported = {'HEAD', 'commondir', 'gitdir', 'index', 'logs', 'refs',
                     'locked', 'hostsguardian-quarantine.json'}
        if any(path.name not in supported for path in self.gitdir.iterdir()):
            raise ValueError('Unsupported per-worktree Git state')
        refs = self.gitdir / 'refs'
        try:
            info = refs.lstat()
        except FileNotFoundError:
            return
        if getattr(info, 'st_file_attributes', 0) & 0x400 or any(refs.iterdir()):
            raise ValueError('Unsupported per-worktree refs')

    def restore_git_paths(self, argv, result, options):
        """Expose actual linked-worktree paths to identity and recovery callers."""
        projected = Path(options['env']['GIT_DIR'])
        if projected == self.gitdir or argv[0] != 'rev-parse':
            return result
        if '--git-path' not in argv and not {'--git-dir', '--absolute-git-dir'}.intersection(argv):
            return result
        lines = []
        for line in result.decode('utf-8').splitlines():
            path = Path(line)
            if path.is_relative_to(projected):
                path = self.gitdir / path.relative_to(projected)
                line = path.as_posix()
            lines.append(line)
        return ('\n'.join(lines) + '\n').encode('utf-8')


@contextmanager
def git_process_policy(policy):
    token = protected_git.set(policy)
    try:
        yield
    finally:
        protected_git.reset(token)


@contextmanager
def git_process(argv, cwd):
    policy = protected_git.get()
    if policy is None:
        yield argv, {'cwd': cwd}
    else:
        with policy(argv, Path(cwd)) as invocation:
            yield invocation


def run_process(argv, cwd, timeout, cancel, heartbeat=None):
    with git_process(argv, cwd) as (command, options):
        return _run_process(argv, cwd, command, options, timeout, cancel, heartbeat)


class BoundedCapture:
    def __init__(self, process, limit):
        self.remaining = limit
        self.lock = threading.Lock()
        self.failed = threading.Event()
        self.chunks = ([], [])
        self.readers = [threading.Thread(target=self.read, args=(stream, chunks), daemon=True)
                        for stream, chunks in zip((process.stdout, process.stderr), self.chunks)]
        for reader in self.readers:
            reader.start()

    def read(self, stream, chunks):
        try:
            while data := stream.read(4096):
                size = len(data.encode('utf-8'))
                with self.lock:
                    if size > self.remaining:
                        self.failed.set()
                        return
                    chunks.append(data)
                    self.remaining -= size
        except (OSError, ValueError):
            self.failed.set()

    def collect(self, process, timeout):
        end = time.monotonic() + timeout
        for reader in self.readers:
            reader.join(max(0, end - time.monotonic()))
        if any(reader.is_alive() for reader in self.readers):
            raise subprocess.TimeoutExpired(process.args, timeout)
        return tuple(''.join(chunks) for chunks in self.chunks)


def _run_process(argv, cwd, command, options, timeout, cancel, heartbeat, *, stop_tree=None,
                 output_limit=None):
    start = time.monotonic()
    timeout = bounded_timeout(timeout)
    if cancel.is_set():
        return Result(Outcome.CANCELLED, None, reason='Cancelled before process dispatch')
    try:
        checkpoint()
        process = subprocess.Popen(command, **options, stdout=subprocess.PIPE,
                                   stderr=subprocess.PIPE, text=True, encoding='utf-8', errors='replace')
    except OSError as exc:
        return Result(Outcome.FAILED, None, reason=str(exc), elapsed=time.monotonic()-start,
                      failure_code='PROCESS_START_TRANSIENT' if exc.errno == errno.EAGAIN else '')
    capture = BoundedCapture(process, output_limit) if output_limit is not None else None

    def receive(wait):
        if capture is None:
            return process.communicate(timeout=wait)
        process.wait(timeout=wait)
        if stop_tree is not None:
            stop_tree()
        return capture.collect(process, wait)

    try:
        outcome = None
        while True:
            elapsed = time.monotonic()-start
            if cancel.is_set():
                outcome = Outcome.CANCELLED
            elif capture is not None and capture.failed.is_set():
                outcome = Outcome.FAILED
            elif elapsed >= timeout or (active_budget.get() is not None and active_budget.get().remaining() <= 0):
                outcome = Outcome.TIMED_OUT
            if outcome:
                if stop_tree is not None:
                    stop_tree()
                process.kill()
                try:
                    budget = active_budget.get()
                    stdout, stderr = receive(max(0, min(2, budget.remaining())) if budget else 2)
                except subprocess.TimeoutExpired:
                    # A descendant may retain a pipe; do not wait without a bound.
                    process.stdout.close()
                    process.stderr.close()
                    return Result(outcome, process.returncode, elapsed=time.monotonic()-start,
                                  reason='Process stopped; descendant pipe/lifetime not proven', dispatched=True)
                reason = 'Project output limit exceeded or capture failed' if outcome == Outcome.FAILED else outcome.value
                return Result(outcome, process.returncode, stdout, stderr, time.monotonic()-start, reason, True)
            try:
                budget = active_budget.get()
                wait = min(.25, max(0, timeout-elapsed))
                if budget is not None:
                    wait = max(0, min(wait, budget.remaining()))
                stdout, stderr = receive(wait)
                if capture is not None and capture.failed.is_set():
                    return Result(Outcome.FAILED, process.returncode, stdout, stderr,
                                  time.monotonic()-start, 'Project output limit exceeded or capture failed', True)
                result = Result(Outcome.SUCCESS if process.returncode == 0 else Outcome.FAILED,
                                process.returncode, stdout, stderr, time.monotonic()-start,
                                '' if process.returncode == 0 else 'Non-zero command exit', True)
                receipts = process_receipts.get()
                if receipts is not None:
                    receipts.append((tuple(argv), str(Path(cwd).resolve()), id(result),
                                     result.outcome, result.exit_code,
                                     hashlib.sha256(stdout.encode('utf-8')).hexdigest(),
                                     hashlib.sha256(stderr.encode('utf-8')).hexdigest()))
                return result
            except subprocess.TimeoutExpired:
                if heartbeat:
                    heartbeat(elapsed)
    finally:
        # A deadline/evidence exception in a heartbeat must not orphan the child.
        if stop_tree is not None:
            stop_tree()
        if process.poll() is None:
            try:
                process.kill()
            except OSError:
                pass
            if stop_tree is not None:
                try:
                    process.wait(timeout=.5)
                except subprocess.TimeoutExpired:
                    pass
            process.stdout.close()
            process.stderr.close()
        elif capture is not None and not any(reader.is_alive() for reader in capture.readers):
            process.stdout.close()
            process.stderr.close()


def requires_approval(operation):
    """MVP is a closed read-only git recipe, not an arbitrary shell executor."""
    prefix = ('git', '--no-optional-locks')
    allowed = {('rev-parse', '--show-toplevel'), ('rev-parse', '--is-inside-work-tree'),
               ('rev-parse', 'HEAD'), ('remote', 'get-url', 'origin'),
               ('status', '--porcelain=v1', '--untracked-files=all'),
               ('branch', '--show-current')}
    if operation.category != 'repository-read':
        return True
    return operation.argv != ('repository-snapshot',) and (operation.argv[:2] != prefix or operation.argv[2:] not in allowed)


class Worker:
    def __init__(self, identity, capabilities):
        self.identity = identity
        self.capabilities = frozenset(capabilities)
        self.state = WorkerState.IDLE

    def run(self, operation, cancel, notify):
        if self.approval_required(operation):
            self.state = WorkerState.WAITING_FOR_HUMAN
            raise PermissionError(f'Human approval required: {operation.category} / {operation.name}')
        self.state = WorkerState.BUSY
        notify('WORKER', self.identity, {'state': self.state, 'operation': operation.name})
        try:
            result = self.execute(operation, cancel, notify)
            if self.state != WorkerState.OFFLINE:
                self.state = WorkerState.IDLE if result.outcome == Outcome.SUCCESS else WorkerState.ERROR
            return result
        except Exception as exc:
            self.state = WorkerState.ERROR
            return Result(Outcome.UNCERTAIN, None,
                          reason=f'Unexpected worker error; dispatch not proven: {type(exc).__name__}: {exc}', dispatched=None)
        finally:
            notify('WORKER', self.identity, {'state': self.state, 'operation': operation.name})

    def approval_required(self, operation):
        return requires_approval(operation)


class LocalWindowsWorker(Worker):
    def execute(self, operation, cancel, notify):
        if os.name != 'nt':
            return Result(Outcome.FAILED, None, reason='Windows worker requires Windows')
        argv = (
            (sys.executable, '-I', '-S', '-B', '-c', script())
            if operation.argv == ('repository-snapshot',)
            else operation.argv
        )
        return run_process(argv, operation.cwd, operation.timeout, cancel,
                           lambda seconds: notify('HEARTBEAT', self.identity, {'operation': operation.name, 'elapsed': round(seconds, 2)}))


def retry_preflight(result):
    # Only recognized transport failures during a harmless readiness probe.
    return (result.outcome == Outcome.FAILED and result.exit_code == 255 and
            any(text in result.stderr.lower() for text in
                ['timed out', 'connection refused', 'no route to host']) and
            not any(text in result.stderr.lower() for text in ['host key', 'host identification']))


def remote_result(result, start_marker, end_marker):
    started = start_marker in result.stdout.splitlines()
    completed = end_marker in result.stdout.splitlines()
    result.dispatched = True if started else None
    result.stdout = '\n'.join(line for line in result.stdout.splitlines()
                              if line not in {start_marker, end_marker})
    if result.exit_code == 255 or result.outcome in {Outcome.TIMED_OUT, Outcome.CANCELLED} or not completed or not started:
        result.outcome = Outcome.UNCERTAIN
        result.reason = 'Remote execution may have begun; completion/cancellation cannot be proven. No retry.'
    return result


class SshLinuxWorker(Worker):
    def __init__(self, identity, capabilities, alias, connect_timeout=8, probe_attempts=2, runner=run_process):
        super().__init__(identity, capabilities)
        self.alias, self.connect_timeout, self.probe_attempts = alias, connect_timeout, probe_attempts
        if not alias or alias.startswith('-') or not all(c.isalnum() or c in '-_.' for c in alias):
            raise ValueError('SSH alias must be a configured plain host alias')
        if not 1 <= probe_attempts <= 3 or not 1 <= connect_timeout <= 30:
            raise ValueError('Unbounded SSH settings')
        self.runner = runner

    def ssh(self, script, timeout, cancel, notify):
        argv = ['ssh', '-T', '-o', 'BatchMode=yes', '-o', 'StrictHostKeyChecking=yes',
                '-o', f'ConnectTimeout={self.connect_timeout}', '-o', 'ConnectionAttempts=1',
                '-o', 'ServerAliveInterval=5', '-o', 'ServerAliveCountMax=1', self.alias, script]
        return self.runner(argv, None, timeout, cancel,
                           lambda seconds: notify('HEARTBEAT', self.identity, {'elapsed': round(seconds, 2)}))

    def execute(self, operation, cancel, notify):
        total_start = time.monotonic()
        for attempt in range(self.probe_attempts):
            probe = self.ssh("printf 'ORCH_READY\\n'", self.connect_timeout+5, cancel, notify)
            notify('SSH_PREFLIGHT', self.identity, {'attempt': attempt+1, **asdict(probe)})
            if probe.outcome == Outcome.SUCCESS and probe.stdout.strip() == 'ORCH_READY':
                break
            if not retry_preflight(probe) or attempt+1 == self.probe_attempts:
                self.state = WorkerState.OFFLINE
                probe.dispatched = False  # repository command was never sent
                probe.reason = 'Readiness failed before repository command dispatch: '+probe.reason
                return probe
        if cancel.is_set():
            return Result(Outcome.CANCELLED, None, reason='Cancelled before repository dispatch')
        nonce = uuid.uuid4().hex
        start_marker, end_marker = f'ORCH_START_{nonce}', f'ORCH_END_{nonce}'
        argv = ('python3', '-c', script()) if operation.argv == ('repository-snapshot',) else operation.argv
        command = shlex.join(argv)
        # Mark dispatch before cd; even cwd failure must have a completed envelope.
        remote_script = (f"printf '%s\\n' {shlex.quote(start_marker)}; "
                  f"(cd -- {shlex.quote(operation.cwd)} && {command}); rc=$?; "
                  f"printf '\\n%s\\n' {shlex.quote(end_marker)}; exit \"$rc\"")
        result = remote_result(self.ssh(remote_script, operation.timeout, cancel, notify), start_marker, end_marker)
        result.elapsed = time.monotonic()-total_start
        return result


class Router:
    def __init__(self, workers):
        self.workers = workers

    def select(self, capability):
        matches = [worker for worker in self.workers if capability in worker.capabilities]
        if len(matches) != 1:
            raise ValueError(f'Expected one worker for {capability}; found {len(matches)}')
        return matches[0]
