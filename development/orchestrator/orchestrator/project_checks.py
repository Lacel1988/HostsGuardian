"""Exact project checks in a native MXC sandbox with an immutable source export."""
from contextvars import ContextVar
import ctypes as C
from ctypes import wintypes as W
import hashlib
import json
import os
from pathlib import Path
import re
from tempfile import TemporaryDirectory
import uuid

from .budget import checkpoint
from .workbench import snapshot
from .windows_operator import api, checked, close
from .workers import _run_process


CHECK_KINDS = frozenset(('dotnet-build', 'dotnet-test', 'dotnet-run', 'python-test'))
protected_project_checks = ContextVar('protected_project_checks', default=None)
SANDBOX_BOOTSTRAP = """import os, sys, time
from pathlib import Path

output, nonce, script, *arguments = sys.argv[1:]
ready, grant = Path(output) / 'ready', Path(output) / 'grant'
temp = ready.with_suffix('.new')
temp.write_text(f'{nonce}:{os.getpid()}', encoding='utf-8')
temp.replace(ready)
deadline = time.monotonic() + 8
while not grant.is_file() and time.monotonic() < deadline:
    time.sleep(.05)
if not grant.is_file() or grant.read_text(encoding='utf-8') != nonce:
    sys.exit('Sandbox process was not attached to the protected Job Object')
sys.argv = ['project-check', *arguments]
exec(script)
"""
PYTHON_TEST = """import sys, unittest
suite = unittest.defaultTestLoader.discover(sys.argv[1])
result = unittest.TextTestRunner().run(suite)
sys.exit(0 if result.testsRun and result.wasSuccessful() else 1)
"""
DOTNET_CHECK = """from pathlib import Path
import subprocess, sys
from xml.etree import ElementTree

dotnet, sdk_version, kind, project, nuget, feed, output, *project_args = sys.argv[1:]
cwd = Path(project).parent
artifacts = str(Path(output) / 'artifacts')
common = ['--artifacts-path', artifacts, '--disable-build-servers']
if subprocess.check_output([dotnet, '--version'], cwd=cwd, text=True).strip() != sdk_version:
    sys.exit('Selected .NET SDK differs from the protected check contract')
restore = subprocess.run([dotnet, 'restore', project, '--configfile', nuget,
                          '--source', feed, '-p:NuGetAudit=false', '--disable-parallel', '-m:1', *common], cwd=cwd)
if restore.returncode:
    sys.exit(restore.returncode)
args = [project]
if kind == 'test':
    results = Path(output) / 'results'
    args += ['--logger', 'trx', '--results-directory', str(results)]
targets = str(Path(feed) / 'SandboxCompilePaths.targets')
compile_kind = 'build' if kind == 'run' else kind
result = subprocess.run([dotnet, compile_kind, *args, '--no-restore', *common,
                         '-m:1', '-v:normal', '-p:CustomAfterMicrosoftCommonTargets=' + targets], cwd=cwd)
if kind == 'run' and result.returncode == 0:
    result = subprocess.run([dotnet, 'run', '--project', project, '--no-build', '--no-restore',
                             '--no-launch-profile', *common, '--', *project_args], cwd=cwd)
if kind == 'test' and result.returncode == 0:
    executed = sum(int(counter.attrib['executed'])
                   for report in results.glob('*.trx')
                   for counter in ElementTree.parse(report).findall('.//{*}Counters'))
    if not executed:
        sys.exit('No .NET tests were executed')
sys.exit(result.returncode)
"""
SANDBOX_COMPILE_PATHS = """<Project>
  <Target Name="HostsGuardianResolveSandboxCompilePaths" BeforeTargets="CoreCompile">
    <ItemGroup>
      <_HostsGuardianAbsoluteCompile Include="@(Compile->'%(FullPath)')" />
      <Compile Remove="@(Compile)" />
      <Compile Include="@(_HostsGuardianAbsoluteCompile)" />
    </ItemGroup>
  </Target>
</Project>
"""


def check_request(argv):
    if (len(argv) != 4 or argv[0] != 'project-check' or argv[1] not in CHECK_KINDS
            or not re.fullmatch('[0-9a-f]{64}', argv[3])):
        raise ValueError('Unsupported project check')
    kind, target = argv[1:3]
    extension = Path(target).suffix
    allowed = {'.csproj'} if kind == 'dotnet-run' else {'.csproj', '.sln', '.slnx'}
    if kind != 'python-test' and extension not in allowed:
        raise ValueError('An explicit .NET project or solution is required')
    return kind, target


def check_implementation_identity(cfg):
    from .governance import digest

    keys = ('execution_manifest_sha256', 'codex_sha256', 'python_sha256', 'dotnet_sha256',
            'dotnet_sdk_version', 'nuget_packages', 'development_checks', 'development_check_source_scope',
            'release_outputs', 'release_max_bytes', 'project_check_limits', 'development_check_arguments')
    return digest({key: cfg.get(key) for key in keys})


def check_policy(cfg, argv):
    kind, target = check_request(argv)
    if argv[3] != check_implementation_identity(cfg):
        raise ValueError('Project check implementation or dependency pins changed')
    if cfg.get('development_check_source_scope') != 'bound-worktree-read':
        raise ValueError('Read access to the bound dependency snapshot must be explicit')
    allowed = cfg['development_checks'].get(kind)
    if not isinstance(allowed, list) or target not in allowed:
        raise ValueError('Project check is outside the protected target allowlist')
    return kind, target


def project_limits(cfg):
    limits = cfg.get('project_check_limits')
    if limits is None and cfg.get('schema') != 'hg-codex-orchestrator-v2':
        return {}
    if (not isinstance(limits, dict) or set(limits) != {'staging_bytes', 'output_bytes'}
            or any(type(value) is not int or value <= 0 for value in limits.values())):
        raise ValueError('Positive protected staging and capture limits are required')
    return limits


def check_staging(root, limit):
    if limit is None:
        return
    pending = [root]
    while pending:
        checkpoint()
        directory = pending.pop()
        try:
            release_directory(directory)
            with os.scandir(directory) as entries:
                for entry in entries:
                    try:
                        info = entry.stat(follow_symlinks=False)
                    except FileNotFoundError:
                        continue
                    if entry.is_symlink() or getattr(info, 'st_file_attributes', 0) & 0x400:
                        raise ValueError('Reparse object in project staging')
                    if entry.is_dir(follow_symlinks=False):
                        pending.append(Path(entry.path))
                    else:
                        limit -= info.st_size
                        if limit < 0:
                            raise ValueError('Project staging exceeds the approved byte limit')
        except FileNotFoundError:
            continue


def export_source(root, state, export):
    from .governance import scoped_path

    for name, expected in state['files'].items():
        checkpoint()
        if expected is None:
            continue
        path = scoped_path(root, name)
        if any(part.casefold() == '.codex' for part in path.relative_to(root).parts):
            raise ValueError('Project source cannot supply Codex configuration')
        data = path.read_bytes()
        if hashlib.sha256(data).hexdigest() != expected:
            raise ValueError('Source changed during project export')
        target = export / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)


def pinned_feed(packages, feed):
    from .recovery import safe_file

    if not isinstance(packages, dict):
        raise ValueError('Offline package inventory required')
    for name, expected in packages.items():
        checkpoint()
        path = Path(name)
        if path.suffix != '.nupkg' or not path.is_absolute() or path.resolve(strict=True) != path:
            raise ValueError('Package must be a canonical .nupkg path')
        data = safe_file(path).read_bytes()
        if hashlib.sha256(data).hexdigest() != expected:
            raise ValueError('Offline package hash differs')
        with (feed / path.name).open('xb') as stream:
            stream.write(data)


def sandbox_configuration(read_roots, output):
    lines = [
        'default_permissions = "project-check"',
        'approval_policy = "never"',
        '[windows]',
        'sandbox = "mxc"',
        '[permissions.project-check.filesystem]',
        '":root" = "deny"',
        '":minimal" = "read"',
        *(f'{json.dumps(str(path), ensure_ascii=False)} = "read"' for path in read_roots),
        f'{json.dumps(str(output), ensure_ascii=False)} = "write"',
        '[permissions.project-check.network]',
        'enabled = false',
    ]
    return '\n'.join(lines) + '\n'


class BasicJobLimits(C.Structure):
    _fields_ = [('process_time', C.c_longlong), ('job_time', C.c_longlong), ('flags', W.DWORD),
                ('min_ws', C.c_size_t), ('max_ws', C.c_size_t), ('processes', W.DWORD),
                ('affinity', C.c_size_t), ('priority', W.DWORD), ('schedule', W.DWORD)]


class ExtendedJobLimits(C.Structure):
    _fields_ = [('basic', BasicJobLimits), ('io', C.c_ulonglong * 6), ('memory', C.c_size_t * 4)]


class SandboxJob:
    """Hold an unnamed, non-inheritable Job Object for the sandbox process tree."""
    def __init__(self, output, python):
        self.ready = output / 'ready'
        self.grant = output / 'grant'
        self.python = python
        self.nonce = uuid.uuid4().hex
        self.attached = False
        self.handle = None

    def __enter__(self):
        self.handle = checked(api('kernel32', 'CreateJobObjectW', W.HANDLE, W.LPVOID, W.LPCWSTR)(None, None))
        limits = ExtendedJobLimits()
        limits.basic.flags = 0x2000  # JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
        try:
            checked(api('kernel32', 'SetInformationJobObject', W.BOOL, W.HANDLE, C.c_int, W.LPVOID, W.DWORD)(
                self.handle, 9, C.byref(limits), C.sizeof(limits)))
        except BaseException:
            self.stop()
            raise
        return self

    def attach_when_ready(self):
        if self.attached or not self.ready.is_file():
            return
        nonce, separator, pid = self.ready.read_text(encoding='utf-8').partition(':')
        if nonce != self.nonce or not separator or not re.fullmatch('[1-9][0-9]{0,9}', pid):
            raise ValueError('Invalid sandbox process handshake')
        process = checked(api('kernel32', 'OpenProcess', W.HANDLE, W.DWORD, W.BOOL, W.DWORD)(
            0x1101, False, int(pid)))  # query limited information, set quota, terminate
        try:
            image = C.create_unicode_buffer(32768)
            length = W.DWORD(len(image))
            checked(api('kernel32', 'QueryFullProcessImageNameW', W.BOOL,
                        W.HANDLE, W.DWORD, W.LPWSTR, C.POINTER(W.DWORD))(
                            process, 0, image, C.byref(length)))
            if Path(image.value) != self.python:
                raise ValueError('Unexpected sandbox process image')
            checked(api('kernel32', 'AssignProcessToJobObject', W.BOOL, W.HANDLE, W.HANDLE)(self.handle, process))
        finally:
            close(process)
        self.attached = True
        temp = self.grant.with_suffix('.new')
        temp.write_text(self.nonce, encoding='utf-8')
        temp.replace(self.grant)

    def stop(self):
        if self.handle:
            checked(api('kernel32', 'CloseHandle', W.BOOL, W.HANDLE)(self.handle))
            self.handle = None

    def __exit__(self, *_):
        self.stop()


class WindowsProjectChecks:
    def __init__(self, cfg, root):
        self.cfg, self.root = cfg, root

    def run(self, operation, source_identity, cancel, heartbeat, *, evidence=None):
        from .governance import digest, scoped_path

        self.release_identity = None
        kind, name = check_policy(self.cfg, operation.argv)
        limits = project_limits(self.cfg)
        scoped_path(self.root, name)
        before = snapshot(self.root)
        if Path(operation.cwd) != self.root or digest(before) != source_identity:
            raise ValueError('Project check source identity differs')
        staging = Path(self.cfg['staging'])
        with TemporaryDirectory(prefix='project-check-', dir=staging) as directory:
            base = Path(directory)
            source, output, codex_home, feed = (base / part for part in ('source', 'output', 'codex', 'feed'))
            for path in (source, output, codex_home, feed):
                path.mkdir()
            export_source(self.root, before, source)
            target = source / name
            if not (target.is_dir() if kind == 'python-test' else target.is_file()):
                raise ValueError('Project check target missing from verified source export')

            if kind == 'python-test':
                exe = Path(self.cfg['python'])
                script, arguments = PYTHON_TEST, [target]
                reads = [source, exe.parent]
                cwd = source
            else:
                exe = Path(r'C:\Program Files\dotnet\dotnet.exe')
                if hashlib.sha256(exe.read_bytes()).hexdigest() != self.cfg['dotnet_sha256']:
                    raise ValueError('Installed .NET executable pin differs')
                pinned_feed(self.cfg['nuget_packages'], feed)
                nuget = feed / 'NuGet.Config'
                nuget.write_text('<configuration><packageSources><clear /></packageSources></configuration>',
                                 encoding='utf-8')
                (feed / 'SandboxCompilePaths.targets').write_text(SANDBOX_COMPILE_PATHS, encoding='utf-8')
                python = Path(self.cfg['python'])
                reads = [source, exe.parent, feed, python.parent]
                cwd = target.parent
                script = DOTNET_CHECK
                project_args = self.cfg.get('development_check_arguments', {}).get(name, []) if kind == 'dotnet-run' else []
                if not isinstance(project_args, list) or any(
                        not isinstance(arg, str) or not arg or not arg.isprintable() for arg in project_args):
                    raise ValueError('Project runner arguments are outside the checked policy')
                arguments = [exe, self.cfg['dotnet_sdk_version'], kind.removeprefix('dotnet-'),
                             target, nuget, feed, output, *project_args]

            (codex_home / 'config.toml').write_text(sandbox_configuration(reads, output), encoding='utf-8')
            check_staging(base, limits.get('staging_bytes'))
            system = Path(os.environ['SystemRoot'])
            env = {name: str(value) for name, value in {
                'SystemRoot': system, 'WINDIR': system, 'SystemDrive': system.drive,
                'USERPROFILE': os.environ['USERPROFILE'], 'PATH': system / 'System32',
                'CODEX_HOME': codex_home, 'TMP': output, 'TEMP': output,
                'APPDATA': output / 'Roaming', 'LOCALAPPDATA': output / 'Local',
                'DOTNET_CLI_HOME': output, 'NUGET_PACKAGES': output / 'packages',
                'DOTNET_CLI_TELEMETRY_OPTOUT': 1, 'DOTNET_NOLOGO': 1, 'MSBUILDDISABLENODEREUSE': 1,
            }.items()}
            for key in ('ProgramFiles', 'ProgramFiles(x86)', 'ProgramData', 'ALLUSERSPROFILE'):
                if key in os.environ:
                    env[key] = os.environ[key]
            python = Path(self.cfg['python'])
            with SandboxJob(output, python) as job:
                argv = [self.cfg['codex'], 'sandbox', '-c', 'windows.sandbox="mxc"',
                        '--permission-profile', 'project-check', '-C', cwd, '--', python, '-I', '-S', '-B',
                        '-c', SANDBOX_BOOTSTRAP, output, job.nonce, script, *arguments]

                def observe(elapsed):
                    checkpoint()
                    check_staging(base, limits.get('staging_bytes'))
                    job.attach_when_ready()
                    heartbeat(elapsed)

                result = _run_process(operation.argv, operation.cwd, [str(arg) for arg in argv],
                                      {'cwd': base, 'env': env}, operation.timeout, cancel, observe,
                                      stop_tree=job.stop, output_limit=limits.get('output_bytes'))
                if result.exit_code == 0 and not job.attached:
                    raise ValueError('No verified Windows Job Object attachment')
                check_staging(base, limits.get('staging_bytes'))
                outputs = self.cfg.get('release_outputs', {}).get(name) if kind == 'dotnet-build' else None
                if result.exit_code == 0 and outputs is not None:
                    self.release_identity = publish_release(
                        output, evidence, outputs, self.cfg['release_max_bytes'], source_identity, operation)
                return result


def release_directory(path):
    if (path.is_symlink() or path.resolve(strict=True) != path or not path.is_dir()
            or getattr(path.lstat(), 'st_file_attributes', 0) & 0x400):
        raise ValueError('Release root requires a canonical non-reparse directory')
    return path


def publish_release(output, evidence, names, limit, source, operation):
    """Publish only named build outputs after the sandbox job has closed."""
    from .governance import operation_identity, scoped_path
    from .ledger import canonical
    from .recovery import safe_file
    from .workers import locked_windows_path

    if (evidence is None or type(limit) is not int or limit <= 0 or not isinstance(names, list)
            or not names or len({name.casefold() for name in names}) != len(names)):
        raise ValueError('Invalid release artifact scope or byte limit')
    binary_root = scoped_path(release_directory(output), 'artifacts/bin')
    release = evidence / 'release'
    release.mkdir()
    rows = []
    for name in names:
        checkpoint()
        origin = scoped_path(binary_root, name)
        destination = scoped_path(release, name)
        safe_file(origin)
        with locked_windows_path(origin):
            safe_file(origin)
            with origin.open('rb') as stream:
                size = os.fstat(stream.fileno()).st_size
                if not 0 < size <= limit:
                    raise ValueError('Release output exceeds the approved byte limit')
                limit -= size
                content = stream.read(size + 1)
            if len(content) != size:
                raise ValueError('Release output changed during publication')
        destination.parent.mkdir(parents=True, exist_ok=True)
        with destination.open('xb') as stream:
            stream.write(content)
            stream.flush()
            os.fsync(stream.fileno())
        rows.append({'path': name, 'bytes': size, 'sha256': hashlib.sha256(content).hexdigest()})
    manifest = {'schema': 'hg-release-artifacts-v1', 'source_identity': source,
                'operation_identity': operation_identity(operation), 'files': rows}
    raw = canonical(manifest).encode('utf-8')
    with (evidence / 'release.json').open('xb') as stream:
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())
    return hashlib.sha256(raw).hexdigest()


def verify_release(evidence, identity, source, operation):
    from .governance import scoped_path
    from .ledger import strict_json
    from .recovery import safe_file

    raw = safe_file(evidence / 'release.json').read_bytes()
    if hashlib.sha256(raw).hexdigest() != identity:
        raise ValueError('Release manifest identity differs')
    manifest = strict_json(raw.decode('utf-8'))
    if (manifest['schema'] != 'hg-release-artifacts-v1' or manifest['source_identity'] != source
            or manifest['operation_identity'] != operation or not manifest['files']):
        raise ValueError('Release source or operation differs')
    root = release_directory(evidence / 'release')
    approved = {item['path'] for item in manifest['files']}
    if len(approved) != len(manifest['files']):
        raise ValueError('Duplicate release manifest path')
    actual = set()
    for directory, subdirectories, files in os.walk(root):
        for name in (*subdirectories, *files):
            relative = (Path(directory) / name).relative_to(root).as_posix()
            scoped_path(root, relative)
            if name in files:
                actual.add(relative)
    if actual != approved:
        raise ValueError('Release file inventory differs')
    for item in manifest['files']:
        path = safe_file(scoped_path(root, item['path']))
        with path.open('rb') as stream:
            if os.fstat(stream.fileno()).st_size != item['bytes']:
                raise ValueError('Release size differs')
            if hashlib.file_digest(stream, 'sha256').hexdigest() != item['sha256']:
                raise ValueError('Release file identity differs')
