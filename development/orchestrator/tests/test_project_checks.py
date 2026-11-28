"""Offline project-check gate tests and opt-in native sandbox fixture."""
from dataclasses import replace
from ctypes import wintypes as W
from pathlib import Path
import hashlib
import os
import socket
import subprocess
import unittest
from unittest.mock import patch

from orchestrator import project_checks
from orchestrator.budget import ExecutionBudget
from orchestrator.decisions import ExecutionFailure, Status
from orchestrator.governance import ManagedDevelopmentWorker, operation_identity
from orchestrator.model import Outcome
from orchestrator.project_checks import (check_implementation_identity, check_policy,
                                         WindowsProjectChecks, protected_project_checks, verify_release)
from orchestrator.windows_operator import api, checked, close
from orchestrator.workers import _run_process
import sys
from tests import test_governance as fixtures


class ProjectCheckTests(unittest.TestCase):
    setUp = fixtures.GovernanceTests.setUp
    git = fixtures.GovernanceTests.git
    edits = fixtures.GovernanceTests.edits
    auth = fixtures.GovernanceTests.auth

    def case(self, kind, target, component, policy='0' * 64):
        self.profile = replace(self.profile, operations=(kind,))
        operation = replace(self.operation, argv=('project-check', kind, target, policy), timeout=90)
        worker = ManagedDevelopmentWorker('fixture-check', self.profile, self.auth((component,), operation))
        worker.budget = ExecutionBudget(120)
        return worker, operation

    def test_named_targets_are_exact_and_cannot_inject_extra_arguments(self):
        cfg = {'development_checks': {'dotnet-build': ['Wpf/Fixture.csproj']},
               'development_check_source_scope': 'bound-worktree-read'}
        pin = check_implementation_identity(cfg)
        self.assertEqual(check_policy(cfg, ('project-check', 'dotnet-build', 'Wpf/Fixture.csproj', pin)),
                         ('dotnet-build', 'Wpf/Fixture.csproj'))
        for argv in (('dotnet', 'build', 'Wpf/Fixture.csproj'),
                     ('project-check', 'dotnet-build', 'Wpf/Fixture.csproj', pin, '--no-restore'),
                     ('project-check', 'dotnet-build', 'Wpf/Fixture.csproj', '0' * 64),
                     ('project-check', 'dotnet-build', 'Wpf/Other.csproj', pin),
                     ('project-check', 'dotnet-run', 'Wpf/Fixture.csproj', pin)):
            with self.subTest(argv=argv), self.assertRaises(ValueError):
                check_policy(cfg, argv)

    def test_project_check_requires_managed_process_runner(self):
        worker, operation = self.case('python-test', 'Core', 'core')
        self.assertEqual(worker.evaluate(operation).reason_code, 'PROJECT_CHECK_ISOLATION_REQUIRED')
        with self.assertRaises(PermissionError):
            worker.execute(operation, self.cancel, lambda *_: None)

    def test_process_output_is_capped_before_receipt(self):
        command = [sys.executable, '-I', '-B', '-c', 'print("x" * 100000)']
        result = _run_process(command, str(self.root), command, {'cwd': self.root},
                              5, self.cancel, None, output_limit=1024)
        self.assertEqual(result.outcome, Outcome.FAILED)
        self.assertLessEqual(len(result.stdout.encode()) + len(result.stderr.encode()), 1024)

    def native_config(self, checks):
        staging = self.base / 'staging'
        staging.mkdir()
        runtime = Path(r'C:\ProgramData\HostsGuardianGovernancePilot\runtime')
        dotnet = Path(r'C:\Program Files\dotnet\dotnet.exe')
        cfg = {'codex': str(runtime / 'protected-codex/codex.exe'),
               'staging': str(staging),
               'python': str(runtime / 'protected-python/python.exe'),
               'dotnet_sha256': hashlib.sha256(dotnet.read_bytes()).hexdigest(),
               'dotnet_sdk_version': subprocess.check_output([dotnet, '--version'], text=True).strip(),
               'nuget_packages': {},
               'development_check_source_scope': 'bound-worktree-read',
               'project_check_limits': {'staging_bytes': 64 * 1024 * 1024, 'output_bytes': 1024 * 1024},
               'development_checks': checks}
        token = protected_project_checks.set(WindowsProjectChecks(cfg, self.root))
        self.addCleanup(protected_project_checks.reset, token)
        return cfg

    @unittest.skipUnless(os.name == 'nt' and os.environ.get('HG_RUN_MXC_FIXTURES') == '1',
                         'explicit native MXC fixture required')
    def test_native_wpf_build_and_python_tests_pass_g1_to_g4(self):
        wpf = self.root / 'Wpf'
        (wpf / 'Fixture.csproj').write_text(
            '<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup>'
            '<TargetFramework>net9.0-windows</TargetFramework><UseWPF>true</UseWPF>'
            '</PropertyGroup></Project>', encoding='utf-8')
        (wpf / 'Typography.xaml').write_text(
            '<ResourceDictionary xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation"'
            ' xmlns:x="http://schemas.microsoft.com/winfx/2006/xaml">'
            '<Style x:Key="Heading" TargetType="TextBlock"><Setter Property="FontSize" Value="20"/>'
            '</Style></ResourceDictionary>', encoding='utf-8')
        forbidden = self.base / 'canary.txt'
        forbidden.write_text('fixture', encoding='utf-8')
        listener = self.enterContext(socket.socket())
        listener.bind(('127.0.0.1', 0))
        listener.listen()
        (self.root / 'Core/test_checks.py').write_text(
            'from pathlib import Path\nimport socket, unittest\n'
            'class Checks(unittest.TestCase):\n'
            '    def test_source_and_sibling_are_protected(self):\n'
            '        with self.assertRaises(PermissionError):\n'
            '            Path(__file__).write_text("bad")\n'
            f'        with self.assertRaises(PermissionError):\n'
            f'            Path({str(forbidden)!r}).read_text()\n'
            '        with self.assertRaises(OSError):\n'
            f'            socket.create_connection({listener.getsockname()!r}, timeout=1).close()\n',
            encoding='utf-8')
        cfg = self.native_config({'dotnet-build': ['Wpf/Fixture.csproj'], 'python-test': ['Core']})
        release_name = 'Fixture/debug/Fixture.dll'
        cfg.update(release_outputs={'Wpf/Fixture.csproj': [release_name]}, release_max_bytes=4 * 1024 * 1024)
        for kind, target, component in (('dotnet-build', 'Wpf/Fixture.csproj', 'wpf'),
                                        ('python-test', 'Core', 'core')):
            with self.subTest(kind=kind):
                worker, operation = self.case(kind, target, component, check_implementation_identity(cfg))
                worker.run_evidence = self.base / kind
                worker.run_evidence.mkdir()
                observed = []
                original = project_checks._run_process
                def observe(*args, **kwargs):
                    result = original(*args, **kwargs)
                    observed.append(result)
                    return result
                with patch.object(project_checks, '_run_process', side_effect=observe):
                    try:
                        result = worker.run(operation, self.cancel, lambda *_: None)
                    except Exception as error:
                        detail = observed[-1] if observed else error
                        self.fail(f'{kind} failed: {detail}')
                self.assertEqual(result.outcome, Outcome.SUCCESS, result.stderr)
                self.assertEqual(worker.revalidation_decision.status, Status.PASS)
                if kind == 'dotnet-build':
                    self.assertIn('Build succeeded', result.stdout)
                    source = worker.revalidation_decision.source_identity
                    identity = operation_identity(operation)
                    verify_release(worker.run_evidence, worker.release_identity, source, identity)
                    artifact = worker.run_evidence / 'release' / release_name
                    raw = artifact.read_bytes()
                    artifact.write_bytes(bytes([raw[0] ^ 1]) + raw[1:])
                    with self.assertRaisesRegex(ValueError, 'file identity differs'):
                        verify_release(worker.run_evidence, worker.release_identity, source, identity)
                    artifact.write_bytes(raw)
                    (artifact.parent / 'foreign.dll').write_bytes(b'foreign')
                    with self.assertRaisesRegex(ValueError, 'file inventory differs'):
                        verify_release(worker.run_evidence, worker.release_identity, source, identity)
                else:
                    self.assertIn('Ran 1 test', result.stderr)
        self.assertFalse(list(Path(cfg['staging']).iterdir()))

    @unittest.skipUnless(os.name == 'nt' and os.environ.get('HG_RUN_MXC_FIXTURES') == '1',
                         'explicit native MXC fixture required')
    def test_cancellation_terminates_a_running_sandbox_descendant(self):
        (self.root / 'Core/test_cancel.py').write_text(
            'import subprocess, sys, time, unittest\n'
            'from pathlib import Path\n'
            'class Checks(unittest.TestCase):\n'
            '    def test_child_lifetime(self):\n'
            '        child = subprocess.Popen([sys.executable, "-I", "-c", "import time; time.sleep(20)"],\n'
            '                                 creationflags=subprocess.CREATE_NEW_PROCESS_GROUP)\n'
            '        directory = Path(__file__).parents[2] / "output"\n'
            '        record = directory / "descendant.new"\n'
            '        record.write_text(str(child.pid))\n'
            '        record.replace(directory / "descendant.pid")\n'
            '        time.sleep(20)\n',
            encoding='utf-8')
        cfg = self.native_config({'python-test': ['Core']})
        worker, operation = self.case('python-test', 'Core', 'core', check_implementation_identity(cfg))
        handles = []

        def observe(kind, *_):
            if kind != 'HEARTBEAT' or handles:
                return
            for record in Path(cfg['staging']).glob('project-check-*/output/descendant.pid'):
                pid = int(record.read_text())
                handle = checked(api('kernel32', 'OpenProcess', W.HANDLE, W.DWORD, W.BOOL, W.DWORD)(
                    0x00100000, False, pid))
                handles.append(handle)
                self.addCleanup(close, handle)
                self.cancel.set()
                break

        results = []
        original = project_checks._run_process

        def capture(*args, **kwargs):
            result = original(*args, **kwargs)
            results.append(result)
            return result

        with patch.object(project_checks, '_run_process', side_effect=capture), self.assertRaises(ExecutionFailure):
            worker.run(operation, self.cancel, observe)
        self.assertEqual(len(handles), 1, f'Fixture did not observe the live descendant: {results}')
        wait = api('kernel32', 'WaitForSingleObject', W.DWORD, W.HANDLE, W.DWORD)
        self.assertEqual(wait(handles[0], 3000), 0, 'Sandbox descendant survived cancellation')
        self.assertFalse(list(Path(cfg['staging']).iterdir()))
