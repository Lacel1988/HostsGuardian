"""Offline protected-entry checks. Native credentials and ACLs are not simulated as PASS."""
from contextlib import contextmanager
from copy import deepcopy
import importlib.util
import hashlib
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from orchestrator.reviewer import check_packet_source


spec = importlib.util.spec_from_file_location(
    'runtime_entry', Path(__file__).resolve().parents[1] / 'runtime-entry.py')
entry = importlib.util.module_from_spec(spec)
spec.loader.exec_module(entry)


class ProtectedEditRouteTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.base = Path(directory.name).resolve()
        self.root = self.base / 'source'
        self.root.mkdir()
        self.control = self.base / 'approvals'
        self.control.mkdir()
        self.payload = self.control / 'edits.json'
        self.payload.write_text(json.dumps([{'path': 'Wpf/Styles/Theme.xaml'}]), encoding='utf-8')
        self.cfg = {
            'schema': 'hg-codex-orchestrator-v2', 'allow_development': True, 'allow_recovery': False,
            'development_components': {'wpf': ['Wpf']},
            'development_requirements': {'UX-01': ['wpf']},
            'allowed_components': ['orchestrator-usage'], 'required_requirements': ['ORCH-LIVE-STARTUP'],
            'control': str(self.control), 'artifacts': str(self.base / 'sealed'),
            'packets': str(self.base / 'review-packets'), 'codex': str(self.base / 'codex' / 'codex.exe'),
            'codex_sha256': '0' * 64,
        }
        self.profile = {
            'id': 'typography', 'version': 'g1-g2-v1', 'root': str(self.root),
            'branch': 'dev/typography', 'baseline': '1' * 40,
            'components': {'wpf': ['Wpf/Styles']}, 'operations': ['edit'],
            'requirements': {'UX-01': ['wpf']},
        }
        self.request = {'cwd': str(self.root), 'argv': ['owned-edits', str(self.payload)]}

    def test_readonly_policy_cannot_enable_edit_by_flipping_boolean(self):
        for schema, enabled in [('hg-codex-orchestrator-v1', False),
                                ('hg-codex-orchestrator-v1', True),
                                ('hg-codex-orchestrator-v2', False),
                                ('hg-codex-orchestrator-v2', 1)]:
            with self.subTest(schema=schema, enabled=enabled), self.assertRaises(ValueError):
                cfg = dict(self.cfg, schema=schema, allow_development=enabled)
                entry.managed_payload(cfg, self.root, self.profile, self.request)

    def test_recognizes_only_exact_legacy_diff_check_and_scoped_edit(self):
        self.assertEqual(entry.managed_payload(self.cfg, self.root, self.profile, self.request), self.payload)
        cfg = dict(self.cfg, schema='hg-codex-orchestrator-v1', allow_development=False)
        profile = dict(self.profile, components={'orchestrator-usage': ['development']},
                       requirements={'ORCH-LIVE-STARTUP': ['orchestrator-usage']}, operations=['diff-check'])
        request = dict(self.request, argv=['git', '--no-optional-locks', 'diff', '--check'])
        self.assertIsNone(entry.managed_payload(cfg, self.root, profile, request))
        for argv in (['dotnet', 'build'], ['git', 'push'], ['powershell', '-Command', 'dir'],
                     ['python', '-m', 'unittest'], ['owned-edits', str(self.payload), 'extra']):
            with self.subTest(argv=argv), self.assertRaises(ValueError):
                entry.managed_payload(self.cfg, self.root, self.profile, dict(self.request, argv=argv))

    def test_scope_cannot_expand_through_component_names_or_paths(self):
        for components in ({'engine': ['Wpf']}, {'wpf': ['WpfSibling']}, {'wpf': ['Wpf/../Core']}):
            with self.subTest(components=components), self.assertRaises(ValueError):
                entry.managed_payload(self.cfg, self.root, dict(self.profile, components=components), self.request)
        wrong_root = dict(self.request, cwd=str(self.base))
        with self.assertRaisesRegex(ValueError, 'different worktree'):
            entry.managed_payload(self.cfg, self.root, self.profile, wrong_root)

    def test_required_applicability_cannot_be_dropped(self):
        with self.assertRaisesRegex(ValueError, 'Task requirements differ'):
            entry.managed_payload(self.cfg, self.root, dict(self.profile, requirements={}), self.request)

    def invoke(self, request, *, ignored=False, allow_dispatch=False):
        packet = self.base / 'review-packets' / 'review'
        packet.mkdir(parents=True, exist_ok=True)
        codex_home = self.base / 'reviewer-home'
        codex = Path(self.cfg['codex'])
        codex.parent.mkdir(exist_ok=True)
        codex.write_bytes(b'fixture')
        self.cfg['codex_sha256'] = hashlib.sha256(codex.read_bytes()).hexdigest()
        inventory = self.base / 'runtime-inventory.json'
        inventory.write_text(json.dumps([{'runtime': 'codex', 'relative': codex.name,
                                          'sha256': self.cfg['codex_sha256']}]), encoding='utf-8')
        self.cfg.update(runtime_manifest=str(inventory),
                        runtime_manifest_sha256=hashlib.sha256(inventory.read_bytes()).hexdigest())
        pinned = {'executable': self.cfg['codex'], 'executable_sha256': self.cfg['codex_sha256'],
                  'package': str(packet), 'codex_home': str(codex_home)}
        documents = {'profile': deepcopy(self.profile), 'request': request, 'authorization': {},
                     'budget': {}, 'review-plan': pinned}
        argv = ['--managed', '--artifacts', str(self.base / 'sealed' / 'run')]
        for name, value in documents.items():
            path = self.control / (name + '.json')
            path.write_text(json.dumps(value), encoding='utf-8')
            argv.extend(('--' + name, str(path)))
        active = set()

        @contextmanager
        def lock(path, **_):
            active.add(path)
            try:
                yield
            finally:
                active.remove(path)

        def check_dispatch(*_, **kwargs):
            self.assertIn(self.payload, active)
            self.assertIn(self.control, active)
            self.assertIn(self.control / 'authorization.json', active)
            self.assertIsNotNone(kwargs['task_credential'])
            return 7

        with (patch('orchestrator.windows_operator.require_operator'),
              patch('orchestrator.windows_operator.operator_owned'),
              patch('orchestrator.workers.locked_windows_path', side_effect=lock),
              patch.object(entry, 'is_ignored', return_value=ignored),
              patch('orchestrator.managed.main', side_effect=check_dispatch) as dispatch):
            try:
                result = entry.invoke_managed(argv, self.cfg, self.root, task_credential=object())
            finally:
                if not allow_dispatch:
                    dispatch.assert_not_called()
                else:
                    dispatch.assert_called_once()
                self.assertFalse(active)
            return result

    def test_payload_outside_control_is_rejected_before_read_and_dispatch(self):
        with self.assertRaisesRegex(ValueError, 'outside its protected directory'):
            self.invoke(dict(self.request, argv=['owned-edits', str(self.base / 'outside.json')]))

    def test_approved_payload_is_locked_through_dispatch(self):
        self.assertEqual(self.invoke(self.request, allow_dispatch=True), 7)

    def test_git_files_and_ignored_artifacts_are_rejected(self):
        with self.assertRaisesRegex(ValueError, 'ignored paths'):
            self.invoke(self.request, ignored=True)
        self.payload.write_text('[{"path":"Wpf/Styles/.gitattributes"}]', encoding='utf-8')
        with self.assertRaisesRegex(ValueError, 'Git control files'):
            self.invoke(self.request)

    def test_review_packet_pins_the_preimage_and_exact_payload(self):
        path = 'Wpf/Styles/Theme.xaml'
        payload = json.dumps([{'path': path, 'before_sha256': hashlib.sha256(b'before').hexdigest()}])
        binding = {
            'source_identity': '1' * 64, 'workspace': {'baseline': self.profile['baseline']},
            'operation': self.request, 'payload_sha256': hashlib.sha256(payload.encode()).hexdigest(),
        }
        packet = {'manifest': {'source_identity': binding['source_identity'],
                               'revision': self.profile['baseline']},
                  'contents': {'owned-edits.json': payload, 'before-files.json': json.dumps({path: 'before'})}}
        check_packet_source(packet, binding, require_edit_manifest=True)
        check_packet_source(packet, binding, '2' * 64)
        packet['contents']['before-files.json'] = json.dumps({path: 'unexpected'})
        with self.assertRaisesRegex(ValueError, 'before-file hash differs'):
            check_packet_source(packet, binding, require_edit_manifest=True)
        packet['contents']['owned-edits.json'] += ' '
        with self.assertRaisesRegex(ValueError, 'payload differs'):
            check_packet_source(packet, binding, require_edit_manifest=True)
        packet['contents'].clear()
        with self.assertRaisesRegex(ValueError, 'manifest missing'):
            check_packet_source(packet, binding, require_edit_manifest=True)
