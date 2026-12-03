import copy
from contextlib import contextmanager
import io
import os
from pathlib import Path
import stat
import tempfile
import unittest
from types import SimpleNamespace
from unittest.mock import patch

import deploy as d


class FakeSFTP:
    """Local fake of the SFTP operations; no network or credentials."""
    def __init__(self, base):
        self.base = Path(base)
        self.rename_count = 0
        self.fail_at = None
        self.fail_after_at = None
        self.rename_hook = None

    def p(self, path):
        return self.base / path.lstrip('/')

    def lstat(self, path):
        return self.p(path).lstat()

    def open(self, path, mode):
        return self.p(path).open('xb' if mode == 'wbx' else mode)

    def chmod(self, path, mode):
        self.p(path).chmod(mode)

    def mkdir(self, path, mode):
        self.p(path).mkdir(mode=mode)

    def rmdir(self, path):
        self.p(path).rmdir()

    def remove(self, path):
        self.p(path).unlink()

    def posix_rename(self, src, dst):
        self.rename_count += 1
        if self.rename_count == self.fail_at:
            if self.rename_hook:
                self.rename_hook()
            raise OSError('injected rename failure')
        os.replace(self.p(src), self.p(dst))
        if self.rename_count == self.fail_after_at:
            raise OSError('injected uncertain write outcome')


class EngineTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.base = Path(self.tmp.name)
        self.root = '/home/test/domains/example.test/public_html/stage'
        self.scratch = '/home/test/private-deploy'
        self.target = dict(site='example.test', environment='staging', host='sftp.example.test',
                           port=65002, username='test', root=self.root, scratch=self.scratch)
        self.fake = FakeSFTP(self.base / 'remote')
        self.fake.p(self.root).mkdir(parents=True)
        self.fake.p(self.scratch).mkdir(parents=True, mode=0o700)
        self.identity = d.target_identity(self.target, b'verified-key-fixture')
        self.store = d.SFTPStore(self.fake, self.root, self.scratch)
        self.payload = self.base / 'payload'
        self.payload.mkdir()
        self.backup = self.base / 'backup'
        self.paths = ['assets/main.css', 'index.php']
        for p in self.paths:
            old = self.fake.p(self.root) / p
            old.parent.mkdir(parents=True, exist_ok=True)
            old.write_bytes(('old ' + p).encode())
            old.chmod(0o644)
            new = self.payload / p
            new.parent.mkdir(parents=True, exist_ok=True)
            new.write_bytes(('new ' + p).encode())

    def plan(self):
        return d.build_plan(self.store, self.identity, self.payload, self.paths)

    def apply(self, plan=None, approval=None):
        plan = plan or self.plan()
        approval = approval or d.sha(d.canonical(plan))
        d.prepare_backup(self.store, self.identity, plan, approval, self.backup)
        return d.apply(self.store, self.identity, plan, approval, self.payload, self.backup)

    def assert_old(self):
        for p in self.paths:
            self.assertEqual(self.store.read(p), (('old ' + p).encode(), 0o644))

    def test_plan_is_read_only_and_deterministic(self):
        self.assertEqual(self.plan(), self.plan())
        self.assert_old()
        self.assertEqual(list(self.fake.p(self.scratch).iterdir()), [])

    def test_apply_and_rollback(self):
        plan = self.plan()
        self.assertEqual(self.apply(plan), 2)
        for p in self.paths:
            self.assertEqual(self.store.read(p), (('new ' + p).encode(), 0o644))
        self.assertEqual(d.rollback(self.store, self.identity, plan, d.sha(d.canonical(plan)), self.backup), 2)
        self.assert_old()

    def test_wrong_approval_blocks(self):
        with self.assertRaisesRegex(d.DeploymentError, 'approval'):
            self.apply(approval='0' * 64)
        self.assert_old()
        self.assertFalse(self.backup.exists())

    def test_baseline_change_blocks_all(self):
        plan = self.plan()
        (self.fake.p(self.root) / 'index.php').write_bytes(b'changed')
        with self.assertRaisesRegex(d.DeploymentError, 'baseline'):
            self.apply(plan)
        self.assertEqual(self.fake.rename_count, 0)
        self.assertFalse(self.backup.exists())

    def test_payload_change_blocks_all(self):
        plan = self.plan()
        (self.payload / 'index.php').write_bytes(b'changed')
        with self.assertRaisesRegex(d.DeploymentError, 'payload changed'):
            self.apply(plan)
        self.assert_old()

    def test_permissions_change_blocks_all(self):
        plan = self.plan()
        (self.fake.p(self.root) / 'index.php').chmod(0o600)
        with self.assertRaisesRegex(d.DeploymentError, 'baseline'):
            self.apply(plan)
        self.assertEqual(self.fake.rename_count, 0)

    def test_partial_failure_rolls_back(self):
        self.fake.fail_at = 2
        with self.assertRaisesRegex(d.DeploymentError, 'APPLY_FAILED_ROLLED_BACK'):
            self.apply()
        self.assert_old()
        self.assertTrue(self.backup.exists())
        self.assertEqual(list(self.fake.p(self.scratch).iterdir()), [])

    def test_uncertain_write_outcome_rolls_back(self):
        self.fake.fail_after_at = 2
        with self.assertRaisesRegex(d.DeploymentError, 'APPLY_FAILED_ROLLED_BACK'):
            self.apply()
        self.assert_old()

    def test_concurrent_conflict_never_clobbered(self):
        self.fake.fail_at = 2
        first = self.fake.p(self.root) / self.paths[0]
        self.fake.rename_hook = lambda: first.write_bytes(b'concurrent change')
        with self.assertRaisesRegex(d.DeploymentError, 'RECOVERY_REQUIRED'):
            self.apply()
        self.assertEqual(first.read_bytes(), b'concurrent change')
        self.assertTrue(self.backup.exists())

    def test_rollback_conflict_blocks_all(self):
        plan = self.plan()
        self.apply(plan)
        (self.fake.p(self.root) / 'index.php').write_bytes(b'unrelated edit')
        with self.assertRaisesRegex(d.DeploymentError, 'rollback conflict'):
            d.rollback(self.store, self.identity, plan, d.sha(d.canonical(plan)), self.backup)
        self.assertEqual(self.fake.rename_count, 2)
        self.assertEqual((self.fake.p(self.root) / 'index.php').read_bytes(), b'unrelated edit')

    def test_corrupt_backup_blocks_rollback(self):
        plan = self.plan()
        self.apply(plan)
        (self.backup / 'original' / 'index.php').write_bytes(b'corrupt')
        with self.assertRaisesRegex(d.DeploymentError, 'backup digest'):
            d.rollback(self.store, self.identity, plan, d.sha(d.canonical(plan)), self.backup)
        self.assertEqual(self.fake.rename_count, 2)

    def test_existing_lock_blocks_writes(self):
        with self.store.lock():
            with self.assertRaises(FileExistsError):
                self.apply()
            self.assertEqual(self.fake.rename_count, 0)

    def test_existing_backup_blocks_writes(self):
        self.backup.mkdir(mode=0o700)
        with self.assertRaises(FileExistsError):
            self.apply()
        self.assert_old()

    def test_remote_symlink_denied(self):
        f = self.fake.p(self.root) / 'index.php'
        f.unlink()
        f.symlink_to(self.payload / 'index.php')
        with self.assertRaisesRegex(d.DeploymentError, 'regular file'):
            self.plan()

    def test_remote_parent_symlink_denied(self):
        p = self.fake.p(self.root) / 'assets'
        (p / 'main.css').unlink()
        p.rmdir()
        p.symlink_to(self.payload / 'assets', target_is_directory=True)
        with self.assertRaisesRegex(d.DeploymentError, 'symlink'):
            self.plan()

    def test_payload_symlink_denied(self):
        p = self.payload / 'index.php'
        p.unlink()
        p.symlink_to(self.fake.p(self.root) / 'index.php')
        with self.assertRaisesRegex(d.DeploymentError, 'symlink'):
            self.plan()

    def test_nonexistent_file_denied(self):
        (self.fake.p(self.root) / 'index.php').unlink()
        with self.assertRaises(FileNotFoundError):
            self.plan()

    def test_no_changes(self):
        for p in self.paths:
            (self.payload / p).write_bytes(self.store.read(p)[0])
        with self.assertRaisesRegex(d.DeploymentError, 'no changes'):
            self.plan()

    def test_target_identity_mismatch(self):
        plan = self.plan()
        with self.assertRaisesRegex(d.DeploymentError, 'target'):
            d.apply(self.store, 'f' * 64, plan, d.sha(d.canonical(plan)), self.payload, self.backup)
        self.assert_old()

    def test_production_denied(self):
        with self.assertRaisesRegex(d.DeploymentError, 'staging'):
            d.target_identity(dict(self.target, environment='production'), b'key')

    def test_scratch_inside_webroot_denied(self):
        with self.assertRaisesRegex(d.DeploymentError, 'scratch'):
            d.target_identity(dict(self.target, scratch=self.root + '/scratch'), b'key')

    def test_empty_known_hosts_denied_before_network(self):
        with self.assertRaisesRegex(d.DeploymentError, 'known_hosts'):
            d.target_identity(self.target, b'')

    def test_scratch_permissions_denied(self):
        self.fake.p(self.scratch).chmod(0o755)
        with self.assertRaisesRegex(d.DeploymentError, 'owner-only'):
            d.SFTPStore(self.fake, self.root, self.scratch)

    def test_unsafe_paths_denied(self):
        for p in ['../index.php', '/index.php', 'x//a', 'x/./a', 'x/../a', 'a\\b', '.env',
                  'wp-config.php', 'x/.git/config', 'private.key', 'db.sql', 'file.zip', 'foo%2fbar']:
            with self.subTest(p=p), self.assertRaises(d.DeploymentError):
                d.relpath(p)

    def test_duplicate_paths_denied(self):
        for paths in [['a', 'a'], ['a', 'A'], ['a', 'a/b']]:
            with self.subTest(paths=paths), self.assertRaises(d.DeploymentError):
                d.paths_list(paths)

    def test_plan_mutation_denied(self):
        plan = self.plan()
        approval = d.sha(d.canonical(plan))
        plan['files'][0]['mode'] = 0o777
        with self.assertRaisesRegex(d.DeploymentError, 'approval'):
            self.apply(plan, approval)
        self.assert_old()

    def test_duplicate_json_key_denied(self):
        p = self.base / 'bad.json'
        p.write_text('{"site":"a","site":"b"}')
        with self.assertRaisesRegex(d.DeploymentError, 'duplicate JSON'):
            d.load_json(p)

    def test_apply_without_verified_backup_denied(self):
        plan = self.plan()
        with self.assertRaisesRegex(d.DeploymentError, 'backup'):
            d.apply(self.store, self.identity, plan, d.sha(d.canonical(plan)), self.payload, self.backup)
        self.assert_old()

    def test_backup_is_remote_read_only(self):
        plan = self.plan()
        d.prepare_backup(self.store, self.identity, plan, d.sha(d.canonical(plan)), self.backup)
        self.assert_old()
        self.assertEqual(self.fake.rename_count, 0)
        self.assertEqual(list(self.fake.p(self.scratch).iterdir()), [])

    def test_baseline_drift_after_backup_denied(self):
        plan = self.plan()
        approval = d.sha(d.canonical(plan))
        d.prepare_backup(self.store, self.identity, plan, approval, self.backup)
        (self.fake.p(self.root) / 'index.php').write_bytes(b'changed')
        with self.assertRaisesRegex(d.DeploymentError, 'baseline'):
            d.apply(self.store, self.identity, plan, approval, self.payload, self.backup)
        self.assertEqual(self.fake.rename_count, 0)

    def test_scratch_permission_drift_denied(self):
        plan = self.plan()
        approval = d.sha(d.canonical(plan))
        d.prepare_backup(self.store, self.identity, plan, approval, self.backup)
        self.fake.p(self.scratch).chmod(0o755)
        with self.assertRaisesRegex(d.DeploymentError, 'owner-only'):
            d.apply(self.store, self.identity, plan, approval, self.payload, self.backup)
        self.assert_old()

    def test_corrupt_backup_blocks_apply(self):
        plan = self.plan()
        approval = d.sha(d.canonical(plan))
        d.prepare_backup(self.store, self.identity, plan, approval, self.backup)
        (self.backup / 'original' / 'index.php').write_bytes(b'bad')
        with self.assertRaisesRegex(d.DeploymentError, 'backup digest'):
            d.apply(self.store, self.identity, plan, approval, self.payload, self.backup)
        self.assert_old()
        self.assertEqual(self.fake.rename_count, 0)

    def test_public_identity_file_denied(self):
        key = self.base / 'identity'
        key.write_text('synthetic test fixture')
        key.chmod(0o644)
        with self.assertRaisesRegex(d.DeploymentError, 'owner-only'):
            with d.connect(self.target, 'known-hosts-fixture', key):
                self.fail('must not connect')

    def test_connection_uses_pinned_hosts_and_explicit_key_only(self):
        from unittest.mock import MagicMock
        import sys
        key = self.base / 'identity'
        key.write_text('synthetic test fixture')
        key.chmod(0o600)
        client = MagicMock()
        module = SimpleNamespace(SSHClient=MagicMock(return_value=client), RejectPolicy=MagicMock())
        client.open_sftp.return_value.__enter__.return_value = self.fake
        self.fake.get_channel = MagicMock()
        with patch.dict(sys.modules, {'paramiko': module}):
            with d.connect(self.target, 'known-hosts-fixture', key) as store:
                self.assertIsInstance(store, d.SFTPStore)
        client.load_host_keys.assert_called_once_with('known-hosts-fixture')
        client.set_missing_host_key_policy.assert_called_once_with(module.RejectPolicy.return_value)
        self.assertFalse(client.connect.call_args.kwargs['allow_agent'])
        self.assertFalse(client.connect.call_args.kwargs['look_for_keys'])
        self.assertEqual(client.connect.call_args.kwargs['key_filename'], str(key))
        client.close.assert_called_once()

    def test_limits(self):
        with self.assertRaises(d.DeploymentError):
            d.paths_list(['p' + str(i) for i in range(d.MAX_FILES + 1)])
        with patch.object(d, 'MAX_FILE', 4):
            with self.assertRaises(d.DeploymentError):
                self.plan()
        with patch.object(d, 'MAX_TOTAL', 20):
            with self.assertRaises(d.DeploymentError):
                self.plan()


if __name__ == '__main__':
    unittest.main()
