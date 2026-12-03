import copy
from contextlib import contextmanager
from dataclasses import replace
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from deploy import DeploymentError, canonical, sha
from hostinger_api import (
    ExactFile, HostingerAPIStore, UploadGrant, apply_api, backup_api,
    plan_api, rollback_api, tus_upload, validate_target,
)

TARGET = {"account": "example", "website": "example.test", "site": "test.example.test",
          "environment": "staging", "prefix": "test/wp-content/themes/example",
          "storage_host": "files.example.hstgr.io"}


class FakeProvider:
    def __init__(self):
        self.files = {"a.css": b"old-a", "b.js": b"old-b"}
        self.modes = {k: 0o644 for k in self.files}
        self.calls = []
        self.attested = self.durable = self.settled = True
        self.locked = False
        self.invalid = None
        self.failure = None

    def attest(self, target):
        return self.attested and target == TARGET

    def snapshot(self, target, path):
        name = path.removeprefix(TARGET["prefix"] + "/")
        data = self.files[name]
        result = ExactFile(path, data, len(data), sha(data), self.modes[name], True)
        return self.invalid(result) if self.invalid else result

    @contextmanager
    def exclusive(self, target):
        if self.locked:
            raise DeploymentError("lease unavailable")
        self.locked = True
        try:
            yield
        finally:
            self.locked = False

    def backup_verified(self, target, plan, backup):
        return self.durable

    def uploads_settled(self, target):
        return self.settled

    def grant(self, target):
        assert self.locked
        return UploadGrant(validate_target(target), "https://" + TARGET["storage_host"] + "/tus",
                           "synthetic-auth", "synthetic-rest")

    def request(self, host, method, path, headers, data):
        self.calls.append((method, path, dict(headers), data))
        name = path.split("/")[-1].split("?")[0]
        if self.failure and self.failure(method, name):
            raise OSError("test transport interruption")
        if method == "POST":
            return 201, None
        self.files[name] = data
        return 204, str(len(data))


class APITest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.payload = self.root / "payload"
        self.payload.mkdir()
        for name, data in (("a.css", b"new-a"), ("b.js", b"new-b")):
            (self.payload / name).write_bytes(data)
        self.backup = self.root / "backup"
        self.p = FakeProvider()
        self.store = HostingerAPIStore(TARGET, self.p, self.p.request)

    def plan(self):
        p = plan_api(self.store, self.payload, ["a.css", "b.js"])
        return p, sha(canonical(p))

    def prepared(self):
        p, a = self.plan()
        self.assertEqual(backup_api(self.store, p, a, self.backup), 2)
        return p, a

    def apply(self, p, a):
        return apply_api(self.store, p, a, self.payload, self.backup)

    def test_plan_and_backup_are_read_only(self):
        self.prepared()
        self.assertEqual(self.p.calls, [])
        self.assertEqual((self.backup / "original/a.css").read_bytes(), b"old-a")

    def test_apply_and_rollback(self):
        p, a = self.prepared()
        self.assertEqual(self.apply(p, a), 2)
        self.assertEqual(self.p.files, {"a.css": b"new-a", "b.js": b"new-b"})
        self.assertEqual(rollback_api(self.store, p, a, self.backup), 2)
        self.assertEqual(self.p.files, {"a.css": b"old-a", "b.js": b"old-b"})
        self.assertEqual(len(self.p.calls), 8)

    def test_missing_backup(self):
        p, a = self.plan()
        with self.assertRaises(DeploymentError):
            self.apply(p, a)
        self.assertFalse(self.p.calls)

    def test_not_durable(self):
        p, a = self.prepared()
        self.p.durable = False
        with self.assertRaises(DeploymentError):
            self.apply(p, a)
        self.assertFalse(self.p.calls)

    def test_invalid_approval(self):
        p, _ = self.prepared()
        with self.assertRaises(DeploymentError):
            self.apply(p, "0" * 64)
        self.assertFalse(self.p.calls)

    def test_changed_payload(self):
        p, a = self.prepared()
        (self.payload / "a.css").write_bytes(b"changed")
        with self.assertRaises(DeploymentError):
            self.apply(p, a)
        self.assertFalse(self.p.calls)

    def test_changed_baseline(self):
        p, a = self.prepared()
        self.p.files["b.js"] = b"external"
        with self.assertRaises(DeploymentError):
            self.apply(p, a)
        self.assertFalse(self.p.calls)

    def test_changed_permissions(self):
        p, a = self.prepared()
        self.p.modes["b.js"] = 0o600
        with self.assertRaises(DeploymentError):
            self.apply(p, a)
        self.assertFalse(self.p.calls)

    def test_changed_target_attestation(self):
        p, a = self.prepared()
        self.p.attested = False
        with self.assertRaises(DeploymentError):
            self.apply(p, a)
        self.assertFalse(self.p.calls)

    def test_bad_snapshot_shapes(self):
        for fn in (lambda f: {},
                   lambda f: replace(f, size=f.size + 1),
                   lambda f: replace(f, digest="0" * 64),
                   lambda f: replace(f, regular_and_safe=False),
                   lambda f: replace(f, mode=None),
                   lambda f: replace(f, path="different/path"),
                   lambda f: replace(f, data="line-normalized text")):
            with self.subTest(fn=fn):
                self.p.invalid = fn
                with self.assertRaises(DeploymentError):
                    self.plan()
        self.assertFalse(self.p.calls)

    def test_lease_conflict(self):
        p, a = self.prepared()
        self.p.locked = True
        with self.assertRaises(DeploymentError):
            self.apply(p, a)
        self.assertFalse(self.p.calls)

    def test_no_direct_replace_without_plan(self):
        with self.assertRaises(DeploymentError):
            self.store.replace("a.css", b"new-a", sha(b"old-a"), 0o644)
        self.assertFalse(self.p.calls)

    def test_no_unplanned_replace_even_with_lease(self):
        p, a = self.prepared()
        with self.store.approved_lease(p, a, self.backup):
            with self.assertRaises(DeploymentError):
                self.store.replace("a.css", b"other", sha(b"old-a"), 0o644)
        self.assertFalse(self.p.calls)

    def test_partial_failure_stops_without_retry(self):
        p, a = self.prepared()
        self.p.failure = lambda method, name: method == "PATCH" and name == "b.js"
        with self.assertRaisesRegex(DeploymentError, "RECOVERY_REQUIRED"):
            self.apply(p, a)
        self.assertEqual(self.p.files["a.css"], b"new-a")
        self.assertEqual(len(self.p.calls), 4)
        self.assertEqual((self.backup / "original/b.js").read_bytes(), b"old-b")
        self.p.failure = None
        self.p.settled = False
        with self.assertRaises(DeploymentError):
            rollback_api(self.store, p, a, self.backup)
        self.assertEqual(len(self.p.calls), 4)
        self.p.settled = True
        rollback_api(self.store, p, a, self.backup)
        self.assertEqual(self.p.files, {"a.css": b"old-a", "b.js": b"old-b"})

    def test_rollback_conflict(self):
        p, a = self.prepared()
        self.apply(p, a)
        self.p.files["b.js"] = b"external-change"
        with self.assertRaisesRegex(DeploymentError, "RECOVERY_REQUIRED"):
            rollback_api(self.store, p, a, self.backup)
        self.assertEqual(len(self.p.calls), 4)

    def test_final_readback_mismatch(self):
        p, a = self.prepared()
        def request(host, method, path, headers, data):
            r = self.p.request(host, method, path, headers, data)
            if method == "PATCH":
                self.p.files["a.css"] = b"unexpected"
            return r
        self.store.request = request
        with self.assertRaisesRegex(DeploymentError, "RECOVERY_REQUIRED"):
            self.apply(p, a)
        self.assertEqual(len(self.p.calls), 2)

    def test_backup_corruption(self):
        p, a = self.prepared()
        (self.backup / "original/a.css").write_bytes(b"corrupt")
        with self.assertRaises(DeploymentError):
            self.apply(p, a)
        self.assertFalse(self.p.calls)

    def test_transport_request_protocol(self):
        p, a = self.prepared()
        self.apply(p, a)
        method, path, headers, body = self.p.calls[0]
        self.assertEqual(method, "POST")
        self.assertEqual(path, "/tus/" + TARGET["prefix"] + "/a.css?override=true")
        self.assertEqual(headers["Upload-Length"], "5")
        self.assertEqual(headers["Tus-Resumable"], "1.0.0")
        self.assertEqual(body, b"")
        self.assertEqual(self.p.calls[1][0], "PATCH")
        self.assertEqual(self.p.calls[1][2]["Content-Type"], "application/offset+octet-stream")
        self.assertEqual(self.p.calls[1][3], b"new-a")

    def test_invalid_targets(self):
        for updates in ({"environment": "production"}, {"site": TARGET["website"]},
                        {"site": "another.test"}, {"prefix": ""}, {"prefix": "../root"},
                        {"storage_host": "evil.test"}):
            with self.subTest(updates=updates), self.assertRaises(DeploymentError):
                validate_target({**TARGET, **updates})

    def test_invalid_upload_destinations(self):
        g = UploadGrant(validate_target(TARGET), "https://" + TARGET["storage_host"] + "/tus", "a", "b")
        urls = ["http://" + TARGET["storage_host"], "https://evil.test/tus",
                "https://" + TARGET["storage_host"] + ".evil.test",
                "https://user@" + TARGET["storage_host"] + "/tus",
                "https://" + TARGET["storage_host"] + ":444/tus",
                "https://" + TARGET["storage_host"] + "/../tus",
                "https://" + TARGET["storage_host"] + "/%2e%2e/tus",
                "https://" + TARGET["storage_host"] + "/tus?secret=1"]
        for url in urls:
            with self.subTest(url=url), self.assertRaises(DeploymentError):
                tus_upload(TARGET, replace(g, url=url), "a.css", b"new", self.p.request)
        for invalid in ("../a.css", "wp-config.php", ".env", "a%2f.css"):
            with self.subTest(path=invalid), self.assertRaises(DeploymentError):
                tus_upload(TARGET, g, invalid, b"new", self.p.request)
        with self.assertRaises(DeploymentError):
            tus_upload(TARGET, replace(g, identity="0"*64), "a.css", b"new", self.p.request)
        with self.assertRaises(DeploymentError):
            tus_upload(TARGET, replace(g, auth_key="x\r\nInjected: yes"), "a.css", b"new", self.p.request)
        self.assertFalse(self.p.calls)

    def test_incomplete_or_redirect_receipt(self):
        g = UploadGrant(validate_target(TARGET), "https://" + TARGET["storage_host"], "a", "b")
        for result in ((302, None), (403, None), (500, None)):
            calls = []
            def request(*args):
                calls.append(args[1])
                return result
            with self.assertRaisesRegex(DeploymentError, "RECOVERY_REQUIRED"):
                tus_upload(TARGET, g, "a.css", b"new", request)
            self.assertEqual(calls, ["POST"])
        for result in ((204, None), (204, "2"), (302, "3")):
            calls = []
            def request(*args):
                calls.append(args[1])
                return (201, None) if args[1] == "POST" else result
            with self.assertRaisesRegex(DeploymentError, "RECOVERY_REQUIRED"):
                tus_upload(TARGET, g, "a.css", b"new", request)
            self.assertEqual(calls, ["POST", "PATCH"])

    def test_error_does_not_disclose_credentials(self):
        g = UploadGrant(validate_target(TARGET), "https://" + TARGET["storage_host"], "private-test-key", "b")
        def request(*args):
            raise RuntimeError("private-test-key")
        with self.assertRaises(DeploymentError) as e:
            tus_upload(TARGET, g, "a.css", b"new", request)
        self.assertNotIn("private-test-key", str(e.exception))
        self.assertNotIn("private-test-key", repr(g))


if __name__ == "__main__":
    unittest.main()
