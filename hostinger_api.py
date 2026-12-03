"""Hostinger API transport candidate. Trusted runner only; no live access by default.

The provider adapter must supply authenticated inventory, exact binary reads,
verified permissions, an exclusive maintenance lease and private backup evidence.
This module does not obtain account credentials, expose an MCP server, or authorize
any operation rejected by another access/security control.
"""
from __future__ import annotations

from contextlib import contextmanager
from dataclasses import dataclass
import http.client
from pathlib import Path
import re
import ssl
from urllib.parse import quote, urlsplit

from deploy import (
    DeploymentError, MAX_FILE, build_plan, canonical, capture_baseline,
    check, check_approval, fields, payload_read, prepare_backup, read_backups,
    relpath, restore, sha,
)

DOMAIN = re.compile(r"[a-z0-9][a-z0-9.-]{0,199}\Z")
HEADER = re.compile(r"[!-~]{1,8192}\Z")


def validate_target(target):
    fields(target, {"account", "website", "site", "environment", "prefix", "storage_host"})
    check(target["environment"] == "staging", "only approved staging supported")
    for k in ("website", "site", "storage_host"):
        check(isinstance(target[k], str) and DOMAIN.fullmatch(target[k]), "invalid domain")
    check(target["site"] != target["website"] and target["site"].endswith("." + target["website"]),
          "initial API adapter requires a verified staging subdomain")
    check(isinstance(target["account"], str) and re.fullmatch(r"[A-Za-z0-9_-]{1,128}", target["account"]),
          "invalid account")
    relpath(target["prefix"])  # Nonempty path below provider document root.
    check(target["storage_host"].endswith((".hstgr.io", ".hostinger.com")),
          "storage host must be an independently verified Hostinger host")
    return sha(canonical({"transport": "hostinger-tus-v1", "target": target}))


@dataclass(frozen=True)
class ExactFile:
    path: str
    data: bytes
    size: int
    digest: str
    mode: int
    regular_and_safe: bool


@dataclass(frozen=True, repr=False)
class UploadGrant:
    # Kept in trusted runner memory, never printed, committed or exported.
    identity: str
    url: str
    auth_key: str
    rest_auth_key: str


def _upload_path(target, grant, relative):
    check(isinstance(grant, UploadGrant) and grant.identity == validate_target(target),
          "upload grant target mismatch")
    check(all(isinstance(k, str) and HEADER.fullmatch(k)
              for k in (grant.auth_key, grant.rest_auth_key)), "invalid upload grant")
    check(isinstance(grant.url, str) and len(grant.url) <= 4096 and
          all(32 < ord(c) < 127 for c in grant.url), "invalid upload URL")
    try:
        u = urlsplit(grant.url)
        check(u.scheme == "https" and u.hostname == target["storage_host"]
              and u.netloc in (u.hostname, u.hostname + ":443")
              and not u.query and not u.fragment and u.port in (None, 443),
              "upload URL outside approved storage origin")
        parts = u.path.strip("/").split("/") if u.path.strip("/") else []
        check(all(re.fullmatch(r"[A-Za-z0-9_-][A-Za-z0-9_.~-]{0,255}", p)
                  for p in parts) and "//" not in u.path, "unsafe storage base path")
    except ValueError:
        raise DeploymentError("invalid upload URL") from None
    p = target["prefix"] + "/" + relpath(relative)
    return u.path.rstrip("/") + "/" + quote(p, safe="/") + "?override=true"


def _request(host, method, path, headers, data):
    # HTTPSConnection does not follow redirects. Standard TLS certificate checks.
    conn = http.client.HTTPSConnection(host, 443, timeout=30, context=ssl.create_default_context())
    try:
        conn.request(method, path, body=data, headers=headers)
        response = conn.getresponse()
        return response.status, response.getheader("Upload-Offset")
    finally:
        conn.close()


def tus_upload(target, grant, relative, data, request=_request):
    """Documented Hostinger POST/PATCH exchange. No redirect or automatic retry.

    Only call from an authorized store after exact-byte backup and plan gates.
    A missing/ambiguous receipt is RECOVERY_REQUIRED, not permission to retry.
    """
    check(isinstance(data, bytes) and len(data) <= MAX_FILE, "invalid payload")
    path = _upload_path(target, grant, relative)
    headers = {"X-Auth": grant.auth_key, "X-Auth-Rest": grant.rest_auth_key,
               "Tus-Resumable": "1.0.0", "Upload-Offset": "0"}
    try:
        status, _ = request(target["storage_host"], "POST", path,
                            {**headers, "Upload-Length": str(len(data))}, b"")
        check(status == 201, "upload creation not acknowledged")
        status, offset = request(target["storage_host"], "PATCH", path,
                                 {**headers, "Content-Type": "application/offset+octet-stream"},
                                 data)
        check(status == 204 and offset == str(len(data)), "upload receipt incomplete")
    except Exception:
        # No server error text, URL, credentials or request headers in logs.
        raise DeploymentError("RECOVERY_REQUIRED: upload state not proven; reconcile before retry") from None


class HostingerAPIStore:
    """Adapter for an authorized provider/runner, not a self-contained connector.

    provider methods are a strict trusted interface:
      attest(target) -> exact bool (current provider site/root/storage mapping);
      snapshot(target, full_relative_path) -> ExactFile (lossless complete bytes,
        actual mode, regular file and no symlink ancestors proven);
      exclusive(target) -> context manager (real external release lease);
      backup_verified(target, plan, backup) -> True after durable private storage;
      grant(target) -> fresh UploadGrant directly from provider operation;
      uploads_settled(target) -> True only after resolving uncertain prior writes.
    Empty, paginated/line-normalized, ambiguous or incomplete reads must fail.
    """
    def __init__(self, target, provider, request=_request):
        self.identity = validate_target(target)
        self.target = dict(target)
        self.provider = provider
        self.request = request
        self._locked = False
        self._approved = False
        self.attest()

    def attest(self):
        check(validate_target(self.target) == self.identity
              and self.provider.attest(dict(self.target)) is True,
              "provider did not verify target identity")

    def read(self, path):
        self.attest()
        full = self.target["prefix"] + "/" + relpath(path)
        f = self.provider.snapshot(dict(self.target), full)
        check(isinstance(f, ExactFile) and f.path == full and f.regular_and_safe is True
              and isinstance(f.data, bytes) and type(f.size) is int
              and f.size == len(f.data) <= MAX_FILE
              and f.digest == sha(f.data)
              and type(f.mode) is int and 0 <= f.mode <= 0o777,
              "complete exact file bytes and permissions not proven")
        return f.data, f.mode

    @contextmanager
    def approved_lease(self, plan, approval, backup, recovery=False):
        check_approval(plan, self.identity, approval)
        check(not self._locked, "nested release lease")
        with self.provider.exclusive(dict(self.target)):
            self._locked = True
            try:
                self.attest()
                read_backups(backup, plan)
                check(self.provider.backup_verified(dict(self.target), plan, Path(backup)) is True,
                      "durable private backup not proven")
                if recovery:
                    check(self.provider.uploads_settled(dict(self.target)) is True,
                          "uncertain uploads not reconciled")
                self._approved = True
                self._allowed = {e["path"]: (e["after"], e["before"], e["mode"]) if recovery
                                 else (e["before"], e["after"], e["mode"]) for e in plan["files"]}
                yield
            finally:
                self._approved = self._locked = False
                self._allowed = {}

    def replace(self, path, data, expected, mode):
        check(self._approved and self._locked, "approved release lease required")
        check(isinstance(data, bytes) and self._allowed.get(path) == (expected, sha(data), mode),
              "replacement outside exact approved plan")
        old, actual_mode = self.read(path)
        check(sha(old) == expected and mode == actual_mode, "replacement conflict")
        grant = self.provider.grant(dict(self.target))
        self.attest()
        tus_upload(self.target, grant, path, data, self.request)
        actual, actual_mode = self.read(path)
        check(sha(actual) == sha(data) and actual_mode == mode,
              "RECOVERY_REQUIRED: uploaded bytes or mode not verified")


def plan_api(store, payload, paths):
    return build_plan(store, store.identity, payload, paths)


def backup_api(store, plan, approval, backup):
    return prepare_backup(store, store.identity, plan, approval, backup)


def apply_api(store, plan, approval, payload, backup):
    check_approval(plan, store.identity, approval)
    check(not Path(backup).resolve().is_relative_to(Path(payload).resolve()), "backup inside payload")
    entries = plan["files"]
    new = {e["path"]: payload_read(payload, e["path"]) for e in entries}
    check(all(sha(new[e["path"]]) == e["after"] and len(new[e["path"]]) == e["size"]
              for e in entries), "payload changed after approval")
    with store.approved_lease(plan, approval, backup):
        capture_baseline(store, entries)
        try:
            for e in entries:
                store.replace(e["path"], new[e["path"]], e["before"], e["mode"])
            for e in entries:
                data, mode = store.read(e["path"])
                check(sha(data) == e["after"] and mode == e["mode"], "final verification failed")
        except Exception:
            # TUS is not proven atomic and an interrupted upload might still finish.
            # Do not blindly retry or roll back; operator must reconcile state first.
            raise DeploymentError("RECOVERY_REQUIRED: stop batch; retain verified backup") from None
    return len(entries)


def rollback_api(store, plan, approval, backup):
    check_approval(plan, store.identity, approval)
    old = read_backups(backup, plan)
    with store.approved_lease(plan, approval, backup, recovery=True):
        try:
            restore(store, plan["files"], old)
        except Exception:
            raise DeploymentError("RECOVERY_REQUIRED: rollback incomplete or conflict") from None
    return len(plan["files"])
