"""Scoped SFTP replacement engine. No remote shell or automatic deployment."""
from __future__ import annotations

import argparse
from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import stat
import sys
import uuid

MAX_FILES = 100
MAX_FILE = 8 * 1024 * 1024
MAX_TOTAL = 64 * 1024 * 1024
SEGMENT = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}\Z")
HEX = re.compile(r"[0-9a-f]{64}\Z")
DENY = {"wp-config.php", "configuration.php", "config.php", "settings.php",
        "web.config", "credentials.json", "secrets.json", "id_rsa", "id_ed25519"}


class DeploymentError(Exception):
    pass


def check(condition, message):
    if not condition:
        raise DeploymentError(message)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=True).encode("ascii")


def object_no_duplicates(pairs):
    result = {}
    for k, v in pairs:
        check(k not in result, "duplicate JSON key")
        result[k] = v
    return result


def load_json(path):
    with open(path, "rb") as f:
        raw = f.read(1024 * 1024 + 1)
    check(len(raw) <= 1024 * 1024, "JSON exceeds limit")
    return json.loads(raw, object_pairs_hook=object_no_duplicates)


def fields(value, keys):
    check(isinstance(value, dict) and set(value) == set(keys), "invalid schema")


def relpath(value):
    check(isinstance(value, str) and len(value) <= 512, "invalid relative path")
    parts = value.split("/")
    check(all(SEGMENT.fullmatch(p) for p in parts), "unsafe relative path")
    check(not any(p.lower() in DENY for p in parts), "protected configuration path")
    check(not any(p.lower().endswith((".pem", ".key", ".p12", ".sql", ".zip", ".bak"))
                  for p in parts), "protected file type")
    return value


def absolute(value):
    check(isinstance(value, str) and value.startswith("/") and len(value) <= 1024,
          "invalid absolute path")
    parts = value[1:].split("/")
    check(all(p not in ("", ".", "..") and re.fullmatch(r"[A-Za-z0-9_.-]+", p)
              for p in parts), "unsafe absolute path")
    return PurePosixPath(value)


def target_identity(target, known_hosts_bytes):
    fields(target, {"site", "environment", "host", "port", "username", "root", "scratch"})
    check(target["environment"] == "staging", "only explicitly authorized staging targets supported")
    check(isinstance(target["site"], str) and re.fullmatch(r"[a-z0-9][a-z0-9.-]{0,199}", target["site"]),
          "invalid site identifier")
    for key in ("host", "username"):
        check(isinstance(target[key], str) and re.fullmatch(r"[A-Za-z0-9_.-]{1,253}", target[key]),
              "invalid connection identity")
    check(type(target["port"]) is int and 1 <= target["port"] <= 65535, "invalid port")
    root, scratch = absolute(target["root"]), absolute(target["scratch"])
    check("public_html" in root.parts and len(root.parts) >= 4, "scope must be within a site's public_html")
    check("public_html" not in scratch.parts and len(scratch.parts) >= 3,
          "scratch must be outside the web root")
    check(not root.is_relative_to(scratch) and not scratch.is_relative_to(root), "overlapping roots")
    check(bool(known_hosts_bytes), "verified known_hosts required")
    return sha(canonical({"target": target, "known_hosts_sha256": sha(known_hosts_bytes)}))


def paths_list(paths):
    check(isinstance(paths, list) and 1 <= len(paths) <= MAX_FILES, "invalid file count")
    clean = [relpath(p) for p in paths]
    check(len(set(p.casefold() for p in clean)) == len(clean), "duplicate file path")
    check(not any(a != b and b.startswith(a + "/") for a in clean for b in clean), "overlapping file paths")
    return sorted(clean)


def payload_read(root, path):
    root = Path(root)
    check(root.is_dir() and not root.is_symlink(), "invalid payload directory")
    p = root
    for part in relpath(path).split("/"):
        p = p / part
        check(not p.is_symlink(), "symlink in payload")
    check(p.is_file() and p.stat().st_size <= MAX_FILE, "invalid payload file")
    with p.open("rb") as f:
        data = f.read(MAX_FILE + 1)
    check(len(data) <= MAX_FILE, "payload too large")
    return data


def validate_plan(plan, identity):
    fields(plan, {"schema", "target", "files"})
    check(type(plan["schema"]) is int and plan["schema"] == 1 and plan["target"] == identity,
          "target or plan version mismatch")
    check(isinstance(plan["files"], list), "invalid plan entries")
    for e in plan["files"]:
        fields(e, {"path", "before", "after", "mode", "size"})
        check(all(isinstance(e[k], str) and HEX.fullmatch(e[k]) for k in ("before", "after")),
              "invalid file digest")
        check(e["before"] != e["after"], "no-op entry")
        check(type(e["mode"]) is int and 0 <= e["mode"] <= 0o777, "invalid permissions")
        check(type(e["size"]) is int and 0 <= e["size"] <= MAX_FILE, "invalid size")
    check(paths_list([e["path"] for e in plan["files"]]) == [e["path"] for e in plan["files"]],
          "plan not canonical")
    check(sum(e["size"] for e in plan["files"]) <= MAX_TOTAL, "plan exceeds size limit")
    return plan


def build_plan(store, identity, payload, paths):
    entries = []
    old_total = new_total = 0
    for path in paths_list(paths):
        new = payload_read(payload, path)
        old, mode = store.read(path)
        check(len(old) <= MAX_FILE and 0 <= mode <= 0o777, "unsupported source file")
        old_total += len(old)
        new_total += len(new)
        check(max(old_total, new_total) <= MAX_TOTAL, "batch exceeds limit")
        if sha(old) != sha(new):
            entries.append(dict(path=path, before=sha(old), after=sha(new), mode=mode, size=len(new)))
    check(bool(entries), "no changes")
    return validate_plan({"schema": 1, "target": identity, "files": entries}, identity)


def private_write(path, data):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(data)
        f.flush()
        os.fsync(f.fileno())


def check_approval(plan, identity, approval):
    validate_plan(plan, identity)
    check(approval == sha(canonical(plan)), "exact plan hash approval required")


def read_backups(backup, plan):
    backup = Path(backup)
    check(not backup.is_symlink() and backup.is_dir(), "invalid backup directory")
    if os.name == "posix":
        check(stat.S_IMODE(backup.stat().st_mode) & 0o077 == 0, "backup directory must be private")
    check(canonical(load_json(backup / "plan.json")) == canonical(plan), "backup plan mismatch")
    old = {e["path"]: payload_read(backup / "original", e["path"]) for e in plan["files"]}
    check(sum(map(len, old.values())) <= MAX_TOTAL, "backup exceeds limit")
    check(all(sha(old[e["path"]]) == e["before"] for e in plan["files"]), "backup digest mismatch")
    return old


def restore(store, entries, old):
    # Preflight every target before changing any target. Never revert another writer's bytes.
    for e in entries:
        current, mode = store.read(e["path"])
        check(mode == e["mode"] and sha(current) in (e["before"], e["after"]), "rollback conflict")
    for e in reversed(entries):
        current, mode = store.read(e["path"])
        if sha(current) == e["before"] and mode == e["mode"]:
            continue
        store.replace(e["path"], old[e["path"]], e["after"], e["mode"])
        actual, mode = store.read(e["path"])
        check(sha(actual) == e["before"] and mode == e["mode"], "rollback verification failed")


def capture_baseline(store, entries):
    old = {}
    for e in entries:
        data, mode = store.read(e["path"])
        check(sha(data) == e["before"] and mode == e["mode"], "baseline changed after approval")
        old[e["path"]] = data
        check(sum(map(len, old.values())) <= MAX_TOTAL, "backup exceeds limit")
    return old


def prepare_backup(store, identity, plan, approval, backup):
    """Read-only remote phase. Persist this snapshot privately before applying."""
    check_approval(plan, identity, approval)
    backup = Path(backup)
    old = capture_baseline(store, plan["files"])
    backup.mkdir(mode=0o700, exist_ok=False)
    private_write(backup / "plan.json", canonical(plan))
    for path, data in old.items():
        f = backup / "original" / path
        f.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        private_write(f, data)
    read_backups(backup, plan)
    return len(plan["files"])


def apply(store, identity, plan, approval, payload, backup):
    check_approval(plan, identity, approval)
    backup, payload = Path(backup), Path(payload)
    check(not backup.resolve().is_relative_to(payload.resolve()), "backup inside payload")
    entries = plan["files"]
    new = {e["path"]: payload_read(payload, e["path"]) for e in entries}
    check(all(sha(new[e["path"]]) == e["after"] and len(new[e["path"]]) == e["size"]
              for e in entries), "payload changed after approval")
    old = read_backups(backup, plan)
    with store.lock():
        capture_baseline(store, entries)
        attempted = []
        try:
            for e in entries:
                attempted.append(e)
                store.replace(e["path"], new[e["path"]], e["before"], e["mode"])
                actual, mode = store.read(e["path"])
                check(sha(actual) == e["after"] and mode == e["mode"], "write verification failed")
            for e in entries:
                actual, mode = store.read(e["path"])
                check(sha(actual) == e["after"] and mode == e["mode"], "final verification failed")
        except Exception:
            try:
                restore(store, attempted, old)
            except Exception as exc:
                raise DeploymentError("RECOVERY_REQUIRED: rollback incomplete; retain backup") from exc
            raise DeploymentError("APPLY_FAILED_ROLLED_BACK: all attempted replacements restored")
    return len(entries)


def rollback(store, identity, plan, approval, backup):
    check_approval(plan, identity, approval)
    old = read_backups(backup, plan)
    with store.lock():
        restore(store, plan["files"], old)
    return len(plan["files"])


class SFTPStore:
    """Uses existing files only; atomic POSIX rename from private scratch, no shell."""
    def __init__(self, sftp, root, scratch):
        self.sftp = sftp
        self.root, self.scratch = absolute(root), absolute(scratch)
        self.directory(self.root)
        self.check_scratch()

    def check_scratch(self):
        attrs = self.directory(self.scratch)
        check(stat.S_IMODE(attrs.st_mode) & 0o077 == 0, "scratch must be owner-only")

    def directory(self, path):
        current = PurePosixPath("/")
        for part in path.parts[1:]:
            current /= part
            attrs = self.sftp.lstat(str(current))
            check(stat.S_ISDIR(attrs.st_mode), "unsafe remote directory or symlink")
        return attrs

    def checked(self, path):
        p = self.root / relpath(path)
        self.directory(p.parent)
        attrs = self.sftp.lstat(str(p))
        check(stat.S_ISREG(attrs.st_mode) and attrs.st_size <= MAX_FILE, "not a bounded regular file")
        mode = stat.S_IMODE(attrs.st_mode)
        check(mode <= 0o777, "special file permission bits not supported")
        return str(p), mode

    def read(self, path):
        p, mode = self.checked(path)
        with self.sftp.open(p, "rb") as f:
            data = f.read(MAX_FILE + 1)
        check(len(data) <= MAX_FILE, "remote file too large")
        check(self.checked(path) == (p, mode), "remote path changed during read")
        return data, mode

    @contextmanager
    def lock(self):
        self.check_scratch()
        p = str(self.scratch / ("deploy-lock-" + sha(str(self.root).encode())))
        self.sftp.mkdir(p, mode=0o700)  # Existing lock => fail closed.
        try:
            yield
        finally:
            self.sftp.rmdir(p)

    def replace(self, path, data, expected, mode):
        current, current_mode = self.read(path)
        check(sha(current) == expected and current_mode == mode, "replacement conflict")
        target, _ = self.checked(path)
        self.check_scratch()
        temp = str(self.scratch / ("deploy-" + uuid.uuid4().hex))
        created = False
        try:
            with self.sftp.open(temp, "wbx") as f:
                created = True
                self.sftp.chmod(temp, 0o600)
                f.write(data)
            with self.sftp.open(temp, "rb") as f:
                check(sha(f.read(MAX_FILE + 1)) == sha(data), "temporary upload verification failed")
            current, current_mode = self.read(path)
            check(sha(current) == expected and current_mode == mode, "replacement conflict")
            self.sftp.chmod(temp, mode)
            self.sftp.posix_rename(temp, target)  # No delete/recreate fallback.
            created = False
        finally:
            if created:
                try:
                    self.sftp.remove(temp)
                except OSError:
                    pass  # Private scratch retains evidence; operator must inspect on failure.


@contextmanager
def connect(target, known_hosts, identity_file):
    key = Path(identity_file)
    check(key.is_file() and not key.is_symlink(), "invalid identity file")
    if os.name == "posix":
        check(stat.S_IMODE(key.stat().st_mode) & 0o077 == 0, "identity file must be owner-only")
    import paramiko  # Explicit dependency in the caller's trusted runner.
    client = paramiko.SSHClient()
    client.load_host_keys(str(known_hosts))
    client.set_missing_host_key_policy(paramiko.RejectPolicy())
    try:
        client.connect(target["host"], port=target["port"], username=target["username"],
                       key_filename=str(identity_file), look_for_keys=False, allow_agent=False,
                       timeout=15, banner_timeout=15, auth_timeout=15, channel_timeout=30)
        with client.open_sftp() as sftp:
            sftp.get_channel().settimeout(30)
            yield SFTPStore(sftp, target["root"], target["scratch"])
    finally:
        client.close()


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=["plan", "backup", "apply", "rollback"])
    for name in ("target", "known-hosts", "identity-file", "plan"):
        parser.add_argument("--" + name, required=True)
    for name in ("paths", "payload", "backup", "approve"):
        parser.add_argument("--" + name)
    args = parser.parse_args(argv)
    try:
        target = load_json(args.target)
        identity = target_identity(target, Path(args.known_hosts).read_bytes())
        if args.mode == "plan":
            check(args.paths and args.payload, "paths and payload required")
            paths = load_json(args.paths)
            with connect(target, args.known_hosts, args.identity_file) as store:
                plan = build_plan(store, identity, args.payload, paths)
            private_write(args.plan, canonical(plan))
            print(json.dumps({"status": "PLAN_ONLY", "sha256": sha(canonical(plan)), "files": len(plan["files"])}))
        else:
            check(args.approve and args.backup, "approval and private backup location required")
            plan = load_json(args.plan)
            check_approval(plan, identity, args.approve)
            with connect(target, args.known_hosts, args.identity_file) as store:
                if args.mode == "backup":
                    count = prepare_backup(store, identity, plan, args.approve, args.backup)
                    status = "BACKUP_BYTES_VERIFIED"
                elif args.mode == "apply":
                    check(args.payload, "payload required")
                    count = apply(store, identity, plan, args.approve, args.payload, args.backup)
                    status = "APPLIED_BYTES_VERIFIED"
                else:
                    count = rollback(store, identity, plan, args.approve, args.backup)
                    status = "ROLLED_BACK_BYTES_VERIFIED"
            print(json.dumps({"status": status, "files": count, "sha256": args.approve}))
        return 0
    except DeploymentError as exc:
        print(json.dumps({"status": "BLOCKED", "reason": str(exc)}), file=sys.stderr)
        return 1
    except Exception as exc:
        # Do not leak filesystem paths, connection settings, or credentials in CI logs.
        print(json.dumps({"status": "BLOCKED_OR_RECOVERY_REQUIRED", "error_type": type(exc).__name__}), file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
