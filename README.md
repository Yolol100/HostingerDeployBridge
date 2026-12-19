# Hostinger Deploy Bridge

**Historical package:** [Manager Plus](manager-plus/README.md) is retired from active routing. Its source is retained for reference only, not installation, invocation or fallback. The original Python SFTP bridge below is optional staging-only source, not a default deployment route.

A small, provider-aware, staging-only SFTP release utility for existing website files. The Webactueel controller selects an authorized official Hostinger plugin/API action or the official Hostinger CLI only through an actually available and independently validated, authorized NovaCloud host action for hosting management. Existing authorized n8n SFTP/FTPS remains the preferred exact-file transfer route; WordPress site actions use the authorized site connector. This optional bridge is not a second controller, a CLI wrapper, or the default deployment route.

**Public source; private operations.** This repository contains no website content, account identifiers, keys, passwords, backups, release manifests or customer logs. It does not deploy itself to a website. It is not a web-accessible deployment endpoint or an MCP server.

## Release flow

1. The selected authorized official provider action (plugin or CLI) verifies the exact account, website, staging installation, document root and intended relative paths. The operator separately establishes a scoped SFTP identity and verified server host key. Never label a production root as staging.
2. A trusted runner reads an explicit file list and private payload. `plan` reads the existing remote files and prints the SHA-256 of a canonical change plan; it makes no remote writes.
3. Review the plan, target, source and QA evidence. Approve that exact plan digest. `backup` downloads and verifies the originals without changing the server. Preserve the private backup in durable storage **before** proceeding; do not rely on an ephemeral runner filesystem or a public Actions artifact.
4. `apply` checks the approval, target, current baseline, payload and existing backup again. It serializes cooperating writers and uses the SFTP POSIX rename extension from a private scratch directory on the same filesystem. Each replacement is verified by SHA-256 and permission bits. It never falls back to removing the destination first.
5. The selected authorized provider action rechecks the exact target. Clear only that staging installation's relevant cache layer if necessary and separately authorized. Perform actual frontend, form, responsive and regression QA. A file-level receipt does not establish a working site.
6. On failure, use the verified backup and exact approved plan to restore changed bytes. A partial upload failure triggers an attempted automatic rollback. If connection loss or conflicting third-party edits prevent restoration, report recovery required; never overwrite unrelated changes or claim success.

## Prerequisites

- A trusted POSIX (Linux) runner with Python 3.11+ and a reviewed, locked Paramiko dependency set. The tool deliberately does not install dependencies with deployment credentials present.
- Provider-supported SSH/SFTP access, an authorized dedicated key, an independently verified `known_hosts` file (for nonstandard ports use the correct bracketed host/port entry), and an existing scoped document root. Hostinger Web/Cloud and Agency plans have different access settings; verify them in the provider dashboard. Hostinger commonly uses port 65002, but the actual port must be checked.
- A pre-created, owner-only scratch directory outside **all** web roots, on the same filesystem as the target. Verify that neither the scratch nor any ancestor is a symlink and that the server supports POSIX rename. Do not create a public upload endpoint.
- A private runner workspace, private payload/plan, persistent private backup storage, and exclusive maintenance access. Restrict remote permissions as far as the provider supports; the local target configuration is not a substitute for server-side isolation.

No global hosting credential is assumed. Every website needs its own verified configuration and approval. Do not store site configurations in this public repository.

## Example (fictional target)

A private `target.json` file, never committed here:

```json
{
  "site": "staging.example.test",
  "environment": "staging",
  "host": "sftp.example.test",
  "port": 65002,
  "username": "example_user",
  "root": "/home/example_user/domains/example.test/public_html/staging/wp-content/themes/example",
  "scratch": "/home/example_user/private-deploy-scratch"
}
```

Set `root` to the exact already-authorized staging component. Root paths must be absolute and within `public_html`. A private `paths.json` lists only intended existing regular files, for example `["style.css", "assets/main.js"]`. `payload/` mirrors those relative paths. `known_hosts`, the SSH private key, and all operation files remain in the private runner. Create the parent directories for the plan and backup in advance. The backup directory itself must not exist before `backup`.

```bash
python deploy.py plan --target target.json --known-hosts known_hosts \
  --identity-file "$KEY_FILE" --plan plan.json --payload payload --paths paths.json
# Review the canonical plan and record the approved exact SHA-256 separately.
python deploy.py backup --target target.json --known-hosts known_hosts \
  --identity-file "$KEY_FILE" --plan plan.json --approve "$APPROVED_SHA" --backup private-backup
# Persist the verified backup privately before running the next command.
python deploy.py apply --target target.json --known-hosts known_hosts \
  --identity-file "$KEY_FILE" --plan plan.json --approve "$APPROVED_SHA" \
  --payload payload --backup private-backup
# If recovery is approved, retrieve that same private backup and approved plan:
python deploy.py rollback --target target.json --known-hosts known_hosts \
  --identity-file "$KEY_FILE" --plan plan.json --approve "$APPROVED_SHA" --backup private-backup
```

The SHA-256 approval is a change-binding mechanism, not authentication. Only the trusted authorized operator or approved workflow may supply it.

## GitHub Actions / independent runner

`action.yml` exposes these same four modes as a composite action. Invoke it only from a trusted private caller workflow, pinned to a reviewed full commit SHA of this repository. The caller must already have the reviewed Python dependencies, private inputs and key files available, and must preserve its backup in private durable storage across jobs. Pass the exact approved plan SHA to `backup`, `apply` or `rollback`. Use a dedicated per-site concurrency group, manual approvals and protected branches/environments where supported by the caller's GitHub plan. Do not use `pull_request_target`, untrusted PR code or public artifacts with deployment secrets. The public repository's CI runs tests only and never receives hosting credentials. No auto-deployment is configured. This avoids the need for a local computer **once a suitable authorized cloud runner and private inputs have been provisioned**; runner quotas/costs depend on the caller's plan.

See [Hostinger Manager integration](INTEGRATION.md) for the plugin/runner handoff and explicit no-go conditions.

## Current boundaries

- Candidate v0.1.0. Existing-file replacements only, maximum 100 files, 8 MiB/file, 64 MiB/batch. No new files, remote deletion (except temporary files owned by this operation), arbitrary remote commands, database edits, CMS configuration changes, broad account deployment or production mode.
- Hidden files, common configuration/secret paths, symlinks, path traversal and overlapping paths are rejected. The explicit path allowlist is primary; the denylist is supplemental, not a secrets scanner.
- POSIX rename is atomic **per file**, not across the batch. File ownership, ACLs, timestamps and server-side application behavior are not guaranteed by file hash/mode verification. Do not use this with concurrent external writers or paths controlled by an untrusted user; SFTP cannot provide an adversary-proof filesystem compare-and-swap. Keep the site in a controlled release window.
- A stale lock, interrupted transfer or uncertain rollback needs an operator inspection. Do not remove an existing lock without verifying that no deployment is active. Preserve the backup and recheck each file's digest. No credential provisioning or cache purge is automatic.
- The public action is a callable tool, not a connected deployment service. Live SFTP support, exact target isolation, dependency installation and integration/hosting acceptance must be verified per environment before use.

## Tests

```bash
python -m unittest discover -s tests -v
```

The local deterministic fake-SFTP tests exercise planning, backup, byte/mode checks, failure recovery, stale data, symlinks, path restrictions and lock conflicts. They are not a real provider test. No customer information is required.

References: [Hostinger SFTP](https://www.hostinger.com/support/5972689-how-to-connect-to-your-hosting-using-sftp-in-hostinger/), [Hostinger Agency remote access](https://www.hostinger.com/support/10657418-hostinger-agency-hosting-plans-how-to-use-remote-access-ssh-sftp/), [Paramiko SSH](https://docs.paramiko.org/en/stable/api/client.html), [SFTP](https://docs.paramiko.org/en/stable/api/sftp.html), [GitHub secure use](https://docs.github.com/en/actions/reference/security/secure-use), [deployment environments](https://docs.github.com/en/actions/concepts/workflows-and-actions/deployment-environments).

## API transport candidate v0.2.0 (no SSH)

`hostinger_api.py` adds a separate HTTPS/TUS transport for an authorized runner,
while retaining the original SFTP engine unchanged. It implements the provider's
documented POST (201) and PATCH (204 with exact Upload-Offset) exchange, scoped to
the approved storage origin and existing staging paths. No redirects, insecure
TLS, credential logging or automatic retries are allowed.

The new module is a Python library, not a new ChatGPT tool or a hosted executor.
Its provider adapter MUST prove the current account/site/root mapping, supply
lossless complete file bytes with file type, safe ancestry and actual mode,
obtain fresh provider upload grants, verify durable private backups and acquire a
real exclusive release lease. If those guarantees cannot be established, the
operation stops before uploading. In particular, a text-only, empty or paginated
file-content response is not sufficient to back up arbitrary website files.
The original composite action remains SFTP-only.

A TUS receipt is not proof of atomic replacement or permission preservation.
The API transport checks the resulting exact bytes and mode. An uncertain
upload stops the batch and retains the backup; it is not retried automatically.
Recovery requires verified settlement of the previous upload, separately
authorized rollback, and conflict-free before/after digests.

This source release deliberately contains no account credentials, customer files,
production targets or instructions for circumventing a refused operation.
See [API integration requirements](INTEGRATION.md#api-transport-provider-interface).
Official reference: [Hostinger MCP server](https://github.com/hostinger/api-mcp-server)
and [Hostinger hosted deployment flow](https://github.com/hostinger/claude-plugin).
