# Integration contract: hosting management MCP / ChatGPT

This repository is the execution component, not a replacement for the installed Hostinger Manager plugin. The currently exposed Hostinger Manager search/execute API provides provider operations; it does not provide a standalone SFTP client, a credential store for the runner, or a GitHub Actions dispatch tool. Do not pretend that creating this repository registers new plugin tools.

## Responsibilities and evidence

| Phase | Owner | Required evidence |
|---|---|---|
| Inventory | Hostinger Manager | Current account/site, exact staging installation, theme/plugin version if relevant, document root and intended file paths |
| Source and QA | Authorized code/QA workflow | Reviewed exact source, changed-file list, private payload hashes, regression result, rollback scope |
| Plan | Deploy Bridge on authorized runner | `PLAN_ONLY`, target-identity-bound plan SHA and file count |
| Approval | Site owner / authorized workflow | Exact target, expected baseline, approved plan SHA and private payload |
| Backup | Deploy Bridge | `BACKUP_BYTES_VERIFIED` and durable private backup receipt, matching plan SHA |
| Apply | Deploy Bridge | `APPLIED_BYTES_VERIFIED` for the exact approved SHA; otherwise block or recovery required |
| Readback / cache | Hostinger Manager | Current site/version, exact staging-only cache purge receipt; verify application/plugin cache separately if needed |
| Acceptance | QA | Clean browser checks, relevant flows, no regression; rollback authorization if required |

Discover actual provider operation schemas before using them. Relevant currently exposed operations include `hosting_websites_list`, `hosting_websites_list-domains`, `wordpress_installations_list`, `wordpress_themes_list-installed`, `hosting_files_list-website-and-directories`, and `hosting_cache_clear` (scope and directory must be checked). Provider file listing is not a byte verification. A server cache purge does not necessarily purge a WordPress caching plugin. Use the provider's documented route for the exact site. Never purge unrelated sites or the production cache.

`hosting_git_deploy-website-repository` is a separate mechanism for an empty directory or an already-managed repository/branch. It cannot safely overwrite an unrelated existing theme directory. Do not clone this utility into a web root or publish customer files to make a Git clone succeed.

## Connection requirements

1. Owner confirms the website and staging mapping and provisions appropriate remote SFTP access through the provider's supported controls. Private key and verified host key are provisioned through the trusted runner, not through chat, public files or logs.
2. Owner configures an authorized private caller workflow or other trusted execution environment with protected private storage. Review the dependency lock and the exact public commit. Use explicit manual approval; no automatic deployment from the public repository.
3. Run a read-only plan first. A separate real SFTP integration test on an explicitly approved disposable or staging fixture is required to establish provider compatibility. No claim of a connected runner or working live integration until this evidence is obtained.
4. Update the Hostinger Manager orchestration skill or server only through its authorized source/editing surface; preserve its current bindings and permissions. Until then, the assistant can use the documented operations for preflight and cache independently, and an authorized operator can invoke the runner. No direct execution is implied by this source release.

## Safe failure behavior

If permissions, host identity, exact target, source bytes, backup durability, tool capability or approval cannot be established, stop the dependent action and report the blocker. Do not use this utility to retry an operation refused by another security control; obtain approval through the supported channel. A failed or unknown apply result is never grounds for a success report or automatic deployment to another site. No FTP without encryption, no disabling host key checks, no public access keys, no shell backdoor, no secret collection, and no public customer release artifacts.
