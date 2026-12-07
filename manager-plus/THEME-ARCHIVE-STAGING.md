# Private staging theme archive verification

This default-off tool is for one explicitly configured `test.` WordPress
installation and one theme slug. It reuses the existing exact staging binding,
SSH host key pin and one OAuth owner. Source files are read-only. A new ZIP
is created and extracted in a private comparison directory, where each
extracted file is read back and compared individually. Only counts, timing
and hashes come back to MCP. It does not restore or activate a WordPress theme.

Set `HMP_THEME_ARCHIVE_VERIFY=true`, `HMP_THEME_ARCHIVE_TEST_SITE` and
`HMP_THEME_ARCHIVE_TEST_SLUG` only after an approved staging-only review.
Optional `HMP_THEME_ARCHIVE_DOWNLOAD=true` also needs an existing service-owned
0700 `HMP_THEME_VAULT_ROOT` of the form
`/home/uNNN/domains/APP_HOST/hmp-theme-private`, outside the webroot on the
same exact app host. The OAuth download consumes each browser grant at most
once. It denies expired archives even if cleanup has not run. Save prunes old
private artifacts. No website files are written by the tool.

Before enabling on shared hosting, confirm available private disk/inodes,
the presence of /usr/bin/zip and the runtime budget on the real host.
Do not increase timeouts or remove guards to make the probe pass. If the
full tree does not fit the bounded request budget, move preparation to a
reviewed short-running private background job; download timing is separate.
A verified comparison does not authorize replacing a deployed theme.

## Optional same-account local read transport

Set `HMP_THEME_ARCHIVE_TRANSPORT=local` only after a same-account runtime
check. The default is still `sftp`; local failure does not fall back.
This Linux-only path requires the exact staging binding to match the
provider, checks ownership by the app process, opens source paths read-only
with no symlink traversal, and refuses hardlinked files. It does not expose
arbitrary local paths and does not change the existing download rules.
Create the private vault separately only after checking the exact app
runtime. Leave it disabled if the runtime cannot access the staging root.

If an archive stream fails before completion, its original browser grant
is unusable. Return to the same entry link to reauthorize with GitHub and
restart from byte zero once, without rebuilding the archive or extending
its original expiry. This is not a partial HTTP Range resume. A successful
send consumes the intent; no replay is permitted.

## Separate preview and retained ZIP policy

On an isolated provider preview process only, an explicitly configured exact
`HMP_PREVIEW_PUBLIC_URL` starts a health-only entry point. It must not be set
on the live process. The preview never handles MCP, OAuth or file downloads
and cannot serve production configuration or archived customer files. Do not
trust arbitrary Host or Origin headers, or copy production OAuth credentials
to a preview.

Private archives use a service-owned lock file kept at a stable inode.
Linux `/usr/bin/flock` and exclusion on the actual private volume must be
verified before activating downloads. A successful or final failed stream
attempts to delete its exact retained ZIP. An active process sweeps expired
entries periodically; all reads check expiry regardless of sweep timing.
Physical deletion while the process is stopped is not guaranteed. If that
is required, validate a supported independent janitor on the actual host
before enabling durable private downloads.
