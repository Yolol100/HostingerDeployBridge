# Private staging CSS read proof (QA only)

The QA profile deliberately serves only the existing segmented CSS read tool.
It is not a deploy instruction for production. It never exposes a write, cache,
ZIP, or inventory tool, even if such flags are set in the process environment.
The actual staging file, expected owner and host are protected configuration,
never source. No ChatGPT connection is changed by publishing this candidate.

Before deploying: pin the previous test deployment, branch commit, runtime and
build settings. Confirm its existing environment can be preserved. Use the
separate QA host and isolated OAuth credentials/database; never copy production
secrets or replace a masked configuration. Provide a single allowed owner, one
staging order, its verified private SFTP binding and a separate private 0700
directory. The QA instance validates provider mapping again before reading.
Only enable `HMP_QA_CSS_READ=true` explicitly. Set `HMP_QA_EXPECTED_ORIGIN` to
match `HMP_PUBLIC_URL` exactly, `HMP_AUTH_MODE=hostinger-oauth`, the exact
`HMP_EXACT_STAGING_STYLE_TEST_SITE` and `HMP_EXACT_STAGING_STYLE_TEST_THEME`,
and set `HMP_QA_CSS_STATE_DIR` to the separate private directory.

Verify wrong origin, missing login, different subject, wrong token audience,
wrong staging identity and arbitrary tool denial. Check in a separately
authorized HMP QA connection; the normal ChatGPT app must not be redirected
without authorization. Reassemble the returned chunks and verify whole-file
SHA-256. This profile stops at verified read. A write/restore phase is separate
and must target a separately approved inactive staging copy, never the active
stylesheet. Local fixture tests are not proof of the actual hosted file.
