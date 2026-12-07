# Reusable staging stylesheet proof

Off by default. Existing routes, including Vroom's explicitly approved separate proof,
retain their original controls and journal locations.

Each profile reuses a configured hosting package and an independently verified WordPress
staging mapping with an existing private fixture folder. The app owner enrolls one active theme
stylesheet, pins its exact SHA-256, and the app writes only the inactive target
`hmp-file-lifecycle/hmp-theme-copy.css`. Verify that no new private material becomes public
through the staging or parent URL before enrolling a source. Directory permissions alone
are not proof of HTTP access control.

When enabled, pass a JSON array to `HMP_STAGING_THEME_COPY_PROFILES` with exactly three
fields per row: `site`, `theme` (slug), and `source_sha256`. No key, password, host,
account or arbitrary absolute path is accepted there. The site must already be configured
in the staging fixture allowlist and map to an isolated one-level root under its hosting
account. The code obtains account, order, and root from that existing binding and checks the
provider's live identity before each action. Explicitly set
`HMP_STAGING_THEME_COPY_PROFILES_APPROVED=true` only for an approved test. Removing this flag
closes the generic routes even if the profile list is retained.

Use the existing segmented read action for the enrolled stylesheet and
`prepare_staging_theme_copy` for either a byte-exact copy or one fixed inert CSS comment.
Apply and rollback continue to require the exact signed plan and the owner's approval.
Each site has its own bounded plan reserve including cleanup slots; the shared quota and
existing recovery records are unchanged. Do not disable the flag while a rollback or
cleanup is still needed. Switch it off after postflight. Production, ZIP, generic binaries,
cache operations and destructive site changes are not enabled by these profiles.

Test first with one approved site at a time. Compare source and initial copy byte counts and
SHA-256, read back the controlled replacement, verify exact rollback, then remove only the
test copy and prove both directory state and unchanged source. Never infer live coverage
from mock-host tests.
