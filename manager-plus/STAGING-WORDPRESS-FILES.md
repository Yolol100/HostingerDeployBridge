# Generic WordPress extension file management (candidate)

Default off. Set a single private operator configuration value
HMP_STAGING_WP_FILE_SITES to a JSON array of individually approved staging
site names. Each must already have an independently pinned SFTP binding
and lifecycle policy, permitted hosting order, distinct staging root, and
verified WordPress provider mapping. The authenticated single owner must
have the appropriate read/stage scope. No wildcard, no automatic site
enrollment, no main/production writes, no changes to existing fixture,
attachment, archive or cache policy. The legacy exact stylesheet proof
remains unchanged.

Use list_staging_wp_files on wp-content/themes or wp-content/plugins and
then descend into the returned directories. Metadata is not write proof.
read_staging_wp_file_segment returns exact UTF-8 bytes (8 KiB segments,
up to 1 MiB per existing file); pin subsequent calls to the source digest.
Existing UTF-8 source types: PHP, CSS, JS, MJS, CJS, TS, TSX, JSX, HTML, HTM, JSON, Webmanifest, XML, SVG, SCSS, Sass, LESS, PO, POT, Twig, TPL, Mustache, HBS, MDX, TXT, MD and source maps.
Protected paths (including configuration, vendor, node_modules and hidden
files), symlink/alias targets, unsafe permissions, binary files, new files,
delete, rename, WordPress core and activation are excluded.
Current source files must be owned by the staging owner with mode 0644.
Larger existing files can be edited with up to 32 unique exact original-text
anchors in prepare_staging_wp_patch (64 KiB aggregate old/new text).
prepare_staging_wp_file accepts up to 96 KiB complete UTF-8 replacement.
Both require independently computed original and candidate SHA-256.
The private durable journal saves and verifies both exact copies before
returning a plan. Preparation never writes the site. Review the actual
site, file, old/new digests and diff, then obtain explicit approval of each
exact returned plan before using apply_staging_wp_file_plan.
Multiple files may be prepared independently; apply serially after approval,
verify each, and restore previously applied changes if the approved rollout
requires it. This is not an atomic multi-file transaction.
Use read_staging_wp_file_segment with the new expected digest and run
relevant WordPress syntax/runtime/regression tests. rollback_staging_wp_file_plan
restores exact original bytes and metadata; status checks the private journal.
Plan ownership, expiry, current baseline, shared site lock and exact
approval digest remain mandatory. Uncertain mutations keep the lock:
reconcile before another action. Out-of-band concurrent writes remain unsafe.
Each enrolled site has a separate bounded eight-plan private journal.
Reconciliation/retention is operator-managed; a full journal fails closed.
Keep the enrollment and code available until all needed rollback is done.
No secrets or actual customer paths/configuration/payloads in the repo or CI.
Offline fixture success does not establish hosted staging readiness.
