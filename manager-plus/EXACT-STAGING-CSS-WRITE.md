# Exact staging stylesheet replacement (candidate)
Default: disabled. This does not expand any existing lifecycle, attachment or production policy.
The already enabled single-owner exact staging stylesheet reader is a prerequisite.
Configure HMP_STAGING_THEME_CSS_WRITE_APPROVAL privately as one JSON object with exactly
site, path, before_sha256 and after_sha256. Both hashes must be independently verified
and approved by the operator. They must differ. Never commit actual site approvals,
payloads, credentials or runtime evidence. Other sites and files retain their existing policy.
No new app actions: use prepare_text_change with the exact source hash and complete UTF-8
candidate (maximum 96 KiB). The candidate hash must match the private approval.
Preparation stores and verifies the private original and new bytes; it does not modify the site.
Review the returned plan, exact site/path, before/after digest and backup verification.
Ask for explicit approval of that exact plan before apply_file_plan. Read back the live
stylesheet using read_staging_theme_css_segment with the expected new digest, then test
the affected page. rollback_file_plan restores the exact original for that same plan.
Keep the private approval and candidate service available until the change is accepted
or rollback is verified. Removing approval disables its API actions; it is not a rollback.
The existing site lock remains shared with other connector writes. The dedicated journal
partition has four plan slots; a full partition requires operator reconciliation, not a bypass.
Unknown replacement/rollback results retain the lock and require operator reconciliation;
never retry a mutation automatically. Out-of-band concurrent modifications cannot be
fully excluded by SFTP; do not perform other writes to the target during the change.
Offline tests use synthetic files and do not establish deployment, staging access or live acceptance.
