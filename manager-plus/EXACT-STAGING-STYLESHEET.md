# One-file staging stylesheet proof

Default off. `HMP_EXACT_STAGING_STYLE_CANARY=true`, the private exact
`HMP_EXACT_STAGING_STYLE_TEST_SITE` and `HMP_EXACT_STAGING_STYLE_TEST_THEME`
configuration must all be present on the existing owner-bound app origin,
with an already enrolled exact WordPress staging binding and a private,
durable plan directory. The allowed file is the selected theme's style.css
under the verified test root. No production, unnamed paths, new files,
deletions, arbitrary edits, cache action or archive download is exposed.

The 96 KiB cap applies to the entire original, replacement, staged private
bytes and rollback on this route only; the existing 64 KiB limit remains
for all other staging routes. Existing source file mode and ownership are
verified and retained. Verify the exact root, account, order, owner, private
scratch directory, hosting durability and rollback before activation.

1. Call read_staging_theme_css_segment with offset 0. Follow next_offset to
   the final null, passing the whole-file SHA-256 from the first response
   on each subsequent call. Reassemble the exact UTF-8 bytes and verify the
   reported length and whole-file SHA-256 locally. Chunks are bounded and
   split only at UTF-8 character boundaries.
2. Prepare the one fixed test comment against that exact baseline digest.
   Preparation only stores the verified original and replacement privately.
3. Apply the exact authorized plan once, verify the returned digest and read
   back independently. Restore through the exact same plan and verify the
   original digest and size. Do not repeat or retry an uncertain write.
   No ZIP or cache purge is part of this proof.

The large fixture test is synthetic. No installed live app/catalog release
or real staging mutation is implied.
