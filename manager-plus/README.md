# Hostinger Manager Plus

This package supplements the official Hostinger MCP connection. Prefer the provider's supported tools for provider operations; do not duplicate their account or billing management. GitHub stores and validates the central server software only, never customer website files, private operation plans, credentials or backups.

## What is here

- A Node.js 22 HTTP MCP backend with live provider inventory and text-preview methods, exact target resolution, file-input metadata, and a fail-closed unconfigured state.
- A Hostinger-hosted OAuth/OIDC issuer option with GitHub allowlisting, PKCE S256, explicit consent, MySQL-backed sessions and tokens, issuer-bound JWTs, and exact resource/scope checks. This option runs directly on Hostinger and does not require Cloudflare.
- The older read-only signed-gateway mode remains available as a separate option; it is not used by the Hostinger OAuth mode.
- A separately scoped standalone staging file-plan implementation (private backup, exact digest, approval and rollback). It is not enabled in central gateway mode and is not a cross-account file-access mechanism.
- Tests use synthetic identities, keys, sites and disposable files. No provider token or customer website is needed.

Run from this directory as an ordinary non-root POSIX user:

    npm ci --ignore-scripts
    npm run build
    npm test

See [INSTALL.md](INSTALL.md) for Hostinger deployment and required OAuth settings. OAuth login and consent are implemented here; Hostinger credentials, GitHub OAuth credentials and the allowed GitHub account ID must be entered as protected Hostinger environment settings before the service can become ready. The root Python bridge remains independently maintained; this package does not activate it. File changes remain staging-only, require a per-file approval plan, and depend on a verified private state directory and actual Hostinger filesystem access. A green local test suite is not live deployment evidence.

## References

- Hostinger: https://www.hostinger.com/support/how-to-deploy-a-nodejs-website-in-hostinger/
- Official Hostinger MCP: https://github.com/hostinger/api-mcp-server
- OpenAI authorization: https://developers.openai.com/plugins/build/auth
- File inputs: https://developers.openai.com/plugins/reference#file-apis
- Plugin connection and scans: https://developers.openai.com/plugins/deploy/submission
- GitHub Actions security: https://docs.github.com/en/actions/reference/security/secure-use

Hostinger must use `src/start.mjs` as its entry file. The dedicated entry starts the HTTP server when imported by the hosting wrapper; the library module remains safe to import in tests.

### Read-only ZIP attachment inspection

The existing `inspect_attachment` action still reports the original attachment
size and SHA-256. For recognized ZIP bytes it also counts ZIP central directory
entries without reading or returning payloads or names, so clients that pass only
a file still work. Pass `inspect_zip: false` to skip directory inspection, or
`true` to require it rather than treating rejection as a separate archive status. This
bounded check supports ZIP files up to 8 MiB, at most 128 entries, and at most
32 MiB of declared uncompressed data. Ambiguous paths, link entries and
unsupported formats fail closed. The result is not a content integrity check
for each ZIP entry, a security clearance, a restore plan, or permission to
extract. No website or stored file is changed.

### Internal binary download canary

The internal SFTP read verifies only the pinned 72-byte synthetic PNG at
`hmp-file-lifecycle/probe.png`, on a site opted into both fixture scopes.
It requires an exact staging mapping and a verified SFTP identity, an owned
private directory, stable file metadata and a predetermined SHA-256.
No arbitrary binary paths, file bytes in tool responses or new write plans
are enabled. The real SSH test verifies identical bytes and an unchanged
file; it does not verify a live staging or ChatGPT browser download.

The disabled-by-default `HMP_BINARY_DOWNLOAD_PROBE=true` enables the test
tool and its UI only on the existing single-owner OAuth deployment. Its
`self_test` source serves the fixed synthetic PNG without touching a site.
The separate optional `HMP_BINARY_DOWNLOAD_STAGING_SITE=test.webactueel.nl`
must also match the existing exact authorized staging fixture before the
`staging_fixture` source works. Neither flag should be enabled until review
and the exact test scope are confirmed. Production website files are unsupported.

The short, one-use download ticket is delivered only in private widget
metadata. The user must press Download; the endpoint serves only the pinned
synthetic PNG with no-store and never a caller path or arbitrary bytes.
The fixture proof does not establish safe delivery of customer data.
A general download function would require owner-verified delivery and actual
ChatGPT Client validation without exposing tokens or broadening file scope.

The download card uses the MCP Apps SDK to initialize the view and accept
tool results through the host bridge. Run `npm run build` before testing
the opted-in probe; the widget bundle is generated under `dist/`, not
checked into source. If the host does not render the card, inspect only
the resource-read status and the browser UI. The server logs the fixed
`resources/read` method label, not URLs, arguments, or capability values.

The authenticated resource reader serves the current download card on the
current URI and the one exact historical URI retained by some clients. Only
the current URI is advertised. Other URIs remain rejected. The fixed
`UI_RESOURCE_CURRENT`, `UI_RESOURCE_LEGACY`, `UI_RESOURCE_UNKNOWN`, and
`UI_RESOURCE_UNAVAILABLE` log categories distinguish an actual resource
response from a JSON-RPC error with HTTP 200, without logging the URI or
anything from private metadata. A server response still does not prove
the client rendered the card or completed a download.

### Scoped file moves and independent cache actions

On the existing single-owner OAuth deployment, `HMP_CONCEPT4_SCOPED_STAGE_MOVE=true`
makes normal rename/move plans available on Concept 4 staging (not just a synthetic
test). Additional sites may be listed explicitly in `HMP_SCOPED_STAGING_MOVE_SITES`
as a JSON array of exact staging hostnames. They must already have a matching
SFTP binding and managed staging-write policy and cannot be fixture-only.
Only UTF-8 TXT/CSS in the private `hmp-file-lifecycle` tree and its existing
approved child directories is eligible. Review the exact paths and digest
before applying a plan. No existing destination is overwritten.

Set `HMP_CACHE_LAYER_ACTIONS=true` on that deployment to use
`clear_site_cache_layer`. First inspect the current layers, then confirm the
exact site and one available layer. This stable route handles Elementor
generated files on the already configured site and Hostinger CDN on configured
exact targets (including independently registered Concept 4 staging). It does
not run a combined server/CDN purge or run WP Rocket/UltraCache by inference.
No cache is cleared at deployment or automatically after a file change.

Optional: `HMP_TEST7_WP_ROCKET_HOME_ACTION=true` adds `wp_rocket_home` to
the per-layer cache action on test7 Concept 7 only. The exact domain,
WordPress installation and active WP Rocket plugin are checked again at
execution. This removes only the two proven generated HTTPS homepage files.
There is no recursive deletion or other purge. A missing complete baseline
stops the operation; an uncertain SFTP outcome requires manual checking and
must not be retried. Leave the older one-shot probe off.
