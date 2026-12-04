# Hostinger Manager Plus 0.3.2

This development candidate extends the official Hostinger engine behind reviewed, explicitly configured policies. Until the release acceptance criteria pass, retain the existing working official connection and deployment. GitHub stores and validates the central server software only, never customer website files, private operation plans, credentials or backups.

## What is here

- A Node.js 22-compatible baseline HTTP MCP backend with live provider inventory and text-preview methods, exact target resolution, file-input metadata, and a fail-closed unconfigured state.
- A Hostinger-hosted OAuth/OIDC issuer option with GitHub allowlisting, PKCE S256, explicit consent, MySQL-backed sessions and tokens, issuer-bound JWTs, and exact resource/scope checks. This option runs directly on Hostinger and does not require Cloudflare.
- The older read-only signed-gateway mode remains available as a separate option; it is not used by the Hostinger OAuth mode.
- A separately scoped standalone staging file-plan implementation (private backup, exact digest, approval and rollback). It is not enabled in central gateway mode and is not a cross-account file-access mechanism.
- An optional pinned official Hostinger engine (Node.js 24+), with reviewed reads, exact approved change plans and per-operation coverage. Unreviewed operations are denied.
- A disabled-by-default production worker candidate with signed HTTPS transport, separate owner approval, and a lease held through mutations. Its standard entrypoint is preflight-only until a real exclusive-writer adapter is proven.
- Tests use synthetic identities, keys, sites and disposable files. No provider token or customer website is needed.

Run from this directory as an ordinary non-root POSIX user:

    npm ci --ignore-scripts
    npm run build
    npm test

See [INSTALL.md](INSTALL.md) for Hostinger deployment and required OAuth settings. OAuth login and consent are implemented here; Hostinger credentials, GitHub OAuth credentials and the allowed GitHub account ID must be entered as protected Hostinger environment settings before the service can become ready. The root Python bridge remains independently maintained; this package does not activate it. The currently deployed baseline remains staging-only. The opt-in production candidate requires the independent approval, runtime, filesystem and lease gates in [OFFICIAL-INTEGRATION.md](OFFICIAL-INTEGRATION.md). A green local test suite is not live deployment evidence.

## References

- Hostinger: https://www.hostinger.com/support/how-to-deploy-a-nodejs-website-in-hostinger/
- Official Hostinger MCP: https://github.com/hostinger/api-mcp-server
- OpenAI authorization: https://developers.openai.com/plugins/build/auth
- File inputs: https://developers.openai.com/plugins/reference#file-apis
- Plugin connection and scans: https://developers.openai.com/plugins/deploy/submission
- GitHub Actions security: https://docs.github.com/en/actions/reference/security/secure-use

Hostinger must use `src/start.mjs` as its entry file. The dedicated entry starts the HTTP server when imported by the hosting wrapper; the library module remains safe to import in tests.
