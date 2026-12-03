# Hostinger Manager Plus 0.3.2 — integration candidate

This package supplements the official Hostinger MCP connection. Prefer the provider's supported tools for provider operations; do not duplicate their account or billing management. GitHub stores and validates the central server software only, never customer website files, private operation plans, credentials or backups.

## What is here

- A dependency-free Node.js 22 HTTP MCP backend with live provider inventory and text-preview methods, exact target resolution, file-input metadata, and a fail-closed unconfigured state.
- A read-only signed gateway candidate for a separately authorized central OAuth resource; the public source contains no operator-specific OAuth origins or identities.
- A separately scoped standalone staging file-plan implementation (private backup, exact digest, approval and rollback). It is not enabled in central gateway mode and is not a cross-account file-access mechanism.
- An explicit opt-in, central read-only account inventory mode covers the existing provider credential's accessible Web/Cloud and Agency website records without freezing order IDs. Bounded cursor pagination returns all matches; inventory changes require restarting. Metadata-only records do not confer file access. The default remains explicit orders.
- Tests use synthetic identities, keys, sites and disposable files. No provider token or customer website is needed.

Run from this directory as an ordinary non-root POSIX user:

    npm ci --ignore-scripts
    npm run build
    npm test

See [INSTALL.md](INSTALL.md) for the GitHub/Hostinger bootstrap and security gates. The root Python bridge remains independently maintained; this package does not activate it. No live operation denied by an existing security or authorization control may be retried through this package. The gateway's actual Cloudflare build, live OAuth flow, filesystem access, real attachment transfer and provider calls require separate acceptance. A green local/CI suite is not live deployment evidence.

## References

- Hostinger: https://www.hostinger.com/support/how-to-deploy-a-nodejs-website-in-hostinger/
- Official Hostinger MCP: https://github.com/hostinger/api-mcp-server
- OpenAI authorization: https://developers.openai.com/plugins/build/auth
- File inputs: https://developers.openai.com/plugins/reference#file-apis
- Plugin connection and scans: https://developers.openai.com/plugins/deploy/submission
- GitHub Actions security: https://docs.github.com/en/actions/reference/security/secure-use

Hostinger must use `src/start.mjs` as its entry file. The dedicated entry starts the HTTP server when imported by the hosting wrapper; the library module remains safe to import in tests.
