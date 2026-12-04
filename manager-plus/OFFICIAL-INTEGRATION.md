# Official Hostinger MCP integration - gated candidate

This draft preserves the existing OAuth issuer, storage policy, and thirteen original tools. It is not a release or production deployment.

## Upstream
- Official repository: https://github.com/hostinger/api-mcp-server
- Pin: v6.10.0, MIT; verify the published npm tarball and integrity before installing.
- Official documentation recommends Node.js 24+. Keep the current Node.js 22 deployment unchanged until a separate runtime candidate passes.
- Use the official CLI over private stdio, with a separately authorized Hostinger API token provided only in the child environment. No shell, shared ChatGPT tokens, public upstream listener, or interactive provider login on the server.
- External Hostinger OAuth client registration is not generally supported; see https://github.com/hostinger/api-mcp-server/issues/53. The existing Manager Plus OAuth resource remains separate.

## Activation and rollback
1. In a separate development build with network access, install the exact official package with npm install --save-exact @hostinger/mcp@6.10.0. Review the resulting lockfile, provenance, license, runtime compatibility and dependency changes. The package has not been installed in this draft.
2. Use Node.js 24 or newer and the existing approved hosting orders. Keep HMP_OFFICIAL_READ_ENABLED unset until the complete test suite and real upstream handshake pass.
3. Enable HMP_OFFICIAL_READ_ENABLED=true only in the direct hostinger-oauth mode. The existing signed gateway cannot activate it.
4. Refresh the existing custom MCP app and verify that its own authenticated tools are callable. Check catalog, search and WordPress inventory against the official provider. Use no customer data in public evidence.
5. Disable the opt-in and redeploy the last approved build for rollback. Do not remove the working official connector.

## Acceptance matrix (not completed)
| Requirement | Candidate status |
|---|---|
| All visible upstream operations and schemas | Catalog metadata/search available after package install; operation-by-operation parity not verified |
| Official engine execution | WordPress inventory only, policy-tested; actual package handshake/provider execution pending |
| Provider account authorization | Existing approved order list; separate API token required |
| Complete WordPress inventory | Pagination and cross-order filtering tested with fixtures |
| Production uploads/edits/deletes/renames/moves/mkdir/rmdir | Not implemented by this change |
| Per-file backups, readback, rollback | Existing staging storage unchanged; production service not verified |
| Secure HTTPS file services | Pending verified per-hosting-user runtime access, exact site policy and production authorization |
| Live concept site canary | Pending explicit target and verified recoverability; use disposable non-executable file only, no overwrite of existing content |
| All seven hosting environments | Not verified |
| No required Cloudflare/local computer/FTP/SFTP or extra fees | Design goal; provider/runtime/quota checks pending |
| Retire separate official connector | Only after parity, authenticated runtime, regression, production canary and recovery evidence |

Do not expose generic execute/multi-execute before reviewing official operation schemas, sensitive response handling, target isolation, real approvals for mutations, paid and destructive operations, and local path-based deploy restrictions. Every new upstream operation must fail closed until its policy is reviewed. The catalog receipt measures remaining gaps rather than treating discoverability as execution.

The separate WordPress Connector, customer websites, live deployment, account subscriptions, provider credentials and existing staging protections are not changed by this draft.
