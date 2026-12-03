# Install the central backend from GitHub

## 1. Isolated Hostinger app

Use a suitable existing plan with a confirmed free website slot. Create one separate Node.js Web App using a temporary provider domain. Never select a client website, WordPress installation or an existing document root. In the Hostinger onboarding select Import your Git repository, authorize the official Hostinger GitHub App for this repository only, choose the approved deployment branch, and set:

| Field | Value |
|---|---|
| Root directory | manager-plus |
| Framework | Other |
| Node.js | 22.x |
| Package manager | npm |
| Build command | npm run build |
| Entry file | src/start.mjs |
| Output | No static output; backend server |

The dedicated entry file starts the server even when imported by the provider's launch wrapper. The application listens on the provider PORT and expects the actual public HTTPS Host header. If a dashboard requires a different root/entry convention, verify it on the disposable app. Do not copy secrets into previews: keep pull-request previews off and restrict automatic deployments to reviewed, CI-accepted releases. Connect GitHub once for this central app only. Keep the deployment branch distinct from arbitrary development branches. Confirm the app's exact domain, version and build result after deployment.

## 2. Initial safe configuration

Set runtime values in the trusted hosting dashboard, not in GitHub or chat. Use the real public origin (no trailing slash) in HMP_PUBLIC_URL. Without valid complete configuration the backend returns 503 and does not expose tools.

| Key | Required value |
|---|---|
| HMP_AUTH_MODE | central-gateway-read-only |
| HMP_ENABLE_LOCAL_WRITES | false |
| HMP_DURABLE_STATE_CONFIRMED | false |
| HMP_STAGING_POLICIES | [] |
| HMP_FILE_DOWNLOAD_HOSTS | [] |
| HMP_PUBLIC_URL | Exact new HTTPS origin |
| HMP_GATEWAY_ORIGIN | Exact approved gateway origin |
| HMP_BRIDGE_SUBJECT | Verified approved user subject |
| HMP_BRIDGE_KEY_ID | Dedicated signing key ID |
| HMP_BRIDGE_PUBLIC_JWK | Public RSA JWK (at least 2048 bits) |
| HMP_HOSTINGER_API_TOKEN | Separately authorized provider credential, protected configuration |
| HMP_INVENTORY_SCOPE | `orders` (default) or explicitly approved `all-accessible` in central read-only mode |
| HMP_ALLOWED_ORDERS | Explicit private JSON list in `orders` mode; absent or `[]` in `all-accessible` mode |

For approved broad read-only visibility, the separate `all-accessible` mode enumerates the existing credential's Web/Cloud and Agency website APIs without a fixed order filter. Newly accessible websites are included on a fresh inventory. Follow `next_cursor`; if inventory changes, restart from the first page. Suspended and non-filesystem sites remain visible as metadata. Agency sites are metadata-only until a separate UID-based file contract is verified. Existing file operations still require exact current Web/Cloud account/root evidence and protected-path checks. Do not enable this mode in standalone or write-enabled deployments. This does not grant any provider rights beyond the configured token. Keep the existing backend credential unchanged; the owner must separately approve activation.

Do not extract or reuse the credential of an existing ChatGPT connector. Authorize the provider credential through the official owner-controlled dashboard. Do not commit actual values.

## 3. Gateway and authorization

The gateway source lives in gateway/. The pinned OAuth dependency requires an independently verified lockfile, actual Worker build, dry run and runtime tests before deployment. Its AUTH_SERVER binding must refer to the intended existing authorization service. Reuse that service only after validating its existing audience and grants, and test all original consent, refresh and revocation paths. Add a new hosting:read resource without broadening WordPress grants. The generic auth-extension/resource-policy.mjs requires an independently approved exact staging resource as its second argument; do not take that value from an OAuth request. Integration with a specific auth source is operator-owned and deliberately not bundled as a public live configuration.

Configure gateway HMP_MCP_RESOURCE (exact HTTPS /mcp), HMP_AUTH_ISSUER, HMP_BACKEND_ORIGIN, HMP_TENANT, HMP_SUBJECT, HMP_KEY_ID, and HMP_SIGNING_PRIVATE_JWK. Generate a dedicated key in a trusted operator-controlled environment, store the private key only in the secure gateway secret, and place only the public key in Hostinger. The gateway validates authorization and passes only short-lived signed request assertions, not the user's OAuth token. No production write capability is enabled; the replay cache is process-local.

## 4. ChatGPT connection acceptance

Retain the existing Hostinger plugin. Its provider backend and authorization cannot be changed by a GitHub commit. Once the gateway is verified, use the official custom MCP connection/scan flow to connect an eligible private plugin with OAuth. One plugin has one connected MCP server. Only modify the existing plugin if its owner and backend support adding these tools; otherwise use a separate private companion, keeping the existing provider connector intact. A scan must show exactly the allowed tools, with separate consent. Run live tests against a disposable fixture: authenticated inventory, exact target, provider text preview, authorized attachment digest, wrong audience/scope/subject, expiry, revocation, replay and unconfigured service. Check original WordPress connection remains unchanged.

## 5. Release boundaries

Backend /healthz 200 is configuration evidence only. No general binary download, ZIP deployment, arbitrary file write, cross-account filesystem access or live rollback is promised. Before enabling any further write route verify the actual authorized filesystem access, exact bytes, file ownership and mode, durable private state, concurrency controls, rollback and user approval. Never route around security refusals. Do not attach real customer files to public PRs or logs. Use the official provider operations for supported management and report the exact missing capability when blocked.
