# Manager Plus - integrated development candidate

This draft is not a production release. Keep the current working connector and
existing deployment until all acceptance criteria are independently met.

## Official engine
- `@hostinger/mcp` is pinned to 6.10.0 with its resolved npm lockfile.
- Official upstream: https://github.com/hostinger/api-mcp-server
- The optional bridge requires Node.js 24+ and its own authorized provider API
  token. Do not transfer credentials from another ChatGPT connection.
- The existing Manager Plus OAuth issuer and staging policy stay intact.
- `official_catalog_audit`, `official_catalog_coverage` and `official_search`
  expose metadata for the visible upstream operation catalog. Coverage entries
  distinguish implemented candidate policies from missing policies. The audit
  reports reviewed read/write counts separately and remaining_without_candidate_policy
  counts only operations with neither. remaining_visible is the legacy read-policy
  gap count. A configured write gate is not proof of site/owner approval or
  live execution. Search and coverage identify the exact preparation action;
  they do not enable generic upstream calls.
- The executable candidate policies cover WordPress inventory and exact-site
  summaries (installation identity, core version, installed plugins/themes).
  Seven additional reviewed actions cover core updates, LiteSpeed, maintenance,
  object cache, selected PHP configuration, and summaries of redirects and Git.
  Additional site-bound reads cover assigned databases, hosting plan and
  datacenters, exact primary-domain DNS/registration/renewal metadata, and
  paginated file inventory with independent parent-root verification and complete
  order-level isolation from nested registered website roots. The managed AI
  Builder/Horizons product is excluded only when all filesystem mapping fields
  are explicitly null, as observed in the provider inventory. Unknown or
  partially mapped products still fail closed.
  Additional projected reads cover AI option status (including unknown/null),
  recommended plugins, and order-scoped suggested plugins and available themes.
  Additional projected reads expose site-bound SSL, HTTPS redirect, CDN and
  cache status; extra domains without filesystem paths; account-level cron
  counts without commands; and exact-site setup status within the provider's
  last-24-hour window. An empty setup result is not proof of readiness.
  Exact-installation validity diagnostics may identify an invalid installation
  without granting it ordinary read/write access. DNS propagation supports
  only A/AAAA records for the exact approved site, and never asserts website
  availability. Public plugin-directory search uses a bounded query and
  projects slug/title only, with no installation claim. Remote database rules
  may include unassigned databases; the WooCommerce boolean endpoint uses a
  substring domain filter. Neither is exposed as an exact site read.
  Historical DNS snapshot inventory and selected record inspection are scoped
  to an exact approved primary domain. A snapshot ID must first appear in
  that domain's current inventory, and its ID and timestamp must match on
  readback. Historical TXT and other non-allowlisted record values remain
  redacted. Snapshot reasons are omitted. No DNS restoration is enabled.
  Partial provider errors are represented without exposing error text.
  Disabled registered sites remain excluded from a parent site's file scope.
  Catalog results expose only slug, title, and whether a plan upgrade is
  required; they neither install packages nor change subscription plans.
  Protected paths, credential-like DNS values and connection details are omitted.
  The provider text-preview response has not been verified through this adapter.
  A real upstream stdio handshake/inventory test uses the pinned package and a
  loopback HTTP fixture, never live credentials. Production keeps its fixed
  Hostinger HTTPS origin.
  Summary-only outputs are explicitly labeled. This is not full function parity.
  Nine reviewed official write candidates cover maintenance and object-cache
  toggles, plugin activation/deactivation, theme activation, and LiteSpeed
  purge, and the llms.txt option only (unknown/null baselines fail closed;
  web2agent is not enabled by this policy), single-setting hosting changes
  (cache, cacheless mode, CDN or HTTPS redirect), and exact-domain server/CDN
  cache purge. The pinned custom handlers receive only the resolved domain
  and one setting or an explicit purge scope. Global provider inventory is
  independently reconciled against the approved site/order/account before
  domain-only operations; duplicate or incomplete matches fail closed.
  Complete settings baselines and exact acknowledgement/readback are
  required; enabling HTTPS redirect requires active SSL. Configuration
  readback does not establish DNS propagation or frontend health. Purge
  remains acknowledgement-only. Concurrent external provider changes cannot
  be made atomic by the read-before-write check. No live mutations were
  performed for these candidates. They use the official engine, exact site/installation identity,
  baseline and plan digest, a separate signed owner receipt, and one-time
  plan consumption. Queued operations are not reported as successful changes;
  readback or acknowledgement-only status is explicit. The candidate write
  gate is available in the development MCP server only with explicit feature
  configuration, a site/subject registry, separate production OAuth scope,
  separate public approval key and durable state. No production deployment
  or configuration has been enabled.
  All other operations remain denied until explicit authorization, validation
  and response handling are implemented. Generic writes are not exposed.

## Production file-storage candidate
The separate ProductionStorage policy is explicitly opt-in. It verifies the
exact provider site, account, order, root, allowed paths, local ownership and
private state. It requires a verified exclusive filesystem lease before any
real deployment. Setting a boolean is not evidence of that lease or access.

The local storage implementation includes existing create/replace and
attachment support, prepared deletion, no-overwrite rename/move, and
empty-directory create/removal. Each operation uses a private durable plan
bound to the principal, exact target and digest. Recoverable file bytes and
permissions are verified before and after operations. A two-path move is not
an atomic filesystem transaction: interruption retains the recovery journal
and site lock. Directories are removed only if empty; recursive removal is not
supported. Existing staging policies do not acquire new privileges.

The production storage has an opt-in MCP tool catalog and fixed remote worker
routing in the development candidate, but is not deployed. A candidate production dispatcher requires a separate
hosting:production authorization, actual runtime verification and an independent
short-lived signed owner approval tied to the exact plan and operation. The
owner-approval signer is not yet connected. The candidate service-to-service
transport uses a fixed HTTPS endpoint and site/subject registry, distinct
short-lived body-bound signed transport assertions, an independent approval
key, and separate durable replay ledgers. Its dedicated HTTP handler is not
registered on the deployed MCP server. A real loopback worker test exercises
private file deletion, readback, and rollback. The persistent replay ledgers
use private POSIX storage with exclusive creation and fsync. The transport uses the existing pinned HTTPS client without redirects; a lost
mutation response requires plan-status reconciliation, never automatic retry.
Sharing that durable state across real worker instances remains
an acceptance requirement. A plan hash alone is never sufficient production approval. Existing OAuth scopes must not silently authorize
production writes. A per-hosting-user HTTPS service, dedicated production
authorization, cross-account scope isolation and real provider permissions
must be proven before a live canary. Do not use FTP/SFTP as a hidden fallback.

## Release acceptance
1. Clean dependency install, build and complete Linux regression suite.
2. Reconcile every visible upstream operation against a reviewed policy, and
   verify upstream MCP protocol and real provider execution separately.
3. Verify the current custom MCP app can authenticate and invoke its own tools.
4. Prove the production service's filesystem access, isolation and durable
   state for each authorized hosting environment.
5. Run an exact approved disposable-file live canary with readback and
   restoration before expanding to other sites.
6. Test performance, security, rollback and cost constraints; complete
   remaining file/archive capabilities and official operation policies.
7. Publish only after the full acceptance gate. Do not retire the official
   connector or change existing customer websites during development.

Use `npm ci --ignore-scripts`, `npm run build` and `npm test` for the
candidate's controlled test environment. Fixture tests and package metadata
are not proof of production access. Keep all secrets and customer-specific
runtime evidence out of the repository.

## Disabled-by-default production configuration

- Direct OAuth mode only. Both HMP_PRODUCTION_AUTH_ENABLED and at least one of
  HMP_PRODUCTION_FILES_ENABLED or HMP_OFFICIAL_WRITE_ENABLED must be true.
- File transport: HMP_PRODUCTION_ROUTES (exact site, HTTPS endpoint, subjects),
  HMP_WORKER_SIGNING_PRIVATE_JWK and HMP_WORKER_SIGNING_KEY_ID.
- Official writes: HMP_OFFICIAL_READ_ENABLED, HMP_OFFICIAL_WRITE_SITES (site,
  subjects), HMP_OFFICIAL_APPROVAL_ISSUER, HMP_OFFICIAL_APPROVAL_PUBLIC_JWK,
  HMP_OFFICIAL_APPROVAL_KEY_ID, HMP_OFFICIAL_APPROVAL_STATE_DIR and
  HMP_DURABLE_STATE_CONFIRMED. Subject IDs must be within the OAuth allowlist.
- New production consent is required. Old staging tokens cannot invoke these
  actions. No signer or worker secrets should be committed. Configuration is
  not evidence of worker ownership, a verified lease, or a valid live receipt.

## Worker preflight entrypoint

Use src/worker-start.mjs (npm run start:worker) for a separately authorized
worker on one existing hosting account. The candidate entrypoint is preflight
only. Configure HMP_WORKER_PUBLIC_URL, HMP_WORKER_MANAGER_ORIGIN,
HMP_WORKER_PRODUCTION_POLICIES, HMP_WORKER_ALLOWED_SITES,
HMP_WORKER_HOSTINGER_API_TOKEN, HMP_WORKER_PRIVATE_STATE_DIR,
HMP_WORKER_DURABLE_STATE_CONFIRMED, HMP_WORKER_MANAGER_PUBLIC_JWK, and
HMP_WORKER_MANAGER_KEY_ID. All provider roots must match the full current order
inventory. Nested registered sites, including disabled mapped sites, are excluded.
Use signed production_preflight to verify local access without a website write.
A configured process or a successful preflight does not prove a write canary.
Use production_state_probe_begin for an exact permitted file path to write
a private fsynced marker; record its ID and digest in private evidence.
After a controlled worker restart, call production_state_probe_verify with
the same subject, site, path, ID and digest. The marker is bound to the
provider mapping and exact path, and a different initialized worker instance
must observe the same bytes before persistence_observed is true. This is
not proof of a host reboot, shared replica state, an exclusive writer lease,
or website write access. Markers are private, capped at 64 and valid for seven
days; retain them for controlled review, not automatic deletion. The worker
rejects state directories inside managed build folders or approved site roots.
No actual provider worker restart was performed in development.
Mutations require a real independently verified exclusive-writer lease mechanism.
The mutation-capable worker library requires an acquireExclusiveLease adapter
that returns a request-bound lease handle (target_sha256, assertHeld, release).
Its scope includes principal, site, both paths when present, action and exact
plan identity/digest. The dispatcher acquires it before re-verifying the target
and consuming owner approval, holds it through asynchronous storage and
recovery, and releases it on success or failure. Loss after mutation or uncertain
release requires plan-status reconciliation, never automatic retry. A competing
request cannot consume owner approval without first acquiring its lease.
The injected adapter must actually maintain environmental exclusion across
replicas and other writers; a process-local mutex, status probe, or boolean
configuration flag cannot prove this. The entrypoint remains preflight-only.
No live worker or deployment was provisioned by this candidate.

## Provider-native file upload research (December 2026)
Hostinger's Cloud/Web File Manager supports edit, upload, rename, move, delete
and selected-file restore. These hPanel features are not proof of a public
automation API. The pinned official SDK documents POST /api/hosting/v1/files/upload-urls
and a website-relative HTTPS TUS upload. Its upload credential operation is
hidden in the pinned MCP catalog; it must never be exposed as a general tool.
The new native-file-upload.mjs component implements the documented private
credential exchange and POST/PATCH transfer with exact-host allowlisting,
target binding, held-lease assertions, required durable original backup for
replacement, expected offset, and exact independent readback. No redirects,
raw credential output, automatic mutation retries or caller-selected endpoints.
The transport is deliberately not registered or enabled in the MCP runtime.
It requires a separately reviewed real authorization/lease/backup/readback
adapter; test fixtures do not establish live capability. No public Cloud/Web
single-file move/delete or historical selected-file restore API was identified
in the pinned catalog. Do not invent or reverse-engineer private hPanel routes.
The official file-content read is line-oriented, not automatically an exact
binary backup. Existing worker-based file plans remain unchanged.
Sources:
https://www.hostinger.com/support/4548688-basic-actions-in-the-file-manager-in-hostinger/
https://www.hostinger.com/support/4283700-how-to-restore-backups-at-hostinger/
https://github.com/hostinger/api-mcp-server/blob/v6.10.0/src/core/tools/all.ts

### Native upload plan integration
The trusted production-worker configuration may inject a native upload
adapter only in mutation mode with the separate approval verifier and
environmental lease adapter. There is no environment-only switch or MCP
tool for the raw credential exchange. New nonempty create/replace plans
bind hostinger_tus_https in their signed plan digest. Existing local
plans stay local, and a native plan cannot fall back to local apply if
the adapter is absent. Before the journal enters applying, the worker
revalidates the original plan/backup and requires an exact-plan-bound
durability receipt from a trusted deployment adapter. The outer lease
remains held through upload, independent exact-byte/mode/owner readback
and journal sync; the inner transport only borrows that lease.
An offset, mode, or ownership mismatch requires operator reconciliation.
Delete/move and approved rollback retain the existing local-storage path.
The adapter is exercised with signed loopback HTTP, synthetic TUS
responses and actual disposable filesystem fixtures. This is not live
Hostinger upload, persistence, OAuth, or exclusive-writer evidence. The
standard worker entrypoint does not inject the trusted adapters.
