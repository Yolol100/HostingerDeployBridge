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
  distinguish implemented candidate policies from missing policies. They do
  not claim live execution.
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
  Catalog results expose only slug, title, and whether a plan upgrade is
  required; they neither install packages nor change subscription plans.
  Protected paths, credential-like DNS values and connection details are omitted.
  The provider text-preview response has not been verified through this adapter.
  A real upstream stdio handshake/inventory test uses the pinned package and a
  loopback HTTP fixture, never live credentials. Production keeps its fixed
  Hostinger HTTPS origin.
  Summary-only outputs are explicitly labeled. This is not full function parity.
  Six reviewed official write candidates cover maintenance and object-cache
  toggles, plugin activation/deactivation, theme activation, and LiteSpeed
  purge. They use the official engine, exact site/installation identity,
  baseline and plan digest, a separate signed owner receipt, and one-time
  plan consumption. Queued operations are not reported as successful changes;
  readback or acknowledgement-only status is explicit. The candidate write
  gate is not registered in the deployed MCP catalog or OAuth issuer.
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

The production storage is deliberately not yet registered as a remote MCP
tool and is not deployed. A candidate production dispatcher requires a separate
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
