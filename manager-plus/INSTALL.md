# Hostinger Manager Plus op Red

**Historisch — buiten gebruik.** Deze installatiehandleiding is uitsluitend bewaard als technisch archief. Manager Plus is geen actieve Webactueel-route. Voer de onderstaande installatie-, OAuth-, deployment- en configuratiestappen niet uit en activeer de oude app niet opnieuw. De beschreven koppeling en automatische deployment zijn historische configuratie; de actuele runtime daarvan is niet geverifieerd.

## Doel

De Node.js-app op Hostinger verzorgt zelf de MCP-server en OAuth/OIDC-login. GitHub bewaart de broncode en levert na een geaccepteerde wijziging automatisch uit naar de ingestelde branch. Cloudflare is voor deze route niet nodig.

De app is geen algemene WordPress- of hPanel-beheerder: de huidige MCP-tools zijn gericht op Hostinger-inventaris en gecontroleerde staging-bestandsacties. Domeinen, nieuwe hosting, WordPress-gebruikers en Elementor-acties vereisen aparte tools en ondersteunde Hostinger- of WordPress-API's.

## Hostinger-app

Gebruik de aparte Node.js-app `ambient-red-salmon-75.hostingersite.com`, gekoppeld aan de GitHub-branch `main`. Verwachte instellingen:

| Instelling | Waarde |
|---|---|
| Root directory | `manager-plus` |
| Node.js | 22.x |
| Build command | `npm run build` |
| Entry file | `src/start.mjs` |
| Publieke URL | `https://ambient-red-salmon-75.hostingersite.com` |

Controleer na iedere uitrol de Hostinger-buildstatus, `/healthz`, OAuth-discovery en de MCP-protected-resource metadata. Een geslaagde build alleen bewijst nog geen werkende login of gekoppelde ChatGPT-app.

## Vereiste beschermde Hostinger-instellingen

Zet onderstaande waarden alleen in Hostinger, nooit in GitHub of ChatGPT. Hostinger heeft voor Red al een MySQL-database aangemaakt; de databasevariabelen worden door Hostinger beheerd.

| Variabele | Inhoud |
|---|---|
| `HMP_PUBLIC_URL` | `https://ambient-red-salmon-75.hostingersite.com` |
| `HMP_AUTH_MODE` | `hostinger-oauth` |
| `HMP_OAUTH_GITHUB_CLIENT_ID` | Client-ID van een GitHub OAuth App |
| `HMP_OAUTH_GITHUB_CLIENT_SECRET` | Client secret van die GitHub OAuth App |
| `HMP_ALLOWED_GITHUB_IDS` | JSON-array met de toegestane numerieke GitHub-account-ID, bijvoorbeeld `[123456]` |
| `HMP_OAUTH_COOKIE_KEY` | Willekeurige geheime waarde van minimaal 32 bytes |
| `HMP_OAUTH_SIGNING_PRIVATE_JWK` | RSA private JWK van minstens 2048 bits; alleen deze app mag die sleutel bewaren |
| `HMP_HOSTINGER_API_TOKEN` | Hostinger API-token met alleen benodigde toegang |
| `HMP_ALLOWED_ORDERS` | JSON-array van expliciet toegestane Hostinger order-ID's |
| `HMP_ENABLE_LOCAL_WRITES` | `false` totdat private opslag en staging-scope live zijn gecontroleerd |
| `HMP_DURABLE_STATE_CONFIRMED` | `false` totdat duurzame private opslag is bevestigd |
| `HMP_STAGING_POLICIES` | `[]` totdat specifieke staging-sites zijn beoordeeld |
| `HMP_FILE_DOWNLOAD_HOSTS` | `[]` totdat toegestane uploadbronnen zijn vastgesteld |

Gebruik alleen afzonderlijk geverifieerde HTTPS-downloadhosts, zonder wildcards.
De app inspecteert of bereidt een bijlage pas op verzoek voor. Voor elke write geldt
een exact sitegebonden plan met expliciete goedkeuring. Na een vol planjournaal
archiveert de app alleen volledig teruggedraaide plannen in dezelfde privéopslag;
er wordt niets uit planopslag verwijderd. Toegepaste, onzekere en nog bruikbare
plannen blijven op hun bestaande plek. Bij een volle actieve én niet vrij te maken
opslag blokkeert de app zonder de website te wijzigen.

De GitHub OAuth App callback-URL moet exact zijn:

`https://ambient-red-salmon-75.hostingersite.com/oauth/github/callback`

Dit GitHub-login is apart van de GitHub-repositorykoppeling die Hostinger gebruikt voor deployments. De OAuth-app meldt de gebruiker aan; de repositorykoppeling haalt alleen de broncode op.

Zonder complete instellingen start de app fail-closed en toont `/healthz` `503 setup_required`. Gebruik geen volledige vervanging van alle Hostinger-omgevingsvariabelen zonder de volledige bestaande set eerst veilig te kunnen behouden.

## ChatGPT MCP-koppeling

De vaste publieke OAuth-client-ID van deze implementatie is `chatgpt-hostinger-manager-plus`. MCP-resource: `https://ambient-red-salmon-75.hostingersite.com/mcp`. OAuth-discovery: `/.well-known/oauth-authorization-server`; protected-resource metadata: `/.well-known/oauth-protected-resource/mcp`.

Configureer de eigen ChatGPT MCP-plugin/app tegen deze resource met OAuth authorization code + PKCE S256. De login is beperkt tot de numerieke GitHub-ID in `HMP_ALLOWED_GITHUB_IDS`. De OAuth-toestemmingspagina vraagt alleen de hosting-scopes die deze app aanbiedt. Bestandsacties houden hun afzonderlijke plan- en goedkeuringsstappen.

## Bestaande gatewaymodus

`central-gateway-read-only` en de oude gateway-code zijn apart gehouden voor compatibiliteit. Ze horen niet bij de directe Hostinger-route en hoeven daarvoor niet te worden ingezet. Schakel Cloudflare niet in voor deze OAuth-configuratie.

## Lokale controles

Voer vanuit deze map uit:

```sh
npm ci --ignore-scripts
npm run build
npm test
```

Tests gebruiken synthetische accounts, tokens en gegevens. Live OAuth, Hostinger API-toegang, duurzame bestandsopslag en de daadwerkelijke ChatGPT-pluginverbinding moeten daarnaast op Red afzonderlijk worden gecontroleerd.

### Optional exact SFTP reads on staging (off by default)

Only enable in owner-authenticated Hostinger OAuth mode. The live provider must
independently corroborate the exact site, parent, order, account, and root.
SFTP never accepts caller-supplied connection settings, does not run shell
commands, and cannot write. Existing writes continue to require the separate
verified local-storage workflow and never fall back to SFTP.

Set `HMP_SFTP_TEST_BINDINGS` to a JSON array with one record per enrolled
hosting order: `site`, `parent`, numeric `order`, `account`, absolute
provider `root`, plan's public IPv4 `ip`, independently confirmed Ed25519
`fingerprint` in Hostinger's SHA256 format, numeric `key_slot` (1–7), and
`files` (explicit .txt or .md fixture paths). The paired
`HMP_SFTP_KEY_<slot>_BASE64` is the base64-encoded OpenSSH private key; supply
it only through the app-server's protected secret configuration. Alternatively,
set `HMP_SFTP_PRIVATE_DIR` to the app service account's own `/home/u…/.ssh`
(mode 0700) and place the private OpenSSH key there as
`hmp-staging-sftp-<slot>` (mode 0600). Do not set both sources. Register only
the matching public key on the intended hosting plan. Use a distinct,
revocable key per plan. A standard Cloud plan key may permit shell access at
the provider even though this app only requests SFTP; the app's path policy
is not isolation for a stolen key. Do not enroll a plan without approval for
that scope. Never store keys or private account settings in Git or logs.

Start with one known test subdomain and an existing nonsensitive text file.
Confirm `read_exact_text` returns `source: sftp_exact_read_only` and matches an
independent SHA-256. For rollback remove the public key in hPanel, remove the
slot from the configuration and remove its secret; verify fallback reads and
OAuth still work. Do not use the Hostinger API operation that replaces all
environment values to add a single secret.

For packages without an eligible staging site, a public read probe may use
the primary site only with `site` equal to `parent`, the exact primary
document root, one root-level `license.txt` or `robots.txt`, and
`public_probe_sha256` set to an independently verified HTTPS download hash.
The tool must match both the live provider mapping and that digest. It
returns only the file path, byte count, and digest, not the contents. Public
probes never authorize editing the site or reading any other file.

### One-off SFTP write round-trip fixture (not general SFTP writing)

Off by default. This probe is restricted to the test subdomain
`test.concept-webactueel-4.com` and the new private directory
`hmp-qa-sftp-proef` containing only `bewijs.txt`. It must be separately
authorized for that exact site and fixture, with no existing folder or file.
The required OAuth scopes are `hosting:read` and `hosting:stage`. Calculate
the build's exact descriptor and hash with
`node --input-type=module -e 'import {CANARY_PLAN,CANARY_APPROVAL} from "./src/sftp-write-canary.mjs"; console.log(JSON.stringify(CANARY_PLAN),CANARY_APPROVAL)'`.
After authorization only, set `HMP_SFTP_WRITE_CANARY_APPROVAL` to that hash
and invoke `run_sftp_write_canary` once with the exact site and hash. On
success verify no folder remains independently and remove the environment
variable. On interrupted or ambiguous result disable it first, inspect
only the exact fixture, and do not retry or remove changed files. No cached
approval survives as a reusable operational permission. This fixed-size
private fixture tests one read/write round trip, not general production
edits, durable recovery, or ChatGPT attachment upload.

If the installed ChatGPT app still has a cached tool catalog, the same default-off
canary is available through the pre-existing, destructive-annotated
`apply_file_plan` tool. Supply `plan_id: "sftp-write-canary-v1"`, the exact
site, `path: "hmp-qa-sftp-proef/bewijs.txt"`, and the descriptor's
`approval_sha256`. This executes the identical runtime guard and does not
extend the scope or change ordinary plan behavior.

Optional `public_theme_css` on a primary read-only binding pins up to four
explicit public `wp-content/themes/<theme>/assets/<name>.css` paths to
independently verified HTTPS SHA-256 digests. Each entry contains `path` and
`sha256`. The existing exact-text tool exposes lossless UTF-8 only after
matching the live provider root, SSH host key, safe path and complete digest.
It must refuse if the public file changes. This grants no mutation permission.

### Durable staging SFTP lifecycle (off by default)

This separate lifecycle is limited to explicitly enrolled SFTP subdomains,
never primary sites. Each policy in `HMP_SFTP_LIFECYCLE_POLICIES` uses the
same verified staging site, parent and exact provider root as its SFTP
binding, precisely `prefixes:["hmp-file-lifecycle"]`, and
`allowCache:false`. The remote `hmp-file-lifecycle` directory must already be
owner-only (0700). The app must have a separate private durable local state
directory in `HMP_SFTP_LIFECYCLE_STATE_DIR`, outside all web roots; verify
persistence across restart before setting `HMP_SFTP_LIFECYCLE_DURABLE_CONFIRMED=true`.

Plain text and CSS fixtures only, max 64 KiB, owner-only files. Plans record
an independently read and verified original backup with digest, precise
site and path, and a hash bound to the owner. Replacing or deleting requires
the expected prior hash. Every apply and rollback still needs approval of
the exact plan; journal/lock and pre/post readbacks prevent blind retries.
SFTP creation and deleted-file restoration require server hardlink support
for no-clobber; replace requires POSIX atomic rename. The candidate file is
verified and fsynced first. No non-atomic fallback is permitted. Unsupported
server behavior or ambiguous results demand manual reconciliation before retry.
The additional text/delete tools are shown only when lifecycle is enabled.

When the installed app still caches the old preparation tool catalog, the
same opt-in staging lifecycle supports the pre-existing `prepare_text_change`
only for the canonical QA path `test.concept-webactueel-4.com/hmp-file-lifecycle/probe.css`.
Use SHA-256 of `HMP_QA_MISSING_BASELINE_V1` as the expected digest to prepare
creation from supplied synthetic CSS bytes. Use the actual verified existing
file hash and the exact text `[[HMP QA DELETE V1]]` to prepare deletion of that
fixture. Neither form applies a change. The returned operation, hashes, exact
scope and separate approval remain mandatory before apply or restore.

### Website capability report and optional single-site CDN purge (0.3.20)

Use `list_websites` for the live inventory and its totals by website type and
hosting package. A valid provider mapping does not prove that a given file is
accessible. Use `resolve_site` to show exact target, staging policy and available
routes for that identity. Keep unsupported platforms on inventory-only access.
Consolidation requires the same domain, account, order, type and filesystem root;
contradictory or unverifiable duplicate records fail closed.

The separate `clear_site_cdn` tool is hidden by default. Enable only verified,
explicitly authorized primary Shared/Cloud sites in `HMP_CDN_PURGE_SITES`, a JSON
array of `{"site":"example.test","order":123456}` records, each on an order
already in `HMP_ALLOWED_ORDERS`. This requires the existing single-owner OAuth
mode and a session with `hosting:stage`. Only purge after explicit confirmation
of the exact domain. This action never changes files, settings or WordPress
plugin caches. A provider receipt acknowledges the request, not delivery of
fresh content. Verify the public response independently. To remove this tool,
remove the allowlist and restart, preserving all other settings. The expected
unsupported cases are WP Rocket (separate integration), inventory-only sites
and subdomain or alias cache scopes, not silent fallback to a broader purge.

### Multiple isolated staging sites on one existing SFTP package (0.3.21)

Optionally add HMP_SFTP_ADDITIONAL_STAGING_BINDINGS as an array of records
with site, parent, order, root and exact read-only text fixture files. Each
record must identify a distinct child with a separate verified root on the
same account as the existing package binding. The private key, hosting
account, IP and pinned host identity are inherited from the enrolled order;
they cannot be supplied or redirected by this record or by callers. This
does not grant staging writes. The separate private lifecycle policy,
scope, verified identity and exact file approval remain required. Remove
the exact secondary entry to disable it; do not revoke the shared package
key unless every enrolled site using that package should be disconnected.

For the existing native ChatGPT QA plan tools, HMP_SFTP_NATIVE_FIXTURE_SITES
may explicitly name already enrolled staging lifecycle sites. On these sites
SFTP lifecycle is narrowed to hmp-file-lifecycle/probe.css; the isolated private
directory, durable state, OAuth scope, plan-specific consent and all existing
readback requirements still apply. The option defaults off and cannot add
any production domain or implicitly enable a staging site.

### Isolatieproef WordPress-cache op staging

Opt-in `HMP_STAGING_WP_CACHE_SITES` koppelt alleen bestaand gepind staging-SFTP
aan een WordPress-cachebron. Elke rij bevat `site`, `parent`, `order` en
`mode` (`probe` of `elementor_css`), maximaal één apart toegestane testsite. Zonder opt-in verandert niets aan
de bestaande routes. De probe draait alleen voor de OAuth-eigenaar met
stagingrechten. Hij controleert WP-CLI, de exacte WordPress-installatie,
WP Rocket en Elementor zonder te legen. De testmodus voert geen algemene SSH-
opdracht of WP-CLI-argumenten uit op basis van gebruikersinput. Een WP Rocket-
proef mag uitsluitend op het bevestigde stagingdomein draaien en gebruikt
geen purge-hook voor de CDN. Elementor in deze versie is alleen detectie.

WP Rocket wordt in deze versie alleen herkend; de app geeft nooit toestemming om de WP Rocket-paginacache te legen. Elementor 4.0.1 gebruikt uitsluitend alleen de eigen Generate CSS-routine; dit slaat de globale wisactie met mogelijke WP Rocket-, CDN- en preload-neveneffecten over met controle op geïsoleerde WordPress-database, CSS-directory en callbacks.

### Inspect cache layers without clearing them

`inspect_site_cache` resolves the exact authorized website and reads its Hostinger
server and CDN states independently. For WordPress it requires a verified exact
HTTPS installation with matching hosting account and root. It compares the full
and cache-category plugin inventories; inactive plugins are not listed as active.
Some host or MU/drop-in caches may not appear in the provider inventory: absence
there is not proof of no caching. It reports known builders and separates unknown
or unavailable layers from disabled layers.

The order is builder assets, supported WordPress page cache, then hosting.
A verified active origin uses one combined Hostinger action (no duplicate CDN
purge); when the origin is disabled and CDN enabled, the plan is CDN-only.
Unrecognized plugins, unverified origins and unapproved environments are blocked.
This tool only returns a plan. It does not execute, schedule, or widen any purge.
