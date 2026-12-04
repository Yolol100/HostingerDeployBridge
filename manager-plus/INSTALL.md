# Hostinger Manager Plus op Red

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

De GitHub OAuth App callback-URL moet exact zijn:

`https://ambient-red-salmon-75.hostingersite.com/oauth/github/callback`

Dit GitHub-login is apart van de GitHub-repositorykoppeling die Hostinger gebruikt voor deployments. De OAuth-app meldt de gebruiker aan; de repositorykoppeling haalt alleen de broncode op.

Zonder complete instellingen start de app fail-closed en toont `/healthz` `503 setup_required`. Gebruik geen volledige vervanging van alle Hostinger-omgevingsvariabelen zonder de volledige bestaande set eerst veilig te kunnen behouden.

## ChatGPT MCP-koppeling

De vaste publieke OAuth-client-ID van deze implementatie is `chatgpt-hostinger-manager-plus`. MCP-resource: `https://ambient-red-salmon-75.hostingersite.com/mcp`. OAuth-discovery: `/.well-known/oauth-authorization-server`; protected-resource metadata: `/.well-known/oauth-protected-resource/mcp`.

Configureer de eigen ChatGPT MCP-plugin/app tegen deze resource met OAuth authorization code + PKCE S256. De login is beperkt tot de numerieke GitHub-ID in `HMP_ALLOWED_GITHUB_IDS`. De OAuth-toestemmingspagina vraagt alleen de hosting-scopes die deze app aanbiedt. Bestandsacties houden hun afzonderlijke plan- en goedkeuringsstappen.

## Bestaande gatewaymodus

`central-gateway-read-only` en de oude gateway-code zijn apart gehouden voor compatibiliteit. Ze horen niet bij de directe Hostinger-route en hoeven daarvoor niet te worden ingezet. Schakel Cloudflare niet in voor deze OAuth-configuratie.

## Productiekandidaat: eerst acceptatie, dan uitrol

De bestaande Red-app blijft op de huidige werkende versie totdat een
afzonderlijk goedgekeurde release en rollback gereed zijn. De optionele
officiële engine vereist Node.js 24 of hoger. Hostinger ondersteunt Node.js
24 op Web/Cloud-plannen; dit bewijst niet dat de huidige app al op 24 draait.
Controleer de bestaande websitecapaciteit per hostingorder voordat een
aparte worker wordt aangemaakt. Zet nooit een bestaande WordPress-site om
naar Node.js. Gebruik een afzonderlijke workerwebsite per hostingaccount,
met HTTPS en een aparte private state-directory buiten public_html en de
beheerde hbuilds/nodejs-buildmappen. Hostinger kan die buildmappen vervangen
bij een deployment. Bevestig het werkelijke runtime-account, dezelfde
filesystem-device, private rechten en markerpersistentie na gecontroleerde
herstart. Behoud de standaard preflight-only modus zolang de exclusieve
writer-lease, eigenaarstoestemming en rollback niet daadwerkelijk bewezen
zijn. Zie OFFICIAL-INTEGRATION.md voor de volledige acceptatievoorwaarden.

Officiële documentatie:
https://www.hostinger.com/support/how-to-deploy-a-nodejs-website-in-hostinger/
https://www.hostinger.com/support/hostinger-node-js-limits-for-web-and-cloud-plans/

## Lokale controles

Voer vanuit deze map uit:

```sh
npm ci --ignore-scripts
npm run build
npm test
```

Tests gebruiken synthetische accounts, tokens en gegevens. Live OAuth, Hostinger API-toegang, duurzame bestandsopslag en de daadwerkelijke ChatGPT-pluginverbinding moeten daarnaast op Red afzonderlijk worden gecontroleerd.
