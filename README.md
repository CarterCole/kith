![KITH](.github/banner.png)

# Kith: universal identity and authorization

> Working name. A spec, a protocol, and implementations: Rust core, hub and CLI; JS/TS
> for browser and Node; Python.

- **One root identity per person.** It is a self-certifying `did:kith` backed by a
  signed key event log.
- **Controlled by a policy over many signers.** Passkeys, hardware keys, Ethereum
  wallets (including contract wallets through EIP-1271), Bitcoin (planned), SSH keys,
  GPG keys (specified, not yet implemented), and software keys. Interoperability is a
  goal: keys you already have, standard formats on the wire
  ([spec](spec/README.md#interoperability)). Different levels need different quorums,
  for example "2 of my 3 passkeys to add a device, and my cold recovery keys to rotate".
- **Keys cascade.** identity → devices → session keys → optional delegation to someone
  else.
- **Log in with anything.** A device session chain, a signed challenge (SIWE-style), a
  passkey, TOTP step-up. The hub turns the evidence into a normal JWT with `aal` and
  `amr` claims.
- **2FA only where it matters.** Sign in once with one factor. A policy that says
  `principal.aal >= 2` makes just that permission ask for more: the API answers with an
  RFC 9470 step-up challenge, and the hub asks only for the missing factor, a one-time
  code or a passkey with PIN, adding it to the session you have. Set up the
  authenticator app on the hub's account page (`/whoami`) by scanning a QR code.
- **"Sign in with Kith" for existing apps.** The hub is a standard OpenID Connect
  provider: code flow with PKCE, username-less passkey login, SSO, step-up through
  `acr_values`, and pairwise subjects. With `--signup`, people can create an account in
  the browser with a passkey, or by signing in with a provider first.
- **Work as a score.** An account can show it cost compute: a nonce whose hash with the
  DID has many leading zero bits. Tokens carry the count as `work`, which policies can
  use (`principal.work >= 24`). `kith work` mines from a terminal.
- **Aliases.** Public ones are proved in both directions and resolve through WebFinger,
  DNS or did:web back-links; the CLI pins them as local names. Private ones are
  unlinkable until you choose to prove the link.
- **Authorization** uses Cedar policies with explicit, nested and dynamic groups and
  roles. Dynamic groups are defined by propositions. Resources can sit in a hierarchy
  (`resource in Folder::"finance"`), and values can be addresses, decimals, times and
  references to other entities. A role can be assumable, held only by a session that
  asks for it; one without that setting, such as `god`, never is. It plugs into
  GraphQL at the root, field and row level in JS and Python.
- **Crypto-enforced sharing** uses skip-ratchet group keys, WNFS style, sealed to
  device keys. It covers data that lives on untrusted storage.
- **Policies as a content-addressed DAG.**
  - The bundle is stored as IPFS-compatible blocks with indexes, and the org's KEL
    commits to the root.
  - A session that reads one GraphQL field fetches only that field's policies,
    from anyone. It can prove nothing was left out.
- **Pushed revocations with provable freshness.** A signed, hash-chained revocation
  list plus heartbeats that embed a drand or NIST beacon.
  - Each verifier sets how long it can go between syncs: fresh, then degraded, then
    it fails closed.
  - Policies can demand a fresher view, for example payments under 60 s.
  - OpenTimestamps anchors the history to Bitcoin.

Start with [`spec/`](spec/README.md). Then read [prior art](docs/prior-art.md),
[passports](docs/passports.md), and the [roadmap](docs/roadmap.md).

## Install

On a Mac, or on Linux with Homebrew:

```bash
brew install cartercole/tap/kith
```

On Debian 12+ or Ubuntu 22.04+ (x86-64 or ARM64), from the apt repository at
[apt.cartercole.net](https://apt.cartercole.net). The first line adds the repository
and its signing key; after that `apt upgrade` keeps kith current:

```bash
sudo curl -fsSLo /etc/apt/sources.list.d/cartercole.sources https://apt.cartercole.net/cartercole.sources
sudo apt update && sudo apt install kith
```

On Windows 10 or 11, in PowerShell: download the latest release's .zip and put
`kith.exe` in your user's programs folder. The last line adds that folder to your PATH
once; open a new terminal after it.

```powershell
$a = (Invoke-RestMethod https://api.github.com/repos/CarterCole/kith/releases/latest).assets | Where-Object name -like '*windows-msvc.zip'
Invoke-WebRequest $a.browser_download_url -OutFile $env:TEMP\kith.zip
Expand-Archive $env:TEMP\kith.zip $env:TEMP\kith -Force
$dir = "$env:LOCALAPPDATA\Programs\kith"; New-Item -ItemType Directory -Force $dir | Out-Null
Copy-Item $env:TEMP\kith\*\kith.exe $dir -Force
[Environment]::SetEnvironmentVariable('Path', [Environment]::GetEnvironmentVariable('Path', 'User') + ";$dir", 'User')
```

Windows has no keychain backend yet: keys are kept in `%USERPROFILE%\.kith` as files.
With `--tpm`, `kith device join` and `kith keys new-manage` make the key in the PC's TPM
2.0 instead, and the file holds only an encrypted blob of it that no other machine can
use. The session and exchange keys stay in the file. Commands are the same as everywhere
else.

Each release also carries the .deb files, archives for macOS and Linux on ARM64 and
x86-64, and a .zip for Windows on x86-64. To build it yourself you need a recent stable Rust:
`cargo install --path crates/kith-cli`.

## Try it

```bash
scripts/demo.sh        # hub + JS API + Python API, CLI logins, TOTP step-up, delegation, browser passkey
scripts/cli-flows.sh   # devices, passkeys, aliases, delegation, revocation, TOTP co-signed recovery
scripts/oidc-demo.sh   # real Chrome + virtual passkey: enroll from the browser, OIDC sign-in, SSO, step-up, logout
scripts/policy-dag-demo.sh  # org publishes a policy DAG, provable slices, revocation push, drand-verified freshness
scripts/test-all.sh    # unit tests (Rust, JS, Python) incl. shared conformance vectors; CI runs it too
```

You need a recent stable Rust, Node 23.6+ (it runs TypeScript directly) and uv. The demo
waits for fresh TOTP windows, so it takes about a minute. The OIDC demo drives your
installed Google Chrome headlessly.

## Use it

**Terminal**

```bash
kith init --hub https://hub.example          # root identity + this device + 2-of-3 recovery keys
                                             # macOS: keys in the login keychain, this device's key in the Secure Enclave
kith init --keystore file                    # or a plaintext identity.json (the default on Linux)
kith keys list && kith keys migrate          # where each key lives; move a file-backed home into the keychain
kith device add --name phone --kind passkey --out phone.json
kith device add --name build-bot --kind agent --out bot.json   # a non-human key: aal 1, session cap only
kith agent key --out child.key               # a swarm: each child process makes its own key (prints the public half)…
kith --home bot agent certify --key "$PUB" --label worker-7   # …the agent device signs a grant naming it and a label: no key log event
kith agent login --key child.key --grant "$GRANT" --hub https://hub.example   # …and the child signs in; its token has inst: worker-7
kith agent sign --key child.key --grant "$GRANT" --context zeroflip/msg   # …and signs with its key; its token is bound to that key
kith device join --hub https://hub.example   # join an identity made in the browser: approve this machine there
                                             # (phones join by the QR code on the hub's account page)
kith manage set 2 passkey mac phone --recovery-key kith-recovery-key.json   # who approves new devices
kith device approve <link>                   # approve with the manage keys here; claims a terminal's request first
kith login --aud api://invoices --totp 123456
kith login --aud api://invoices --role break-glass   # an assumable role, for its max_age
curl -H "authorization: Bearer $(kith token --aud api://invoices)" https://api.example/graphql …
printf '%s' "$CMD" | kith sign --session --context zeroflip/msg   # kith-sign/v1, by the session key: prints x, sig, grant
kith token zeroflip --bound                  # a token whose cnf.jkt names that same session key
kith alias new gaming && kith alias prove gaming --aud https://shop.example
kith delegate --to did:kith:… --action 'Query.*'
kith rotate --revoke-devices                 # recovery keys (or paper key + TOTP co-signer)
kith device join --hub https://hub.example --tpm     # this device's key in the TPM (Windows, or Linux built with --features tpm)
kith keys new-manage --tpm                   # a manage key in the TPM, behind a PIN; prints its did:key
kith rotate --manage did:key:zDn… --manage laptop --manage-threshold 1   # where the recovery keys are: either may manage
kith hub serve --bundle bundle.json --clients clients.json   # run a hub (+ OIDC clients)
kith hub serve --upstreams upstreams.json    # also accept "Sign in with Telegram" or Discord (spec §7.8)
kith hub serve --registration-token "$TOKEN" # let apps register themselves (RFC 7591)
kith hub serve --signup                      # let anyone create an account at /signup (a passkey)
                                             # /whoami: sign in with that passkey, see your identity
kith work --bits 24                          # spend compute on your identity; the hub records the best proof
kith hub serve --admin-token "$TOKEN"        # /v1/admin/…: identities, sessions, consent, clients, the bundle in force
kith hub serve --behind-proxy --cloudfront-secret "$SECRET"   # behind CloudFront: rate limits per visitor, not per edge
kith hub serve --telemetry --otlp-endpoint http://localhost:4318   # OpenTelemetry traces, metrics, logs (docs/telemetry.md)
kith bundle check bundle.json                # before deploying: keys written twice, unknown members, missing sets
kith bundle edit bundle.json --people people.json   # edit it in your browser, on this machine; save, commit, deploy
kith alias link 'https://oauth.telegram.org#<your id>'   # let that Telegram account sign in as you
                                             # apps asking for scope linked_account get a signed attestation of it
kith name add ada mailto:ada@acme.test       # follow her WebFinger (or DNS) back-link, check her KEL links it, pin it
kith delegate --to ada --action 'Query.*'    # a name works wherever a DID does
kith resolve https://acme.test               # just look: both directions checked, and exactly one root must pass
kith name check                              # re-resolve pinned names; report any that moved or became ambiguous
kith passkey enroll                          # create a passkey in your browser; compare its fingerprint, answer y
kith passkey enroll --name iphone --qr       # or on your phone: scan the QR code the terminal shows
kith totp reset [--code 123456]              # forget the authenticator (a current code, or a passkey sign-in)
kith contact add ada@example.com             # the hub sends a code; private unless you publish it
kith contact confirm ada@example.com 123456  # apps with scope email (or phone) get it, with a signed attestation
kith contact publish ada@example.com         # anyone can `kith contact lookup` it; `unpublish` withdraws
kith domain records example.com              # what to publish: a TXT record, a CNAME or an HTML file that names your DID
kith domain verify example.com [--method txt|cname|html]   # the hub looks; you now hold dns:example.com (scope `domain`)
kith domain attest example.com --did acme    # ask any hub to look for a DID's proof (an org's too) and sign what it saw
kith namespace add ada@example.com --to ada  # a domain you hold gives out a name; the hub answers WebFinger for it
kith alias link mailto:ada@example.com       # she links it too, and then it resolves (both sides must agree)
kith finger ada@example.com                  # find it through the hub's WebFinger, then check her log links it back
                                             # apps send her to the hub with login_hint=ada@example.com (email first)
kith whoami --full                           # your log, devices, sessions and recovery state; the paper keys this machine holds
curl https://hub.example/v1/profile/did:kith:…   # the public view: what the log makes public, no token
kith hub serve --email-from no-reply@example.com --sms-from +15555550199   # send codes with SES and End User Messaging (build with --features aws)
kith hub serve --email-from no-reply@example.com --magic-links             # the login page can also email a one-use sign-in link to a verified address
```

**Any existing app, through OpenID Connect** ([spec](spec/07-oidc.md))

Register the app in `clients.json`, then point it at the hub's discovery URL,
`https://id.example.com/.well-known/openid-configuration`. Users sign in with a passkey.
The app receives an RS256 ID token with `sub`, `email`, `groups`, `roles` and
`acr=urn:kith:acr:aal2`, plus a Kith access token for your APIs. An app that reads a
claim of its own, such as DigitalOcean's `team_role`, gets it from that client's `claims`
in `clients.json`, which maps Kith roles or groups to the app's names
([spec §7.2.2](spec/07-oidc.md)).

```ts
import * as oidc from "openid-client";   // or Auth.js, Django allauth, oauth2-proxy, Grafana…
const config = await oidc.discovery(new URL("https://id.example.com"), "demo-rp");
```

**Browser**

```ts
import { KithClient } from "@kith/auth/client";
const kith = new KithClient({ hub: "https://hub.example", rpId: "example.com" });
await kith.loginWithPasskey({ did, deviceId, audience: "api://invoices" });
const res = await kith.fetch("api://invoices", "/graphql", { method: "POST", body });
```

**GraphQL server, Node** (Yoga, Apollo, Envelop, anything on graphql-js)

```ts
import { Engine, createVerifier, kithGraphQL, kithContextFactory, stepUpRequired } from "@kith/auth";
kithGraphQL(schema, { engine: new Engine(bundle) });   // root fields default-deny, @auth rows and fields
createYoga({ schema, context: kithContextFactory(createVerifier({ issuer: HUB, audience: "api://invoices" })) });

// In the app: a field that needs a stronger sign-in says so (spec §4.3.2)
const level = stepUpRequired(result.errors?.[0]);      // 2, 3 or null
if (level) location.assign(authorizeUrl + "&acr_values=urn:kith:acr:aal" + level);
```

**GraphQL server, Python** (Ariadne, Graphene, anything that takes graphql-core middleware)

```python
from kith import Engine, Verifier
from kith.graphql import KithMiddleware
GraphQL(schema, context_value=…, http_handler=GraphQLHTTPHandler(middleware=[KithMiddleware(Engine(bundle))]))
```

**Rust**

```rust
use kith_core::{token::verify_access_token, authz::{typed, Engine, EntityRef, Principal, Resource}};
let claims = verify_access_token(tok, &jwks, HUB, "api://invoices", now())?;
let ok = engine.authorize(&principal, "Query.invoices", &Resource::new("Operation", "Query.invoices"), &ctx)?.allowed;
// Denied, but would a stronger sign-in help? Some(2) or Some(3): answer with RFC 9470
let level = engine.step_up(&principal, "Query.export", &Resource::new("Operation", "Query.export"), &ctx)?;

// A resource in a hierarchy, and a typed value in the context (spec §4.2.1, §4.2.2)
let mut doc = Resource::new("Document", "d1");
doc.parents.push(EntityRef::new("Folder", "finance"));
let ok = engine.authorize(&principal, "Document.read", &doc, &json!({ "sourceIp": typed::ip("10.1.2.3") }))?.allowed;
```

**Policy slices and revocations** ([spec §8](spec/08-policy-dag.md))

```bash
kith policy publish bundle.json              # as the org: DAG blocks up, root into the org's KEL
kith hub serve --org acme=did:kith:…         # /orgs/acme: members see the org; its god role drafts policy changes
kith org approve https://hub.example/orgs/acme/drafts/<id>   # as the org: rebuild, review and sign a draft
kith org register --name acme --note "…"   # as the org: ask the hub to name it (no --org needed)
kith org queue                               # the hub's admin role: requests with evidence and checks (or /admin/orgs)
kith org authorize <id>                      # the admin role: name the org; `kith org reject <id> --reason …`
kith policy add-revoker                      # let the hub sign heartbeats (a revoke-only device)
kith policy slice --org did:kith:… --action Query.invoices   # just that field, checked against the KEL
kith policy why --org did:kith:… --principal did:kith:ada…   # who signed for her roles, and why she has each
kith revoke member did:kith:ada… Group::finance              # pushed, signed, hash-chained
kith revocations --org did:kith:… --max-staleness 86400      # "I sync once a day"
kith anchor stamp --out root.ots             # OpenTimestamps: existed by Bitcoin block N
kith encrypt --to did:key:z6LS… --context crawl/batch --file rec.txt   # seal to a device exchange key (kith-encrypt/v1)
kith decrypt --context crawl/batch --file box.json --out rec.txt   # open with this device's exchange key
```

```ts
import { loadSlice, gatewayBlocks, Follower, HubFeed, Verifiers, authorize } from "@kith/auth";
const slice = await loadSlice(gatewayBlocks("https://ipfs.io"), root, { kind: "actions", actions: ["Query.invoices"] });
const feed = new HubFeed(HUB, org, new Follower(org.did, through, { fresh_for: 60, max_staleness: 900, require_beacon: true }), await Verifiers.create());
await feed.sync(); feed.listen();
authorize(slice, feed.follower, { principal, jti, action: "Query.invoices", resource }, Date.now() / 1000 | 0);
```

**Policies** ([example bundle](examples/policy/bundle.template.json))

```cedar
// dynamic role: finance members, but only on AAL2+ sessions
//   "billing-admin": { "rule": "principal in Group::\"finance\" && principal in Group::\"strong-auth\"" }
permit(principal in Role::"billing-admin", action == Action::"Mutation.payInvoice", resource)
  when { context has amount && context.amount < 10000 };
permit(principal, action == Action::"Invoice.read", resource)
  when { principal has email && resource has ownerEmail && resource.ownerEmail == principal.email };
forbid(principal, action, resource) when { context has actor && context.operationType == "mutation" };
// assumable: held only by a session that asks for it ("kith login --role break-glass")
//   "break-glass": { "assume": { "members": ["group:oncall"], "max_age": 600 } }
// a role without "assume", such as "god", is never assumed
permit(principal in Role::"break-glass", action == Action::"Mutation.deleteInvoice", resource);
// only this permission needs 2FA: a weaker session is asked to step up (spec §4.3.2)
permit(principal in Role::"billing-reader", action == Action::"Query.export", resource)
  when { principal has aal && principal.aal >= 2 };
// a folder and everything the request says is in it, from the office network only
permit(principal in Role::"billing-reader", action == Action::"Document.read", resource in Folder::"finance")
  when { context has sourceIp && context.sourceIp.isInRange(ip("10.0.0.0/8")) };
```

## Layout

| Path | What |
|------|------|
| `spec/` | Normative spec and [conformance vectors](spec/test-vectors/) |
| `crates/kith-core` | Keys, WebAuthn, signer policies, KEL, aliases, JWS, sessions, agent instances and delegation, access tokens and their session-key binding, framed signatures (`kith-sign/v1`), TOTP, Cedar authz, bundle file checks, verified-domain proofs, vault, policy DAG, revocations, beacons (drand, NIST 2.0), OpenTimestamps |
| `crates/kith-hub` | Reference hub: KEL registry, challenge login, token exchange, TOTP, co-signer, verified email, phone and domain contacts (TXT, CNAME or HTML-file proof, witnessed by any hub), OpenID Connect provider with email-first or passkey login (or a phone's passkey, by QR code), step-up and enrollment pages, an account page that sets up an authenticator app, public profile and `whoami` views, names in a verified domain with WebFinger, org pages with policy drafts for the org's keys to sign, org registration through an operator's queue, SQLite state store, rate limits, admin API, block store and IPFS-gateway route, revocation feeds and heartbeats |
| `crates/kith-cli` | `kith` binary, including the local bundle editor (`kith bundle edit`), `kith agent` for instances of an agent device, and `kith sign` with `kith token --bound` for messages signed by a session key |
| `packages/js` | `@kith/auth`: verifier, Cedar engine (wasm), GraphQL middleware, browser client, policy DAG slices, revocation follower, beacon verifiers |
| `packages/python` | `kith-auth`: verifier, Cedar engine (cedarpy), graphql-core middleware |
| `examples/` | Shared policy bundle, GraphQL schema and data used by every example and test |
| `packaging/` | Release archives (`archive.sh`) and the Homebrew formula (`homebrew/formula.sh`), which [the release workflow](.github/workflows/release.yml) publishes on a tag |

**Status:** a draft spec with a working reference implementation. It is not production
ready. On Linux the CLI stores keys in plaintext (macOS uses the keychain and Secure
Enclave), and the hub has no TLS of its own. See
[the roadmap](docs/roadmap.md#known-gaps-in-the-reference-code-not-production-ready).

Licensed under the [Apache License 2.0](LICENSE). To report a security problem, see
[`SECURITY.md`](SECURITY.md).
