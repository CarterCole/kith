# Changelog

Kith is a draft. The format will change until v1, so entries record what changed in
behaviour, not a promise about compatibility. Versions follow the workspace version in
`Cargo.toml`.

## Unreleased

_Next release: 0.9.0. Releases are automatic now: a push to main that raises the version in `Cargo.toml` tags it and runs the whole release, crates.io included._

### Changed

- **Published on crates.io.** `kith-core`, `kith-hub` and `kith-cli` carry the metadata
  and path-dependency versions crates.io needs, and the release workflow publishes them
  after the GitHub release. Install with `cargo install kith-cli`.

### Added

- **Keys in a TPM 2.0 on Windows** (spec §1.3.3). `kith device join --tpm`, `kith init
  --tpm` and `kith keys new-manage --tpm` now work in every Windows build, through the
  system's own TPM provider, with no feature flag and no administrator rights.
  `identity.json` keeps only the TPM's encrypted blob, and Windows keeps no copy.
- **Tokens bound to the session key** (spec §3.5.1). An access token from a session
  login now carries `cnf.jkt`, the RFC 7638 thumbprint of the session key that signed
  in, and ends no later than that key's grant. Delegated logins are not bound.
  `kith token <aud> --bound` prints a token bound to the CLI's current session key, and
  the audience can now be given without `--aud`. `AccessClaims::check_bound` checks the
  binding in Rust.
- **`kith sign`** (spec §3.6). Signs stdin (or `--file`) framed as
  `kith-sign/v1\n<context>\n<payload>`, with the device key or, with `--session`, the
  session key, and prints JSON: for a session key its raw key `x`, thumbprint `jkt`,
  grant and `sig`. An agent instance signs with `kith agent sign --key --grant`, and the
  token `kith agent login` prints is bound to its key. `kith_core::signing` frames and
  verifies.
- **Discord sign-in and server roles** (spec §7.8.1). Upstreams take `"protocol":
  "oauth2"` for providers with no ID token: the hub runs the code flow with PKCE and
  reads the account from `userinfo_endpoint`. `Upstream::discord(client_id, secret,
  guild)` is the preset. With `discord_guild`, the hub also reads the account's
  membership and roles in that server as `discord_member` and `discord_roles`, which
  group rules can match on; no claim map can set them. With `remember: true` the hub
  keeps what it last verified for a linked account and adds it to that identity's
  tokens however it signs in.
- **Link and unlink from the account page.** `/whoami` lists the hub's providers and
  links one with `POST /whoami/link/{id}` (device session, the hub's own `Origin`); `POST
  /v1/account/unlink` removes a hub-kept link with its remembered attributes and ends
  the sessions that came through it. One account per provider per identity; an account
  linked to another identity is refused (409).
- **`kith encrypt` and `kith decrypt`** (`kith-encrypt/v1`). Seals stdin (or `--file`) to a
  device's X25519 exchange key (its `xkey` did:key), with `--context` bound as AAD, and
  prints a JSON box. `kith decrypt --context <ctx>` opens it with this machine's exchange
  key and refuses a box sealed in another context; `--out` writes the plaintext with
  mode 0600. The box is anonymous: anyone can seal to a public key, so it says nothing
  about who sent it. Sign the payload with `kith sign` when the reader needs that.

## 0.8.0 (2026-12-13)

### Added

- **Email from the account page** (spec §7.8.2, §7.11). `/whoami` adds and verifies an
  email address with a code, removes it, checks a stale one again, and, from a device
  with the `alias` cap, publishes it so the email step on the login page finds the
  account. The contact routes (`/v1/contacts…`) now take the hub session when there is no
  bearer token; a change made that way must carry the hub's own `Origin`. Apps granted
  the `email` scope get the address in the ID token as before.

- **Windows.** Each release has `kith-<version>-x86_64-pc-windows-msvc.zip` with
  `kith.exe`; the README shows how to install it from PowerShell. The CLI keeps its home
  in `%USERPROFILE%\.kith` when `HOME` is not set, opens links with the URL protocol
  handler, and names a joined Windows computer `windows`. Keys are stored as files: there
  is no Windows keychain backend yet. CI builds the CLI on Windows, runs clippy and the
  core library's tests there.

## 0.7.0 (2026-12-10)

### Added

- **Email-first sign-in** (spec §7.4.1). The login page opens with "Email or Kith
  identity" and Continue, beside the passkey button. `POST /oauth/login/identify` finds
  the account from what anyone can already look up: a DID the hub serves, a name in a
  verified domain both sides agree on, or a published email or phone number; anything
  else is `404`. Apps may send `login_hint` to fill it in; a hub session of another
  identity is then not reused (`prompt=none` answers `login_required`). WebFinger answers
  for names now include the hub as the OpenID issuer (`http://openid.net/specs/connect/1.0/issuer`),
  so an app that has only `ada@example.com` can find where to send her.
- **The passkey prompt after the email step offers only that account's passkeys.** The
  hub remembers the credential id the browser sends with a passkey that verified (on the
  login, account, phone and join pages), at enrollment and at sign-up, at most 20 per
  identity, and answers those of devices still active in the log as `credentials` from
  `/oauth/login/identify` and in the `login_hint` page data. The page uses them for
  `allowCredentials`, and falls back to every passkey if that prompt fails.
- **Registering an org** (spec §8.6.2). An identity asks its hub to name it as an org:
  `kith org register --name acme`, run in the org's home, files `POST /v1/org-requests`
  under the org's own sign-in, which proves control. The hub's admin role works a queue:
  `GET /v1/admin/org-requests` lists each request with what the hub knows about the
  identity (devices, manage policy, proved domains, contacts, work, policy root) and
  advisory checks (`kel`, `name`, `domain`, `manage`, `policy`), and `…/approve` or
  `…/reject {reason}` decides it. `kith org queue`, `authorize` and `reject` do the same
  from a terminal, and `/admin/orgs` is the page, which works from the hub session of an
  identity in the admin role at AAL 2 or more; a change made that way must carry the
  hub's own `Origin`.
- An approved org gets what an `--org NAME=DID` one has: `/orgs/{name}`, `/v1/orgs` and
  drafts. `GET /v1/admin/orgs` lists named orgs; `DELETE /v1/admin/orgs/{name}` takes a
  registered name back (a configured one is `409`).
- `GET /v1/profile/{did}` has `org`: `{name, source, approved, page}` when the hub names
  the identity as an org, configured or registered. Other services read it to tell an
  org the hub vouches for from any other identity.
- An org's own `GET /v1/org-requests` and `GET, DELETE /v1/org-requests/{id}` (`kith org
  requests`, `kith org withdraw`). Names are 1 to 64 lowercase letters, digits, `-` and
  `_`; an identity has one pending request and one name; a hub holds at most 100 pending
  requests, and filing is rate-limited per address.
- **OpenTelemetry export** (`docs/telemetry.md`), off by default. `kith hub serve
  --telemetry` sends traces, metrics and logs over OTLP/HTTP: a server span per request
  that continues the caller's `traceparent`, a span per SQLite access inside it, client
  spans that send `traceparent` on outbound calls, `http.server.request.duration`,
  `kith.hub.token.requests` and `kith.hub.kel.appends`, and the hub's stderr lines and
  500s as log records with the full error chain. With `KITH_TELEMETRY=1` the command line
  makes one trace per command and sends its `traceparent` to the hub. No keys, tokens,
  codes, paths or query strings are exported.

## 0.6.0 (2026-12-01)

### Added

- **Agent instances** (spec §3.2.1). One agent device certifies short-lived keys that other
  processes made, so a swarm of agents runs under one identity without a key log event
  for each. A child makes its own key (`kith agent key`), the parent signs a grant for it
  with a label (`kith agent certify --label`, from an agent device only) and the child
  signs in with the key and the grant (`kith agent login`, no home needed). Core:
  `session::certify_child`, `SessionKey::from_grant`, `session::check_instance_label`.
- **`inst`**, an optional grant claim: the label, 1 to 64 characters of `A-Z a-z 0-9 . _ :
  -`, signed by the parent. A verifier refuses a grant, and a resource server a token,
  with an `inst` that is anything else. It reaches the hub's access token (and the
  delegated token of a delegation an instance signed) and Cedar as `principal.inst`, and
  `GET /v1/whoami`. It is additive: verifiers that don't know it ignore it, and a grant
  without it is still a device's own session. Rust, JS and Python accept and expose it
  (`tokens.json` has the cases). Certifying from JS or Python is not there yet.
- An instance's grant is capped like any other (a day, AAL 1 for an agent device); only a
  device with the `session` cap certifies; a child cannot certify another; revoking the
  parent device ends every child at once.

## 0.5.0 (2026-11-26)

### Added

- **Org pages and drafts** (spec §8.6.1). `kith hub serve --org NAME=DID` gives an org a
  page at `/orgs/NAME` for its members: its devices, manage policy and whole policy,
  read back from the signed root. The org's `god` role edits groups, roles and policies
  there and saves a draft, which nothing serves until `kith org approve <link>`, run
  where a manage key is, rebuilds its root, shows the changes and signs it.
- `pdag::bundle_of` reads a whole policy back from its root, and
  `bundle::changes` lists what differs between two bundles.

## 0.4.0 (2026-11-26)

### Added

- **Keys in a TPM 2.0** (spec §1.3.3), on Linux with `--features tpm`. `kith device join
  --tpm` (and `kith init --tpm`) make the device key in the TPM; `kith keys new-manage
  --tpm` makes a manage key there behind a PIN, which the TPM's lockout guards.
  `identity.json` keeps only the TPM's encrypted blob.
- **Manage keys on several machines** (spec §1.3.3, §1.5). The CLI signs as manage with
  every key it holds that the policy names, its own device key included, and takes the
  log from the hub first. `kith rotate --manage <signer>… --manage-threshold N` names the
  new manage policy instead of making a software key.
- **A terminal claims a join request** (spec §7.13). `POST /v1/join/{id}/claim` takes a
  hub access token as well as a browser session, and `kith device approve` claims a
  request nobody has claimed yet, so an identity made with `kith init` can add devices.

- **Verified domains** (spec §7.8.3). An identity or an org proves it controls a domain
  with a TXT record, a CNAME or an HTML file that names its DID (`kith domain
  records|verify|attest`). Any hub can witness the proof for any DID and sign what it saw
  (`GET /v1/domains/attest`). A verified domain is a `dns:` contact, released to apps with
  the `domain` scope as an attestation.
- **Names in a verified domain** (spec §7.8.4). Whoever holds `dns:example.com` gives out
  `ada@example.com` (`kith namespace add|remove|list`) and the hub answers WebFinger for
  it. It resolves only when the root's own log links the alias too; `kith finger` does
  both lookups.
- **Profile and whoami** (spec §7.14). `GET /v1/profile/{did}` (public) and
  `GET /v1/whoami` (a hub token) show an identity's log with who signed each event, its
  devices and its recovery history; `whoami` adds the caller's sessions, TOTP and
  co-signer. `kith whoami --full` adds the keys this machine holds and whether its
  recovery policy hashes to `next`.
- **Linux packages.** Each release attaches a .deb per Linux archive (x86-64 and ARM64),
  and apt.cartercole.net serves them: `sudo apt install kith` after the README's setup.
- **Agent devices** (spec §1.3.3, §2.5). A new device kind, `agent`, for a key held by an
  AI agent, a service or a CI job. It is always AAL1 and may hold only the `session`
  capability, which the key log enforces at enrollment. Its logins carry `amr: agent`
  next to `swk`, so a policy can require or exclude agents. `kith device add --kind
  agent` enrolls one.
- **Sign in with your phone** (spec §7.15). The login page and the signed-out account
  page show a QR code. A phone that scans it signs in there with its passkey, after
  being shown the app and the computer's browser and address; the computer finishes the
  sign-in with a secret only it holds. The session is the phone's device, capped at
  AAL2, so an app that asks for AAL3 isn't offered it.
- **The visitor's address behind CloudFront** (spec §7.9). With `--cloudfront-secret`
  (`KITH_CLOUDFRONT_SECRET`), a request that carries that secret in the
  `Kith-Origin-Secret` origin header takes its address from `CloudFront-Viewer-Address`.
  Rate limits then count visitors rather than CloudFront edges, and the phone sign-in
  page shows the computer's own address. A request without the secret, such as one
  sent straight to the origin, can't choose its address.

### Changed

- **A one-time code alone no longer signs in** (spec §2.3). `/oauth/login` and
  `/v1/auth/verify` used to start a session for a `totp` factor by itself, which made a
  six-digit code and a public DID enough to get in, given time to guess. A code is now
  checked only after another factor of the same request has verified; sent alone it is
  refused without being checked or spent. Sessions and refresh tokens an earlier hub
  issued for a code alone are refused. In a token that used a code, `otp` now follows
  the other methods in `amr`.
- **The admin role needs a strong sign-in** (spec §7.10). A hub token in the admin role
  opens `/v1/admin/…` only at `aal` 2 or more, whatever level the bundle gives the role
  at. The admin token is unchanged.
- **Rate limits count an IPv6 client by its /64** (spec §7.9), not by each address: one
  subscriber usually holds a whole /64 and could otherwise get a fresh budget from every
  address in it. An IPv4 address mapped into IPv6 counts as the IPv4 address. The phone
  sign-in page still shows the full address.

### Fixed

- **Step-up with a one-time code** (spec §2.3, §7.3.1). Adding a code to a session that
  already rests on a passkey counts the session as the other factor; the rule that a
  code alone does not sign in had refused it.
- **Builds with `--features aws`** compile again: the SES and SMS sender now refuses a
  domain contact, which is proved by DNS and never sent a code.
- **Browser apps can redeem their code** (spec §7.1.1). The token and userinfo endpoints
  answer CORS, and its preflight, for the origin of any registered redirect URI, so a
  single-page app's `fetch` to `/oauth/token` is no longer blocked. Discovery and JWKS
  allow any origin. Other paths still answer no CORS.

## 0.3.0 (2026-11-11)

### Added

- **Joining devices** (spec §7.13). `kith device join --hub …` makes this machine's key
  (in the Secure Enclave when there is one) and prints a link and a QR code; a browser
  signed in to the hub claims it, and the terminal checks the event the hub built before
  it signs. The account page's "Add a device" shows a QR code for a phone, which makes
  its own passkey there. Manage signers approve in the browser, or with
  `kith device approve`, until the manage policy is met; then the hub appends the event.
- **`kith manage set`** replaces the manage policy with a rotation signed by the recovery
  key from browser sign-up (its file, or `--recovery-words`), for example 2 of a passkey,
  a Mac and a phone, and saves a new recovery key in the same format. `kith manage show`
  lists the signers by device name.
- **Browser sign-up** (spec §7.11, `--signup`): a passkey and a recovery key the browser
  makes, or derives from secret words, create an identity the hub holds no key for. A
  provider account that no identity links can sign up the same way and is linked to it.
- **Work** (spec §7.12): `kith work` and the sign-up page spend compute on an identity,
  and tokens carry the best proof as `work`.
- `GET /login` redirects to the account page, `/whoami`, instead of answering 404.
- **`kith bundle check`** (spec §4.1.1) refuses a bundle file that a loader would quietly
  misread: a key written twice, an unknown member such as `"rols"`, a `group:` or `role:`
  member that names no set, or a policy or rule that does not parse. It warns about
  likely mistakes. `kith_core::bundle::check` is the library form.
- **`kith bundle edit`**: a local browser editor for a bundle file kept in git, with
  organizations (`org:` groups), roles by site, groups, people and raw JSON. It shows
  each person's groups and roles as the draft stands, saves only a file that passes the
  check, and renames it into place. Loopback only, behind a per-run token.
- **`GET /v1/admin/identities`** lists every identity with its contacts, devices, last
  sign-in and standing groups and roles. `GET /v1/admin/stats` gains `bundle`: which
  bundle file is in force, and why a newer one is not.
- Spec §7.2.1 drafts how an app asks to be admitted and waits for the operator.

### Changed

- **A bundle file that fails to load leaves the last good one in force** (spec §7.9).
  Before, a half-written or invalid file made every sign-in fail until it was fixed.
  The hub logs the error and reports it in the stats; at startup a bad file still stops
  it. A file is now read again when its length changes as well as its modification time.

## 0.2.0 (2026-11-08)

### Security (November 2026 review)

Each fix has a test that failed before it. The findings still open are listed under
"Known gaps" in [`docs/roadmap.md`](docs/roadmap.md).

- **Challenge login.** The CLI signs only a well-formed sign-in challenge for its own DID
  (spec §2.3). Before, a hub could send a grant's signing input as the "challenge" and
  get a device-signed grant for a key it held. Grants now live at most 24 hours (§3.2).
- **Delegated token exchange honours the org's revocations.** The delegator's revoked
  device, and a revoked actor or actor device, are refused, and the token's `dev` names
  the delegator's device (§3.4). Followers deny a revoked actor (`revoked:actor`).
- **`member` revocations need the manage policy**, and a follower allows only what is
  also allowed with every membership in place (§8.7, §8.9). Before, a revoke-only key
  could drop someone from `Group::suspended` and turn off a forbid on it.

### Added

- **Role provenance** (spec §10.8). In org mode a token's `org` and `pol` claims name the
  policy its `groups` and `roles` came from, and a resource server configured with an
  org ignores memberships from any other org or from a bundle file (Rust, JS, Python,
  `tokens.json` vectors). `kith policy why` shows who signed the `policy_root` event
  behind a membership, and why.
- `kith passkey enroll --qr` carries the enrollment link to a phone as a QR code.
- Delegated administration is specified as a draft (spec §10); grants and delegated
  roots are not implemented yet.
- Number text for Cedar strings: a formatter and conversion vectors (spec §4.2).

- **Account attestations.** With the `linked_account` scope, an upstream login returns
  `account_attestation`, a hub-signed JWT naming the account that signed in (spec
  §7.8.1), with verifiers in Rust, JS and Python and shared vectors.
- **Facebook as an upstream provider**: `Upstream::facebook`, and `token_request: "get"`
  for its code exchange. Not yet run against Facebook itself.
- **Verified contacts** (spec §7.8.2). `kith contact add` and `confirm` prove an email
  address or phone number with a six-digit code. Contacts are private by default and go
  to an app only with its `email` or `phone` scope, as claims and as hub-signed
  `contact_attestations`. `kith contact publish` makes the hub answer
  `GET /v1/contacts/lookup` for one, with an attestation for `urn:kith:public`.
  Verifications go stale after 365 days (email) or 90 days (phone) until checked again,
  and whoever proves an address last holds it. Codes are sent through Amazon SES and AWS
  End User Messaging SMS (`--features aws`), or to an outbox file. New `phone` scope.

An audit of all three implementations, and the fixes that came out of it. Each fix has a
test that failed before it. The audit items that are still open are listed in
[`docs/roadmap.md`](docs/roadmap.md#still-open-from-the-october-2026-audit).

### Security

- **Devices now act within their capabilities.** A device without the `session` cap could
  still log in by signature or passkey, sign a grant, and mint a delegation. That
  included the hub's revoke-only relay, which could sign in as the organization.
- **`device` revocations are enforced.** The CLI issued them and nothing read them.
- **TOTP.** Parallel guesses were not all counted and one code could be accepted twice.
  Resetting is now possible, and sign-ins that rested on the authenticator alone end
  with it. Attempts are limited per address everywhere a code is checked.
- **OIDC redirect URIs.** `HTTP://evil.example/cb` passed as a private-use scheme, script
  schemes were accepted, and `post_logout_redirect_uris` were not validated at all.
- **Access tokens.** The JS verifier accepted tokens with no `exp`, `iat`, `sub`, `jti` or
  `aal` and a future `iat`; the Python verifier crashed on a token without `jti` or
  `aal`. Rust, JS and Python now agree, and run the same vectors.
- **Passkey grants** are worth what the assertion proved: without user verification they
  are AAL 1, and they must be for the device's `rp_id`.
- **Alias proofs** expire. **A signer** can no longer fill two seats of a threshold policy.
- **Claim times** saturate: an extreme `iat` or `exp` could panic, or wrap around the
  session-lifetime limit in a release build.
- **Malformed input** is an error, never a crash or a hang. A ratchet revision of 2^63 in
  an envelope overflowed the stack and aborted the process; a Merkle map 65 levels deep
  panicked; a diamond of shared children took exponential time; non-ASCII in a hex
  string or a timestamp panicked. A policy DAG whose indexes were not lists loaded as
  "no policies", forbids included. The file block store accepted `../` as a name.
- `kith passkey enroll` shows a fingerprint to compare with the enrollment page and
  asks before it signs.

### Changed

- **Signing out at the hub ends that session's refresh tokens.** The admin API already did.
  Before, they stayed valid after RP-initiated logout.
- Python: ids with non-ASCII characters work (they were denied), and an integral float
  (`2.0`) is an integer, as in JS. Rust now treats it that way as well.
- A token is expired once `exp` plus the 60 s leeway is reached (RFC 7519), not one second
  later.
- `verify_alias_proof` takes the time and a maximum age. `DeviceSigner::Passkey` has a
  `user_verified` field.

### Added

- `kith totp reset`, `DELETE /v1/totp`, and `DELETE /v1/admin/identities/{did}/totp`.
- `kith alias verify --nonce --max-age`, `kith passkey enroll --yes`.
- `introspection: "authenticated"` for the GraphQL middleware in JS and Python;
  `__typename` always works (the Python middleware failed on it).
- `spec/test-vectors/tokens.json` (and `scripts/token-vectors.mjs`), new cases in
  `authz.json`, and device revocations in `policy-dag.json`. The Rust generator now
  asserts the decisions it writes.
- CI on every push and pull request, `LICENSE` (Apache-2.0), `NOTICE`, `SECURITY.md`,
  `CLAUDE.md`. Release workflow actions are pinned to commits, and the JS and Python
  package versions are checked against the tag.

## 0.1.0 (2026-10-20)

The first release, as a draft specification with a reference implementation:

- Identity: `did:kith` key event logs with nested threshold signer policies,
  pre-rotation, devices, public and private aliases, and recovery by a TOTP-gated
  co-signer.
- Signers: Ed25519, P-256, secp256k1, passkeys, Ethereum accounts, and SSH keys
  (`SSHSIG`). Keys in the macOS keychain and Secure Enclave.
- Login: session chains, challenge login, TOTP step-up, delegation (RFC 8693).
- Authorization: Cedar with dynamic groups and roles; GraphQL enforcement for graphql-js
  and graphql-core; crypto-enforced sharing with skip ratchets.
- A hub that is an OpenID Connect provider (code with PKCE, passkey login, SSO, consent,
  dynamic registration, logout notices, encrypted ID tokens, upstream providers),
  durable state in SQLite, rate limits and an admin API.
- Policies as a content-addressed DAG with provable slices; pushed, hash-chained
  revocations with beacon-backed freshness (drand, NIST 2.0) and OpenTimestamps
  anchoring.
- Alias resolution through WebFinger, DNS and `did:web` back-links, and local names.
- A Homebrew formula and a release workflow.
