# Roadmap, open questions and known gaps

## What works today (verified by `scripts/test-all.sh`, `scripts/cli-flows.sh`, `scripts/demo.sh`)

- **Identity.** A `did:kith` identity from a KEL: nested threshold signer policies,
  pre-rotation, device add and revoke with proof of possession, public and private
  aliases, fork (duplicity) rejection, DID documents.
- **Agent devices** ([spec §1.3.3](../spec/01-identity.md)). `kith device add --kind agent`
  enrolls a non-human key: AAL1 and the `session` cap only, enforced by the key log. Its
  logins carry `amr: agent`, so a policy can require or exclude agents.
- **Agent instances** ([spec §3.2.1](../spec/03-tokens-and-delegation.md)). One agent
  device stands for a swarm of short-lived children without a key log event each. A child
  makes its own key (`kith agent key`), the parent certifies it with a label (`kith agent
  certify --label`, only from an agent device) and the child signs in with the key and
  the grant (`kith agent login`). The label, `inst`, is signed into the grant, so the
  child cannot choose it, and it reaches the access token and Cedar as `principal.inst`.
  A grant is capped at a day and AAL 1, only a `session` device certifies, a child cannot
  certify another, and revoking the parent device ends every child at once. Rust,
  JS and Python read `inst` from tokens (`tokens.json`); `scripts/cli-flows.sh` runs two
  instances and revokes their parent.
- **Names for roots** ([spec §5.1.1–5.1.2](../spec/05-aliases.md)). `kith resolve`
  follows a public alias's WebFinger, DNS TXT or did:web back-link to a root and
  accepts it only if the root's KEL links the alias back and no other root passes
  too (two is an error, never a pick). `kith name add` pins the result as a local
  petname; names work wherever a DID does, and `kith name check` re-resolves the book
  and reports names that moved, went ambiguous or stopped resolving. Private alias
  labels are unique. `scripts/cli-flows.sh` serves a WebFinger back-link and checks
  that it alone does not resolve, that two roots linking one alias is ambiguous, and
  that a re-pointed alias shows up as `moved`.
- **Signers.** Ed25519, P-256, secp256k1, passkeys (WebAuthn), Ethereum EOAs (EIP-191).
  SSH keys (`SSHSIG`, Ed25519 and P-256) in the Rust core, checked against vectors that
  real `ssh-keygen` signed (`scripts/sshsig-vectors.mjs`).
- **Tokens bound to session keys** ([spec §3.5.1, §3.6](../spec/03-tokens-and-delegation.md)).
  An access token from a session login carries `cnf.jkt`, the thumbprint of the session
  key that signed in, and ends no later than that key's grant; a delegated login is not
  bound. `kith sign --context <ctx>` signs a payload framed as `kith-sign/v1` with the
  device key, or with `--session` the session key, printing the key (`x`), its grant and
  the signature; `kith token <aud> --bound` prints a token bound to that same key. A
  device such as a zeroflip Pi takes the pair: it checks the token, that `cnf.jkt` is the
  signer's thumbprint (`AccessClaims::check_bound`), then the signature. Agents do the
  same: an agent device with `kith sign --session`, an instance with `kith agent sign`
  and the bound token `kith agent login` prints. `scripts/cli-flows.sh` checks all three
  pairs in Node.
- **Login.** Session-chain login, SIWE-style challenge login (device key or passkey),
  TOTP enrollment and step-up, AAL/AMR computation. A one-time code is a second factor
  only: alone it signs nobody in and is not even checked ([spec §2.3](../spec/02-authentication.md)).
- **Recovery.** The TOTP-gated hub co-signer as a rotation signer. The demo recovers an
  identity with one paper key plus TOTP after losing the other keys.
- **Delegation.** RFC 8693 exchange producing `act` and `cap`. Attenuation is enforced
  by every resource server.
- **Authorization.** Cedar policies with explicit, nested and dynamic groups and roles.
  Identical results in Rust, JS and Python, checked against shared vectors. A resource
  can say what it is in and what it relates to, so `resource in Folder::"x"` and
  `resource.folder.owner` work, and values can be addresses, decimals, times and entity
  references ([spec §4.2.1, §4.2.2](../spec/04-authorization.md)). A role can be
  assumable: held only by a session that asks for it (`kith login --role`), for no
  longer than its `max_age`. A role without that setting, such as `god`, is never
  assumed ([spec §4.3.1](../spec/04-authorization.md)).
- **Step-up per permission.** Only the permissions whose policy asks for `aal >= 2`
  (or 3) need a second factor. A denied request that a stronger sign-in would allow
  gets an RFC 9470 `insufficient_user_authentication` challenge naming the level
  ([spec §4.3.2](../spec/04-authorization.md)), the same in Rust, JS and Python, and the
  hub then asks only for the missing factor, adding it to the session it has
  ([spec §7.3.1](../spec/07-oidc.md)). The login page asks for a one-time code only
  when the identity has an authenticator, and the account page (`/whoami`) sets one up
  with a QR code, no CLI needed ([spec §7.11](../spec/07-oidc.md)).
- **GraphQL.** Root, field and row-level enforcement for graphql-js (Yoga, Apollo) and
  graphql-core middleware (Ariadne, Graphene). Both example APIs return identical
  results, and both turn a denial that a stronger sign-in would lift into a step-up
  error. `__typename` always works and introspection is open or `authenticated`, the
  same in both ([spec §4.5](../spec/04-authorization.md)).
- **Browser client.** Passkey creation, enrollment and login against a live hub, using a
  WebCrypto authenticator in tests.
- **Vault.** Skip-ratchet group keyrings with join-later, skip-ahead, and re-key, sealed
  to devices' X25519 keys from the KEL.
- **Role provenance.** In org mode a token's `org` and `pol` ({root, rev}) name the
  policy its `groups` and `roles` came from, and a resource server configured with an
  org ignores memberships from any other org or from a bundle file (all three
  libraries, `tokens.json` vectors). `kith policy why` shows who signed the
  `policy_root` event behind a membership and the reason for each one
  ([spec §10.8](../spec/10-delegated-administration.md)).
- **Keys at rest in the CLI** ([spec §1.3.3](../spec/01-identity.md)). On macOS every
  private key is a login-keychain item keyed by DID and key id, and this device's key
  is a P-256 key in the Secure Enclave that signs inside the chip, enrolled as a
  `hardware` device. `kith init --keystore keychain|file`, `kith keys list`, `kith keys
  migrate` (file → keychain), `kith keys forget`. Linux and Windows keep the plaintext
  file (0600 on Linux), and can use a TPM 2.0, on Windows in every build and on Linux
  with `--features tpm`: `kith device join --tpm` puts the device key in the TPM, and
  `kith keys new-manage --tpm` makes a manage key there behind a PIN that the TPM's
  lockout protects. Checked by `scripts/cli-flows.sh` (Ada's whole flow runs from the
  keychain and the Enclave; Bob migrates mid-run) and Rust tests that round-trip a key
  through the keychain and through the Enclave's handle. The TPM tests
  (`KITH_TPM_TESTS=1 cargo test -p kith-cli tpm::`, with `--features tpm` on Linux) need
  a TPM, so CI does not run them.
- **Manage keys on several machines** ([spec §1.3.3](../spec/01-identity.md)). The CLI
  signs as manage with whatever keys it holds that the policy names, a manage key or
  its own device key, after taking the log from the hub. `kith rotate --manage …` names
  the new manage policy, and `kith device approve` claims a terminal's join request
  with a hub token, so an identity made with `kith init` can add a server and then let
  "the server's TPM key OR the laptop's Secure Enclave key" approve changes
  (`scripts/cli-flows.sh`, with software keys standing in).
- **Policy DAG, revocations, freshness** ([spec §8](../spec/08-policy-dag.md)).
  - Bundles become DAG-JSON blocks. The CIDs match `@ipld/dag-json` + `multiformats`.
  - A slice (one action, or one principal) decides exactly like the full bundle for
    every conformance vector. Withholding any block fails the load.
  - Org `policy_root` events and revoke-only devices.
  - Hash-chained revocation entries with gap, fork and forgery detection.
  - Heartbeats with drand quicknet (BLS12-381) and NIST 2.0 (RSA) beacons. Tested with
    real rounds and pulses, in Rust and JS.
  - Fresh, degraded and stale levels, `context.kith.sync_age` for per-action
    budgets, and a monotonic clock.
  - Hub tokens are issued from the DAG with revocations applied.
  - Org pages and drafts ([spec §8.6.1](../spec/08-policy-dag.md)): `kith hub serve
    --org NAME=DID` gives an org a page at `/orgs/NAME` for its members, with its
    devices, manage policy and whole policy read back from the signed root
    (`pdag::bundle_of`, which rebuilds the same root). The org's `god` role edits groups,
    roles and policies there and saves a draft; `kith org approve <link>` rebuilds the
    draft's root, works out the changes against the log's own root, and signs it with
    the org's manage keys. Checked by `tests/orgs.rs` and `scripts/cli-flows.sh`, and the
    page in a browser against a local hub, with a token standing in for the passkey
    sign-in.
  - Registering an org ([spec §8.6.2](../spec/08-policy-dag.md)): an identity runs
    `kith org register --name NAME` in its home and the hub files the request under the
    org's own sign-in. The hub's admin role works a queue (`/admin/orgs`, or `kith org
    queue`, `authorize` and `reject`) that shows the identity's devices, manage policy,
    proved domains, contacts, work and policy root, with advisory checks. An approved org
    gets a page and drafts like an `--org` one, and `org` in its public profile. Checked by
    `tests/org_requests.rs`, a session test in `tests/oidc.rs` and `scripts/cli-flows.sh`.
  - OpenTimestamps: parse and write `.ots` byte-exactly, Bitcoin header verification,
    calendar stamp and upgrade.
- **OpenID Connect provider** ([spec §7](../spec/07-oidc.md)).
  - Code + PKCE, a username-less passkey login page, wallet sign-in, TOTP step-up.
  - SSO cookie, `prompt`, `max_age`, `acr_values`.
  - Email first ([spec §7.4.1](../spec/07-oidc.md)): the login page asks for an email
    address or DID, and `POST /oauth/login/identify` finds the account from what is
    already public (a DID's log, a name both sides agree on, a published contact).
    `login_hint` fills the box in and keeps SSO from reusing a session of someone else,
    and WebFinger names the hub as the OpenID issuer of each name (OIDC Discovery §2).
    The hub remembers the credential ids of passkeys that signed in, enrolled or signed up,
    so the passkey prompt after the email step offers only that account's passkeys.
    Tested in process (`tests/oidc.rs`, `tests/contacts.rs`, `tests/namespace.rs`); the
    page's email step was checked by hand in Chromium.
  - RS256/EdDSA ID tokens, userinfo, rotating refresh tokens that die with the device,
    pairwise subjects, logout.
  - A consent page with remembered grants, `prompt=consent`.
  - Dynamic client registration behind a registration token.
  - CORS for browser apps on discovery, JWKS, token and userinfo, limited to the
    origins of registered redirect URIs for token and userinfo ([spec §7.1.1](../spec/07-oidc.md)).
  - Back- and front-channel logout notices.
  - ID tokens encrypted to the client (`RSA-OAEP-256`, `ECDH-ES`; checked against `jose`).
  - A client's own claims in `clients.json` ([spec §7.2.2](../spec/07-oidc.md)): a role
    or group renamed, mapped to the app's names and narrowed to one value, first match
    wins, with a default. Made for DigitalOcean's `team_role`; tested in process, not yet
    against DigitalOcean.
  - Browser passkey enrollment brokered by the hub (`kith passkey enroll`), on this
    computer or, with `--qr`, on a phone that scans the link from the terminal.
  - Browser sign-up with `--signup`: a passkey and a downloaded recovery key make an
    identity the hub holds no key for ([spec §7.11](../spec/07-oidc.md)). Verified in
    headless Chrome (`scripts/signup-demo.sh`). The recovery key can be generated,
    derived from the visitor's own secret words, or any public `did:key` they bring.
  - Sign-up through a provider: a provider account no identity links gets a ticket,
    makes a passkey and a recovery key, and is linked to the new identity and signed in
    ([spec §7.11](../spec/07-oidc.md)). Verified in headless Chrome against a mock
    OpenID Connect provider, not yet against Google or any real one.
  - Joining devices ([spec §7.13](../spec/07-oidc.md)): `kith device join` from a
    terminal, or a phone by the QR code on the account page; manage signers approve
    in the browser or with `kith device approve` until the manage policy is met, and
    `kith manage set` uses the recovery key (file or words) to change that policy.
    Verified in headless Chrome with the real CLI (`scripts/join-demo.sh`).
  - Signing in with a phone ([spec §7.15](../spec/07-oidc.md)): the login page and the
    signed-out account page show a QR code; a phone signs in there with its passkey,
    and the page that showed the code finishes the sign-in with a secret only it holds.
    The session is capped at AAL2. Tested with software passkeys (`tests/handoff.rs`),
    not yet in headless Chrome.
  - Proof of work as an account score: `POST /v1/work`, the `work` token attribute,
    mining in the sign-up page and `kith work` ([spec §7.12](../spec/07-oidc.md)).
  - Upstream OIDC providers as a login factor, starting with Telegram Login
    ([spec §7.8](../spec/07-oidc.md)). Tested against a stand-in provider, not yet
    against Telegram itself.
  - Upstream attributes from the ID token and UserInfo, behind a per-provider
    allowlist.
  - Signed account attestations (`linked_account` scope, [spec §7.8.1](../spec/07-oidc.md)):
    the hub vouches for the upstream account a login really came through, with shared
    vectors (`attestations.json`) in Rust, JS and Python. A Facebook preset uses its OIDC
    code + PKCE flow. Tested against a stand-in provider, not yet against Facebook.
  - Discord as a plain OAuth 2.0 provider ([spec §7.8.1](../spec/07-oidc.md)): sign in
    with Discord, link it from the account page, and the account's membership and roles
    in one server as `discord_member` and `discord_roles`, remembered for the identity.
    Tested against a stand-in Discord, not yet against Discord.
  - Sign-in links ([spec §7.4.2](../spec/07-oidc.md)): with `kith hub serve --magic-links`
    the login page emails a one-use link to a verified address. It works only in the
    browser that asked, signs in at assurance level 1 (`amr` `["email"]`) and ends when
    the address leaves the identity; a mailbox alone does not open the account page.
    The code email also carries a link that fills the code in on the account page.
    Tested in process; not yet in a browser or through SES.
  - Verified contacts ([spec §7.8.2](../spec/07-oidc.md)): an identity proves an email
    address or phone number with a six-digit code (`kith contact add`, `confirm`).
    Private by default: an app gets it only with the user's agreement to its `email`
    or `phone` scope, as a claim and a signed `kith-account+jwt` in
    `contact_attestations`. Publishing it makes the hub answer a public lookup with an
    attestation for `urn:kith:public`, and withdrawing it ends that. Verifications go
    stale (365 days for email, 90 for phone numbers) until checked again, and whoever
    proves an address last holds it. Codes go out through Amazon SES and AWS End User
    Messaging SMS (the `aws` feature) or to an outbox file. Tested in process and with
    the CLI through the outbox; not yet sent through AWS.
  - Verified in headless Chrome with a virtual authenticator against `openid-client`.
  - Verified domains ([spec §7.8.3](../spec/07-oidc.md)): an identity or an org proves it
    controls a domain with a TXT record, a CNAME or an HTML file that names its DID
    (`kith domain records|verify|attest`). The proof is public, so any hub can witness it
    for any DID and sign what it saw (`GET /v1/domains/attest`); a relying party collects
    witnesses from the hubs it trusts. A verified domain is a `dns:` contact (publish,
    staleness, takeover, the `domain` scope). The hub's page fetch refuses non-public
    addresses and redirects. Tested with a fake DNS and web; the real DNS and HTTP probe has
    one `--ignored` test against live DNS (CNAME, TXT) and `example.com`.
- **Profile and whoami** ([spec §7.14](../spec/07-oidc.md)). `GET /v1/profile/{did}`
  (public) and `GET /v1/whoami` (a hub token) show one identity's key event log with who
  signed each event, its devices and revoked devices, and its recovery commitment with the
  rotations so far. `whoami` adds the caller's hub sessions, whether an authenticator is
  enrolled and the co-signer's id, and looking creates neither. `kith whoami --full` adds
  the keys this machine holds and whether its recovery policy hashes to `next`: the hub
  cannot list paper keys, this machine can vouch for the ones it has. Tested in process
  (`tests/whoami.rs`) and through the CLI against a real hub (`scripts/cli-flows.sh`,
  before and after a recovery with one paper key and the co-signer).
- **Names in a verified domain** ([spec §7.8.4](../spec/07-oidc.md)). Whoever holds
  `dns:example.com` gives out `ada@example.com` (`kith namespace add|remove|list`), and the
  hub answers WebFinger for it (`GET /.well-known/webfinger`, with `urn:kith:root`, the hub
  and a profile link). It resolves only when the root's own log also links the alias, as in
  [spec §5.1.1](../spec/05-aliases.md); `kith finger` does both lookups. A name is served only
  while its giver holds the domain, fresh. Both-sided names show on the public profile, and
  `/v1/profile/ada@example.com` finds it. Tested in process (`tests/namespace.rs`) and with
  the real `kith` binary against a real hub on a port (`kith-cli/tests/namespace.rs`).
- **Hub state and operations** ([spec §7.9–7.10](../spec/07-oidc.md)).
  - One SQLite file holds sessions, codes, refresh tokens, pending sign-in requests,
    consent, registered clients, TOTP enrollments and lockouts, co-signer keys, the
    replay cache and rate-limit counters. A restart signs nobody out. Bearer secrets
    are stored hashed.
  - Rate limits on `/oauth/login` and `/oauth/register` per client address, with
    `--behind-proxy` for the address a reverse proxy appends, and `--cloudfront-secret`
    for the visitor's address behind CloudFront, trusted only on requests that carry a
    secret CloudFront adds, so a client that goes around CloudFront can't choose it.
    An IPv6 client counts by its /64.
  - An admin API (admin token, or any identity in the `hub-admin` role): list and end
    sessions, sign an identity out everywhere, list and delete registered clients,
    list and withdraw consent, list identities with their standing groups and roles,
    and see which bundle file is in force.
  - A bundle file that fails to load leaves the last good one in force, and the stats
    say why; at startup it still stops the hub ([spec §7.9](../spec/07-oidc.md)).
- **Bundle files** ([spec §4.1.1](../spec/04-authorization.md)). `kith bundle check`
  refuses what a loader would quietly misread: keys written twice, unknown members,
  references to sets that don't exist, policies and rules that don't parse. `kith bundle
  edit` edits a file in the browser on the operator's machine (organizations, site
  roles, groups, people, raw JSON), shows each person's groups and roles as the draft
  stands, and saves only a file that passes the check, by renaming it into place. Rust
  only: the JS and Python packages load bundles but have no checker.

- **Hardening pass, October 2026** (an audit of all three implementations; each item
  has a test that failed first).
  - Devices act within their `caps`. A device without `session` cannot log in by
    signature or passkey, sign a grant, or mint a delegation; the hub's revoke-only relay
    was able to ([spec §1.5](../spec/01-identity.md)).
  - `device` revocations are enforced: the hub issues no token for that sign-in, and a
    follower denies a request whose token names it ([§8.9](../spec/08-policy-dag.md)).
  - TOTP: the check-and-update is one step (parallel guesses were not all counted, and
    one code could be accepted twice), an address limit covers every place a code is
    checked, `DELETE /v1/totp` and `kith totp reset` exist, and sign-ins that rested on
    the authenticator alone end when it is reset ([§2.3](../spec/02-authentication.md)).
  - OIDC: schemes are compared in lower case (`HTTP://evil.example` was taken for a
    private-use scheme), script schemes are refused, `post_logout_redirect_uris` are
    validated, and signing out at the hub ends the session's refresh tokens
    ([§7.2](../spec/07-oidc.md), [§7.6](../spec/07-oidc.md)). That last one reverses an
    earlier choice to leave `offline_access` tokens valid.
  - `kith passkey enroll` shows a fingerprint to compare with the enrollment page and
    asks before it signs ([§7.7](../spec/07-oidc.md)).
  - Alias proofs expire (5 minutes by default) and `kith alias verify` takes a nonce;
    a signer cannot appear twice in a policy; a passkey grant without user verification
    is AAL 1 and must be for the device's `rp_id`; claim times saturate instead of
    overflowing.
  - Access tokens have shared vectors (`tokens.json`) that Rust, JS and Python all run.
    JS accepted tokens with no `exp`, no `aal` or a future `iat`, and Python raised an
    uncaught `TypeError` on one without `jti`. All three now agree on the rules in
    [§3.5](../spec/03-tokens-and-delegation.md), on integral floats (`2.0` is `2`), and
    on ids with non-ASCII characters (Python denied them).
  - Malformed input is an error, never a panic or a hang: a Merkle map 65 levels deep,
    a diamond of shared children, a ratchet revision of 2^63 (it overflowed the stack and
    aborted the process), non-ASCII in hex and timestamps, a calendar proof that would
    make the file unreadable, and a policy DAG whose indexes are not lists (which used to
    read as "no policies", forbids included). The file block store no longer accepts
    `../` as a name.
  - CI runs on every push and pull request ([`ci.yml`](../.github/workflows/ci.yml)),
    with actions pinned to commits; `LICENSE`, `SECURITY.md`, `NOTICE` and `CLAUDE.md`
    exist.
- **Security review, November 2026** (each fix has a test that failed first).
  - Challenge login: the CLI signs only a well-formed sign-in challenge for its own DID
    ([§2.3](../spec/02-authentication.md)). Before, a hub could send a grant's signing
    input as the "challenge" and get a device-signed grant for a key it held. Grants
    now live at most 24 hours ([§3.2](../spec/03-tokens-and-delegation.md)).
  - Delegated token exchange honours the org's revocations: the delegator's revoked
    device, and a revoked actor or actor device, are refused. The token's `dev` names
    the delegator's device ([§3.4](../spec/03-tokens-and-delegation.md)). Followers deny
    a revoked actor (`revoked:actor`).
  - A `member` revocation needs the manage policy, and a follower allows only what is
    also allowed with every membership in place ([§8.7, §8.9](../spec/08-policy-dag.md)).
    Before, a revoke-only key could drop someone from `Group::suspended` and turn off a
    forbid on it. `policy-dag.json` has both cases.

## Known gaps in the reference code (not production ready)

- **Found in the November 2026 review, not yet fixed.**
  - `kith policy publish` takes `revocations_through` from the hub without checking the
    entries. A hub that answers with a fake `seq` makes the org sign a value that hides
    every later revocation, and the value can never go down.
  - OIDC access tokens carry every `attrs` value, `groups` and `roles` whatever the
    scope, so a client that asked only for `openid` can read the user's email.
  - GraphQL row checks treat a non-array iterable (a Django `QuerySet`, a generator, a
    `Set`) as one object, and Python ignores `@auth` on `extend type`.
  - A private-use redirect URI with an authority (`app://bank.example/cb`) gets
    bank.example's pairwise sector and consent host.
  - KEL `sigs` are outside the event digest, so anyone can add or strip signatures on
    a stored event through `PUT /v1/kel`. That changes `PolicyHead.signers` and
    `kith policy why`, but no decision.
  - Membership rules with negation are not monotone, and the result depends on
    evaluation order ([§4.3](../spec/04-authorization.md) says rules should be monotone,
    but nothing checks it).

- **Agent instances** ([spec §3.2.1](../spec/03-tokens-and-delegation.md)) can't yet:
  - be revoked one at a time. Revoke the parent device (every instance ends) or keep
    grants short; there is no list of revoked labels or grant ids.
  - be limited: nothing caps how many instances a device certifies or has at once, and
    the hub keeps no list of them.
  - hold less than their parent: an instance's `cap` is its parent's. A policy can match
    `principal.inst`, but a grant has no capabilities of its own.
  - be certified from JS or Python. They verify tokens with `inst` and expose it to
    policies, but have no grant signing.
  - receive encrypted data (an `xkey` in the grant, §11.4.1), or certify instances of
    their own (re-delegation, [§3.3](../spec/03-tokens-and-delegation.md)).

- **Keys at rest.** The macOS keychain and the Secure Enclave are done
  ([spec §1.3.3](../spec/01-identity.md)). Still to do:
  - Linux: a Secret Service (libsecret) backend. Today `--keystore keychain` there
    warns and writes the plaintext file. The TPM backend is a build feature, not in the
    release binaries or the .deb;
  - Windows: a Credential Manager or DPAPI backend, so that software keys, exchange keys
    and session keys are not in a plaintext file;
  - TPM keys, on both systems: a PIN for device keys, policy (PCR) binding, and a warning
    about firmware with a known flaw (some Nuvoton NPCT75x firmware before 7.2.2.0 leaks
    ECDSA keys to someone with physical access, CVE-2020-25082);
  - a manage policy split across machines that each hold less than the threshold: the
    CLI refuses to sign when the keys it holds can't meet the policy alone, and there is
    no way yet to pass a half-signed event to the other machine;
  - YubiKey PIV / FIDO;
  - hardware wallets for manage keys;
  - an Enclave key for a device enrolled later: `kith device add` makes portable
    software keys, and `kith keys migrate` cannot move an existing key into the chip
    (re-enroll the device instead);
  - `kith init --touch-id` (a Touch ID prompt per signature, enrolled at AAL3) is
    implemented but not exercised by the scripts, which cannot answer the prompt;
  - keychain items are tied to the binary that created them, so a rebuilt or upgraded
    `kith` gets one macOS prompt per item ("Always Allow" ends it). A signed binary with
    a keychain access group would avoid that.
- **Hub operations.** The hub speaks plain HTTP (terminate TLS in front of it). There
  is no audit log, and the admin API only lists and deletes: no editing of clients,
  no RFC 7592. It cannot add a client, and an app cannot ask to be admitted and wait
  for the operator's answer; a registration always gets a random `client_id`
  ([spec §7.2.1](../spec/07-oidc.md), draft: a request queue to approve or deny, and
  `POST /v1/admin/clients` under a chosen id). Login challenges, passkey enrollments and join requests in progress
  are still in memory (the page retries after a restart). The bundle is a hot-reloaded
  file, and there is no rate limit on anything but login, registration and TOTP.
  The only CDN whose client address the hub understands is CloudFront.
- **Bundle files.** A removal in a file that fails to load does not take effect until a
  good file replaces it (the stats report it; a revocation acts at once). The editor
  cannot rename a set, and its `Apply` from raw JSON refuses keys written twice rather
  than showing them. The §9 schemas are not checked.
- **Browser accounts.** An identity made at `/signup` starts with one passkey as its
  manage key. Devices join through §7.13, and the recovery key can change the manage
  policy only from a device that has joined: there is no recovery from a browser, or
  from a machine that isn't yet a device. Join requests live in memory and end with a
  hub restart, and the account page can't remove a device. It has no name or email
  attribute. Sign-up is open to anyone who reaches the
  hub and is only rate limited per address ([spec §7.11](../spec/07-oidc.md)).
- **Provider sign-up.** Links made at sign-up live in the hub's store, not the identity's
  log; the account page can link and unlink them. Attributes (name, email) are kept
  only for providers with `remember` (Discord). GitHub would fit the plain `oauth2`
  entry but has no preset; Facebook's per-app id still has to be found by a failed
  login before a KEL link; Apple needs a generated client secret.
- **Work.** `work` is a cost score, not proof of a person, and GPUs buy it cheaply.
  There is no JS or Python helper for mining or checking yet, and no per-hub
  difficulty policy, such as requiring N bits to sign up.
- **Org pages.** Only the org's `god` role drafts, and it drafts the whole bundle: there
  are no per-group admins until grants (§10) exist. The page edits members, new sets
  and policy text, but not rules, `assume` settings or the directory (they are kept as they are).
  Signing in happens on `/whoami`, which doesn't send you back. A draft's link is all
  `kith org approve` needs, so the page shows that command; it can't sign in the
  browser, because the manage keys are not passkeys.
- **Registering an org.** The checks are advice: a hub can't yet require a proved domain
  or a manage quorum before a request is filed. The org isn't told when its request is
  decided; it polls `kith org requests`. An org can't be renamed, and a hub's org names
  aren't signed attestations a service can check offline: services read the profile's
  `org` over TLS from the hub they trust.
- **Audiences.** The hub mints tokens for any `audience`. It needs a registry of
  resource servers and per-audience claim release (privacy, and smaller tokens).
- **Signers still to do:**
  - EIP-1271 needs a `ChainVerifier` implementation (JSON-RPC, pinned block, ERC-6492);
  - BIP-322;
  - SSH signatures, the rest: `kith` signing through `ssh-keygen` or `ssh-agent`
    (today you run `ssh-keygen -Y sign -n kith` yourself), JS and Python verifiers,
    and FIDO `sk-` keys.
  - OpenPGP signatures. Specified as a draft ([spec §1.3.1](../spec/01-identity.md)),
    not implemented. It needs a minimal signature-packet parser, which is a larger
    attack surface than `SSHSIG`, and vectors made with real `gpg`.
  - RSA signatures, after the above. Many existing SSH and GPG keys are RSA, so
    "bring the keys you have" is only partly true without it. It is a new key type
    through the KEL, the `did:key` encoding and all three languages; the hub's OIDC
    RSA code is a start.
  - Key purposes (`use`, `alg`) on device keys, and `keyAgreement` in the DID document.
    Specified as a draft ([spec §1.3.2](../spec/01-identity.md)), not implemented.
- **Contacts from the browser.** The account page adds, verifies, publishes and removes
  an email with the hub session; phone numbers are still CLI only.
- **Windows.** The release has a Windows .zip and CI builds the CLI there. Device and
  manage keys can be in the TPM (`--tpm`); every other key is in a plain file (no Windows
  Hello or credential-store backend), and only the core
  library's tests run on Windows; the CLI and hub tests assume a Unix shell.
- **Email-first SSO to an org's identity provider.** The email step finds Kith accounts
  only. Sending `@acme.com` to Acme's Okta or Entra (a route from a domain the org holds
  to an upstream provider), providers an org adds at runtime with the operator's
  approval, and accounts created on a first sign-in through one are the next steps. A
  passkey the hub has not seen yet (one joined from a terminal, before its first sign-in)
  is not in the narrowed prompt; the page then asks again with every passkey.
- **OIDC gaps.** No PAR, no user-facing page to withdraw consent (the admin API
  can), and no open registration. Logout notices are best effort and only sent on
  RP-initiated logout or from the admin API. The consent page is tested in Chrome;
  the front-channel sign-out page is tested in process only. The wallet button on the login page has not been
  tested in a browser (the server path is tested). The Grafana config in §7.9 has not
  been tried against a real Grafana.
- **Account attestations.** Plain OAuth providers (Discord, §7.8.1) rest on a profile
  API over TLS, not a signed ID token. Attestations go to the client that asked; there
  is no form a third party can check (`aud` is the client). The account page links
  accounts in the hub, not in the KEL; a KEL link still needs the CLI.
- **Discord.** Tested against a stand-in only. Remembered server roles are only as
  fresh as the last Discord sign-in or link: the hub keeps no Discord token to check
  again, and no bot reads the server.
- **Verified contacts.**
  - The AWS path builds and is not yet tested against AWS: no SES identity or SMS
    origination number has been set up for it.
  - With the `aws` feature the SDK's default HTTP client brings in `rustls` 0.21 and
    `rustls-webpki` 0.101 beside the current ones. Only that build has them; switching the
    SDK to its newer client would drop them.
  - A takeover is only as quick as the new holder: a recycled number or a domain that
    changed owners keeps attesting for the old holder until someone else proves it or
    it goes stale.
  - No continuity proof yet. A chain of verifications, each also signed by the
    identity, could show "held without a break since T", and a new holder would start
    from zero.
  - Sign-in links: no hub-wide cap on links sent, a link can't be redeemed from the
    phone that received it for a laptop that asked (it needs the same browser), and
    the SES account is still in the sandbox, so only verified recipients get mail.
  - `kith resolve` does not follow public contacts, an app cannot ask for a check
    during sign-in, and verification is CLI only.
  - Userinfo finds a pairwise client's identity by scanning every KEL.
- **Verified domains.**
  - Verification is by a hub. `kith_core::domain` has the names and checks, but there is
    no JS or Python helper and no shared vectors, so a verifier without a hub is
    Rust-only.
  - An org proving a domain through a member's proof, wildcard and subdomain rules, and a
    public-suffix list are not done. DNS answers are not DNSSEC-validated.
  - The HTML method trusts whatever the web root serves: on a shared host anyone with
    a file there proves the domain. Operators can leave `html` out (`methods`).
  - A witness checks the proof, not the DID's KEL. Nothing yet says how many witnesses a
    relying party should ask or how to find hubs willing to witness.
  - `kith domain verify` is CLI only; an app cannot ask for a check during sign-in.
- **Profile and whoami.**
  - There is no profile page for people and no handle (`/u/ada`): a DID or a proven alias
    is the only name. The public view has the log, devices and recovery history, and none
    of the other proofs that make a Keybase-style page: public aliases the hub verified, verified
    domains, published contacts, or the orgs and groups the identity belongs to (names in a
    verified domain are listed).
  - The hub shows only the recovery policies a rotation already revealed. Seeing the
    current paper keys needs the machine that holds them (`kith whoami --full`).
  - You cannot end your own sessions, only the operator can; `sessions` is read-only.
- **Names in a verified domain.**
  - Only the identity that ran `kith domain verify` can give names, so an org (which
    usually has no hub account) cannot yet; wildcard and subdomain names, and hub-local
    handles with no domain behind them (`/u/ada`), are not done.
  - `kith resolve` reaches the hub only if the domain redirects `/.well-known/webfinger`
    to it; `scripts/cli-flows.sh` has no domain to prove, so the CLI flow is covered by the
    Rust integration test instead.
  - A name must point at a root whose log this hub serves. Names whose giver lost the
    domain stay stored, unserved.
- **Co-signer safety.** A time delay plus device notification before co-signing
  `rotate`, as did:plc does with its 72-hour window.
- **Other.**
  - DPoP proofs for access tokens. Tokens from a session login are bound to the session
    key (`cnf.jkt`, §3.5.1), but the binding only counts where something that key signed
    comes with the token; presented alone it is still a bearer token. The token vectors
    don't cover `cnf`, and JS and Python have no binding check or `kith sign` verifier.
  - Multi-hop delegation (UCAN 1.0 or Biscuit).
  - Session and access token revocation before expiry exists as `token {jti}`
    revocations (§8). The GraphQL middleware doesn't consult a revocation follower yet.
  - Cedar schemas and audience namespaces, for validation and policy analysis.
    Specified as a draft ([spec §9](../spec/09-schemas.md)), not implemented.
  - Action groups, so one policy can cover `Invoice.*`. No action has parents today, so
    `action in Action::"…"` matches nothing. §9 puts groups in an audience's schema; a
    slice reader has to fetch a group's policies with its members', or a forbid on the
    group is lost ([spec §9.6](../spec/09-schemas.md)).
  - What AWS IAM has and a bundle cannot say: ceilings that a grant must also pass
    (permission boundaries, organization-wide limits), policies attached to a resource
    by its owner. Assuming a role adds it to the session; there is no IAM-style switch
    that drops the roles a principal holds, because dropping a group could lift a
    forbid that names it ([spec §4.3.1](../spec/04-authorization.md)).
    Policy variables inside a pattern and case-insensitive comparison are missing in
    Cedar itself.
  - Assumable roles: the hub's policy-org path, and the JS follower's re-check, have
    no test of their own; `policy-dag.json` has no assumable role yet. A slice holds
    only the sets its policies name literally, so a forbid that reaches a *held* role
    or group through an entity reference can still be missing from a slice. The hub never
    asks the person to confirm an assumption or notifies anyone of it.
  - The GraphQL middlewares pass no resource parents by themselves; an application adds
    them in `toResource` / `to_resource` ([spec §4.2.1](../spec/04-authorization.md)).
  - Delegated administration. Today any change to a group or role needs the org's
    whole manage policy. Specified as a draft ([spec §10](../spec/10-delegated-administration.md)),
    not implemented.
  - Partial-evaluation pushdown of row-level filters into SQL.
  - The vault uses an HPKE-shaped construction; move to RFC 9180 HPKE.

- **Policy DAG follow-ups.**
  - Python slice reader.
  - JS revokers other than Ed25519: P-256, and WebAuthn passkeys as revoke devices.
  - An `ipfs dag import` CAR export instead of a directory of blocks.
  - Encrypting the `members` and `directory` maps with the vault, for public DAGs.
  - Witnesses for heartbeats. Several hubs co-signing would stop one relay from
    silently withholding them.
  - Wiring `HubFeed` into `kithGraphQL`.
  - `kith anchor stamp` follows the reference client, but has not been run against
    the public calendars yet (a live stamp publishes a hash to them).
- **NIST beacon signatures.** Since 2026-09-03 (chain 2, pulse 1925734), NIST's pulses
  are signed with a 4096-bit key. The certificate NIST publishes for their
  `certificateId` holds a 2048-bit key, so they fail verification, and Kith rejects
  them (tested). Older NIST pulses and Brazil's current pulses verify, and drand is the
  default. Worth reporting to NIST (beacon@nist.gov).

- **Alias back-links.** Only WebFinger, DNS TXT and did:web are followed. GitHub
  (gist), ENS, wallet signatures and `at://` are listed in §5.1 but not resolvable.
  DNS answers are not DNSSEC-validated. `kith name check` is a command you run, not a
  watcher, and an `alias list` on a home made before labels were unique can still show
  two aliases with one label (`prove` uses the first).

## Still open from the October 2026 audit

Ordered roughly by how much each matters. File and line references are in the audit, not
repeated here.

- **Dependencies.** `cargo audit` on 2026-10-23 reported nine advisories and two
  warnings. Updating `Cargo.lock` fixed seven of the advisories and both warnings
  (`rustls` 0.23.46, `rustls-webpki` 0.103.16, `webpki-roots` 1.0.11, `ctutils` 0.4.5,
  `tokio` 1.54.1, `yoke-derive` 0.8.4). Two are left, and a lockfile update cannot reach
  either:
  - `crypto-bigint` 0.5.5, RUSTSEC-2026-0387 (timing). It comes in through
    `elliptic-curve` 0.13, so through `p256` and `k256`, not through `rsa`. The fixed
    version (>=0.7.6) needs `p256` and `k256` 0.14, which need `ecdsa` 0.17, `sha2` 0.11,
    `signature` 3 and `rand_core` 0.10: a major bump of the RustCrypto stack, with API
    changes to expect in `kith-core`, `kith-hub` and the CLI keystore. Not done. Which of
    Kith's private-key operations on those curves a network attacker could time has not
    been assessed.
  - `rsa` 0.9.10, RUSTSEC-2023-0071 (the Marvin attack: a timing side channel in RSA
    private-key operations). **No patched version exists**, and the README of the 0.10
    release candidates (0.10.0-rc.19, 2026-10-06) still lists it as open. Where Kith
    uses `rsa`:
    - Private-key operation, exposed: RS256 signing in `RsaSigner::sign_typed`
      (`kith-hub/src/oidc.rs`). Every ID token and back-channel logout token goes through
      it unless the client registered `EdDSA`, and RS256 is the default. The key is
      `hub-rsa-key.json`. The relying party chooses the `nonce` that is signed and sees how
      long the hub took to answer, and the call is `Signer::sign`, which `rsa` 0.9 does not
      blind (`sign_with_rng` does).
    - Private-key operations, not reachable from the network: key generation at first
      start, and RSA-OAEP decryption in `jwe::decrypt`, which only tests call.
    - Public-key operations, not affected: OAEP encryption of ID tokens to a client's key
      (`kith-hub/src/jwe.rs`), RS256 verification of upstream IdP tokens
      (`kith-hub/src/upstream.rs`) and of NIST beacon pulses (`kith-core/src/beacon.rs`).

    Options, with rough effort:
    1. **Sign RS256 with `ring` (recommended).** About a day. `ring` is already in the
       build (`rustls` through `reqwest`) and does its private-key arithmetic in constant
       time. `RsaKeyPair::from_pkcs8` reads the PKCS#8 already stored in `hub-rsa-key.json`
       (tried with a key written by `rsa` 0.9.10: it loads, and its signature verifies with
       `rsa`), so `kid`s, the JWKS and relying parties do not change. `ring` has neither
       RSA key generation nor OAEP, so `rsa` stays for key generation and the public-key
       operations above. It still matches RUSTSEC-2023-0071 in the lockfile, so the CI
       audit job needs an ignore for that one advisory, with this reasoning as the note.
    2. **EdDSA ID tokens by default, RS256 opt-in.** Half a day plus test changes (most of
       the hub's OIDC tests assume RS256): change `default_alg()` and create the RSA key
       only when a client opts in. This shrinks the exposure to the clients that opt in
       and does not remove it. OIDC Discovery requires `RS256` in
       `id_token_signing_alg_values_supported`, the registration default is RS256, and
       many relying-party libraries cannot verify EdDSA. Worth doing alongside option 1,
       not instead of it.
    3. **Replace `rsa` with `aws-lc-rs`** (OpenSSL has the same shape, with a heavier
       system dependency). Two to three days. `aws-lc-rs` has RSA key generation, PKCS#1
       v1.5 signing and verification, and OAEP in both directions, so `rsa` leaves the
       tree and the advisory goes with it, with no ignore. The cost is a C build
       dependency (`aws-lc-sys`) in development, CI and the release and Homebrew builds,
       and a second crypto provider next to `ring` unless `reqwest` is switched to it too.

    `rsa` 0.10 is not an option yet. It moves to `crypto-bigint` 0.7, the same RustCrypto
    generation as `p256` and `k256` 0.14, so revisit it together with the `crypto-bigint`
    item above once it is stable and its README no longer lists Marvin as open.

- **Secrets at rest.** TOTP seeds, co-signer private keys and clients' `client_secret`
  are plaintext in SQLite; cookies, codes and refresh tokens are hashed. The hub's key
  files use the default umask. Encrypt the recoverable ones with a hub key and hash
  `client_secret`.
- **TOTP lockout is a lever.** Five wrong codes lock an identity's TOTP for 15 minutes.
  The sign-in endpoints no longer look at a code until another factor has verified, so
  a stranger can't send them there; `POST /v1/cosign` still takes a code from anyone
  who knows the DID of an identity with a co-signer.
- **Refresh tokens.** No reuse detection or token-family revocation, and a 30-day life
  that rolls forward with no absolute cap.
- **Hub exposure.** `PUT /v1/kel`, `PUT /v1/blocks` and `GET /v1/hub` re-verify whole
  logs for anyone and have no limits; the login-challenge and upstream-state maps are
  unbounded. Back-channel logout follows redirects (a blind request to loopback). The
  revocation event stream drops messages when a subscriber lags. 500 responses include
  internal error text, every lock is `.unwrap()`ed (one panic poisons it for all later
  requests), the store records a schema version it never reads, and files are written
  non-atomically (a truncated KEL is skipped at startup).
- **CLI.** `Home::save` writes the file and then restricts it, so secrets are briefly
  readable; concurrent `kith` runs can lose updates; tokens and codes are passed as
  arguments; `device add --out` writes an exported key with the default mode.
  `main()` is 400 lines, so none of it is unit-tested.
- **Smaller protocol points.**
  - one key can have several signer ids (an `eip155` address in any case or on any
    chain, an uncompressed SEC1 point, a `#fragment`), and policies compare strings, so
    one wallet can fill two seats of a threshold;
  - a `member` revocation at the hub drops the set from new tokens without the forbid
    re-check that followers do (§8.9 step 6);
  - KEL timestamps have no upper bound; the `policy_root` CID check is a prefix test;
  - revoking a device that is also a manage signer leaves its L1 authority;
  - the vault's `SealedBox` has no sender authentication;
  - pairwise access tokens still carry `dev` and `amr`;
  - the WebAuthn sign counter is read and ignored;
  - a login challenge is not bound to the request that asked for it.
- **GraphQL.** The row check looks only at the named return type, so interfaces and
  unions skip it: a Relay `node(id)` field returns a row-level object unfiltered;
  an argument named `actor` or `kith` fills `context.actor` or `context.kith` for a
  caller that is not delegated; Python ignores `@auth` on `extend type`; `subscribe` is not wrapped (only `resolve`); code-first schemas with no
  `astNode` carry no `@auth`.
- **Packaging.** `@kith/auth` exports raw `.ts` (there is no build, so it cannot be
  installed and imported by plain Node), its root entry is Node-only because of the
  `cedar-wasm` Node build, and `graphql` is a hard peer. A new Cedar policy set is
  registered for every `Engine` and `authorize()` builds one each call, which the wasm
  never frees. Python lacks the slice reader and follower, `py.typed` and a Strawberry
  wrapper. `cedarpy` is `>=4.12` against Cedar 4.13 elsewhere.
- **Tests.**
  - the hub uses the wall clock, so no expiry (code, challenge, session, refresh,
    `max_age`) can be tested without sleeping: inject a clock;
  - no shared vectors yet for KEL events, session and delegation chains, aliases, vault,
    TOTP or WebAuthn; no `proptest` or `cargo-fuzz` targets for the parsers
    (`ots`, `dag`, `sshsig`, `jws`, `canon`, NIST pulses);
  - untested routes: `GET /v1/did/{did}`, the heartbeat and event-stream routes,
    `POST /oauth/userinfo`, a 409 from `PUT /v1/kel`, the TOTP factor on
    `/v1/auth/verify`, every admin `DELETE` without credentials;
  - the real-process scripts use fixed ports, and `demo.sh` only checks that JS equals
    Python, not that either is right.
- **Formatting.** `cargo fmt --check` reports 959 differences on the default settings
  and 133 on the closest configuration tried (`max_width = 200`, `use_small_heuristics =
  "Max"`), so CI does not check it. Deciding on one style and reformatting once would
  fix that.
- **A threat model chapter** in the spec: trust in the hub, a compromised revoke key,
  replay, clocks, a malicious DAG publisher, an upstream provider.

## Open questions (need a decision)

1. **New DID method, or a did:webvh profile?** did:webvh already has pre-rotation,
   witnesses, a ratified spec, and three implementations. Kith's additions are
   wallet/contract signers, nested per-level policies, and first-class devices. These
   could be expressed as a did:webvh extension. Recommendation: prototype the
   extension before v1. Adoption beats novelty.
2. **Is the hub required?** Today resource servers trust hub tokens. The alternative is
   for resource servers to verify chain tokens directly (the `verifier` profile) and
   compute memberships themselves, with no hub. Both work. Deciding which one the SDKs
   default to matters for the "universal" story.
3. **Where do attributes come from, and who can assert them?** Options include a
   directory, verifiable credentials (SD-JWT VC, mdoc), upstream IdPs, and passports.
   Each source needs a trust policy (which issuers, for which attributes).
4. **Name.** "Kith" is a placeholder.

## Suggested next milestones

| # | Milestone | Why |
|---|-----------|-----|
| ~~1~~ | ~~Hub as an OIDC provider and a passkey login page~~ | Done ([spec §7](../spec/07-oidc.md)) |
| ~~1b~~ | ~~Durable hub state (SQLite): sessions, refresh tokens, clients; an admin API; rate limits~~ | Done ([spec §7.9–7.10](../spec/07-oidc.md)) |
| ~~2~~ | ~~Secure key storage in the CLI (keychain and Secure Enclave)~~ plus a mobile wallet app shell | Key storage done ([spec §1.3.3](../spec/01-identity.md)); the wallet app shell remains |
| 3 | EIP-1271 ChainVerifier and a Safe/Coinbase Smart Wallet manage policy | "A signer could be an Ethereum contract" |
| 4 | Digital Credentials API attribute source, then Self/ZKPassport proofs | Government-ID-backed attributes ([passports](passports.md)) |
| 5 | Cedar partial evaluation to SQL/Prisma filters; DataLoader-friendly row checks | "Lock down the query" at scale |
| 6 | rs-wnfs integration, with `did:kith` as the WNFS agent | Encrypted shared data for groups |
| 7 | Witnesses and optional chain anchoring. OpenTimestamps anchoring of policy roots and revocations is done (§8.10); KEL witnesses and heartbeat co-signing remain | Third-party duplicity detection and public timestamps |
| 8 | Delegated administration ([spec §10](../spec/10-delegated-administration.md)): grants, delegated roots, the fail-closed builder rules, `test-vectors/delegation.json` in all three implementations; then the admin write API on top. The `org`/`pol` token claims and `kith policy why` are done (§10.8) | "Who may assign a role", answered by a signed chain instead of by whoever can edit the hub |
| 9 | Public profiles, as Keybase has: a page per identity (`/u/…`) with its log, devices, proofs (aliases, domains, published contacts) and orgs. The data view (`/v1/profile`, `/v1/whoami`) is done (§7.14), and so are names in a verified domain with WebFinger (§7.8.4); the page, hub-local handles and the other proofs and teams in the view remain | One link that shows who a key is and what vouches for it |
| ~~10~~ | ~~Ephemeral agent instances: a parent agent device certifies short-lived child keys, with a signed label~~ | Done ([spec §3.2.1](../spec/03-tokens-and-delegation.md)); revoking one instance, limits and certifying from JS and Python remain (Known gaps) |
| ~~11~~ | ~~Registering an org: an identity asks, the hub's admin role approves or rejects it from a queue~~ | Done ([spec §8.6.2](../spec/08-policy-dag.md)); notifications, filing requirements, renames and signed org attestations remain (Known gaps) |
