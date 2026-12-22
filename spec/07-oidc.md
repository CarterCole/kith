# 7. OpenID Connect provider ("Sign in with Kith")

The hub is a standard OpenID Connect provider, so any existing app can use Kith
without knowing anything about DIDs: Grafana, Argo, Next.js/Auth.js, Django, and
oauth2-proxy in front of anything else. The app sees ordinary OIDC. Behind it, the
login is a passkey (or wallet, or TOTP step-up), checked against the identity's KEL.
The hub can also accept a login from an upstream provider such as Telegram (§7.8).

It implements the flow in [How OpenID Connect
works](https://openid.net/developers/how-connect-works/) in both roles: as the provider
(this section) and as a relying party of other providers (§7.8).

Verified end to end in headless Chrome with a virtual WebAuthn authenticator, against
panva's certified `openid-client` (`scripts/oidc-demo.sh`), and by in-process Rust
tests (`crates/kith-hub/tests/oidc.rs`).

## 7.1 Endpoints and metadata

| Metadata | Value |
|----------|-------|
| `authorization_endpoint` | `{issuer}/oauth/authorize` |
| `token_endpoint` | `{issuer}/oauth/token` (code, refresh, and RFC 8693 exchange) |
| `userinfo_endpoint` | `{issuer}/oauth/userinfo` |
| `end_session_endpoint` | `{issuer}/oauth/logout` (RP-initiated logout) |
| `jwks_uri` | `{issuer}/.well-known/jwks.json` (Ed25519 + RSA) |
| `response_types_supported` | `code` |
| `code_challenge_methods_supported` | `S256`. **PKCE is required for every client**, as in the OAuth 2.1 draft. |
| `id_token_signing_alg_values_supported` | `RS256` (default; required by OIDC Core §15.1), `EdDSA` |
| `id_token_encryption_alg_values_supported` | `RSA-OAEP-256`, `ECDH-ES` (P-256), with `enc` `A256GCM` (§7.5) |
| `subject_types_supported` | `public` (the DID), `pairwise` |
| `token_endpoint_auth_methods_supported` | `client_secret_basic`, `client_secret_post`, `none` (public clients) |
| `acr_values_supported` | `urn:kith:acr:aal1`, `…aal2`, `…aal3` |
| `prompt_values_supported` | `none`, `login`, `consent` |
| `authorization_response_iss_parameter_supported` | `true` (RFC 9207 mix-up defense) |
| `registration_endpoint` | `{issuer}/oauth/register`, only when registration is turned on (§7.2) |
| `backchannel_logout_supported`, `frontchannel_logout_supported` | `true`, both with `…_session_supported` (§7.6) |

Discovery is served at both `/.well-known/openid-configuration` and
`/.well-known/oauth-authorization-server`.

### 7.1.1 Browser apps (CORS)

A single-page app redeems its code and refreshes its tokens with `fetch` from its own
origin, so these endpoints answer CORS requests and preflights:

| Endpoint | Origins allowed |
|----------|-----------------|
| discovery (both paths), `jwks_uri` | any: `Access-Control-Allow-Origin: *`, sent whether or not the request has an `Origin` |
| `token_endpoint`, `userinfo_endpoint` | the web origin of any registered client's redirect URI (§7.2), echoed back, with `Vary: Origin` |

- A web origin is `scheme://host[:port]` of an `https` or loopback `http` redirect URI,
  in lower case and without the default port, as a browser sends it. Private-use
  schemes have none, so they open nothing. `https://app.example:443/cb` allows
  `https://app.example`.
- The origin is checked against every client, configured or registered, not only the
  one named in the request: a preflight carries no body. PKCE and client
  authentication still decide who gets a token.
- A preflight from an allowed origin gets `204` with `GET, POST` (`GET` for the public
  documents), the `authorization` and `content-type` headers, and a 10-minute
  `Access-Control-Max-Age`. From any other origin it gets `403` and no
  `Access-Control-*` headers.
- Responses, errors included, carry `Access-Control-Allow-Origin` for an allowed origin,
  and `Access-Control-Expose-Headers: www-authenticate` on the token and userinfo
  endpoints.
- Never `Access-Control-Allow-Credentials`: these endpoints read no cookies.
- Every other path answers no CORS, so scripts on other origins cannot read the login
  and consent pages or the `/v1` API.

## 7.2 Clients

Clients are registered in a JSON file, passed as `kith hub serve --clients clients.json`:

```json
{
  "client_id": "demo-rp",
  "client_secret": "…",                      // omit for public clients (SPA, native)
  "name": "Demo App",                        // shown on the login page
  "redirect_uris": ["https://app.example/cb"],
  "post_logout_redirect_uris": ["https://app.example/"],
  "audience": "api://invoices",              // aud of access tokens (default: client_id)
  "subject_type": "public" | "pairwise",
  "id_token_signed_response_alg": "RS256" | "EdDSA",
  "min_aal": 2,                              // always require at least AAL2
  "consent": "explicit" | "implied",         // ask before sharing (default), or never (§7.3)
  "backchannel_logout_uri": "https://app.example/hooks/logout",   // §7.6
  "frontchannel_logout_uri": "https://app.example/logout",        // §7.6
  "id_token_encrypted_response_alg": "RSA-OAEP-256" | "ECDH-ES",  // §7.5
  "jwks": { "keys": [ … ] },                 // the client's public keys, for encryption
  "claims": { "team_role": { … } }           // the client's own claims (§7.2.2)
}
```

Redirect URIs must be one of:
- `https`, with no userinfo (`https://good.example@evil.example` names evil.example);
- loopback `http` (`localhost`, `127.0.0.1`, `[::1]`);
- a private-use scheme (`com.example.app:/cb`), but never `javascript`, `data`,
  `vbscript`, `file`, `about`, `blob`, `ftp`, `ws` or `wss`.

Schemes are compared in lower case, so `HTTP://evil.example/cb` is plain http to a host
that is not loopback, and is refused. URIs are matched exactly and may not have a
fragment, whitespace or control characters. `post_logout_redirect_uris` follow the same
rules, because the sign-out page sends the browser there. `backchannel_logout_uri` and
`frontchannel_logout_uri` may be `https` or loopback `http` only. An unknown client or
an unregistered redirect URI is shown as an error page, **never redirected**.

**Dynamic registration** (RFC 7591, OpenID Connect Dynamic Client Registration 1.0).
`POST {issuer}/oauth/register` with client metadata as JSON returns `201` with a new
`client_id` and, unless `token_endpoint_auth_method` is `none`, a `client_secret`.

- It is off unless the hub is started with `--registration-token` (or
  `KITH_REGISTRATION_TOKEN`). The caller presents that value as a bearer: an RFC 7591
  initial access token. There is no open registration.
- Accepted metadata: `redirect_uris`, `client_name`, `token_endpoint_auth_method`,
  `grant_types` (`authorization_code`, `refresh_token`), `response_types` (`code`),
  `subject_type`, `id_token_signed_response_alg`, `post_logout_redirect_uris`,
  `backchannel_logout_uri`, `frontchannel_logout_uri`,
  `id_token_encrypted_response_alg`, `id_token_encrypted_response_enc`, `jwks`.
- `jwks_uri`, `sector_identifier_uri` and `request_uris` are refused with
  `invalid_client_metadata`: each would make the hub fetch a URL the client chose.
  A pairwise client must therefore keep all its redirect URIs on one host.
- A registered client always has `consent: explicit`, its `audience` is its
  `client_id`, and it cannot set `min_aal`. Its name is its own claim, so the consent
  page also shows the host the user will be sent back to.
- Registrations are kept in the hub's store (§7.9) and survive a restart. There is no
  RFC 7592 endpoint for a client to manage its own registration; the operator lists
  and deletes registrations through the admin API (§7.10).
- Every call counts against the registration rate limit, token or not (§7.9).

### 7.2.1 Admitting applications

An app can sign people in only once the hub knows its `client_id`. For any other id,
`/oauth/authorize` shows an error page ("Unknown application") and never redirects.

**Today** the hub learns of an app in one of two ways, and `GET /v1/admin/clients`
reports which as `source`:

| `source` | How it gets there | `client_id` | Who decides |
|----------|-------------------|-------------|-------------|
| `configured` | an entry in the `--clients` file (§7.2), read when the hub starts | chosen in the file | whoever edits the file and restarts the hub |
| `registered` | `POST /oauth/register` with the `KITH_REGISTRATION_TOKEN` bearer (§7.2) | random, issued by the hub | whoever holds the token: the app is admitted at once |

To remove an app, delete a `configured` one from the file and restart the hub, or call
`DELETE /v1/admin/clients/{id}` for a `registered` one (§7.10), which also deletes its
grants and refresh tokens. Nobody can ask to be admitted and wait for an answer, and a
registration cannot choose its `client_id`. So an app built with a fixed id, such as
`client_id=questions`, must be a configured client or switch to the id it was issued.

**Requests and approval (draft, not implemented).** An app asks to be admitted. Its
request waits in a queue until the operator approves or denies it. The operator can
also add a client directly under an id they choose.

*Asking.* `POST {issuer}/v1/client-requests`:

- It is off unless the hub is started with `--client-requests`. Until then the path
  answers `404`, as `/oauth/register` does on a hub started without a registration
  token.
- The caller presents a hub access token (`aud` = issuer, §2.3) for the identity that
  is asking, as a bearer. Without one it answers `401`. The queue records who asked.
- The body is the registration metadata of §7.2. The hub accepts and refuses the same
  members, and checks them the same way (redirect URIs, auth method, pairwise on one
  host), so a request that would fail registration fails at once, not in the queue.
  Two more members:
  - `client_id` (optional): the id the app wants. It matches
    `^[a-z0-9][a-z0-9-]{1,62}$` and no configured client, registered client or pending
    request uses it, or the hub answers `409` `client_id_taken`. A pending request
    keeps the id reserved. Without it, the hub issues a random id on approval.
  - `note` (optional, up to 500 characters): what the app is and who runs it, for the
    operator.
- It answers `202`, with `Cache-Control: no-store`:

  ```json
  {
    "request_id": "…",
    "status": "pending",
    "client_id": "questions",                  // as proposed, or null
    "request_secret": "…",                     // shown once
    "expires_at": 1796508936
  }
  ```

  The hub stores only the SHA-256 of `request_secret`.
- Every call counts against the registration rate limit (§7.9).
- A request gives the app nothing. `/oauth/authorize` for an id that a pending request
  proposed shows "This application is waiting for the hub's operator to approve it."
  It does not redirect.

*Checking.* `GET {issuer}/v1/client-requests/{request_id}`, with the `request_secret`
as the bearer, answers the request as it stands:

| `status` | Also returns |
|----------|--------------|
| `pending` | `created`, `expires_at` |
| `approved` | `client_id`, `decided_at`; on the first read after approval, and only then, `client_secret` for a confidential client (`token_endpoint_auth_method` other than `none`) |
| `denied` | `reason`, `decided_at` |
| `expired` | `expires_at` |

An unknown id and a wrong secret both answer `404`. A request still pending after
30 days expires. Approved, denied and expired requests are kept 30 days after that,
then swept. The client made from an approved request stays.

*Deciding.* Under `/v1/admin/`, with the credentials of §7.10:

| Method, path | Does |
|--------------|------|
| `GET /v1/admin/client-requests[?status=pending]` | Requests, newest first: `request_id`, `status`, `requested_by` (the DID), the proposed `client_id` (or null), `client_name`, `redirect_uris` and their hosts, `note`, `created`, `expires_at`, `decided_at`, `reason`. Never the request secret. |
| `POST /v1/admin/client-requests/{id}/approve` | Creates the client from the request's metadata, under the proposed `client_id` or a random one, with `source: request`. It is then a registered client in every way: `consent: explicit`, `audience` = `client_id`, no `min_aal` (§7.2). Answers the client without its secret, which goes to the requester. A request that is not pending, or whose id has been taken since, answers `409`. |
| `POST /v1/admin/client-requests/{id}/deny` | Denies it. The optional body `{"reason": "…"}` is shown to the requester. A request that is not pending answers `409`. |
| `POST /v1/admin/clients` | The operator adds a client directly, with `source: admin`. The body takes the members of the §7.2 file format except `client_secret`, plus `token_endpoint_auth_method` (`none` for a public client). `client_id` is optional, follows the pattern above, and must be free (`409` otherwise); without it the id is random. The hub issues the secret. It answers `201` with the client and, once, its `client_secret`. |
| `DELETE /v1/admin/clients/{id}` | As today (§7.10). It also deletes `admin` and `request` clients. |

`GET /v1/admin/clients` then reports four `source` values: `configured`, `registered`,
`admin` and `request`. Clients that come from the admin API or from a request are kept
in the store (§7.9), as registrations are.

Open questions:

1. May anyone ask, rate limited per address as sign-up is (§7.11), or only a signed-in
   identity, as drafted above?
2. May a client the operator adds set `consent: implied`, `min_aal` and `audience`, as
   a configured one can? If it may, any identity in the `hub-admin` role can make an
   app that skips the consent page, which today takes access to the clients file.

**Commands.** These work today:

```bash
# Add: register an app. Its client_id is random; the answer holds client_secret once.
curl -s -X POST https://id.example.com/oauth/register \
  -H "authorization: Bearer $KITH_REGISTRATION_TOKEN" -H "content-type: application/json" \
  -d '{"client_name": "Questions",
       "redirect_uris": ["https://questions.example.com/callback"],
       "token_endpoint_auth_method": "none"}'

# List every client, with source and has_secret
curl -s -H "authorization: Bearer $KITH_ADMIN_TOKEN" https://id.example.com/v1/admin/clients

# Remove a registered client, with its grants and refresh tokens
curl -s -X DELETE -H "authorization: Bearer $KITH_ADMIN_TOKEN" \
  "https://id.example.com/v1/admin/clients/$CLIENT_ID"
```

These are drafted (not implemented):

```bash
# The app asks, proposing its id
curl -s -X POST https://id.example.com/v1/client-requests \
  -H "authorization: Bearer $HUB_ACCESS_TOKEN" -H "content-type: application/json" \
  -d '{"client_id": "questions", "client_name": "Questions",
       "redirect_uris": ["https://questions.example.com/callback"],
       "token_endpoint_auth_method": "none", "note": "Q&A site, run by Carter"}'

# The app checks on its request
curl -s -H "authorization: Bearer $REQUEST_SECRET" \
  "https://id.example.com/v1/client-requests/$REQUEST_ID"

# The operator reviews the queue, then approves or denies
curl -s -H "authorization: Bearer $KITH_ADMIN_TOKEN" \
  "https://id.example.com/v1/admin/client-requests?status=pending"
curl -s -X POST -H "authorization: Bearer $KITH_ADMIN_TOKEN" \
  "https://id.example.com/v1/admin/client-requests/$REQUEST_ID/approve"
curl -s -X POST -H "authorization: Bearer $KITH_ADMIN_TOKEN" -H "content-type: application/json" \
  -d '{"reason": "No such site"}' \
  "https://id.example.com/v1/admin/client-requests/$REQUEST_ID/deny"

# The operator adds a client directly, under an id they choose
curl -s -X POST https://id.example.com/v1/admin/clients \
  -H "authorization: Bearer $KITH_ADMIN_TOKEN" -H "content-type: application/json" \
  -d '{"client_id": "questions", "name": "Questions",
       "redirect_uris": ["https://questions.example.com/callback"],
       "token_endpoint_auth_method": "none"}'
```

### 7.2.2 A client's own claims

Some apps read a claim of their own rather than `groups` or `roles`: DigitalOcean reads
the team role from `team_role`, which must name one of its roles (`Member`, `Modifier`,
`Biller`, …). A configured client can have such claims, made from the identity's roles
or groups, in `claims`:

```json
"claims": {
  "team_role": {
    "source": "roles",                         // or "groups"
    "values": [                                // first match wins: most powerful first
      { "when": "ops-lead",      "value": "Modifier" },
      { "when": "billing-admin", "value": "Biller" },
      { "when": "staff",         "value": "Member" }
    ],
    "default": "Member",                       // when nothing matches; absent: no claim
    "multiple": false                          // true: every match, as a list
  },
  "do_groups": { "source": "groups", "multiple": true }   // a plain rename
}
```

- With `values`, a Kith role or group named in `when` becomes `value`; values not listed
  are left out. With `multiple` false (the default) the claim is one string: the first
  entry of `values` that the identity has, so the operator lists the most powerful
  first. With `multiple` true it is a list of every match, in the order of `values`,
  without repeats.
- Without `values`, the claim is the roles or groups as they are, under the new name.
  This needs `multiple`: one value needs `values` to say which.
- When nothing matches, the claim is `default` (a list of it with `multiple`), or left
  out when there is no `default`. A client that keeps a role it set before, as
  DigitalOcean does, then keeps it.
- The claims go in the ID token and userinfo whenever `openid` is asked for, without
  the `groups` scope: the operator chose to give them to this client, and an app such as
  DigitalOcean does not ask for `groups`. They are shown on the consent page (§7.3) with
  the rest. They are not in the access token. `groups` and `roles` are unchanged.
- The hub refuses to start on a mapping it does not understand: a claim it sets itself
  (`sub`, `iss`, `aud`, `exp`, `nonce`, `acr`, `email`, `groups`, `roles`, …), a source
  other than `roles` or `groups`, an empty `when`, `value` or `default`, or an unknown
  key.
- Only clients in the `--clients` file have them. A registered client cannot (§7.2).

## 7.3 Authorization request

`GET /oauth/authorize` takes:
- `response_type=code`, `client_id`, `redirect_uri`, `scope` (must include `openid`);
- `state`, `nonce`;
- `code_challenge` + `code_challenge_method=S256`.

These optional parameters are also honoured:

| Parameter | Effect |
|-----------|--------|
| `prompt=login` | always show the login page |
| `prompt=none` | never show a page; return `login_required` if there is no suitable session, or `consent_required` if the user has not agreed yet |
| `prompt=consent` | always show the consent page, even for an `implied` client |
| `max_age=N` | reuse a session only if it authenticated within N seconds |
| `acr_values=urn:kith:acr:aal2` | minimum assurance. The least strict value listed wins, combined with the client's `min_aal`. |
| `login_hint=ada@example.com` | who the app expects: an email address, a name in a verified domain, or a DID. The login page starts from it (§7.4.1), and a hub session of another identity is not reused for the request. |

**SSO.** A successful login sets the hub session cookie `kith_session`:
- `HttpOnly`, `SameSite=Lax`, 12 hours, and `Secure` when the issuer is https.
- A later authorization request for any client reuses the session. It skips the login
  page if the session is fresh enough, meets the required AAL, and its device is still
  active in the KEL.
- With a `login_hint` that names an identity (§7.4.1) other than the session's, the
  session is neither reused nor stepped up: the login page is shown, and `prompt=none`
  answers `login_required`. A shared browser does not hand the app the wrong account. A
  hint that names no identity the hub can place changes nothing; it is only a hint.

### 7.3.1 Step-up

A request that needs more than the hub session holds (`acr_values`, or the client's
`min_aal`) does not start a new sign-in. If the session is fresh enough for `max_age`,
its device and linked account still hold, and `prompt=login` was not asked for, the
login page adds a factor to it:
- The page data carries `step_up: {did, totp}`. `totp` says whether the identity has a
  confirmed authenticator. The page asks for a one-time code when it has one and AAL2
  is enough, for a passkey with PIN or biometrics when it has none, and for a hardware
  security key for AAL3.
- The page posts `{request_id, challenge_id, did, factors, step_up: true}` with the
  session cookie. The hub checks that this request offered a step-up to the session in
  that cookie, and that the session still holds for the same identity. If not, it
  refuses with a fresh challenge. A passkey of another identity is an ordinary sign-in.
- The new factors are verified as in §7.4. The result adds them to the session's: the
  higher level, the kinds of factor both used (two kinds are AAL2, with `mfa` in
  `amr`), the device and linked account of either, and `auth_time` now.
- The old cookie stops working. The stronger session gets a new cookie value and keeps
  the old `sid` and the clients signed in through it, so logout still reaches them.

A resource server asks for this with RFC 9470 (§4.3.2): the client sends the user here
with the `acr_values` it was given.

**Consent.** After authentication, and before any code is issued, the hub asks the user
whether to share what the client requested (`GET /oauth/consent?request_id=…`).
- The page names the client and the host of its redirect URI, and lists each scope
  with the **values** it releases: the DID (or "an identifier made only for this app"
  for a pairwise client), name, email, groups and roles, and offline access.
- The page posts `{request_id, allow}` to `POST /oauth/consent`. Both the page and the
  post need the `kith_session` cookie of the login that the request is waiting on. A
  caller that knows only the `request_id` cannot answer for the user.
- **Allow** issues the code and is remembered for that identity, client and those
  scopes. A later request is asked again only for scopes not yet agreed to.
- **Deny** redirects with `error=access_denied`. Either answer uses up the request.
- A client with `consent: implied` is never asked. This is for first-party apps the
  hub's operator vouches for. `prompt=consent` asks even then.
- With `prompt=none`, a request that would need the page fails with
  `consent_required`.
- Remembered grants are in the hub's store and survive a restart. There is no page
  yet for the user to review or withdraw them; the operator can, through the admin
  API (§7.10).

## 7.4 Login page

The page is served by the hub with a per-response CSP nonce. Its data is embedded as
JSON and read with `textContent`, never interpolated into HTML.

0. **Email first** (§7.4.1): an address or DID that finds the account.
1. **Passkey (username-less).**
   - The page calls `navigator.credentials.get({ challenge: SHA-256(message), rpId,
     allowCredentials: [] })`.
   - The credential's `userHandle` is the DID, set when the passkey was enrolled (§7.7).
   - The hub checks the assertion against that identity's passkey devices, with origin
     allowlist, RP id, UP flag, and signature. Any matching device counts.
2. **Ethereum wallet.** The user enters their DID, and the wallet `personal_sign`s the
   same message. The account must be a device or manage signer of the identity.
3. **TOTP** can be added to either, and raises the session to at least AAL2 (§2.5).
4. **An upstream provider**, one button for each the hub is configured with (§7.8).
5. **A phone** that holds the passkey, by scanning a QR code the page shows (§7.15).

The page posts `{request_id, challenge_id, did, factors}` to `POST /oauth/login`.
- On success, the response is `{redirect}` and sets the session cookie. The redirect
  goes to the client, or to the consent page first (§7.3).
- On failure, the response carries a **fresh challenge**, so the page can retry. For
  `step_up_required`, the response also includes `aal`, `required_aal` and `totp`
  (whether the identity has a confirmed authenticator; sent only after a first factor
  has verified). The page then asks for a one-time code if the identity has one and it
  would be enough (AAL2), asks for a stronger passkey if it has none, or explains that
  a hardware security key is needed (AAL3). The page never shows the code box before
  it knows the identity has an authenticator; the user can still open it from "Other
  ways to sign in".

### 7.4.1 Email first

The page opens with one box, "Email or Kith identity", and a Continue button, as a
work sign-in page does. The passkey button stays beside it, so someone with a passkey on
this device never has to type anything.

Continue posts `{request_id, identifier}` to `POST /oauth/login/identify`:
- `200 {did, credentials}`: the account the identifier names, and the credential ids of
  its passkeys (below). The page fills the DID in for the ways that need one (a wallet,
  an upstream provider) and asks for the passkey with `allowCredentials` set to those
  ids, so the browser offers only this account's passkeys.
- `404 not_found`: no account the hub can tell about. The page says so and offers the
  other ways in, and sign-up when the hub has it.
- `400` when the request is unknown or expired. The endpoint has its own rate limit per
  address, the size of the login one.

An identifier names an identity when it is one of these, tried in this order, and at most
256 characters:
1. a DID whose log this hub holds;
2. a name in a verified domain whose holder is live and whose root's log links it
   (§7.8.4), in any of its spellings (`ada@example.com`, `acct:`, `mailto:`, any case);
3. a published, fresh email address or phone number (§7.8.2).

Each of these is something anyone can already look up (the log, WebFinger, the contact
lookup), so the box tells nobody anything new. A private contact, a name only the domain
has given, and a name whose domain went stale all answer `404`, the same as an address
nobody holds.

**Credential ids.** A passkey's assertion does not sign its credential id, and the log
does not hold it, so the hub learns it from the browser. Each webauthn factor may carry
`credential_id`, the credential's `rawId` in base64url, and so may
`POST /v1/enroll/{id}/key` (§7.7) and `POST /v1/signup/{id}/key` (§7.11).
- The hub keeps an id only after that passkey has proved itself for that identity: a
  whole sign-in that succeeded, an enrollment's signature, a sign-up's inception. A sign-in
  that fails teaches it nothing.
- It keeps the id under the identity and the device it verified with, so an id the
  browser made up can only ever add to the list of the identity that signed in. An id
  that is not 1 to 1364 base64url characters (WebAuthn's 1023 bytes) is ignored, and the
  sign-in goes ahead.
- At most 20 per identity, the most recently used. The answer lists only those whose
  device is a passkey with the `session` capability active in the log now, so revoking
  the device takes its id out.
- A credential id is a random value scoped to this hub's RP id, and the hub tells it only
  for an identity the box could name anyway, as relying parties that ask for a user name
  first do.

If the narrowed prompt fails (a passkey the hub has not seen yet, on a new device), the
page asks once more with an empty `allowCredentials`, offering every passkey for the RP.

An app that already knows the address sends it as `login_hint` (§7.3). The page data then
carries `hint: {identifier, did, credentials}` (`did` null and `credentials` empty when
it names nobody), the box is filled in, and the page goes straight to the passkey. An app that has only the address finds the
hub through WebFinger (§7.8.4).

The challenge message is SIWE/CAIP-122-shaped and names the client:

```
localhost wants you to sign in to Demo App with your Kith identity.

URI: http://localhost:7777
Version: 1
Nonce: …
Issued At: …
Expiration Time: …
```

### 7.4.2 Sign-in links

A hub that can send email MAY let someone sign in with a link sent to an address an identity
has verified (§7.8.2). It is off unless the operator turns it on (`kith hub serve
--magic-links`), because it makes a mailbox, which the hub does not control, a way in.

```
POST /oauth/login/email {request_id, email}   → 200 {sent: true}, Set-Cookie: kith_link
GET  /oauth/login/link?t=…                    → a page with one button; nothing is spent
POST /oauth/login/link {t}                    → 200 {redirect}, the hub session cookie
```

- **No oracle.** The first answers the same for an address the hub holds and one it does
  not, sets the cookie either way, and sends only to a contact that is verified and
  fresh. It is limited per address and per client address like contact codes; `501` when
  the hub does not offer links, `400` for a request that expired or a bad address.
- **One browser, once.** The link is random, kept as a hash, good for 10 minutes and spent
  by the `POST`. The `kith_link` cookie (HttpOnly, `Path=/oauth/login`) names the browser
  that asked, and the hub keeps its hash with the link. A link opened anywhere else is
  refused and stays valid. The `GET` spends nothing, so a mail scanner that fetches links
  does not use one up.
- **Still the holder.** At the `POST` the address must still be a fresh contact of the same
  identity; someone who proved it since holds it now (§7.8.2) and the old link fails.
- **Weak by design.** The sign-in is `aal` 1 with `amr` `["email"]`, so an app that asks
  for more is refused with `step_up_required` and the page offers the other ways in.
  Adding a passkey or an authenticator code to it is step-up as usual (§7.3.1). The
  session holds only while the address is still the identity's. A session that rests on
  the mailbox alone, with or without an authenticator code on top, signs apps in but
  does not open the account page or the other routes that accept the hub session: a
  mailbox cannot add a device or an address.
- **Who may verify an address.** When the hub offers links, sending a code to an email
  and confirming it take what linking an alias takes (a device with the `alias` cap, or
  a manage key or wallet), as publishing does, because a verified address can sign in. A
  device with only `session`, an agent without the cap and an upstream-account session
  may not.
- **Sent after the answer.** The hub does not wait for the mail, so the time the request
  takes does not say whether the address has an account.

The page offers it when the hub does and the app asks for `aal` 1 or less.

The code email of §7.8.2 also carries a link, `/whoami#verify=<code>:<address>`. The
account page, signed in, reads the fragment (it never reaches the server) and confirms
with that code, so the user does not retype it. Opening it in another browser only shows
the sign-in page.

## 7.5 Tokens

`POST /oauth/token` with `grant_type=authorization_code`:
- Codes are single use and last 60 s.
- The code is bound to the client, `redirect_uri`, and PKCE challenge.

The response contains:

| Field | Contents |
|-------|----------|
| `id_token` | RS256 (or EdDSA) JWT: `iss`, `sub`, `aud`=client, `azp`, `iat`, `exp`, `auth_time`, `nonce`, `acr` (`urn:kith:acr:aalN`), `amr`, `sid`, plus scoped claims |
| `access_token` | the normal Kith RFC 9068 token (§3.5) with `aud` = client `audience`, `client_id`, `scope`, `groups`, `roles`, `attrs`, `aal`, `amr`, `dev` |
| `refresh_token` | only with `offline_access`. Rotating, single use, 30 days. **Invalid as soon as the device that logged in is revoked in the KEL.** Refresh re-evaluates groups and roles. |

Scoped claims (ID token and userinfo):

| Scope | Claims |
|-------|--------|
| `profile` | `name`, `preferred_username` |
| `email` | `email`, `email_verified` (from a verified contact if nothing else gives one, §7.8.2) |
| `phone` | `phone_number`, `phone_number_verified` (from a verified contact, §7.8.2) |
| `domain` | no claim: one `domain` attestation per fresh verified domain, in `contact_attestations` (§7.8.3) |
| `groups` | `groups`, `roles` (computed from the policy bundle, §4.3) |

`sid` identifies the hub session to the client, for logout (§7.6). It is a separate
random value, never the session cookie.

**Spent on sight.** A code is single use, and a code or refresh token shown by a client
it was not issued to, or with the wrong PKCE verifier, is spent anyway (RFC 6749
§4.1.2, §10.4). Presenting it elsewhere is a sign it leaked, so it must not stay good
for the next try.

**Encrypted ID tokens.** A client with `id_token_encrypted_response_alg` gets its ID
token as a JWE (RFC 7516) around the signed JWT: signed first, then encrypted.
- Key management is `RSA-OAEP-256` (RSA keys of 2048 bits or more) or `ECDH-ES` with
  P-256. Content encryption is `A256GCM`.
- The hub encrypts to the first key in the client's `jwks` that has the right type and
  is not marked `"use": "sig"` or for another `alg`. A client that asks for encryption
  without such a key is rejected at startup or registration.
- Only the ID token is encrypted. Userinfo responses are plain JSON over TLS.
- Checked against `jose` in both algorithms.

**Pairwise subjects.**
- `sub = base64url(HMAC-SHA256(hub secret, "kith-pairwise-v1|" + sector host + "|" + DID))`.
- The sector host is the host of the client's first redirect URI.
- The value is stable for that client and unlinkable across clients.
- Access tokens for pairwise clients use the same `sub`, and omit `attrs.aliases`
  (which would link back to the DID).

## 7.6 Userinfo and logout

`GET|POST /oauth/userinfo` takes the access token as a bearer. It returns `sub` plus the
scoped claims.

`GET /oauth/logout?post_logout_redirect_uri=…&state=…&client_id=…|id_token_hint=…`:
- It ends the hub session and clears the cookie. Codes of that session that were not
  redeemed yet stop working, and so do its refresh tokens.
- It redirects only to a URI registered for that client. Otherwise it shows a
  "signed out" page.

The hub then tells every client that received tokens in that session and registered
a logout URI:

- **Back channel** (OpenID Connect Back-Channel Logout 1.0). The hub POSTs
  `logout_token=<JWT>` to the client's `backchannel_logout_uri`. The token has
  `typ: logout+jwt` and is signed like that client's ID tokens. It carries `iss`,
  `aud`, `sub` (pairwise for a pairwise client), `iat`, `exp` (2 minutes), `jti`,
  `sid`, and `events: {"http://schemas.openid.net/event/backchannel-logout": {}}`. It
  never carries a `nonce`.
- **Front channel** (OpenID Connect Front-Channel Logout 1.0). The sign-out page loads
  each `frontchannel_logout_uri?iss=…&sid=…` in a hidden iframe, then goes on to the
  post-logout redirect, after at most 3 seconds. The page's CSP allows frames from
  exactly those origins.

Limits:
- Delivery is best effort and not retried. A client that is down misses the notice;
  its tokens still expire.
- RP-initiated logout and the admin API (§7.10) send notices. A session that expires,
  or ends because its device was revoked, does not.
- Signing out at the hub ends that session's refresh tokens, as the admin API does.
  OpenID Connect lets `offline_access` tokens outlive the session, and an earlier
  version of this hub left them valid. But every refresh token here is an
  `offline_access` token with a 30-day life that rolls forward, and signing out of a
  shared machine should mean it. A client that needs background access past a sign-out
  needs a different design from this. Revoking the device ends them as well (§7.5), and
  so does the admin API's sign-out-everywhere (§7.10).

## 7.7 Enrolling a browser passkey

A passkey must be created in the browser, on the hub's origin, but only the manage key
can add a device. `kith passkey enroll` brokers the two halves through the hub:

```
CLI      POST /v1/enroll (bearer)              → {id, url}; prints/opens url
Browser  GET  /enroll/{id}; credentials.create({ user.id = DID, residentKey: required, ES256 })
         POST /v1/enroll/{id}/key {key: did:key:zDn…, credential_id}
CLI      polls; signs add_device with the manage key
         POST /v1/enroll/{id}/event {device_id, message} (bearer)
Browser  polls; user taps "Confirm"; credentials.get(challenge = SHA-256(message))
         POST /v1/enroll/{id}/sig {sig}        (hub verifies it is the enrolled passkey)
CLI      polls; appends the proof-of-possession signature; publishes the KEL
```

- The enrollment id is a 128-bit capability that expires after 10 minutes.
- Whoever learns the id can submit a key first, and the hub is the one reporting the
  key back, so neither is trusted to say which key to add. The page shows a
  fingerprint of the key it made: the first six bytes of SHA-256 of the `did:key`, as
  `xxxx-xxxx-xxxx`. The CLI prints the same code for the key the hub reports and asks
  `[y/N]` before it signs; `--yes` skips the question. The person looking at both
  screens is the check.
- To create the passkey on another device, such as a phone, `kith passkey enroll --qr`
  shows the enrollment URL as a QR code in the terminal instead of opening a browser.
  The phone must reach the hub over HTTPS at a host under its RP id. The code is the
  URL and nothing more: it is the same bearer capability, and the fingerprint check
  above still decides.
- The passkey is stored as a `passkey` device with `rp_id` equal to the hub's RP id and
  AAL2.
- Only the passkey is ever in the browser, and only the CLI ever holds the manage key.

## 7.8 Upstream providers ("Sign in with Telegram")

The hub can be a relying party of other OpenID Connect providers and accept their
logins as a factor. [Telegram Login](https://core.telegram.org/bots/telegram-login) is
the first one. Any provider that supports the authorization code flow with PKCE and
signs ID tokens with `RS256`, `ES256`, `EdDSA` or `ES256K` is configured the same way.

Providers are registered in a JSON file, passed as
`kith hub serve --upstreams upstreams.json`:

```json
{
  "id": "telegram",                          // path segment and button id
  "name": "Telegram",                        // shown on the login button
  "issuer": "https://oauth.telegram.org",    // expected iss
  "client_id": "…",                          // from @BotFather → Login Widget
  "client_secret": "…",
  "scope": "openid"                          // default
}
```

`authorization_endpoint`, `token_endpoint` and `jwks_uri` may be given. Any that are
left out come from `{issuer}/.well-known/openid-configuration`.

For Telegram, register `{hub issuer}/oauth/upstream/telegram/callback` as an Allowed
URL in @BotFather.

**Linking.** An upstream account signs in the identity whose KEL has an `alias_link`
to `{iss}#{sub}` (§5.1):

```
kith alias link 'https://oauth.telegram.org#424242'
```

The `sub` is whatever the provider puts in its ID token. A login from an account that
is not linked yet fails with a page that shows the exact alias to link.

Anyone can link any alias in their own KEL. When several identities link the same
account, the hub will not guess: the login page passes the DID the user typed, and the
hub signs in that identity only if it is one of them.

**Flow.**

```
Browser  GET /oauth/upstream/{id}/start?request_id=…[&did=…]
Hub      302 → provider authorization endpoint
           (response_type=code, client_id, redirect_uri, scope, state, nonce,
            code_challenge, code_challenge_method=S256)
         Set-Cookie: kith_upstream=<state>
Browser  signs in at the provider
         GET /oauth/upstream/{id}/callback?code=…&state=…
Hub      POST token endpoint (code, redirect_uri, client_id, code_verifier; HTTP Basic)
         verifies the ID token, finds the identity, and finishes as §7.4 does
```

The hub MUST check:
- `state` is one it issued for this provider, unused, at most 10 minutes old, and equal
  to the `kith_upstream` cookie. The cookie binds the callback to the browser that
  started the flow (login CSRF).
- The ID token's signature against the provider's JWKS. `none` and HMAC algorithms are
  rejected.
- `iss` equals the configured issuer, `aud` contains the `client_id`, and `exp` has
  not passed.
- `nonce`, when the token carries one, equals the one sent.

**Assurance.** The hub cannot see how the provider authenticated the user, so the
login is AAL1 with `amr: ["fed"]` and no `dev` (§2.5).

**Step-up.** If the request needs more than AAL1, the callback shows the login page
again instead of redirecting. If the identity has a confirmed authenticator (the
page data's `federated.totp`), the page asks for a one-time code and posts
`{request_id, challenge_id, did, factors: [totp], federated}` to `/oauth/login`.
- `federated` is a token the hub gave only to that page.
- A caller that knows only the `request_id` cannot reuse the upstream login.
- Without an authenticator, the page asks for a passkey instead.
- Upstream login plus TOTP is AAL2, with `amr: ["otp", "fed", "mfa"]`.

**Revocation.** `alias_unlink` ends the hub sessions and refresh tokens that signed in
through that alias, the way revoking a device ends its sessions.

**Attributes.** A provider supplies attributes only if its entry says which, as a map
from its claim to the Kith attribute it becomes:

```json
{ "id": "telegram", …, "attributes": { "name": "name", "phone_number": "phone" } }
```

- With no `attributes` (the default), the provider only proves who signed in, and its
  UserInfo endpoint is never called.
- Otherwise the hub also calls UserInfo (`userinfo_endpoint`, or the one in discovery)
  with the access token. UserInfo's `sub` MUST equal the ID token's, or the login fails
  (OIDC Core §5.3.2). Claims in the signed ID token win over UserInfo's.
- Only the listed claims are kept, and only plain values (string, number, boolean).
- `email` is kept only with `email_verified: true`. `phone_number` is dropped when
  `phone_number_verified` is `false`.
- The directory and the KEL win: an upstream attribute fills a gap and never replaces
  a value the hub already has. No claim can become `aliases`, `aal` or
  `email_verified`.
- The attributes last for that login's session and its refresh tokens. They do not
  raise the AAL.
- Group rules see them (§4.3). Listing `email` for a provider therefore lets that
  provider put people in any group whose rule matches on email. List an attribute
  only for a provider you would trust with every rule that reads it.
- If UserInfo cannot be reached, the login continues with the ID token's claims only.

**Linking from the account page.** A provider account can also be linked from
`/whoami`, with a session that rests on one of the identity's devices (not on a
provider login or a code alone):

```
Page     POST /whoami/link/{id}            (hub session cookie, the hub's own Origin)
Hub      200 {"url": <authorization URL>}  Set-Cookie: kith_upstream=<state>
Browser  goes to the provider, signs in, comes back to /oauth/upstream/{id}/callback
Hub      verifies the account as above, links it, 303 → /whoami
```

- The hub keeps such a link itself, like one made at sign-up (§7.11), not in the KEL.
  `kith alias link` is still the way to put a link in the log.
- One account per provider per identity: linking another replaces the first.
- An account the hub already links to another identity is refused (409). Unlink it
  there first.
- `POST /v1/account/unlink {"alias"}` (same session and Origin rules) removes a link
  the hub keeps, with any remembered attributes. Sessions that came through the account
  end, as with `alias_unlink`.
- The page lists each configured provider in `providers`: `id`, `name`, the linked
  `alias` or `null`, the remembered `attrs`, and `checked_at`.

Not yet implemented:
- Signed or encrypted UserInfo responses (`application/jwt`).
- Linking from the browser for links in the KEL: the page links in the hub only.
- The API challenge flow (§2.3). Upstream login works through the login page only.
- Telegram's popup JS library and native SDKs. The hub uses the redirect flow.

Tested in process against a stand-in provider (`crates/kith-hub/tests/upstream.rs`).
Not yet run against Telegram itself.

### 7.8.1 Account attestations

The `aliases` attribute is what an identity says about itself: anyone can link any
alias (§5.1). An app that needs to know an account is really this person's asks the hub
to say so. The hub is the oracle here, so the app trusts the hub to have checked.

An app adds the `linked_account` scope. If the login came through an upstream provider,
the token response carries `account_attestation`, a JWT signed with the hub's EdDSA key
(in its JWKS), with header `typ: kith-account+jwt`:

```json
{
  "iss": "https://hub.example",
  "sub": "did:kith:…",                       // or the pairwise subject (§7.2)
  "aud": "app",                              // the client id
  "iat": 1800000000, "exp": 1800000900, "jti": "…",
  "provider": "facebook",                    // this hub's id for the provider
  "provider_iss": "https://www.facebook.com",
  "account": "1029384756",                   // the ID token's sub
  "verified_at": 1799999970                  // when the hub verified that ID token
}
```

- The hub MUST issue one only for the alias of the login in hand, whose ID token it
  verified (§7.8). It MUST NOT issue one from the KEL's alias list. A login with a
  passkey, a wallet or a device key gets none, even when the identity links accounts.
- The field is absent when there is nothing to attest. Absence proves nothing either way.
- A provider no longer in the hub's configuration gets none.
- Consent (§7.3) shows the account before it is released. Pairwise clients get it too if
  they ask, so the user's agreement is what links the pseudonym to the account.
- A refresh issues a new attestation with the original `verified_at`, and stops once the
  alias is unlinked (§7.8, Revocation).

An app MUST verify it as §3.5 says for access tokens, with `typ` `kith-account+jwt`, and
`aud` equal to its own client id. It MUST also refuse an empty `provider`, `provider_iss`
or `account`, and a `verified_at` in the future. It compares `provider_iss`, not
`provider`, and decides itself how old a `verified_at` it accepts. The shared cases are
`spec/test-vectors/attestations.json`. Verifiers: `verify_account_attestation` (Rust),
`createAttestationVerifier` (JS), `AttestationVerifier` (Python).

What it does not say: `account` is the provider's `sub`, which some providers scope to
the app. It proves "the same account this hub saw", not a public handle or a real name.

**Facebook.** `Upstream::facebook(app_id)` is the preset; as a JSON entry:

```json
{
  "id": "facebook", "name": "Facebook",
  "issuer": "https://www.facebook.com",
  "client_id": "<app id>",
  "authorization_endpoint": "https://www.facebook.com/v25.0/dialog/oauth",
  "token_endpoint": "https://graph.facebook.com/v25.0/oauth/access_token",
  "jwks_uri": "https://www.facebook.com/.well-known/oauth/openid/jwks/",
  "token_request": "get"
}
```

Facebook's discovery document lists neither the code flow nor a token endpoint, so all
three endpoints are given. `token_request: "get"` sends the code in a URL, as Facebook
documents. PKCE is the proof, and the hub refuses a `client_secret` on such an entry
rather than put it in a URL. `sub` is per app (`subject_types_supported: ["pairwise"]`).
Register `{hub issuer}/oauth/upstream/facebook/callback` as a redirect URI.

Tested against a stand-in that exchanges codes the same way. Not yet run against
Facebook itself.

**Plain OAuth 2.0 providers (Discord).** `"protocol": "oauth2"` is for a provider that
issues no ID token. The hub runs the same code flow (PKCE, `state`, no `nonce`), then
calls `userinfo_endpoint` with the access token it was just given. The account is that
profile's `subject_claim` (default `sub`). No discovery is fetched, so
`authorization_endpoint`, `token_endpoint` and `userinfo_endpoint` are all required,
and the code is always posted.

The evidence is weaker than a signed ID token: the hub trusts the profile API over TLS,
for a token bound to this browser's PKCE code, and nothing it keeps can be shown to a
third party. The login is AAL1 `fed` as in §7.8, and an attestation from such a login
names the account the profile API returned.

`Upstream::discord(client_id, client_secret, guild)` is the preset; as a JSON entry:

```json
{
  "id": "discord", "name": "Discord",
  "issuer": "https://discord.com",
  "client_id": "<application id>", "client_secret": "<client secret>",
  "scope": "identify guilds.members.read",
  "authorization_endpoint": "https://discord.com/oauth2/authorize",
  "token_endpoint": "https://discord.com/api/v10/oauth2/token",
  "userinfo_endpoint": "https://discord.com/api/v10/users/@me",
  "protocol": "oauth2", "subject_claim": "id",
  "attributes": { "id": "discord_id", "username": "discord_username", "global_name": "discord_name" },
  "discord_guild": { "id": "<server id>", "roles": { "<role id>": "mod" } },
  "remember": true
}
```

- The alias is `https://discord.com#<user id>`.
- **Server membership.** With `discord_guild`, the hub also asks Discord for the
  account's membership in that server (`GET /users/@me/guilds/{id}/member`, scope
  `guilds.members.read`). It sets `discord_member` (`true`, or `false` on Discord's 404)
  and `discord_roles`, a list of role names from `roles`, or role ids for roles not
  named there. Group rules can match on them: `principal has discord_roles &&
  principal.discord_roles.contains("mod")`. If Discord does not answer, both are left
  out. Only this check sets them: no `attributes` entry may name them, and the hub
  drops them from the profile.
- **Remembered attributes.** With `remember: true`, the hub keeps what it last verified
  for a linked account (at linking, and at each sign-in through the provider) and adds
  it to every token of that identity, however it signs in. These fill gaps the same
  way login attributes do, and go with the link when it is unlinked. They are as old
  as `checked_at` on the account page: someone who leaves the server keeps
  `discord_member: true` until they sign in with Discord or link again.
- Register `{hub issuer}/oauth/upstream/discord/callback` as a redirect in the Discord
  application's OAuth2 settings.

Tested against a stand-in Discord (`crates/kith-hub/tests/discord.rs`). Not yet run
against Discord itself. GitHub and X would fit the same `oauth2` entry without a
preset.

### 7.8.2 Verified contacts (email and phone)

An identity can prove to its hub that it receives mail at an address, or texts at a
phone number. The hub then attests it the way it attests an upstream account
(§7.8.1), with itself as the provider. Nothing an app does not need is public:

- **Private by default.** A verified contact goes to an app only when the user has
  agreed to that app's `email` or `phone` scope, and to nobody else. It never goes into
  the KEL, the DID document or an access token's `attrs`.
- **Public if wanted.** The user can publish a contact. The hub then answers lookups
  for it with a signed attestation anyone can check. Unpublishing ends that.
- **Checked again.** A verification has an age, and past `max_age` the hub stops
  attesting the contact until the user proves control again. Anyone who proves control
  of an address takes it over: it is one identity's at a time.

The hub keeps a contact as it was verified; an address that only needs comparing would
be hashed, but this one is shown to apps, so it is stored as it is. Codes are hashed.

**Addresses.** Contacts are URIs:

| Input | Contact |
|-------|---------|
| `ada@Example.COM`, `mailto:ada@example.com` | `mailto:ada@example.com` (lower case; one `@`, a dot in the domain, at most 254 characters) |
| `+1 (555) 555-0100`, `tel:+15555550100` | `tel:+15555550100` (E.164: `+`, 8 to 15 digits; spaces, dots, dashes and brackets are dropped) |

A number without its `+` country code is refused, not guessed at. A hub MAY limit
phone numbers to some prefixes (`phone_prefixes`, e.g. `+1`), which is the cheapest
defence against SMS pumping fraud.

**Proving control.** All of these take a hub bearer token (`aud` = issuer), or the hub
session of the account page (§7.11) when there is no `Authorization` header. A change
made with the session (every request below but `GET`) MUST carry the hub's own
`Origin`, or it is 403: the session cookie is `SameSite=Lax`, which other hosts on the
same registrable domain still send. The session acts with the device it signed in with,
so publishing from the page needs that device to have the `alias` cap, as with a token.

| Request | Effect |
|---------|--------|
| `POST /v1/contacts` `{"address"}` | Sends a 6-digit code to the address. It lasts 10 minutes and allows 5 wrong tries. A new request replaces the code. Rate limited per identity, per address and per client address (`contact_limit`, default 5 an hour each) |
| `POST /v1/contacts/confirm` `{"address", "code"}` | Verifies the contact: `verified_at` is now. If another identity held the address, it no longer does |
| `GET /v1/contacts` | The caller's contacts: `address`, `kind` (`email` or `phone`), `verified_at`, `fresh_until`, `fresh`, `public` |
| `PUT /v1/contacts/public` `{"address", "public"}` | Publish or withdraw. Publishing needs a fresh contact, and a device with the `alias` cap (or no device: a manage key) |
| `DELETE /v1/contacts` `{"address"}` | Forget it |

The message says what the code is for and which hub sent it. A text ends with the
origin-bound line `@{rp_id} #{code}`, so phones that support it offer the code only on
that site. Checking again is the same request and confirmation. Until it is confirmed,
the old verification stands, if it is still fresh.

**Freshness.** A contact is fresh until `verified_at + max_age`: by default 365 days for
email and 90 days for phone numbers, because carriers give numbers to new subscribers
after a few months. A stale contact stays listed, so the user can check it again, but
nothing is released or published for it. An app that wants more recent proof than the
hub's `max_age` compares `verified_at` itself.

**What apps receive.** With the `email` scope, an app whose user has no email from the
directory or an upstream provider gets the most recently verified fresh email as
`email`, with `email_verified: true`. With the `phone` scope it gets `phone_number` and
`phone_number_verified: true` the same way. The ID token and userinfo carry them, and
so does the consent page before anything is released. The token response also carries
`contact_attestations`: one `kith-account+jwt` (§7.8.1) per fresh contact of a granted
kind, with

```json
{ "provider": "email",                    // or "phone"
  "provider_iss": "https://hub.example",  // this hub: it checked the code itself
  "account": "mailto:ada@example.com",    // or "tel:+15555550100"
  "verified_at": 1799999970, … }          // when the code was confirmed
```

Apps verify it exactly as §7.8.1 says. A refresh looks the contacts up again, so a
contact that was removed, went stale or was taken over drops out.

**Public lookups.** `GET /v1/contacts/lookup?address=…` needs no token. For a published,
fresh contact it answers

```json
{ "address": "mailto:ada@example.com", "did": "did:kith:…", "verified_at": 1799999970,
  "attestation": "<kith-account+jwt, aud urn:kith:public, sub the DID>" }
```

and `404` otherwise, the same for a private contact as for one that does not exist. The
attestation verifies as in §7.8.1 with `urn:kith:public` as the audience. It lasts 15
minutes, so a copy shows what the hub said then, not that the contact is still held.
Trust it only from a hub you trust to check codes: anyone can run a hub. Publishing
puts nothing in the KEL, so withdrawing really withdraws, apart from copies already
fetched. An address the user wants permanently on record belongs in an `alias_link`
with a back-link from its own domain (§5.1) instead.

**Delivery.** The reference hub sends through Amazon SES (email) and AWS End User
Messaging SMS (texts), built with the `aws` feature, or appends each message to an
outbox file for tests and development. With neither configured, the contact
endpoints answer `501`. AWS credentials come from the usual chain (environment,
profile, instance role).

Not yet implemented:
- `kith resolve` following public contacts. Today a resolver asks the hub's lookup
  itself.
- An app asking the hub to check a contact again during sign-in. Phone numbers from the
  account page (the routes take them; the page asks only for email).
- Voice calls, and delivery receipts.

### 7.8.3 Verified domains (TXT, CNAME or HTML file)

An identity, a person's or an org's, can prove it controls a domain the way a site proves
it to Google or Bing: by publishing something only the domain's owner can publish. The
hub looks, and attests what it saw, as it does for a contact (§7.8.2). Because the proof
**names the identity**, nobody has to take the hub's word for it: any party can look at
the same records, and any hub can sign what it saw.

**The proof.** For identity `did` and domain `example.com` (lower case ASCII; an
internationalised name is written `xn--…`; IP addresses, single labels and reserved names
such as `localhost`, `.local` and `.internal` are refused), one of:

| Method | Publish | Accepted when |
|--------|---------|---------------|
| `txt`   | a TXT record at `_kith-challenge.example.com` with the value `kith-domain-verification=<did>` | a record is exactly that value (a longer DID that begins with it does not count) |
| `cname` | a CNAME at `_kith-<h16>.example.com` pointing at `<h32>.dv.kith.invalid` | the CNAME has that target (case and the trailing dot are ignored) |
| `html`  | a file at `https://example.com/kith-<h16>.html` containing `kith-domain-verification=<did>` | the response is `200` and some whitespace- or markup-delimited word of the first 16 KiB is that value |

`h16` and `h32` are the first 16 and 32 hex digits of SHA-256 of the DID's UTF-8 bytes
(a DNS label cannot hold a DID, and a CNAME has only its name and target to carry one).
`.invalid` is never delegated, so the CNAME target belongs to no hub and every verifier
reads the same record. The file name carries only `h16`, so a site that echoes the request
path into a "not found" page cannot be made to print the whole proof. A CNAME is for hosts
whose DNS panel does not allow a TXT record at the name; any one method is enough.

`kith_core::domain` implements the names and the checks with no network, and
`GET`-ing the same URLs yourself is a complete verifier. A domain proves only itself:
`example.com` says nothing about `www.example.com`, or the reverse.

**Proving it to the hub.** Both take a hub bearer token (`aud` = issuer):

| Request | Effect |
|---------|--------|
| `POST /v1/domains` `{"domain"}` | What to publish for the caller's DID: `{domain, did, methods: {txt: {type, name, value}, cname: {type, name, value}, html: {url, body}}}`. Nothing is stored and nothing is looked up. |
| `POST /v1/domains/verify` `{"domain", "method"?}` | Looks for the proof (all allowed methods in the order txt, cname, html, or the one named). Found: the caller holds `dns:example.com` as a contact and the answer is the contact (§7.8.2) plus `method`. Not found: `422 verification_failed` with `checked`, one `{method, ok, why}` per method tried. Rate limited per identity and per client address (`verify_limit`, default 10 an hour each); a limited call looks nothing up |

A verified domain is a contact whose address is `dns:example.com` and whose `kind` is
`domain`, so `GET /v1/contacts`, `PUT /v1/contacts/public`, `DELETE /v1/contacts` and the
public `GET /v1/contacts/lookup?address=dns:example.com` work as in §7.8.2, with these
differences:

- **Proved by a record, not a code.** `POST /v1/contacts` refuses a `dns:` address.
- **Freshness.** `max_age` defaults to 90 days (domains change hands). A stale domain
  stays listed and is attested again after another `verify`, which keeps its
  publication if the same identity proves it.
- **Takeover.** Whoever proves a domain last holds it, and the earlier holder's
  publication ends. If DNS names two identities, whichever verified last holds it here.
- **Release.** Only with the `domain` scope, and only as attestations in
  `contact_attestations` (`provider: "domain"`, `account: "dns:example.com"`); never as
  an ID-token claim, and never in an access token. The `email` and `phone` scopes do not
  release domains.

**Witnesses.** `GET /v1/domains/attest?domain=…&did=…` needs no token and no account.
The hub looks for `did`'s proof exactly as above and, if it finds one, answers

```json
{ "domain": "dns:example.com", "did": "did:kith:…", "method": "txt",
  "verified_at": 1799999970,
  "attestation": "<kith-account+jwt, provider \"domain\", aud urn:kith:public, sub the DID>" }
```

The attestation verifies as in §7.8.1 (the audience is `urn:kith:public`). It lasts 10
minutes: it says what this hub saw just now, so a relying party that wants a later answer
asks again, and nothing is stored. The DID is only a string here (an org's usually has
no account on the hub), so a witness says "this domain publishes a proof naming this
DID", not that the DID's KEL is valid; check that separately (§1). **Several hubs can
witness one claim**, each signing with its own key. A relying party lists the hubs it
trusts and decides how many must agree. A claim signed by a hub it does not trust, or by
one hub only, is as strong as that hub.

A hub MAY accept only some methods (`methods`): a file on a shared host is a weaker proof
than a DNS record, and an operator who thinks so leaves `html` out.

**What the hub's lookups guard against.** The domain is the caller's input, so the hub is
making requests a stranger steers. The reference hub fetches the HTML file only over
HTTPS on port 443, from an address it resolved itself and checked is public (not
loopback, private, link-local, carrier-grade NAT, unique-local, multicast, or IPv4 inside
IPv6), connecting to exactly that address; follows no redirect; gives up after 10 seconds;
and reads at most 16 KiB. Names that are IP addresses or reserved are refused before any
lookup. DNS answers are not DNSSEC-validated.

Not yet implemented:
- Methods without a hub. `kith domain attest` asks a hub to look; a verifier that wants
  no hub reads the records itself with `kith_core::domain` (Rust only today; no JS or
  Python helper, and no shared vectors).
- Subdomain and wildcard rules, and a public-suffix list: `co.uk` cannot be proved only
  because no one can publish there.
- Organisation-level proofs by a signed statement from an existing domain proof's holder
  (an org proving a domain through a member's proof).
- An app asking the hub to check a domain again during sign-in; verification is CLI only.
- Continuity: the hub knows when it last saw the proof, not that it was there all along.

### 7.8.4 Names in a verified domain

Whoever holds `dns:example.com` (§7.8.3) can give out names under it, `ada@example.com`,
and the hub answers WebFinger for them. This is the back-link of §5.1.1 for a domain that
runs no WebFinger server of its own: the domain says "`ada@example.com` is this root", and
the root's log has to say "I link `ada@example.com`". Neither alone resolves, so a domain
cannot claim a person, and a person cannot claim a domain's name.

The holder uses a hub bearer token (`aud` = issuer); a call from an identity that does not
hold the domain, fresh, is `403`. The holder is the identity that ran `kith domain verify`,
so an org whose proof is made by a member (§7.8.3, not yet implemented) cannot do this yet.

| Request | Effect |
|---------|--------|
| `PUT /v1/namespaces/{domain}/{local}` `{"did"}` | Gives the name to that root, replacing whoever had it. The DID must have a log on this hub (the answer says this hub serves it). Answers `{alias, domain, local, did, held_by, linked, created}`; `linked` says whether the root's log already links the alias. `409` past 1000 names from one holder under one domain. |
| `DELETE /v1/namespaces/{domain}/{local}` | Takes the name back. The holder may remove any name under the domain, including one a former holder gave. `404` if there is none. |
| `GET /v1/namespaces/{domain}` | The names the caller gave out, with `linked`. A list of people is not public, so it is the holder's alone. |
| `GET /.well-known/webfinger?resource=acct:ada@example.com[&rel=…]` | The JRD below. No token. |

**The name.** `acct:{local}@{domain}`; `mailto:` and the bare address name the same alias
(§5.1.1). `local` is 1 to 64 of `a-z`, `0-9`, `.`, `_`, `+` and `-`, starting with a letter
or digit, lower case only: one spelling, so the string the hub returns is the string the
log links. The domain is lower-cased as in §7.8.3. A name has one root.

**The answer.**

```json
{ "subject": "acct:ada@example.com",
  "links": [
    { "rel": "urn:kith:root", "href": "did:kith:…",
      "properties": { "urn:kith:hub": "https://hub.example" } },
    { "rel": "http://webfinger.net/rel/profile-page", "type": "application/json",
      "href": "https://hub.example/v1/profile/did:kith:…" },
    { "rel": "http://openid.net/specs/connect/1.0/issuer",
      "href": "https://hub.example" } ] }
```

The last link is OpenID Connect Discovery 1.0 §2: an app that has only `ada@example.com`
asks `…/.well-known/webfinger?resource=acct:ada@example.com&rel=http://openid.net/specs/connect/1.0/issuer`
and sends her to that issuer with `login_hint=ada@example.com` (§7.4.1). It names the
hub, not the person, so it is served for every live name, linked or not; the login page
still finds the account only once both sides agree.

It is served as `application/jrd+json` with `Access-Control-Allow-Origin: *` (RFC 7033 §5)
and `Cache-Control: public, max-age=60`. `rel` (repeatable) keeps only the links of those
relations; the subject stays. A `resource` that is absent, not a URI, or an `acct:` or
`mailto:` without a user is `400` (RFC 7033 §4.2); one the hub holds nothing for, or whose
host it cannot hold, is `404`, whether the name never existed, was removed, or lost its holder.

**A name is live only while its giver holds the domain.** The hub serves a name, and shows
it anywhere, only if the identity that gave it holds the domain now and its verification is
fresh (§7.8.3). When the domain changes hands, or goes unchecked past `max_age`, its names
stop answering at once; nothing is deleted, so they return if that identity proves the
domain again. The new holder starts with an empty list, and a name a former holder gave
stays stored (and unserved) until the holder replaces or removes it.

**Both sides on the profile.** `GET /v1/whoami` (§7.14) lists, as `namespaces`, every live
name that points at the caller: `{alias, domain, held_by, linked}`, including names the
caller has not linked yet, so an offer is visible. `GET /v1/profile/{did}` lists only the
names whose root links them, which is the proof anyone can check: the domain's holder and
the root's own log agree. The profile path also takes such a name, in any of its spellings
(`/v1/profile/ada@example.com`), and answers `404` unless the name is live and linked.

**Being found.** A resolver (§5.1.1) asks the alias's own host, so the domain sends
`/.well-known/webfinger` to the hub, as sites that host their WebFinger elsewhere do:

```
location = /.well-known/webfinger { return 307 https://id.example.com$request_uri; }
```

Resolvers follow the redirect (RFC 7033 §4.1). Without one, `kith finger ada@example.com
--hub https://id.example.com` asks the hub directly, then checks the root's log as
`kith resolve` does. The root links the name as any alias: `kith alias link
mailto:ada@example.com`.

Not yet implemented:
- Names for an org, or given by an identity without a hub account (see §7.8.3).
- Subdomain and wildcard names, and handles outside a verified domain (`/u/ada` on the hub
  itself, with no domain behind it).
- A name that points at a root whose log another hub serves.
- Deleting names whose giver lost the domain; they are only unserved.
- `aliases`, `titles` and `properties` beyond the three links above in the JRD.

## 7.9 Deployment notes

- **State.** The data directory (`--data`, default `.kith-hub`) holds:
  - `hub.sqlite`: hub sessions, codes, refresh tokens, pending sign-in requests,
    remembered consent, registered clients, TOTP enrollments and lockouts, co-signer
    keys, the token replay cache and rate-limit counters. A restart signs nobody out
    and asks nobody for consent again. Session cookies, codes, refresh tokens and
    request ids are stored as their SHA-256, so a copy of the file cannot be replayed.
    It is in WAL mode: back up `hub.sqlite` and `hub.sqlite-wal` together, or use
    `sqlite3 hub.sqlite .backup`.
  - `kels/`: one JSON file per identity, as published. Anyone may mirror these.
  - `hub-key.json`, `hub-rsa-key.json`, `hub-secret.json`, `hub-revoker.json`: the
    hub's own keys. Losing them changes the issuer's keys and every pairwise subject.
  - `blocks/`, `revocations/`: policy DAGs and revocation chains (§8).

  A hub from before the store imports `totp.json`, `cosigners.json` and `clients.json`
  on first start and renames them `*.imported`. Login challenges (5 minutes) and
  passkey enrollments in progress (10 minutes) stay in memory: after a restart the
  login page is handed a fresh challenge and retries; an enrollment is started again.
- **The bundle file** (`--bundle`). The hub reads it again whenever its modification
  time or length changes, at the next request that needs groups or roles. A file that
  fails to load (half written, invalid, gone) leaves the last good bundle in force: the
  hub logs why and reports it in `GET /v1/admin/stats` (§7.10). At startup there is no
  last good bundle, so a file that fails to load stops the hub from starting.
  - Keeping the old bundle trades one failure for another. A sign-in still gets the
    groups and roles it had, so a typo cannot lock everyone out; but a removal in a
    file that fails to load does not take effect. Check a file before it is deployed
    (§4.1.1, `kith bundle check`) and confirm with the stats that it loaded. To take
    access away at once, use a revocation (§8.7) or end the identity's sessions.
  - Replace the file by renaming a complete copy over it, so the hub never reads half
    of one.
  - `kith bundle edit` edits a bundle file in the browser, on the operator's own
    machine; the hub never takes writes. It lists people from
    `GET /v1/admin/identities`, shows each person's groups and roles as the file
    stands, and saves only a file that passes §4.1.1.
- **Rate limits.** `POST /oauth/login` allows 20 attempts per minute and
  `POST /oauth/register` 20 per hour, per client address. One more answers `429` with
  a `Retry-After` header and `{"error": "rate_limited", "retry_after": <seconds>}`.
  The client address is the peer's unless the hub is told what is in front of it (next
  item). Every limit per client address counts an IPv6 address by its /64: one
  subscriber usually holds a whole /64 and can send from any address in it. An IPv4
  address mapped into IPv6 (`::ffff:198.51.100.10`) counts as the IPv4 address. Every
  place a TOTP code is checked (`/v1/auth/verify`, `/v1/cosign`, and a token
  exchange with `totp`) shares a third budget of 20 per minute per address
  (`totp_limit`), and a reset with a code counts against it too. TOTP has its own
  lockout per identity (§2.3). Counters live in the store, so a restart does not reset
  them.
- **The client address behind a proxy.** Rate limits, and the address the phone sign-in
  page shows (§7.15), are only as good as the address the hub is given.
  - Behind one reverse proxy, start the hub with `--behind-proxy`: the client address is
    then the last `X-Forwarded-For` entry, the one your proxy appended (earlier entries
    are whatever the client sent). Without the flag that header is ignored.
  - Behind a CDN that last entry is the CDN's edge, so every visitor through one edge
    shares one budget, and one of them can spend it for all. Trusting the entry before
    it is no fix when the origin can be reached without the CDN, as a public hostname
    such as a Tailscale Funnel's can: a client that goes there directly writes that
    entry itself.
  - **Behind CloudFront**, give the hub a secret with `--cloudfront-secret` (or
    `KITH_CLOUDFRONT_SECRET`), at least 32 characters (`openssl rand -hex 32`), and set
    the same value on the distribution's origin as the custom header
    `Kith-Origin-Secret`. A request that carries the secret takes its address from
    `CloudFront-Viewer-Address`: the viewer's address, a colon and the source port
    (`198.51.100.10:46532`, or for IPv6 `2001:db8::1:46532`), whose port the hub drops.
    Any other request (no secret, a wrong one, or not exactly one address that parses)
    falls back to `--behind-proxy` or the peer, so going around CloudFront gets a client
    only its own address. The hub does not refuse such requests.
  - The origin request policy must forward `CloudFront-Viewer-Address` and must not
    forward `Host` (the origin's certificate is for its own name). AWS documents its
    managed `AllViewerExceptHostHeader` policy as doing both. If the secret arrives
    without a usable address, the hub logs it once and uses the fallback.
  - The secret is as private as the distribution's configuration and the hub's
    environment. To rotate it, start the hub with both values, comma-separated; change
    the header on the distribution; once that has deployed, drop the old value.
- **TLS.** The hub speaks plain HTTP. Terminate TLS in front of it and set `--issuer`
  to the `https://` URL; cookies are then marked `Secure`.
- **RP id.** WebAuthn only allows passkeys on the RP id's domain.
  - For local development, the hub must be reached as `http://localhost:PORT`, not
    `127.0.0.1`. `kith hub serve` defaults the issuer accordingly.
  - In production, the issuer's host is the RP id, e.g. `id.example.com`, or set
    `--rp-id example.com` to share passkeys across subdomains.
- **Grafana** (generic OAuth). This configuration is not yet tested against a running
  Grafana:

```ini
[auth.generic_oauth]
enabled = true
name = Kith
client_id = grafana
client_secret = change-me
scopes = openid profile email groups
auth_url = https://id.example.com/oauth/authorize
token_url = https://id.example.com/oauth/token
api_url = https://id.example.com/oauth/userinfo
use_pkce = true
login_attribute_path = preferred_username
role_attribute_path = contains(roles[*], 'billing-admin') && 'Admin' || 'Viewer'
```

- **DigitalOcean** (team SSO). DigitalOcean reads the team role from `team_role` in the
  ID token, so give the client that claim (§7.2.2). Owner cannot be given through SSO.
  This configuration is not yet tested against DigitalOcean:

```json
{
  "client_id": "digitalocean",
  "client_secret": "change-me",
  "name": "DigitalOcean",
  "redirect_uris": ["<the callback URL DigitalOcean's SSO settings show>"],
  "claims": {
    "team_role": {
      "source": "roles",
      "values": [
        { "when": "ops-lead",      "value": "Modifier" },
        { "when": "billing-admin", "value": "Biller" }
      ],
      "default": "Member"
    }
  }
}
```

## 7.10 Admin API

For the hub's operator, under `{issuer}/v1/admin/`. Two credentials open it:

- the bearer token given as `kith hub serve --admin-token` (or `KITH_ADMIN_TOKEN`);
- a hub access token (`aud` = issuer, §2.3) for an identity whose roles include the
  admin role, `hub-admin` by default. The policy bundle decides who is in that role,
  so "who runs the hub" is an ordinary Kith authorization question. The token's `aal`
  MUST be 2 or more as well, whatever level the bundle gives the role at: a weaker
  sign-in in the role gets `403`.

| Method, path | Does |
|--------------|------|
| `GET /v1/admin/stats` | Counts of sessions, refresh tokens, codes, pending requests, grants, registered and configured clients, TOTP enrollments, co-signers and KELs; uptime; and `bundle`: the file's `path`, when the bundle in force was loaded (`loaded_at`), its numbers of `groups` and `roles`, and `error`, why the file as it is now is not the one in force (null when it is). |
| `GET /v1/admin/identities` | Every identity the hub holds a KEL for, oldest first: `did`, `created`, `updated`, `devices`, public `aliases`, `linked` provider accounts, verified `contacts` (`address`, `verified_at`, `public`), `totp`, `work`, `last_sign_in` (of its live hub sessions), its `directory` attributes, and its standing `groups` and `roles` (with `memberships_error` when they could not be worked out, as for a principal the org revoked). Standing means worked out from the KEL and the directory alone, so a rule on `aal`, `amr` or an upstream attribute does not match here even where a sign-in would meet it. |
| `GET /v1/admin/sessions[?did=…]` | Live hub sessions: `sid`, `did`, `device`, `alias`, `aal`, `amr`, `auth_time`, `expires`, `clients`. Never the cookie. |
| `DELETE /v1/admin/sessions/{sid}` | Ends that session. Its unredeemed codes and its refresh tokens die; clients that registered a logout URI are told (§7.6). |
| `DELETE /v1/admin/identities/{did}/sessions` | Signs the identity out everywhere: every session, and every refresh token, including those whose session already expired. |
| `DELETE /v1/admin/identities/{did}/totp` | Forgets the identity's authenticator, for an owner who lost it and has no strong sign-in. |
| `GET /v1/admin/clients` | Configured and registered clients, with `source` and `has_secret` in place of the secret. |
| `DELETE /v1/admin/clients/{id}` | Deletes a registered client with its grants and refresh tokens. A configured client answers `409`: edit the clients file. |
| `GET /v1/admin/grants/{did}` | What the identity agreed to share, per client: scopes and when. |
| `DELETE /v1/admin/grants/{did}/{client_id}` | Withdraws that consent. The client's refresh tokens for the identity die, and it is asked again next time. |
| `GET /v1/admin/org-requests[?state=…]` | The queue of identities asking to be named as orgs, with evidence and checks (§8.6.2). |
| `POST /v1/admin/org-requests/{id}/approve`, `…/reject` | Names the org, or rejects the request with a `reason` the org reads (§8.6.2). |
| `GET /v1/admin/orgs`, `DELETE /v1/admin/orgs/{name}` | Every named org; takes a registered name back (§8.6.2). |

The org routes also take the hub session of an identity in the admin role at AAL 2 or
more, for the queue page at `/admin/orgs`. A change made that way must carry the hub's
own `Origin` (§8.6.2).

Adding a client through this API, and a queue of requests to approve or deny, are
drafted in §7.2.1 and not implemented.

Responses are JSON with `Cache-Control: no-store`. Errors have the API's usual
`error` and `error_description`: no credential is `401`, an identity outside the
role `403`.

```bash
curl -s -H "authorization: Bearer $KITH_ADMIN_TOKEN" https://id.example.com/v1/admin/sessions
curl -s -X DELETE -H "authorization: Bearer $KITH_ADMIN_TOKEN" \
  "https://id.example.com/v1/admin/identities/did:kith:…/sessions"
```

## 7.11 Browser sign-up

A hub started with `--signup` lets anyone create an identity at `GET /signup`, with a
passkey and nothing else. It is off by default: it turns a hub into an open registry.

```
Browser  POST /v1/signup                        → {id, handle, rp_id}
         navigator.credentials.create({ user.id = handle, ES256, resident key })
         POST /v1/signup/{id}/key {key, recovery_key, credential_id?}
                                                → {message}   the inception to sign
         navigator.credentials.get({ challenge = SHA-256(message) })
         POST /v1/signup/{id}/sig {sig}         → {did}
```

The identity the hub records:
- `manage`: the new passkey, alone.
- `next`: the digest of a policy naming one **recovery key**. The browser generates it
  (ECDSA P-256) and offers it as a file to download before the passkey exists; the hub
  only ever receives its public `did:key`.
- one device, the passkey, `kind: passkey`, `aal: 2`, `caps: [session, alias]`,
  `rp_id` the hub's, named `passkey`.

The passkey signs the inception itself with a WebAuthn assertion, which satisfies both
the manage policy and the device's proof of possession (§1.6). The hub checks the
assertion as it checks a login (its RP id, its origins), then the log as it checks any
`PUT /v1/kel/{did}`. It holds no key for the identity.

Nothing personal goes into the log, which is public and mirrored: not a name, not an
email address. The name the visitor types is the passkey's label on their own device
and is never sent.

**User handle.** A passkey's user handle is fixed when it is created, but the DID is a
hash of the inception, which contains the passkey's public key. So the handle is not the
DID, as it is for `kith passkey enroll` (§7.7). It is `h_` and 128 random bits, kept in
the hub's store next to the DID once the identity exists. `POST /oauth/login` accepts
either as `did` and resolves a handle before anything else. An app never sees a handle:
`sub` is the DID (or its pairwise form).

**Account page.** `GET /whoami` shows who this browser is signed in as. It works with or
without `--signup`.
- Signed out, it asks for a passkey (username-less, as the login page does) and posts
  `{challenge_id, did, factors}` to `POST /whoami`. `did` may be a handle. The hub checks
  the factors as `/oauth/login` does, but one of the identity's devices must have signed:
  the page is open to anyone, so a one-time code alone is refused. On success it starts
  the ordinary hub session (§7.6), so apps the person then visits get SSO. A failed
  attempt returns a fresh challenge. The endpoint shares `/oauth/login`'s rate limit.
- Signed in, it shows the DID, the devices in the log (and which one signed in), the
  session's assurance level and expiry, and what the hub keeps about the identity: a
  verified email, provider accounts linked to it, its work (§7.12), and whether it has
  an authenticator app. It never shows the handle. "Sign out" is `GET /oauth/logout`.
- **Email.** Signed in, the page adds and verifies an email address with the contact
  routes of §7.8.2 and the hub session, no CLI: an address, "Send a code", the code,
  "Verify". Each verified address shows when it was verified, "Remove", and, when the
  session's device has the `alias` cap, "Let people find me by this email when they sign
  in" (publishing it, which the email step of §7.4.1 then finds). A stale one offers
  "Check it again". Apps that are granted the `email` scope get the address in the ID
  token's `email` claim with `email_verified: true`. The page data carries `contacts`
  (the email and phone contacts, as `GET /v1/contacts` lists them), `sends_email`
  (whether this hub can send a code) and `may_publish`.
- **Authenticator app.** Signed in, the page can set one up, with the hub session as
  the credential and no CLI:
  - `POST /v1/account/totp` returns `{secret, otpauth_uri, qr}`, as
    `POST /v1/totp/enroll` does, plus `qr`, the URI as a QR code in a `data:` SVG URL.
    A new call replaces a secret not yet confirmed. With a confirmed one it is 409;
    replacing it is `DELETE /v1/totp`.
  - `POST /v1/account/totp/confirm` with `{code}` turns it on. It shares the per-address
    TOTP rate limit, and the identity's lockout applies.
  - Both need a session that rests on one of the identity's devices. A session through a
    provider alone, or through a one-time code alone, gets 403: otherwise whoever holds
    the provider account would choose the second factor. Without a session it is 401.
- The session holds only while the device it signed in with is still in the log, as for
  SSO. `GET /` sends a signed-in browser here, and anyone else to `/signup` (with
  `--signup`). The sign-up page ends here unless an app sent the visitor.

**Limits.**
- `POST /v1/signup` is rate limited per client address (default 5 an hour), and at
  most 1000 sign-ups are in progress at once. Each lasts 10 minutes.
- Both the log (`kels/`) and the handle (`hub.sqlite`) are needed to sign in; back up
  both.
- The identity starts with one device, and the passkey alone approves new ones. More
  devices join through §7.13, approved by that passkey in a browser. The recovery key
  can then make other devices manage signers (`kith manage set`, §7.13). Until it has,
  losing the passkey loses the account; nothing yet uses the recovery key from a
  browser, or from a machine that is not a device of the identity.
- The identity has no name or email attribute, so tokens carry no `name` or `email`
  claim. Attributes come from the directory (§4.3) or an upstream provider (§7.8).

The page loses nothing if the visitor skips the download, but the recovery key can't be
made again.

**Choosing the recovery key.** The hub only needs a public `did:key`, so the page offers
three sources and the hub cannot tell them apart:
1. **A generated key.** The browser makes a P-256 key and offers its private half as a
   file.
2. **Secret words.** The key is derived from words the visitor chooses, so nothing needs
   saving but the words. The derivation is fixed so it can be redone anywhere:
   ```
   phrase = NFKD(words), lower-cased, split on whitespace, joined with one space
   seed   = PBKDF2-HMAC-SHA-256(phrase, salt = "kith/recovery/p256/v1", 600000 rounds, 64 bytes)
   d      = (seed as a big-endian integer) mod (n − 1) + 1      n = the P-256 group order
   key    = did:key of the point d·G
   ```
   The page requires at least 5 words. The salt is fixed, so an attacker can try
   guesses against any account: the digest of the recovery key is public in the log.
   Six random words is a sensible floor; a short or familiar phrase will be found.
3. **A public key brought from elsewhere** (P-256, Ed25519 or secp256k1 as a `did:key`),
   derived or stored however the visitor likes. `POST /v1/signup/check` and an optional
   `recovery_key` on `POST /v1/signup` let the page vet it before a passkey exists.

In every case the hub receives the public key only, and the log holds only the digest of
the policy naming it until a rotation reveals the key.

**Sign-up through a provider.** With `--signup` and an upstream provider configured
(§7.8), a login from a provider account that no identity links is not refused. The
hub makes a **ticket**: the verified `{iss}#{sub}`, the login request that started it,
and the attributes the provider is trusted for. It redirects to
`/signup?ticket=…` and sets the ticket in an `HttpOnly` cookie. The sign-up above then
runs unchanged, so the account still gets a passkey as its manage key and a recovery
key, and the hub still holds no key for it.
- `POST /v1/signup` takes `{ticket}` and accepts it only when the cookie holds the same
  value, once, within 15 minutes. The ticket is a bearer value in a URL; without the
  cookie, anyone who saw the URL could link someone else's provider account to their
  own passkey.
- When the passkey's signature is accepted, the hub records `{iss}#{sub}` → the new DID
  in its own store, then writes the log. If writing the log fails the link is removed.
  An account already linked is refused (`409`).
- The link is **not** written into the identity's log, which is public and mirrored: it
  would publish a provider account number next to the DID. The hub is the only party
  that can check provider evidence, and it already issues the tokens, so this widens no
  trust. `kith alias link` still links an account in the log (§5.1); either kind signs
  the identity in, and a session ends when no link of either kind remains.
- The reply carries `redirect` and a session cookie when the hub could finish the sign-in
  the app started: the provider account signs in at AAL1 (`amr: fed`), the same as an
  existing identity would. Otherwise (the request expired, or it asks for more than
  AAL1) the person signs in with the passkey.
- The next login from that provider account signs in to that identity.
- Someone who typed an identity before choosing the provider is signing in, not signing
  up, and still gets the "not linked" page.

Not done: unlinking a provider account made this way, or linking another from a signed-in
session. Provider attributes (name, email) apply to the session that provided them and
are not stored.

## 7.12 Work

An identity can show it cost someone compute. This is a score, not a credential: it says
nothing about who the holder is, only that effort was spent on this identity.

A **proof** for `did` is a 64-bit `nonce` such that

```
SHA-256( "kith/work/v1" ‖ 0x00 ‖ did ‖ 0x00 ‖ nonce as 8 bytes, big-endian )
```

starts with many zero bits. The count of leading zero bits is the **work** of the proof.
Each extra bit doubles the expected effort, so work grows with the logarithm of the time
spent, and one hash checks a proof. The DID is in the preimage: a proof is for one
identity and can't be moved to another.

- `POST /v1/work {did, nonce}` records the proof if it has at least 12 bits and beats
  the one on record. Anyone may submit; it can only raise that identity's work. The
  identity must exist on the hub. It is rate limited per client address (default 120 a
  minute). The reply is `{bits, work}`.
- `GET /v1/work/{did}` returns `{did, work, nonce}`, so anyone can check the record.
- Access tokens carry the attribute `work` (0 when none), next to `aal`. Group rules
  and policies can use it: `principal.work >= 24`. The name is reserved, so an upstream
  provider can't set it (§7.8). An ID token includes `work` when the `work` scope is
  requested.
- The browser sign-up page offers to mine for the new account, and `kith work` does the
  same on all cores of a machine.

Limits:
- It prices bulk account creation; it doesn't prove a person. Someone with GPUs buys more
  work per second than a phone does, and a policy that gates on `work` should expect it.
- Bits are not comparable between hubs unless the hubs agree to trust each other's
  records; the proof itself is portable, since anyone can recheck it.

## 7.13 Joining a device

A device joins an identity through a **join request** that the hub holds for one
`add_device` event (§1.6). The identity's manage signers approve it, each with a
signature over the event's message, and the new device proves it holds its key with a
signature over the same message. Once the approvals satisfy the manage policy (§1.4)
and the proof is in, the hub appends the event to the log. This is how an identity
made in the browser (§7.11), whose manage key is a passkey that only a browser can use,
gains devices. It works for any identity whose manage signers can sign in a browser or
a terminal.

There are two ways in:

- **From a terminal.** `kith device join --hub https://hub.example` makes this
  machine's key (in the Secure Enclave when there is one, §1.3.3) and opens a request
  for it. It prints a link and a QR code. A browser signed in to the hub opens the link
  and claims the request for its identity, and a manage signer approves it.
- **By QR code, from the account page.** Signed in at `/whoami`, "Add a device" opens a
  request for the identity, with no device yet, and shows a QR code of its link. A
  phone that scans it makes a passkey on the hub's origin and proves it holds it; the
  account page then approves it.

```
Terminal  POST /v1/join {device}                   → {id, url}; prints url, QR, fingerprint
Browser   GET  /join/{id}, signed in; POST /v1/join/{id}/claim → {event, message}
Terminal  polls; checks the event; asks "Join did:kith:…?"; POST /v1/join/{id}/pop {sig}
Browser   credentials.get(challenge = SHA-256(message)); POST /v1/join/{id}/approve
Hub       manage policy met and proof in → appends the event; state "done"

Account   POST /v1/join/invite (session)           → {id, url}; the page shows a QR code
Phone     GET  /join/{id}; credentials.create(user.id = DID)
          POST /v1/join/{id}/device {key}          → {event, message}
          credentials.get(challenge = SHA-256(message)); POST /v1/join/{id}/pop
Account   polls; shows the fingerprint; credentials.get(…); POST /v1/join/{id}/approve
```

| Method, path | Who may call | Does |
|--------------|--------------|------|
| `POST /v1/join` `{device: {key, xkey?, name, kind, aal}}` | anyone; rate limited per address | Opens a request for a device that already holds its key. `kind` is `software` (`aal` 1) or `hardware` (`aal` 1 to 3); the device gets the caps `session` and `alias`. |
| `POST /v1/join/invite` `{name?}` | a hub session (§7.6) | Opens a request for the session's identity, for a passkey not made yet. |
| `GET /v1/join/{id}` | anyone with the id | The request as it stands: `state`, `did`, `device` (with its `fingerprint`), the unsigned `event` and its `message`, the signer ids in `approvals`, whether the manage policy is `approved`, whether the proof (`pop`) is in, `expires_at`, and `error` if it failed. |
| `POST /v1/join/{id}/claim` | a hub session, or a hub access token (`aud` = issuer, no actor, §2.3) | Binds a terminal's request to that identity and builds the event. Once per request. A token lets an identity made in a terminal (`kith init`), which has no browser session, claim with `kith device approve`. Claiming names the identity only; its manage signers still approve. |
| `POST /v1/join/{id}/device` `{key, name?}` | anyone with the id | Supplies the new passkey (`ES256`) for an invite and builds the event. Once per request. The device is a `passkey` at `aal` 2 with the cap `session`, scoped to the hub's RP id. |
| `POST /v1/join/{id}/approve` `{sig}` or `{webauthn}` | a manage signer | Adds one approval (below). |
| `POST /v1/join/{id}/pop` `{sig}` or `{webauthn}` | the new device | Adds the proof of possession. |
| `GET /join/{id}` | a browser | The page for every step and role. |
| `GET /join/{id}/qr.svg` | a browser | A QR code of the request's link. |

`state` is one of `waiting_for_identity` (a terminal's request nobody has claimed),
`waiting_for_device` (an invite with no passkey yet), `waiting_for_approval`, `done`
and `failed`.

Rules:
- The hub builds the event: `add_device` at the next `seq`, on the log as it holds it
  then. The terminal checks it before it signs: the DID that claimed it, the next `seq`
  and `prev` of that log, and exactly the device it asked for.
- An approval is a signature over the message by a signer of the manage policy that
  has not approved yet. It is `{sig}`, checked as §1.3 says, or `{webauthn}`: the
  assertion's `authenticator_data`, `client_data_json` and `signature`, which the
  browser sends without knowing its passkey's `did:key`. The hub tries each P-256
  signer of the manage policy and keeps the one it verifies against. Any WebAuthn
  signature, approval or proof, is checked as a login is: this hub's RP id and origins.
- The proof is a signature by the new device's key over the same message. A passkey
  proves with a WebAuthn assertion.
- When the approvals satisfy the manage policy and the proof is in, the hub appends the
  event, and `PUT /v1/kel` checks it again (§1.6). If the log moved in the meantime the
  request fails and must be started again.
- A request lasts 15 minutes and is held in memory. `POST /v1/join` counts against a
  per-address limit (default 20 an hour), and at most 1000 requests are open at once.

What a person checks:
- **The terminal**: the link is a bearer value, and whoever signs in and opens it first
  can claim the request. The terminal names the identity that claimed it and asks
  before it signs; `--did` makes it refuse any other.
- **The phone**: its page names the identity before it makes a passkey.
- **Fingerprints**: the approving page shows the new key's fingerprint (§7.7), and the
  terminal or the phone shows the same code for its own key. The person compares them
  before approving.

A terminal that holds a manage key approves with `kith device approve <link or id>`,
after the same check: its device key when that is a manage signer, or a manage key kept
there (§1.3.3), as many as the policy needs. A request nobody has claimed yet is claimed
first, with the terminal's hub token, once the person has said yes.

**Changing who approves.** Only a `rotate` replaces the manage policy (§1.5), and only
the keys committed in `next` sign one. For an identity made in the browser that is its
recovery key. On a device that has joined:

```bash
kith manage set 2 passkey mac phone --recovery-key kith-recovery-key.json   # or --recovery-words
```

This signs a `rotate` whose manage policy is 2 of those devices' keys (named by device
name, device id or `did:key`). It commits a new recovery key, saved as a file in the
format the sign-up page downloads, unless `--next did:key:…` names one held elsewhere.
The rotation reveals the old recovery key in the log, and it can't rotate again: the
new one replaces it. Sign-in is unchanged; each device still signs in alone.

The recovery key file:

```json
{ "kith": "recovery-key", "version": 1, "created": "2026-11-04T01:01:43.906Z",
  "hub": "https://hub.example", "signer": "did:key:zDn…",
  "private_key_jwk": { "kty": "EC", "crv": "P-256", "x": "…", "y": "…", "d": "…" } }
```

## 7.14 Profile and whoami

One identity's key event log, devices, sessions and recovery state in one place. The hub
builds both views from the KEL it stores, so a mirror can check them against
`GET /v1/kel/{did}`.

These are the API's views, as JSON. The browser's account page is `GET /whoami` (§7.11).

| Method, path | Who | Does |
|--------------|-----|------|
| `GET /v1/profile/{did}` | anyone, no token | What the log already makes public: `did`, `state` (the folded key state: `manage`, `next`, active `devices`, `revoked`, `aliases`), `events`, `recovery` and `namespaces` (names in verified domains that the domain and the root both vouch for, §7.8.4). Also `org`: `{name, source, approved, page}` when the hub names the identity as an org (§8.6.2), else null. `404` for a DID the hub has no log for. |
| `GET /v1/whoami` | the owner, with a hub access token (`aud` = issuer, no actor, §2.3) | The same, plus what only the hub holds: `token` (the claims that asked), `sessions` and, in `recovery`, `totp` and `cosigner`. `Cache-Control: no-store`. |

* `events` are oldest first. Each has `seq`, `ts`, `kind`, `digest`, `signers` (the signer
  ids that signed it) and `detail` (the rest of the event, such as the device added or the
  reason for a revocation).
* `sessions` are the caller's own live hub sessions, in the shape of the admin API's (§7.10):
  `sid`, `device`, `alias`, `aal`, `amr`, `auth_time`, `expires`, `clients`. Never the cookie.
* `recovery.next` is the hash of the rotation policy the log has committed to (§1.5), and
  `recovery.rotations` lists each rotation so far with the policy it revealed, the signers
  that signed it and whether it revoked every device. `recovery.totp` is `{enrolled,
  locked_until}` and `recovery.cosigner` is the co-signer's signer id, or `null` when
  none was ever asked for. Looking creates neither.
* The rule for what is public: anything derived from the KEL is public already, and
  nothing else is, but for `org`: the hub's own word that it names the identity as an org,
  which its public page at `/orgs/{name}` says anyway. No TOTP seed, cookie, code or refresh token is in either view.

**The hub cannot list recovery ("paper") keys.** `next` is a hash until a rotation uses
it, so the log and the hub know only the policies that were already spent. The machine
that holds the keys can say more: `kith whoami --full` fetches `/v1/whoami` and adds
`this_machine` (this device and every private key held here, from `kith keys list`) and
`recovery.this_machine`: whether the rotation policy stored here hashes to `next`
(`matches_next`), its `policy_signers`, and which of them are `held_here`. A `false` means
the keys here are not the ones the log commits to.

## 7.15 Signing in with a phone

The login page (§7.4) and the signed-out account page (§7.11) can be signed in by a
passkey on another device. The page opens a **handoff** and shows a QR code of its link;
the phone that scans it signs in with its passkey, which approves the handoff; the page
that opened it is polling, and finishes the sign-in itself. This works with no Bluetooth
and no browser support beyond WebAuthn on the phone, which is what the platform's own
cross-device ("hybrid") passkey sign-in needs.

```
Computer  POST /v1/handoff {request_id?}            → {id, url, secret, expires_in}; shows a QR code of url
Phone     GET  /handoff/{id}                         names the app and the computer; state "scanned"
          credentials.get(challenge = SHA-256(message))
          POST /v1/handoff/{id}/approve {challenge_id, did, factors}    or  POST /v1/handoff/{id}/deny
Computer  polls GET /v1/handoff/{id}; once "approved":
          POST /v1/handoff/{id}/finish {secret}      → {redirect} and the session cookie
```

| Method, path | Who may call | Does |
|--------------|--------------|------|
| `POST /v1/handoff` `{request_id?}` | anyone; rate limited per address | Opens a handoff for the login page's request, or with no `request_id` for the account page. Returns a `secret` once; the hub keeps its hash. |
| `GET /v1/handoff/{id}` | anyone with the id | `state` (`waiting`, `scanned`, `approved`, `denied`) and `expires_at`. Nothing about who. |
| `GET /handoff/{id}` | a browser | The phone's page: the app, the computer's browser and address as the hub saw them (§7.9: behind a CDN, configure the hub so that this is the visitor's address), and a challenge. Opening it sets `scanned`. |
| `GET /handoff/{id}/qr.svg` | a browser | A QR code of the handoff's link. |
| `POST /v1/handoff/{id}/approve` | the phone | A login (§7.4) over the handoff's own message. One of the identity's devices must sign, as on the account page: a one-time code alone does not. |
| `POST /v1/handoff/{id}/deny` | anyone with the id | Ends the handoff; the computer is told. |
| `POST /v1/handoff/{id}/finish` `{secret}` | the page that opened it | Takes the phone's login as this browser's: continues the app's request as `POST /oauth/login` would (consent, then the code), or for the account page starts a hub session. Once. |

The phone's message names the handoff, so an assertion made for any other page can't
approve it:

```
localhost wants you to sign in to Demo App on another device with your Kith identity.

URI: http://localhost:7777/handoff/{id}
Version: 1
Nonce: …
Issued At: …
Expiration Time: …
```

Rules:
- The link in the QR code is a bearer value for **approving** only. Finishing takes the
  secret, which the opening page holds and never shows, so someone who photographs the
  code can at most decline it.
- The session belongs to the phone's device: its `amr` is the phone's, and it ends when
  that device is revoked (§7.6). Its AAL is the phone's, **capped at 2**. The computer
  proved nothing itself, and a QR code can be relayed: a page that shows someone else's
  code can get them to sign it in. An app that asks for AAL3 (`acr_values` or the
  client's `min_aal`) is not offered the QR code, and an approval for one is refused with
  `step_up_required`.
- A handoff lasts 5 minutes and is held in memory, at most 1000 at once. Opening one
  counts against the login limit per address.

What a person checks, on the phone: the app's name, the computer's browser and address
(and whether that address is the phone's own), and that they scanned the code from a
screen in front of them. The page says so before the passkey is asked for. That relay
is the risk this flow adds; it is why the cap exists, and why the computer's address is
shown.

The page shows the QR code at once on a device with a fine pointer (a computer), and
behind "Sign in with your phone" under "Other ways to sign in" on a touch screen.

## 7.16 Not yet implemented

- A page for the user to review and withdraw remembered consent (the admin API can).
- Email-first sign-in that sends an org's people to the org's own identity provider
  (home realm discovery: an email domain the org holds, mapped to an upstream provider),
  and accounts created on a first sign-in through it.
- `domain_hint`, and `login_hint` forwarded to an upstream provider.
- Open client registration, and the registration management endpoint (RFC 7592).
- Admitting applications (§7.2.1, draft): requests at `/v1/client-requests`, the
  operator's queue to approve or deny them, and adding a client under a chosen
  `client_id` through `POST /v1/admin/clients`.
- `jwks_uri` and `sector_identifier_uri` for clients; encrypted userinfo.
- Logout notices when a session expires or its device is revoked; retries.
- Session management through `check_session_iframe`.
- Pushed authorization requests (PAR), DPoP-bound tokens.
- Per-client allowed web origins other than its redirect URIs' (§7.1.1).
- `claims` request parameter; request objects (JAR).
- Replacing or removing the authenticator app from the account page (`DELETE
  /v1/totp` and the CLI can).
- Recovery with the recovery key from a browser, or from a machine that is not a device
  of the identity (§7.11, §7.13); profile attributes and email verification for an
  identity created in the browser.
- Removing a device from the account page; joins that survive a hub restart.
- Editing clients, and an audit log, through the admin API.
- A profile page for people (HTML), and hub-local handles such as `/u/ada`. The public view
  lists no other proofs yet: public aliases whose back-links the hub checked (§5.1),
  verified domains (§7.8.3), published contacts (§7.8.2). Names in a verified domain
  (§7.8.4) are the one proof it lists. It lists no orgs or groups the identity
  belongs to (§8, §10) either.
- Ending your own sessions; today only the operator can (§7.10).
- The client address from a CDN other than CloudFront (§7.9).
