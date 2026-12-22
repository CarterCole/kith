# 3. Tokens and delegation

There are two tiers of tokens:
- **Chain tokens** are signed by the identity's own keys. They are verifiable by anyone
  who can resolve the KEL. They work without a hub and are how you delegate.
- **Access tokens** are signed by a hub and are ordinary RFC 9068 JWTs. Every
  framework already knows how to verify one, so resource servers only need a JWKS URL.

## 3.1 JWS algorithms

`EdDSA` (Ed25519), `ES256`, and `ES256K` are standard. `WebAuthn` is Kith-specific:
- The signing input is the usual `b64u(header).b64u(payload)`.
- The signature segment is
  `b64u(JSON{authenticator_data, client_data_json, sig})`.
- The WebAuthn challenge is `SHA-256(signing input)`.

This lets a passkey sign a grant directly.

## 3.2 Grant (device → session key)

```
header  { "typ": "kith-grant+jwt", "alg": "EdDSA" | "ES256" | "WebAuthn", "kid": "<did>#<device id>" }
payload { "iss": "<did>", "dev": "<device id>", "cnf": { "jwk": <session public key> },
          "aal": 2, "iat": …, "exp": …, "jti": …, "inst": "<label>"? }
```

The grant is signed by the device key named in `dev`. Its lifetime is typically 12
hours, and a verifier MUST refuse a grant whose `exp - iat` is over 24 hours. That
limits how long a stolen session key is useful, while device revocation stays
immediate. It also bounds the damage if a device is ever tricked into signing a grant
it didn't mean to (§2.3).

`inst` is optional and names an instance (§3.2.1). A device's own session grant has none.

### 3.2.1 Instances: a key another process made (normative)

A session key is usually made by the process that holds the device key, which signs the
grant in the same place. Nothing in a grant requires that. A device's holder can sign a
grant for a public key that **another process** made and keeps. That is how one agent
device (§1.3.3) stands for a swarm of short-lived agents without a key log event for
each: a grant is never in the key log (§1.5, the session layer), and neither is what it
certifies.

1. The child, an *instance*, makes an Ed25519 key. The private half never leaves it. It
   hands the parent its public JWK.
2. The parent signs a grant (§3.2) with its device key. `cnf.jwk` is rebuilt from the
   key, never copied from what the child sent, and `inst` is the label the parent chose.
3. The child signs session tokens (§3.3) with its own key and the grant in `kith_grant`,
   exactly as a session does, and exchanges them (§3.4).

**The label.** `inst` is 1 to 64 characters of `A-Z a-z 0-9 . _ : -`. A verifier MUST
refuse a grant whose `inst` is present and is anything else: empty, longer, another
character (no whitespace, `/`, control or non-ASCII characters), not a string, or `null`.
It is refused and not ignored, because a dropped label would make an instance look like
the device's own session. A grant with no `inst` is that, and still verifies. The parent
signs the label, so neither the child nor a hub can change it. A label names an
instance and authenticates nothing. The parent picks it, labels need not be unique, and
`(dev, inst)` is what an audit trail has; a parent that wants instances told apart gives
them different labels.

**Rules.** Each has a test in `kith-core` and the hub.
- *Capped like any grant.* At most 24 hours (§3.2). A certifier MUST refuse more, or a
  lifetime of zero or less. The effective aal is `min(grant.aal, device.aal)`, which for
  an agent device, always AAL 1, is 1.
- *Only a device with the `session` cap certifies* (§3.3, step 6). An agent device holds
  nothing else, so an instance never acts as `alias` or `revoke`, and its key is not one
  of the identity's: an event it signs is not a key log event.
- *No re-delegation.* A grant is valid only if a device in the key log signed it (§3.3,
  step 4). An instance holds a session key, so a grant it signs is refused. It can still
  sign delegation tokens, as any session can (§3.3), and they rest on its grant and end
  with it.
- *Revoking the parent device ends every instance at once*, and what they delegated. The
  grant's device must be active (§3.3, step 3). The hub's `org` revocations of a
  `device` (§8.7) do the same.
- *The certifier takes the key as given.* Nothing proves the child holds the key it
  sent: a grant only helps whoever holds it, and the parent decides whom to certify. A
  certifier MUST accept only an Ed25519 public key, as session tokens are signed with
  EdDSA, and MUST refuse a private key rather than make a grant from it.
- *Agent devices certify.* A person's device certifying an instance would hand its own
  aal to a plain key in another process, which the verifier cannot tell. `kith agent
  certify` refuses any device that is not an agent device. Other certifiers SHOULD.

**In tokens.** The hub's token for an instance has `amr` `["swk", "agent"]` (§2.5), `dev`
the parent's device, and `inst` (§3.5). A policy tells instances apart by `principal.inst`
(§4.2):

```cedar
forbid(principal, action == Action::"Mutation.payInvoice", resource)
  when { principal has inst && principal.inst like "worker-*" };
```

On a delegated login `inst` is the one in the grant that signed the delegation, as `dev`
is the device (§3.4).

**CLI.** `kith agent key --out child.key` (the instance) prints the public key.
`kith agent certify --key '<public key>' --label worker-7 [--ttl 3600]` (the parent, in
the home of an agent device) prints the grant. `kith agent login --key child.key --grant
'<grant>' --hub …` (the instance, no home needed) prints an access token. Core:
`session::certify_child` and `SessionKey::from_grant`.

**Not yet implemented.**
- Revoking one instance before its grant ends. Today: revoke the parent device, or keep
  grants short. There is no list of revoked labels or grant `jti`s.
- Limits on how many instances a device may certify, or may have at once, and the hub
  keeps no list of them: it learns of an instance when it signs in.
- Narrowing what an instance may do: its `cap` is its parent's. A policy can match
  `principal.inst`; a grant that carries capabilities is not defined.
- Certifying from JS or Python. They verify tokens with `inst` and expose it to
  policies, but have no grant signing yet.
- Encrypting to an instance (an `xkey` in the grant, §11.4.1).
- Instances certifying instances (§3.3: re-delegation).

## 3.3 Session and delegation tokens (session key → anyone)

The session key signs both. The grant rides in the header:

```
header { "typ": "kith-session+jwt" | "kith-delegation+jwt", "alg": "EdDSA", "kith_grant": "<grant JWT>" }
```

| typ | Payload | Lifetime |
|-----|---------|----------|
| session | `iss`, `aud`, `iat`, `exp`, `jti` (+ extra claims) | ≤ 300 s, single use |
| delegation | `iss` (delegator), `sub` (delegate DID), `aud`, `cap[]`, `iat`, `exp`, `jti` | ≤ the grant's `exp` |

**Chain verification** (normative):
1. Decode the outer token. `typ` must be the expected type, and there must be a
   `kith_grant`.
2. Decode the grant. Its `typ` must be `kith-grant+jwt`.
3. Resolve the key state for `grant.iss`. `grant.dev` must be an **active** device.
4. Verify the grant signature with the device key. Check `iat` and `exp` with 60 s leeway.
   If the grant has an `inst`, it must be a label (§3.2.1).
5. Verify the outer signature with `grant.cnf.jwk`. Check the times. The token must not
   outlive the grant, and `iss` must equal `grant.iss`.
6. For sessions:
   - `aud` must match;
   - the device needs the `session` cap;
   - the verifier MUST reject a `jti` it has already seen.
7. The effective aal is `min(grant.aal, device.aal)`.

**Capabilities** have the form `{ "action": "Query.invoices" | "Invoice.*" | "*",
"resource": "Invoice::\"inv_1\"" | "*" }`. The `*` suffix is a prefix glob. With a
schema, capabilities are matched against namespaced names (§9.7, draft).

Delegation **only attenuates**. A delegated request is allowed only if two things are
true:
- the delegator's own policies allow it (§4);
- a capability matches the action and resource.

Policies can also see `context.actor` and refuse specific delegated actions, for
example "no mutations through delegation".

Re-delegation (a chain of delegations, as in UCAN) is future work. The planned design
has each hop include its parent and narrow its `cap`. Until then a session key cannot
certify another (§3.2.1).

## 3.4 Token exchange (RFC 8693)

`POST /v1/oauth/token`, `application/x-www-form-urlencoded`:

| Parameter | Session login | Delegated login |
|-----------|---------------|-----------------|
| `grant_type` | `urn:ietf:params:oauth:grant-type:token-exchange` | same |
| `subject_token` | session token | delegation token |
| `subject_token_type` | `urn:kith:params:oauth:token-type:session` | `urn:kith:params:oauth:token-type:delegation` |
| `actor_token` | — | the delegate's session token |
| `audience` | resource server id, e.g. `api://invoices` | same |
| `totp` (Kith extension) | optional step-up code | — |
| `role` (Kith extension) | optional role to assume (§4.3.1) | — (refused) |

For a delegated login, `delegation.sub` must equal the actor's DID. The resulting token
has these claims:
- `sub` is the delegator.
- `act.sub` is the actor. Nested `act` claims record earlier actors, per RFC 8693.
- `cap` is the delegated capabilities.
- `aal` is the actor's.
- `dev` is the delegator's device that signed the delegation's grant. The org's
  `device` revocations (§8.7) therefore stop that device's delegations, at the hub and
  at followers, as they stop its sign-ins.
- `inst` is the instance label in that grant (§3.2.1), when it has one.

With a policy org configured, the hub also refuses the exchange when the org has
revoked the actor (`principal`) or the actor's device (`device`). A revoked identity
acts for no one.

## 3.5 Access token (RFC 9068 profile)

```json
{
  "typ": "at+jwt", "alg": "EdDSA", "kid": "<RFC 7638 thumbprint>"
}
{
  "iss": "https://hub.example", "aud": "api://invoices", "sub": "did:kith:…",
  "iat": …, "exp": … (15 min), "jti": …,
  "org": "did:kith:acme…"?, "pol": { "root": "bagu…", "rev": 10 }?,
  "groups": ["finance", "staff", "strong-auth"],
  "roles": ["billing-admin", "billing-reader"], "assumed": "billing-admin"?,
  "attrs": { "email": "ada@acme.test", "department": "finance", "aal": 2, "aliases": [] },
  "aal": 2, "amr": ["swk", "otp", "mfa"], "dev": "dev_…", "inst": "worker-7"?,
  "act": { "sub": "did:kith:…actor" }?, "cap": [ … ]?, "cnf": { "jkt": … }?
}
```

A resource server MUST check all of these, and refuse the token if any fails:
- `typ` is `at+jwt` and `alg` is `EdDSA`. `application/at+jwt` is the same type
  (RFC 7515 §4.1.9), and media types ignore case.
- The token names a `kid` that is in the hub's JWKS, and the signature verifies with
  that key. A token with no `kid` is refused, even when the JWKS holds one key.
- `iss` is the hub and `aud` is one string equal to this resource server's audience.
  A list of audiences is refused: a token minted for several could be replayed
  between them.
- `exp`, `iat`, `sub`, `jti` and `aal` are present. `sub` and `jti` are non-empty
  strings and `aal` is the integer 1, 2 or 3.
- `org`, if present, is a non-empty string. `pol`, if present, is `{root, rev}` with a
  non-empty string `root` and an integer `rev` of 0 or more, and needs an `org`.
- `assumed`, if present, is a non-empty string that is one of `roles` (§4.3.1).
- `inst`, if present, is an instance label: 1 to 64 characters of `A-Z a-z 0-9 . _ : -`
  (§3.2.1). Anything else, `null` included, refuses the token.
- The times fit the clock, with 60 s of leeway each way. `iat` is not in the future.
  A token is expired once `exp` plus the leeway is reached (RFC 7519 §4.1.4, "now must
  be before `exp`"). `nbf`, if present, is not in the future.

`test-vectors/tokens.json` has a case for each, with a fixed clock and keys. Every
implementation runs it.

It then builds the principal from these fields:
- `id` = `sub`;
- `attrs` = `attrs` plus `aal`, `amr` and, when the token has one, `inst`. These are the
  token's own: an attribute of the same name in `attrs` is replaced, and an `inst` there
  is dropped when the token has none, so no directory entry makes a principal look like
  an instance;
- `groups`, `roles`. A resource server configured with an org takes these only from a
  token whose `org` is that org (§10.8), and otherwise uses none;
- `assumed` = `assumed`, dropped with `roles`;
- `actor` = `act.sub`;
- `caps` = `cap`.

### 3.5.1 Tokens bound to the session key (`cnf.jkt`)

An access token from a session login (§3.4, `subject_token_type` session, with or
without `totp` or `role`) carries `cnf: { "jkt": <thumbprint> }` (RFC 7800, the member
RFC 9449 defines). The thumbprint is the RFC 7638 SHA-256 JWK thumbprint, base64url, of
the session key: `grant.cnf.jwk` of the session token that signed in. For an Ed25519
key that is the hash of `{"crv":"Ed25519","kty":"OKP","x":"…"}`. The hub also ends the
token no later than the grant's `exp`, since the key is certified only until then.

A delegated login carries no `cnf`. The session key there is the actor's, and the
token's `sub` is the delegator.

The token is still a bearer token (`token_type: Bearer`). A resource server that takes
it alone may ignore `cnf`. One that takes it together with something a session key
signed, such as a `kith-sign/v1` signature (§3.6), MUST:
- verify the token as above;
- check that the token has `cnf.jkt` and that it equals the thumbprint of the key that
  signed, and refuse the pair otherwise, so one session's token can't vouch for another
  key's signature;
- verify the signature with that key.

`kith token <aud> --bound` prints a token bound to the CLI's current session key. It
replaces a cached token bound to an earlier key, and fails if the hub does not bind
tokens. In Rust, `AccessClaims::check_bound(&key)` makes the second check.

**Planned:**
- DPoP (RFC 9449) proofs, so a bound token is also refused when it is presented without
  one. Today the binding only counts where a signature by the session key comes with the
  token.
- `cnf` in the shared token vectors, and a binding check in the JS and Python
  verifiers. They accept a token with `cnf` but offer no `check_bound`.
- Per-audience claim release, so a token only carries the attributes and groups that
  audience's policies reference.

## 3.6 Framed signatures (`kith-sign/v1`)

`kith sign --context <ctx>` signs a payload for another program to check. The signed
bytes are never the payload alone:

```
kith-sign/v1 LF <context> LF <payload>
```

`context` names what the payload is, such as `zeroflip/msg`. It is 1 to 128 bytes and
has no LF. The prefix keeps such a signature from passing for a grant, a session
token, a sign-in challenge or any other object a Kith key signs, since none of those
begins with it, and the context keeps a signature made for one purpose from passing
for another.

The signer is one of two keys, and the device must be active and hold the `session`
capability for either:
- The device key (the default). The output names `did`, `device`, `key` (the device's
  `did:key`), `context`, `alg` and `sig`. A verifier finds the key in the identity's KEL.
  A passkey device cannot sign this way.
- The session key (`--session`). The output names `did`, `device`, `context`, `alg`
  (`Ed25519`), `x` (the raw public key, base64url, as in its JWK), `jkt` (its
  thumbprint), `grant` (the grant that certifies it, §3.2) and `sig`. A verifier checks
  the key either through the grant chain (§3.3, steps 2 to 4, and the grant's `exp`) or
  through an access token bound to it (§3.5.1). An agent device signs this way from its
  own home. An agent instance (§3.2.1) signs with `kith agent sign --key --grant`, which
  prints the same, plus `inst`; the token `kith agent login` prints is bound to the
  instance's key.

`sig` is base64url. In Rust, `kith_core::signing::verify` checks one.

**Not yet implemented.**
- Signing from JS or Python, and verifying outside Rust.
- Replay protection. The framing names what was signed, not when or for whom: a
  payload that must not be replayed carries its own time, nonce or audience.
