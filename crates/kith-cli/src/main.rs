//! `kith` – the Kith command line.
//!
//! State lives in `$KITH_HOME` (default `~/.kith`). Private keys go to the OS keychain
//! on macOS, with this device's key in the Secure Enclave, and to a plaintext
//! `identity.json` (mode 0600) elsewhere or with `--keystore file`; see [`keystore`].
//! Real deployments keep the manage key on hardware or in a wallet and recovery keys
//! offline.

mod agent;

/// The command that opens `url` in the default browser: `open` on a Mac, the URL
/// protocol handler on Windows (which, unlike `cmd /c start`, takes `&` in a URL as
/// it is), and `xdg-open` elsewhere.
pub(crate) fn browser_command(url: &str) -> std::process::Command {
    let mut c = if cfg!(target_os = "macos") {
        std::process::Command::new("open")
    } else if cfg!(windows) {
        let mut c = std::process::Command::new("rundll32");
        c.arg("url.dll,FileProtocolHandler");
        c
    } else {
        std::process::Command::new("xdg-open")
    };
    c.arg(url);
    c
}
mod bundle;
mod join;
mod keystore;
mod names;
mod org;
#[cfg(any(windows, all(target_os = "linux", feature = "tpm")))]
mod tpm;

use std::path::PathBuf;

use anyhow::{anyhow, bail, Context, Result};
use clap::{Parser, Subcommand};
use serde_json::{json, Value};

use kith_core::alias::{verify_alias_proof, AliasProof, PrivateAlias};
use kith_core::kel::{
    new_inception, next_event, verify_log, Device, DeviceKind, Event, EventBody, KeyState,
};
use kith_core::keys::{KeyType, LocalSigner, Scheme, SecretKey, Sig, VerifyOptions};
use kith_core::policy::SignerPolicy;
use kith_core::session::{Capability, DeviceSigner, SessionKey};
use kith_core::util::{b64u, b64u_decode, now, random_id};
use kith_core::vault::ExchangeKey;
use kith_core::{jws, totp};

use keystore::Backend;

#[derive(Parser)]
#[command(
    name = "kith",
    version,
    about = "Universal identity: one root, many devices, sessions, aliases and delegation"
)]
struct Cli {
    /// State directory.
    #[arg(long, env = "KITH_HOME", global = true)]
    home: Option<PathBuf>,
    #[command(subcommand)]
    cmd: Cmd,
}

// Parsed once per run, so the size of the hub's many flags costs nothing.
#[allow(clippy::large_enum_variant)]
#[derive(Subcommand)]
enum Cmd {
    /// Create a new root identity with a device, a manage key and 2-of-3 recovery keys.
    Init {
        #[arg(long, env = "KITH_HUB")]
        hub: Option<String>,
        #[arg(long, default_value = "this-device")]
        device_name: String,
        /// Use a (simulated) Ethereum wallet as one of the recovery signers.
        #[arg(long)]
        wallet: bool,
        /// Where private keys live: `keychain` (the macOS login keychain, with this
        /// device's key in the Secure Enclave) or `file` (plaintext identity.json).
        /// Default: keychain on macOS, file elsewhere.
        #[arg(long)]
        keystore: Option<String>,
        /// Keep this device's key in software even when a Secure Enclave is available.
        #[arg(long)]
        no_secure_enclave: bool,
        /// Ask for Touch ID (or the login password) on every signature by this device's
        /// Secure Enclave key, and enroll the device at AAL3.
        #[arg(long)]
        touch_id: bool,
        /// Make this device's key inside the TPM (Windows, or Linux with a kith built
        /// with `--features tpm`), so it can't be copied off the machine. It has no PIN and
        /// joins at AAL1.
        #[arg(long, conflicts_with = "touch_id")]
        tpm: bool,
    },
    /// Show this identity.
    Status,
    /// Print the key event log.
    Kel,
    /// Print the DID document.
    DidDoc,
    /// Push the KEL to the hub.
    Publish,
    #[command(subcommand)]
    Device(DeviceCmd),
    /// Where this identity's private keys are kept: list them, move them into the OS
    /// keychain, or forget them.
    #[command(subcommand)]
    Keys(KeysCmd),
    /// Who approves new devices and other changes (the manage policy), and changing it
    /// with the recovery key (spec §7.13).
    #[command(subcommand)]
    Manage(ManageCmd),
    /// Rotate the manage key using the pre-committed recovery keys.
    Rotate {
        /// Also revoke every device (use after a compromise).
        #[arg(long)]
        revoke_devices: bool,
        /// Make the hub's TOTP-gated co-signer one of the next recovery signers.
        #[arg(long)]
        add_cosigner: bool,
        /// TOTP code, when the current recovery policy includes the hub co-signer.
        #[arg(long)]
        totp: Option<String>,
        /// Make the new manage policy these signers instead of a new software key here:
        /// device names, device ids or did:keys, such as a TPM key from `kith keys
        /// new-manage --tpm` on another machine. Repeat it for each signer.
        #[arg(long = "manage", value_name = "SIGNER")]
        manage: Vec<String>,
        /// How many of the `--manage` signers must sign each change.
        #[arg(long, requires = "manage", default_value_t = 1)]
        manage_threshold: usize,
    },
    #[command(subcommand)]
    Alias(AliasCmd),
    /// Local names for roots: `kith name add ada mailto:ada@acme.test`, then
    /// `--to ada` anywhere a DID is expected.
    #[command(subcommand)]
    Name(names::NameCmd),
    /// Spend compute on your identity (spec §7.12): find a nonce whose SHA-256 with your
    /// DID has many leading zero bits, and give the best one to the hub. Each extra bit
    /// doubles the effort; apps can read the result as the `work` attribute.
    Work {
        /// Stop once this many bits are found (0 keeps going until `--seconds`).
        #[arg(long, default_value_t = 24)]
        bits: u32,
        /// Stop after this long, whatever was found.
        #[arg(long)]
        seconds: Option<u64>,
    },
    /// Resolve a public alias to its root: the alias side's back-link (WebFinger,
    /// DNS TXT or did:web) must name the root, and the root's KEL must link the alias.
    Resolve { alias: String },
    /// Look a name in a domain up through a hub's WebFinger and check the root's log links
    /// it back: `kith finger ada@example.com`. Needs no sign-in.
    Finger {
        name: String,
        /// The hub to ask. Default: your own.
        #[arg(long)]
        hub: Option<String>,
    },
    /// Names in a domain you hold (`kith domain verify` first): give out `ada@example.com`
    /// and the hub answers WebFinger for it.
    #[command(subcommand)]
    Namespace(NamespaceCmd),
    /// Authenticate to the hub and get an access token for an audience.
    Login {
        #[arg(long)]
        aud: Option<String>,
        /// `session` (device → session key chain) or `challenge` (sign a hub challenge).
        #[arg(long, default_value = "session")]
        method: String,
        /// TOTP code for step-up.
        #[arg(long)]
        totp: Option<String>,
        /// Redeem a delegation token (you are the actor).
        #[arg(long)]
        delegation: Option<String>,
        /// Assume a role for this token (spec §4.3.1). Only roles with an `assume`
        /// setting can be assumed, and the token lasts no longer than its `max_age`.
        #[arg(long, conflicts_with = "delegation")]
        role: Option<String>,
        /// Print the access token.
        #[arg(long)]
        print: bool,
    },
    /// Print a valid access token for an audience (logging in if needed).
    Token {
        /// The audience, e.g. `api://invoices`. Defaults to the hub.
        #[arg(value_name = "AUD", conflicts_with = "aud")]
        audience: Option<String>,
        /// The audience, as a flag.
        #[arg(long)]
        aud: Option<String>,
        /// Only a token bound to this machine's session key: its `cnf.jkt` is the key's
        /// thumbprint (spec §3.5), so it goes with what `kith sign --session` signs.
        #[arg(long)]
        bound: bool,
    },
    /// Sign a payload from stdin, framed as `kith-sign/v1` for `--context` (spec §3.6),
    /// so the signature can't pass for a grant, a challenge or another protocol object.
    /// Prints JSON for another program to check. The device must be active and hold
    /// the `session` capability.
    Sign {
        /// What the payload is, e.g. `zeroflip/msg`. A signature in one context does not
        /// verify in another.
        #[arg(long)]
        context: String,
        /// Sign with this machine's session key, not its device key. The output carries
        /// the key (`x`) and the grant that certifies it; `kith token <aud> --bound`
        /// fetches a token bound to the same key.
        #[arg(long)]
        session: bool,
        /// Read the payload from this file instead of stdin.
        #[arg(long)]
        file: Option<PathBuf>,
    },
    /// Show the claims of the stored access token. With `--full`, ask the hub for your
    /// key event log, devices, sessions and recovery state, and add what this machine
    /// holds: the recovery keys it has, and whether they are the ones `next` commits to.
    Whoami {
        #[arg(long)]
        aud: Option<String>,
        #[arg(long, conflicts_with = "aud")]
        full: bool,
    },
    /// A swarm of short-lived agent instances under one agent device: a child makes its own
    /// key, the device's holder certifies it with a label, and the key log is never touched
    /// (spec §3.2.1).
    #[command(subcommand)]
    Agent(agent::AgentCmd),
    /// Delegate capabilities to another identity.
    Delegate {
        #[arg(long)]
        to: String,
        /// Action or glob, e.g. `Query.invoices` or `Query.*` (repeatable).
        #[arg(long = "action", required = true)]
        actions: Vec<String>,
        #[arg(long, default_value_t = 3600)]
        ttl: i64,
    },
    #[command(subcommand)]
    Totp(TotpCmd),
    #[command(subcommand)]
    Passkey(PasskeyCmd),
    /// Email addresses and phone numbers the hub has verified for you. Private unless
    /// you publish them; apps get them only with your agreement.
    #[command(subcommand)]
    Contact(ContactCmd),
    /// Prove that you (or an org) control a domain, by a TXT record, a CNAME or an HTML
    /// file that names your DID, and let anyone check it.
    #[command(subcommand)]
    Domain(DomainCmd),
    /// Get the hub's TOTP-gated co-signer id for your identity.
    Cosigner,
    /// Decode a JWT (no verification).
    Inspect { token: String },
    #[command(subcommand)]
    Hub(HubCmd),
    /// Policy bundle files: check one before it is deployed, or edit one in the browser.
    #[command(subcommand)]
    Bundle(bundle::BundleCmd),
    /// Policy DAGs: publish a bundle, fetch provable slices, list grants.
    #[command(subcommand)]
    Policy(org::PolicyCmd),
    /// Orgs on a hub's /orgs pages: sign a policy draft made there (spec §8.6.1).
    #[command(subcommand)]
    Org(org::OrgCmd),
    /// Push a signed revocation for this org.
    #[command(subcommand)]
    Revoke(org::RevokeCmd),
    /// OpenTimestamps: prove a policy root or revocation existed by a Bitcoin block.
    #[command(subcommand)]
    Anchor(org::AnchorCmd),
    /// Encrypt a payload to a device's exchange key (its `xkey` did:key from the KEL),
    /// bound to `--context` (`kith_core::encryption`). Prints a JSON box.
    Encrypt {
        /// The recipient device's X25519 did:key (`did:key:z6LS…`).
        #[arg(long)]
        to: String,
        #[arg(long)]
        context: String,
        /// Read the plaintext from this file instead of stdin.
        #[arg(long)]
        file: Option<PathBuf>,
    },
    /// Open a JSON box made by `kith encrypt` with this machine's device exchange key.
    /// Writes the plaintext to stdout, or to `--out`.
    Decrypt {
        /// The context the box must have been sealed in. The box names its own context,
        /// but that is only the sender's claim, so say what you expect.
        #[arg(long)]
        context: String,
        /// Read the box from this file instead of stdin.
        #[arg(long)]
        file: Option<PathBuf>,
        /// Write the plaintext to this file (mode 0600 on Unix) instead of stdout.
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Follow an org's revocations and report how fresh this view is.
    Revocations {
        #[arg(long)]
        org: Option<String>,
        /// Seconds a view counts as fresh.
        #[arg(long, default_value_t = 120)]
        fresh_for: i64,
        /// Seconds between syncs you can tolerate before everything is denied.
        #[arg(long, default_value_t = 900)]
        max_staleness: i64,
        /// Accept heartbeats without a beacon (trusting the signer's clock).
        #[arg(long)]
        no_beacon: bool,
        /// Keep watching, re-checking every N seconds.
        #[arg(long)]
        watch: Option<u64>,
    },
}

#[derive(Subcommand)]
enum DeviceCmd {
    List,
    /// Enroll a new device. Writes a file to import on that device, or, with
    /// `--key`, enrolls an external key (a browser passkey) in two steps.
    Add {
        #[arg(long)]
        name: String,
        /// External device key (did:key). Prints the event message the device must sign;
        /// finish with `kith device complete --sig '<Sig JSON>'`.
        #[arg(long)]
        key: Option<String>,
        #[arg(long)]
        device_id: Option<String>,
        /// software | passkey (simulated WebAuthn authenticator) | hardware | agent
        #[arg(long, default_value = "software")]
        kind: String,
        /// Defaults: software 1, passkey 2, hardware 3.
        #[arg(long)]
        aal: Option<u8>,
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Finish enrolling an external device with its proof-of-possession signature.
    Complete {
        #[arg(long)]
        sig: String,
    },
    /// Join an identity from this machine (spec §7.13). Makes this machine's key (in the
    /// Secure Enclave when there is one) and prints a link and QR code; a browser signed
    /// in to the hub adds it, and a manage signer approves it.
    Join {
        /// The hub that holds the identity, e.g. https://accounts.example.com.
        #[arg(long, env = "KITH_HUB")]
        hub: String,
        /// Refuse to join any identity but this one.
        #[arg(long)]
        did: Option<String>,
        /// This device's name in the identity's log, which is public (default: mac, or
        /// computer).
        #[arg(long)]
        name: Option<String>,
        /// `keychain` or `file` (default: keychain on macOS, file elsewhere).
        #[arg(long)]
        keystore: Option<String>,
        /// Keep this device's key in software even when a Secure Enclave is available.
        #[arg(long)]
        no_secure_enclave: bool,
        /// Ask for Touch ID on every signature by this device's Secure Enclave key, and
        /// join at AAL3.
        #[arg(long)]
        touch_id: bool,
        /// Make this device's key inside the TPM (Windows, or Linux with a kith built
        /// with `--features tpm`), so it can't be copied off the machine. It has no PIN and
        /// joins at AAL1.
        #[arg(long, conflicts_with = "touch_id")]
        tpm: bool,
        /// Don't try to open the browser; just print the link and QR code.
        #[arg(long)]
        no_open: bool,
        /// Join without asking once an identity claims this device.
        #[arg(long)]
        yes: bool,
    },
    /// Approve a device that is joining this identity, with the manage keys this machine
    /// holds: this device's key when it is a manage signer, or a manage key kept here
    /// (`kith manage show` lists who manages). A request no browser has claimed yet is
    /// claimed for this identity first, with a hub token.
    Approve {
        /// The join link, or its id.
        request: String,
        #[arg(long)]
        yes: bool,
    },
    /// Use an exported device on this machine.
    Import {
        file: PathBuf,
        /// `keychain` or `file` (default: keychain on macOS, file elsewhere).
        #[arg(long)]
        keystore: Option<String>,
    },
    Revoke {
        id: String,
    },
}

#[derive(Subcommand)]
enum ManageCmd {
    /// Show who approves changes to this identity, by device name where they are devices.
    Show,
    /// Replace the manage policy with a rotation signed by the recovery key, e.g.
    /// `kith manage set 2 passkey mac phone --recovery-key kith-recovery-key.json`.
    /// Commits a new recovery key, saved as a file unless `--next` names one.
    Set {
        /// How many of the signers must approve.
        threshold: usize,
        /// Device names, device ids or did:keys.
        #[arg(required = true)]
        signers: Vec<String>,
        /// The recovery key file the sign-up page downloaded, or an earlier
        /// `kith manage set` saved.
        #[arg(long, conflicts_with = "recovery_words")]
        recovery_key: Option<PathBuf>,
        /// Read the recovery phrase from standard input instead.
        #[arg(long)]
        recovery_words: bool,
        /// Commit to this did:key as the next recovery key instead of making one.
        #[arg(long, conflicts_with = "next_out")]
        next: Option<String>,
        /// Where to save the new recovery key (default: kith-recovery-key-<seq>.json here).
        #[arg(long)]
        next_out: Option<PathBuf>,
        #[arg(long)]
        yes: bool,
    },
}

#[derive(Subcommand)]
enum KeysCmd {
    /// Every private key this machine holds for the identity, and where each one lives.
    List,
    /// Move the secrets in identity.json into the OS keychain and blank them in the
    /// file (macOS).
    Migrate,
    /// Delete this identity's keys from the OS keychain. This machine can then no
    /// longer sign for it.
    Forget {
        #[arg(long)]
        yes: bool,
    },
    /// Make a manage key on this machine and print its did:key. It signs nothing until
    /// a rotation names it (`kith rotate --manage <did:key>` where the recovery keys
    /// are). With `--tpm` it is made inside the TPM with a PIN (Windows, or Linux with
    /// `--features tpm`).
    NewManage {
        #[arg(long)]
        tpm: bool,
        /// With `--tpm`: no PIN, so anything that runs as this user can sign with it.
        #[arg(long, requires = "tpm")]
        no_pin: bool,
    },
}

#[derive(Subcommand)]
enum AliasCmd {
    List,
    /// Create a private alias and commit to it in the KEL.
    New {
        label: String,
    },
    /// Prove a private alias is yours.
    Prove {
        label: String,
        #[arg(long)]
        aud: Option<String>,
        #[arg(long)]
        nonce: Option<String>,
    },
    /// Verify someone's alias proof (file) against their KEL on the hub.
    Verify {
        file: PathBuf,
        #[arg(long)]
        aud: Option<String>,
        /// The nonce you gave the prover. Without one, the proof must still be recent.
        #[arg(long)]
        nonce: Option<String>,
        /// Seconds a proof may be old, by its own `iat`.
        #[arg(long, default_value_t = kith_core::alias::ALIAS_PROOF_MAX_AGE)]
        max_age: i64,
    },
    /// Publicly link an alias (mailto:, https:, did:web:, eip155:…).
    Link {
        alias: String,
    },
}

#[derive(Subcommand)]
enum TotpCmd {
    /// Enroll TOTP at the hub; prints the otpauth URI for your authenticator app.
    Enroll,
    Confirm {
        code: String,
    },
    /// Forget the authenticator so a new one can be enrolled. Needs a current code, or
    /// a strong (AAL 2) sign-in such as a passkey. Sign-ins that rested on the
    /// authenticator alone end. An operator can also do it: `DELETE /v1/admin/identities/{did}/totp`.
    Reset {
        /// A current code from the authenticator being replaced.
        #[arg(long)]
        code: Option<String>,
    },
    /// Compute the current code for a base32 secret (acts as an authenticator app).
    Code {
        secret: String,
    },
}

#[derive(Subcommand)]
enum ContactCmd {
    /// Send a code to an email address or a phone number (with its + country code).
    /// Run it again later to check a contact again before it goes stale.
    Add { address: String },
    /// Confirm with the code that was sent.
    Confirm { address: String, code: String },
    /// Your contacts, whether each is still fresh, and whether it is public.
    List,
    /// Let anyone look the contact up and get a signed statement that you hold it.
    Publish { address: String },
    /// Stop answering lookups for it.
    Unpublish { address: String },
    /// Forget the contact.
    Remove { address: String },
    /// Who holds a published contact (no sign-in needed).
    Lookup { address: String },
}

#[derive(Subcommand)]
enum DomainCmd {
    /// What to publish to prove your DID controls the domain (a TXT record, a CNAME or an
    /// HTML file; any one is enough). Nothing is looked up.
    Records { domain: String },
    /// Have the hub look for the proof. If it is there you hold the domain: see it with
    /// `kith contact list`, and publish it with `kith contact publish dns:<domain>`.
    Verify {
        domain: String,
        /// Look by one method only: txt, cname or html.
        #[arg(long)]
        method: Option<String>,
    },
    /// Ask a hub to look for a DID's proof and sign what it saw (no sign-in needed, and the
    /// DID need not have an account there). Ask several hubs to collect several witnesses.
    Attest {
        domain: String,
        /// Whose proof to look for: a DID or a name. Default: you.
        #[arg(long)]
        did: Option<String>,
        /// The hub to ask. Default: your own.
        #[arg(long)]
        hub: Option<String>,
    },
}

#[derive(Subcommand)]
enum NamespaceCmd {
    /// Give `local@domain` to a root. The root must also link it (`kith alias link
    /// mailto:local@domain`) before it resolves: your word alone proves nothing.
    Add {
        name: String,
        /// Who gets it: a DID, a local name, or a resolvable alias.
        #[arg(long)]
        to: String,
    },
    /// Take a name back.
    Remove { name: String },
    /// The names you gave out under a domain, and whether each root has linked its.
    List { domain: String },
}

#[derive(Subcommand)]
enum PasskeyCmd {
    /// Create a passkey in your browser (on the hub's origin) and add it as a device.
    /// It can then sign in to any app that uses the hub for OpenID Connect.
    Enroll {
        #[arg(long, default_value = "passkey")]
        name: String,
        /// Don't try to open the browser; just print the link.
        #[arg(long)]
        no_open: bool,
        /// Show the link as a QR code, to create the passkey on a phone: point its
        /// camera at the terminal. Implies --no-open.
        #[arg(long)]
        qr: bool,
        /// Add the passkey without asking. Otherwise you compare the fingerprint the
        /// browser shows with the one printed here, and answer y.
        #[arg(long)]
        yes: bool,
    },
}

#[derive(Subcommand)]
enum HubCmd {
    Serve {
        #[arg(long, default_value = "127.0.0.1:7777")]
        addr: String,
        #[arg(long)]
        issuer: Option<String>,
        #[arg(long, default_value = ".kith-hub")]
        data: PathBuf,
        #[arg(long)]
        bundle: Option<PathBuf>,
        /// WebAuthn relying party id (default: the issuer's host).
        #[arg(long)]
        rp_id: Option<String>,
        #[arg(long = "origin")]
        origins: Vec<String>,
        /// JSON file with an array of OpenID Connect clients.
        #[arg(long)]
        clients: Option<PathBuf>,
        /// JSON file with an array of upstream OIDC providers to accept logins from
        /// (e.g. Telegram).
        #[arg(long)]
        upstreams: Option<PathBuf>,
        /// Turn on dynamic client registration (`POST /oauth/register`) for callers
        /// that present this bearer token.
        #[arg(long, env = "KITH_REGISTRATION_TOKEN")]
        registration_token: Option<String>,
        /// Let callers that present this bearer token use the admin API
        /// (`/v1/admin/…`). Identities in the `hub-admin` role can always use it.
        #[arg(long, env = "KITH_ADMIN_TOKEN")]
        admin_token: Option<String>,
        /// The hub sits behind one reverse proxy: rate limits use the client address
        /// that proxy appended to `X-Forwarded-For`.
        #[arg(long)]
        behind_proxy: bool,
        /// The hub is behind CloudFront, which adds this value as the custom origin
        /// header `Kith-Origin-Secret`: requests that carry it take the visitor's address
        /// from `CloudFront-Viewer-Address`. Others fall back to --behind-proxy or the
        /// peer. At least 32 characters (`openssl rand -hex 32`); comma-separate two to
        /// rotate it.
        #[arg(
            long,
            env = "KITH_CLOUDFRONT_SECRET",
            value_delimiter = ',',
            hide_env_values = true
        )]
        cloudfront_secret: Vec<String>,
        /// Let anyone create an account in the browser at `/signup` (a passkey, and a
        /// recovery key the browser makes). Off by default: it opens the registry.
        #[arg(long)]
        signup: bool,
        /// The name the hub's pages show (letters, digits and spaces). Default: Kith.
        #[arg(long)]
        brand: Option<String>,
        /// Take groups and roles from this org's policy DAG instead of --bundle.
        #[arg(long)]
        policy_org: Option<String>,
        /// Give an org a page for its members at /orgs/NAME, where its `god` role drafts
        /// policy changes for the org's keys to sign (`kith org approve`). Repeatable.
        #[arg(long = "org", value_name = "NAME=DID", env = "KITH_ORGS", value_delimiter = ',')]
        orgs: Vec<String>,
        /// Beacon for heartbeats: drand, nist or none.
        #[arg(long, default_value = "drand")]
        beacon: String,
        /// Seconds between heartbeats.
        #[arg(long, default_value_t = 15)]
        heartbeat: u64,
        /// Verified contacts: append codes to this file instead of sending them
        /// (development and tests).
        #[arg(long)]
        contact_outbox: Option<PathBuf>,
        /// Verified contacts: send email through Amazon SES from this verified identity.
        /// Needs a build with the `aws` feature.
        #[arg(long, env = "KITH_EMAIL_FROM")]
        email_from: Option<String>,
        /// Let people sign in with a link emailed to a verified address (needs email
        /// delivery). A mailbox is a weaker way in than a passkey: the sign-in is
        /// assurance level 1 and does not open the account page.
        #[arg(long, env = "KITH_MAGIC_LINKS")]
        magic_links: bool,
        /// Verified contacts: send texts through AWS End User Messaging SMS from this
        /// origination identity (a phone number, sender id or pool, by id or ARN).
        #[arg(long, env = "KITH_SMS_FROM")]
        sms_from: Option<String>,
        /// End User Messaging configuration set for texts (protect settings, events).
        #[arg(long)]
        sms_configuration_set: Option<String>,
        /// AWS region for SES and End User Messaging (default: the AWS environment).
        #[arg(long)]
        aws_region: Option<String>,
        /// Only text numbers starting with this E.164 prefix, e.g. +1 (repeatable).
        #[arg(long = "phone-prefix")]
        phone_prefixes: Vec<String>,
        /// Export traces, metrics and logs over OTLP/HTTP (docs/telemetry.md). Off by
        /// default; OTEL_SDK_DISABLED=true keeps it off.
        #[arg(long, env = "KITH_TELEMETRY", value_parser = clap::builder::BoolishValueParser::new(), action = clap::ArgAction::SetTrue)]
        telemetry: bool,
        /// OTLP/HTTP endpoint; /v1/traces, /v1/metrics and /v1/logs go under it.
        #[arg(long, env = "OTEL_EXPORTER_OTLP_ENDPOINT", default_value = kith_hub::telemetry::DEFAULT_ENDPOINT)]
        otlp_endpoint: String,
        /// The service.name telemetry is reported under.
        #[arg(long, env = "OTEL_SERVICE_NAME", default_value = "kith-hub")]
        otel_service_name: String,
        /// Fraction of new traces to keep, 0.0 to 1.0 (a caller's traceparent decides
        /// for the traces it starts).
        #[arg(long, env = "KITH_TRACE_SAMPLE_RATIO", default_value_t = 1.0)]
        trace_sample_ratio: f64,
    },
}

// ------------------------------------------------------------------ state

/// `identity.json`: the KEL and public state, plus either the private keys themselves
/// (`keystore: file`) or only their ids, with the secrets in the OS keychain
/// (`keystore: keychain`, see [`keystore`]).
struct Home {
    dir: PathBuf,
    v: Value,
}

/// This machine's device key.
enum DeviceKey {
    /// In this process, loaded from the file or the keychain.
    Software(Box<LocalSigner>),
    /// In the Secure Enclave; only its handle is here.
    #[cfg(target_os = "macos")]
    Enclave(keystore::enclave::EnclaveKey),
    /// In a TPM 2.0; only its encrypted blob is here.
    #[cfg(any(windows, all(target_os = "linux", feature = "tpm")))]
    Tpm(tpm::TpmKey),
}

impl DeviceKey {
    fn id(&self) -> &str {
        match self {
            DeviceKey::Software(s) => &s.id,
            #[cfg(target_os = "macos")]
            DeviceKey::Enclave(k) => &k.id,
            #[cfg(any(windows, all(target_os = "linux", feature = "tpm")))]
            DeviceKey::Tpm(k) => &k.id,
        }
    }

    fn is_hardware(&self) -> bool {
        match self {
            DeviceKey::Software(_) => false,
            #[cfg(target_os = "macos")]
            DeviceKey::Enclave(_) => true,
            #[cfg(any(windows, all(target_os = "linux", feature = "tpm")))]
            DeviceKey::Tpm(_) => true,
        }
    }

    /// A detached signature over `msg`. Not for passkeys, which sign through WebAuthn.
    fn sign(&self, msg: &[u8]) -> Result<Sig> {
        match self {
            DeviceKey::Software(s) => Ok(s.sign(msg)?),
            #[cfg(target_os = "macos")]
            DeviceKey::Enclave(k) => Ok(Sig {
                signer: k.id.clone(),
                alg: kith_core::keys::key_sig_alg(KeyType::P256).into(),
                sig: b64u(k.sign(msg)?),
                webauthn: None,
            }),
            #[cfg(any(windows, all(target_os = "linux", feature = "tpm")))]
            DeviceKey::Tpm(k) => Ok(Sig {
                signer: k.id.clone(),
                alg: kith_core::keys::key_sig_alg(KeyType::P256).into(),
                sig: b64u(k.sign(msg)?),
                webauthn: None,
            }),
        }
    }

    fn sign_event(&self, ev: &mut Event) -> Result<()> {
        let msg = ev.signing_message()?;
        ev.add_sig(self.sign(&msg)?);
        Ok(())
    }

    /// The private key itself, which software passkeys need (they sign through WebAuthn).
    fn secret(&self) -> Result<&SecretKey> {
        match self {
            DeviceKey::Software(s) => Ok(&s.secret),
            #[cfg(target_os = "macos")]
            DeviceKey::Enclave(_) => bail!("a Secure Enclave key cannot act as a software passkey"),
            #[cfg(any(windows, all(target_os = "linux", feature = "tpm")))]
            DeviceKey::Tpm(_) => bail!("a TPM key cannot act as a software passkey"),
        }
    }

    /// Hand `f` the way this key signs a grant for `dev`: through WebAuthn for a software
    /// passkey, by the chip for a Secure Enclave or TPM key, else with the key itself.
    fn with_signer<R>(&self, dev: &Device, f: impl FnOnce(DeviceSigner) -> Result<R>) -> Result<R> {
        match self {
            DeviceKey::Software(s) if dev.kind == DeviceKind::Passkey => f(DeviceSigner::Passkey {
                key: &s.secret,
                rp_id: "localhost",
                origin: "http://localhost",
                user_verified: true,
            }),
            DeviceKey::Software(s) => f(DeviceSigner::Key(&s.secret)),
            #[cfg(target_os = "macos")]
            DeviceKey::Enclave(k) => {
                let sign = |m: &[u8]| {
                    k.sign(m)
                        .map_err(|e| kith_core::Error::Signature(e.to_string()))
                };
                f(DeviceSigner::External {
                    kty: KeyType::P256,
                    sign: &sign,
                })
            }
            #[cfg(any(windows, all(target_os = "linux", feature = "tpm")))]
            DeviceKey::Tpm(k) => {
                let sign = |m: &[u8]| {
                    k.sign(m)
                        .map_err(|e| kith_core::Error::Signature(e.to_string()))
                };
                f(DeviceSigner::External {
                    kty: KeyType::P256,
                    sign: &sign,
                })
            }
        }
    }

    /// Certify a fresh session key.
    fn grant_session(&self, did: &str, dev: &Device, ttl: i64) -> Result<SessionKey> {
        self.with_signer(dev, |signer| Ok(SessionKey::create(did, dev, signer, ttl)?))
    }
}

/// This machine's new device key: in the TPM when asked (`--tpm`), in the Secure
/// Enclave when the keychain backend is on and there is a chip (unless the user opted
/// out), else an Ed25519 software key. A device key in the TPM has no PIN: it signs
/// every session grant, and the PIN is for the manage key (`kith keys new-manage`).
fn new_device_key(backend: Backend, no_enclave: bool, touch_id: bool, use_tpm: bool) -> Result<DeviceKey> {
    if use_tpm {
        #[cfg(any(windows, all(target_os = "linux", feature = "tpm")))]
        return Ok(DeviceKey::Tpm(tpm::TpmKey::generate(None)?));
        #[cfg(not(any(windows, all(target_os = "linux", feature = "tpm"))))]
        bail!("--tpm needs Windows, or Linux and a kith built with `--features tpm`");
    }
    #[cfg(target_os = "macos")]
    if backend == Backend::Keychain && !no_enclave {
        match keystore::enclave::EnclaveKey::generate(touch_id) {
            Ok(k) => return Ok(DeviceKey::Enclave(k)),
            Err(e) => eprintln!("note: {e}; using a software key"),
        }
    }
    if touch_id {
        eprintln!("warning: --touch-id needs a Secure Enclave key; ignored");
    }
    let _ = (backend, no_enclave);
    Ok(DeviceKey::Software(Box::new(LocalSigner::generate(KeyType::Ed25519))))
}

/// The keychain slot of a device's exchange key.
fn xkey_slot(dev_id: &str) -> String {
    format!("xkey/{dev_id}")
}

/// The keychain slot of a device's current session key.
fn session_slot(dev_id: &str) -> String {
    format!("session/{dev_id}")
}

impl Home {
    fn load(dir: PathBuf) -> Result<Self> {
        let p = dir.join("identity.json");
        let v = if p.exists() {
            serde_json::from_str(&std::fs::read_to_string(&p)?)?
        } else {
            json!({})
        };
        Ok(Home { dir, v })
    }

    fn save(&self) -> Result<()> {
        std::fs::create_dir_all(&self.dir)?;
        let p = self.dir.join("identity.json");
        std::fs::write(&p, serde_json::to_vec_pretty(&self.v)?)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600))?;
        }
        Ok(())
    }

    fn did(&self) -> Result<String> {
        self.v["did"]
            .as_str()
            .map(String::from)
            .ok_or_else(|| anyhow!("no identity here; run `kith init`"))
    }

    fn hub(&self) -> Result<String> {
        self.v["hub"]
            .as_str()
            .map(|s| s.trim_end_matches('/').to_string())
            .ok_or_else(|| anyhow!("no hub configured"))
    }

    fn kel(&self) -> Result<Vec<Event>> {
        Ok(serde_json::from_value(self.v["kel"].clone())?)
    }

    fn state(&self) -> Result<KeyState> {
        Ok(verify_log(&self.kel()?, &VerifyOptions::default())?)
    }

    fn backend(&self) -> Backend {
        if self.v["keystore"] == "keychain" {
            Backend::Keychain
        } else {
            Backend::File
        }
    }

    /// This machine's device exchange key (X25519), the one its `xkey` names.
    fn exchange_key(&self) -> Result<ExchangeKey> {
        let id = self.device_id()?;
        let raw = self.fetch(&xkey_slot(&id), &self.v["device"]["xkey"])?;
        let raw: [u8; 32] = raw
            .try_into()
            .map_err(|_| anyhow!("this device has no exchange key"))?;
        Ok(ExchangeKey::from_bytes(raw))
    }

    fn device_id(&self) -> Result<String> {
        self.v["device"]["id"]
            .as_str()
            .map(String::from)
            .ok_or_else(|| anyhow!("no device on this machine"))
    }

    /// Put a secret where this home keeps them. Returns what goes in the JSON file:
    /// the base64url bytes for the file backend, `null` when it went to the keychain.
    fn stash(&self, slot: &str, secret: &[u8]) -> Result<Value> {
        match self.backend() {
            Backend::File => Ok(json!(b64u(secret))),
            Backend::Keychain => {
                keystore::put(&self.did()?, slot, secret)?;
                Ok(Value::Null)
            }
        }
    }

    /// Read a secret back, from the JSON (`inline`) or the keychain.
    fn fetch(&self, slot: &str, inline: &Value) -> Result<Vec<u8>> {
        if let Some(b) = inline.as_str() {
            return Ok(b64u_decode(b)?);
        }
        match self.backend() {
            Backend::Keychain => keystore::get(&self.did()?, slot),
            Backend::File => bail!(
                "no secret for {slot} in {}",
                self.dir.join("identity.json").display()
            ),
        }
    }

    /// Drop a secret from the keychain. Inline secrets go away with their JSON.
    fn forget(&self, slot: &str, inline: &Value) -> Result<bool> {
        if inline.is_null() && self.backend() == Backend::Keychain {
            return keystore::delete(&self.did()?, slot);
        }
        Ok(false)
    }

    /// A signer for the JSON file, with its secret stashed.
    fn signer_json(&self, s: &LocalSigner) -> Result<Value> {
        let mut v = json!({"id": s.id, "scheme": s.scheme, "kty": s.secret.kty()});
        let secret = self.stash(&s.id, &s.secret.to_bytes())?;
        if !secret.is_null() {
            v["secret"] = secret;
        }
        Ok(v)
    }

    fn signer_from_json(&self, v: &Value) -> Result<LocalSigner> {
        let id = v["id"]
            .as_str()
            .ok_or_else(|| anyhow!("signer without an id"))?;
        let kty: KeyType = serde_json::from_value(v["kty"].clone())?;
        let scheme: Scheme = serde_json::from_value(v["scheme"].clone())?;
        let secret = SecretKey::from_bytes(kty, &self.fetch(id, &v["secret"])?)?;
        Ok(LocalSigner::from_secret(
            secret,
            scheme,
            Some(id.to_string()),
        )?)
    }

    fn signers(&self, key: &str) -> Result<Vec<LocalSigner>> {
        let arr = self.v[key]
            .as_array()
            .ok_or_else(|| anyhow!("no {key} keys on this machine"))?;
        arr.iter().map(|s| self.signer_from_json(s)).collect()
    }

    /// Replace the `key` signers, dropping the old ones from the keychain.
    fn replace_signers(&mut self, key: &str, new: &[LocalSigner]) -> Result<()> {
        for old in self.v[key].as_array().cloned().unwrap_or_default() {
            self.forget(old["id"].as_str().unwrap_or_default(), &old["secret"])?;
        }
        let vals = new
            .iter()
            .map(|s| self.signer_json(s))
            .collect::<Result<Vec<_>>>()?;
        self.v[key] = json!(vals);
        Ok(())
    }

    /// Drop the manage keys kept here that `policy` does not name.
    fn retain_manage(&mut self, policy: &SignerPolicy) -> Result<()> {
        let names = policy.signers();
        let mut kept = vec![];
        for old in self.v["manage"].as_array().cloned().unwrap_or_default() {
            if old["id"].as_str().is_some_and(|id| names.contains(id)) {
                kept.push(old);
            } else {
                self.forget(old["id"].as_str().unwrap_or_default(), &old["secret"])?;
            }
        }
        self.v["manage"] = json!(kept);
        Ok(())
    }

    fn device(&self) -> Result<(String, DeviceKey)> {
        let id = self.device_id()?;
        let s = &self.v["device"]["signer"];
        if s["store"] == "tpm" {
            return Ok((id, self.held_from_json(s)?));
        }
        if s["store"] != "secure_enclave" {
            return Ok((id, DeviceKey::Software(Box::new(self.signer_from_json(s)?))));
        }
        #[cfg(target_os = "macos")]
        {
            let kid = s["id"].as_str().unwrap_or_default();
            let k = keystore::enclave::EnclaveKey::from_blob(&self.fetch(kid, &s["secret"])?)?;
            if k.id != kid {
                bail!("the Secure Enclave opened a different key than {kid}");
            }
            Ok((id, DeviceKey::Enclave(k)))
        }
        #[cfg(not(target_os = "macos"))]
        bail!("this device's key is in a Secure Enclave on another machine")
    }

    /// The device entry for the JSON file: id, signer and exchange key, secrets stashed.
    fn device_json(&self, dev_id: &str, key: &DeviceKey, xkey: Option<&[u8]>) -> Result<Value> {
        let signer = match key {
            DeviceKey::Software(s) => self.signer_json(s)?,
            #[cfg(target_os = "macos")]
            DeviceKey::Enclave(k) => {
                let mut v = json!({"id": k.id, "scheme": Scheme::Raw, "kty": KeyType::P256, "store": "secure_enclave"});
                let secret = self.stash(&k.id, &k.blob()?)?;
                if !secret.is_null() {
                    v["secret"] = secret;
                }
                v
            }
            #[cfg(any(windows, all(target_os = "linux", feature = "tpm")))]
            DeviceKey::Tpm(_) => self.held_json(key)?,
        };
        let mut d = json!({"id": dev_id, "signer": signer});
        if let Some(x) = xkey {
            let x = self.stash(&xkey_slot(dev_id), x)?;
            if !x.is_null() {
                d["xkey"] = x;
            }
        }
        Ok(d)
    }

    /// A key for the JSON file: a software key with its secret stashed, or a TPM key's
    /// blob (which only that TPM can use).
    fn held_json(&self, key: &DeviceKey) -> Result<Value> {
        match key {
            DeviceKey::Software(s) => self.signer_json(s),
            #[cfg(any(windows, all(target_os = "linux", feature = "tpm")))]
            DeviceKey::Tpm(k) => {
                let mut v = json!({"id": k.id, "scheme": Scheme::Raw, "kty": KeyType::P256, "store": "tpm", "pin": k.has_pin});
                let secret = self.stash(&k.id, &k.blob()?)?;
                if !secret.is_null() {
                    v["secret"] = secret;
                }
                Ok(v)
            }
            #[allow(unreachable_patterns)]
            _ => bail!("only software and TPM keys are kept this way"),
        }
    }

    /// A key [`Home::held_json`] wrote.
    fn held_from_json(&self, v: &Value) -> Result<DeviceKey> {
        match v["store"].as_str() {
            None => Ok(DeviceKey::Software(Box::new(self.signer_from_json(v)?))),
            Some("tpm") => {
                let id = v["id"].as_str().unwrap_or_default();
                #[cfg(any(windows, all(target_os = "linux", feature = "tpm")))]
                {
                    let k = tpm::TpmKey::from_blob(&self.fetch(id, &v["secret"])?)?;
                    if k.id != id {
                        bail!("the TPM blob holds a different key than {id}");
                    }
                    Ok(DeviceKey::Tpm(k))
                }
                #[cfg(not(any(windows, all(target_os = "linux", feature = "tpm"))))]
                bail!("key {id} is in a TPM; use the machine it was made on, with a kith built with `--features tpm`")
            }
            Some(other) => bail!("unknown key store {other}"),
        }
    }

    /// The keys on this machine that `st`'s manage policy names: manage keys kept here
    /// (`manage` in identity.json) and this device's own key. Software keys come first,
    /// so a Touch ID or TPM PIN is asked for only when they are not enough.
    fn manage_keys(&self, st: &KeyState) -> Result<Vec<DeviceKey>> {
        let names = st.manage.signers();
        let mut keys = vec![];
        for v in self.v["manage"].as_array().into_iter().flatten() {
            if v["id"].as_str().is_some_and(|id| names.contains(id)) {
                keys.push(self.held_from_json(v)?);
            }
        }
        if let Ok((_, d)) = self.device() {
            if names.contains(d.id()) && !keys.iter().any(|k| k.id() == d.id()) {
                keys.push(d);
            }
        }
        keys.sort_by_key(|k| k.is_hardware());
        Ok(keys)
    }

    /// Signatures over `msg` by the manage keys held here, as many as `st`'s manage
    /// policy needs and no more.
    fn manage_sigs(&self, st: &KeyState, msg: &[u8]) -> Result<Vec<Sig>> {
        let keys = self.manage_keys(st)?;
        if keys.is_empty() {
            bail!("this machine holds no key that manages {}; `kith manage show` lists who does", st.did);
        }
        let mut sigs = vec![];
        let mut signed = std::collections::BTreeSet::new();
        for k in keys {
            if st.manage.is_satisfied_by(&signed) {
                break;
            }
            let sig = k.sign(msg)?;
            signed.insert(sig.signer.clone());
            sigs.push(sig);
        }
        if !st.manage.is_satisfied_by(&signed) {
            bail!("the manage keys on this machine are not enough for the manage policy of {}; `kith manage show` lists who else signs", st.did);
        }
        Ok(sigs)
    }

    fn sign_as_manage(&self, st: &KeyState, ev: &mut Event) -> Result<()> {
        for sig in self.manage_sigs(st, &ev.signing_message()?)? {
            ev.add_sig(sig);
        }
        Ok(())
    }

    /// The log as the hub has it, when this home has a hub: another machine may have
    /// changed it, as a manage signer elsewhere or a rotation can.
    fn synced_state(&mut self) -> Result<KeyState> {
        join::sync_kel(self)
    }

    /// Where a stored secret lives, for `kith keys list` and `kith status`.
    fn location(&self, inline: &Value, store: Option<&str>) -> &'static str {
        match (store, inline.is_null(), self.backend()) {
            (Some("secure_enclave"), _, _) => "secure_enclave",
            (Some("tpm"), _, _) => "tpm",
            (_, true, Backend::Keychain) => "keychain",
            _ => "file",
        }
    }

    /// Every private key this machine holds for the identity.
    fn key_inventory(&self) -> Result<Vec<Value>> {
        let dev_id = self.device_id()?;
        let mut keys = vec![];
        for role in ["manage", "recovery"] {
            for s in self.v[role].as_array().into_iter().flatten() {
                keys.push(json!({"role": role, "id": s["id"], "where": self.location(&s["secret"], s["store"].as_str())}));
            }
        }
        let d = &self.v["device"];
        keys.push(json!({"role": "device", "id": d["signer"]["id"], "where": self.location(&d["signer"]["secret"], d["signer"]["store"].as_str())}));
        if d.get("xkey").is_some() || self.backend() == Backend::Keychain {
            keys.push(json!({"role": "device_xkey", "id": xkey_slot(&dev_id), "where": self.location(&d["xkey"], None)}));
        }
        for a in self.v["aliases"].as_array().into_iter().flatten() {
            keys.push(json!({"role": "alias", "label": a["label"], "id": a["signer"]["id"], "where": self.location(&a["signer"]["secret"], None)}));
        }
        if self.v["session"].is_object() {
            keys.push(json!({"role": "session", "id": session_slot(&dev_id), "where": self.location(&self.v["session"]["secret"], None)}));
        }
        Ok(keys)
    }

    /// Move every inline secret into the keychain and blank it in the file.
    fn migrate_to_keychain(&mut self) -> Result<usize> {
        if !cfg!(target_os = "macos") {
            bail!("no OS keychain backend on this platform");
        }
        let did = self.did()?;
        let dev_id = self.device_id()?;
        let mut moved = 0;
        let mut mv = |v: &mut Value, field: &str, slot: &str| -> Result<()> {
            if let Some(b) = v[field].as_str() {
                keystore::put(&did, slot, &b64u_decode(b)?)?;
                v.as_object_mut()
                    .ok_or_else(|| anyhow!("bad state"))?
                    .remove(field);
                moved += 1;
            }
            Ok(())
        };
        for role in ["manage", "recovery"] {
            for s in self.v[role].as_array_mut().into_iter().flatten() {
                let id = s["id"].as_str().unwrap_or_default().to_string();
                mv(s, "secret", &id)?;
            }
        }
        for a in self.v["aliases"].as_array_mut().into_iter().flatten() {
            let id = a["signer"]["id"].as_str().unwrap_or_default().to_string();
            mv(&mut a["signer"], "secret", &id)?;
        }
        let id = self.v["device"]["signer"]["id"]
            .as_str()
            .unwrap_or_default()
            .to_string();
        mv(&mut self.v["device"]["signer"], "secret", &id)?;
        mv(&mut self.v["device"], "xkey", &xkey_slot(&dev_id))?;
        if self.v["session"].is_object() {
            mv(&mut self.v["session"], "secret", &session_slot(&dev_id))?;
        }
        self.v["keystore"] = json!("keychain");
        self.save()?;
        Ok(moved)
    }

    /// Delete every keychain item of this home. Returns how many existed.
    fn forget_all(&self) -> Result<usize> {
        let mut n = 0;
        for k in self.key_inventory()? {
            if k["where"] == "file" {
                continue;
            }
            if self.forget(k["id"].as_str().unwrap_or_default(), &Value::Null)? {
                n += 1;
            }
        }
        Ok(n)
    }

    fn append(&mut self, ev: Event) -> Result<KeyState> {
        let mut kel = self.kel()?;
        kel.push(ev);
        let st = verify_log(&kel, &VerifyOptions::default())?;
        self.v["kel"] = serde_json::to_value(&kel)?;
        self.save()?;
        Ok(st)
    }
}

fn http() -> reqwest::blocking::Client {
    // With KITH_TELEMETRY on, send this run's traceparent so the hub's spans join its
    // trace. Off, there is no header and this is the plain client.
    let headers = kith_hub::telemetry::trace_headers();
    if headers.is_empty() {
        return reqwest::blocking::Client::new();
    }
    reqwest::blocking::Client::builder()
        .default_headers(headers)
        .build()
        .unwrap_or_else(|_| reqwest::blocking::Client::new())
}

fn check(resp: reqwest::blocking::Response) -> Result<Value> {
    let status = resp.status();
    let body: Value = resp.json().unwrap_or(json!({}));
    if !status.is_success() {
        bail!(
            "hub returned {status}: {}",
            body["error_description"]
                .as_str()
                .unwrap_or(&body.to_string())
        );
    }
    Ok(body)
}

fn publish(home: &Home) -> Result<()> {
    let Ok(hub) = home.hub() else { return Ok(()) };
    let did = home.did()?;
    check(
        http()
            .put(format!("{hub}/v1/kel/{did}"))
            .json(&home.v["kel"])
            .send()?,
    )?;
    Ok(())
}

fn fetch_state(hub: &str, did: &str) -> Result<KeyState> {
    let events: Vec<Event> =
        serde_json::from_value(check(http().get(format!("{hub}/v1/kel/{did}")).send()?)?)?;
    let st = verify_log(&events, &VerifyOptions::default())?;
    if st.did != did {
        bail!("hub returned a log for a different DID");
    }
    Ok(st)
}

fn new_device(name: &str, kind: DeviceKind, aal: u8) -> (Device, LocalSigner, ExchangeKey) {
    let signer = LocalSigner::generate(if kind == DeviceKind::Passkey {
        KeyType::P256
    } else {
        KeyType::Ed25519
    });
    let xkey = ExchangeKey::generate();
    let dev = Device {
        id: format!("dev_{}", &random_id()[..8]),
        key: signer.id.clone(),
        name: name.into(),
        kind,
        aal,
        caps: if kind == DeviceKind::Agent {
            vec!["session".into()]
        } else {
            vec!["session".into(), "alias".into()]
        },
        rp_id: (kind == DeviceKind::Passkey).then(|| "localhost".to_string()),
        xkey: Some(xkey.public_did_key()),
    };
    (dev, signer, xkey)
}

/// Sign as a device: plain signature, or a WebAuthn assertion for passkeys.
fn device_sign(ev: &mut Event, signer: &LocalSigner, kind: DeviceKind) -> Result<()> {
    if kind == DeviceKind::Passkey {
        let msg = ev.signing_message()?;
        ev.add_sig(kith_core::webauthn::soft_sign_message(
            signer,
            "localhost",
            "http://localhost",
            &msg,
        )?);
    } else {
        ev.sign(signer)?;
    }
    Ok(())
}

fn session(home: &mut Home) -> Result<SessionKey> {
    let did = home.did()?;
    let slot = session_slot(&home.device_id()?);
    let s = &home.v["session"];
    if s["exp"].as_i64().unwrap_or(0) > now() + 300 {
        let secret = SecretKey::from_bytes(KeyType::Ed25519, &home.fetch(&slot, &s["secret"])?)?;
        return Ok(SessionKey {
            did,
            secret,
            grant: s["grant"].as_str().unwrap_or_default().into(),
        });
    }
    let (dev_id, signer) = home.device()?;
    let st = home.state()?;
    let dev = st
        .device(&dev_id)
        .ok_or_else(|| anyhow!("this device ({dev_id}) is not active in the KEL"))?
        .clone();
    let ttl = 12 * 3600;
    let sk = signer.grant_session(&did, &dev, ttl)?;
    let secret = home.stash(&slot, &sk.secret.to_bytes())?;
    home.v["session"] = json!({"grant": sk.grant, "exp": now() + ttl});
    if !secret.is_null() {
        home.v["session"]["secret"] = secret;
    }
    home.save()?;
    Ok(sk)
}

fn store_token(home: &mut Home, aud: &str, resp: &Value) -> Result<String> {
    let tok = resp["access_token"]
        .as_str()
        .ok_or_else(|| anyhow!("no access_token in response"))?
        .to_string();
    home.v["tokens"][aud] =
        json!({"access_token": tok, "exp": now() + resp["expires_in"].as_i64().unwrap_or(0)});
    home.save()?;
    Ok(tok)
}

fn login(
    home: &mut Home,
    aud: Option<String>,
    method: &str,
    totp_code: Option<String>,
    delegation: Option<String>,
    role: Option<String>,
) -> Result<(String, String)> {
    let hub = home.hub()?;
    if role.is_some() && method != "session" {
        bail!("--role needs --method session");
    }
    let aud = aud.unwrap_or_else(|| hub.clone());
    let resp = if let Some(dtok) = delegation {
        let sk = session(home)?;
        let actor = sk.session_token(&hub, json!({}))?;
        check(
            http()
                .post(format!("{hub}/v1/oauth/token"))
                .form(&[
                    (
                        "grant_type",
                        "urn:ietf:params:oauth:grant-type:token-exchange",
                    ),
                    ("subject_token", dtok.as_str()),
                    ("subject_token_type", kith_hub::TT_DELEGATION),
                    ("actor_token", actor.as_str()),
                    ("actor_token_type", kith_hub::TT_SESSION),
                    ("audience", aud.as_str()),
                ])
                .send()?,
        )?
    } else if method == "challenge" {
        let did = home.did()?;
        let ch = check(
            http()
                .post(format!("{hub}/v1/auth/challenge"))
                .json(&json!({"did": did}))
                .send()?,
        )?;
        let msg = ch["message"].as_str().unwrap_or_default();
        // The device key also signs grants: sign only what is plainly a sign-in challenge.
        kith_core::session::check_login_challenge(msg, &did, now()).map_err(|e| anyhow!("refusing to sign what the hub sent: {e}"))?;
        let (dev_id, signer) = home.device()?;
        let dev = home
            .state()?
            .device(&dev_id)
            .cloned()
            .ok_or_else(|| anyhow!("device not active"))?;
        let mut factors = vec![];
        if dev.kind == DeviceKind::Passkey {
            let (data, sig) = kith_core::webauthn::soft_assert(
                signer.secret()?,
                "localhost",
                "http://localhost",
                &kith_core::util::sha256(msg.as_bytes()),
                true,
                1,
            )?;
            factors.push(json!({"type": "webauthn", "device_id": dev_id, "authenticator_data": data.authenticator_data, "client_data_json": data.client_data_json, "signature": b64u(sig)}));
        } else {
            factors.push(json!({"type": "signature", "sig": signer.sign(msg.as_bytes())?}));
        }
        if let Some(code) = totp_code {
            factors.push(json!({"type": "totp", "code": code}));
        }
        check(http().post(format!("{hub}/v1/auth/verify")).json(&json!({"challenge_id": ch["challenge_id"], "audience": aud, "factors": factors})).send()?)?
    } else {
        let sk = session(home)?;
        let st = sk.session_token(&hub, json!({}))?;
        let mut form = vec![
            (
                "grant_type",
                "urn:ietf:params:oauth:grant-type:token-exchange".to_string(),
            ),
            ("subject_token", st),
            ("subject_token_type", kith_hub::TT_SESSION.to_string()),
            ("audience", aud.clone()),
        ];
        if let Some(code) = totp_code {
            form.push(("totp", code));
        }
        if let Some(role) = role {
            form.push(("role", role));
        }
        check(
            http()
                .post(format!("{hub}/v1/oauth/token"))
                .form(&form)
                .send()?,
        )?
    };
    let tok = store_token(home, &aud, &resp)?;
    Ok((aud, tok))
}

fn cached_token(home: &mut Home, aud: Option<String>) -> Result<String> {
    let hub = home.hub()?;
    let aud = aud.unwrap_or(hub);
    let t = &home.v["tokens"][&aud];
    if t["exp"].as_i64().unwrap_or(0) > now() + 30 {
        return Ok(t["access_token"].as_str().unwrap_or_default().into());
    }
    Ok(login(home, Some(aud), "session", None, None, None)?.1)
}

/// The `cnf.jkt` an access token is bound to, if any. The token came from the hub over
/// TLS, so this reads it without checking the signature: it only decides whether to
/// fetch another.
fn token_jkt(tok: &str) -> Option<String> {
    jws::decode(tok).ok()?.claims["cnf"]["jkt"].as_str().map(String::from)
}

/// An access token for `aud` bound to this machine's current session key (spec §3.5).
/// A cached token bound to an earlier session key, or to none, is replaced. A hub that
/// does not bind tokens is an error, not a quiet bearer token.
fn bound_token(home: &mut Home, aud: Option<String>) -> Result<String> {
    let jkt = session(home)?.secret.public().jwk_thumbprint();
    let tok = cached_token(home, aud.clone())?;
    if token_jkt(&tok).as_deref() == Some(jkt.as_str()) {
        return Ok(tok);
    }
    let (_, tok) = login(home, aud, "session", None, None, None)?;
    match token_jkt(&tok) {
        Some(j) if j == jkt => Ok(tok),
        Some(_) => bail!("the hub bound the token to another key than this session's"),
        None => bail!("the hub at {} does not bind tokens to session keys (cnf.jkt, spec §3.5); it needs updating", home.hub()?),
    }
}

/// The bytes of `--file`, or of stdin when there is none.
pub(crate) fn read_input(file: &Option<PathBuf>) -> Result<Vec<u8>> {
    match file {
        Some(p) => std::fs::read(p).with_context(|| format!("reading {}", p.display())),
        None => {
            let mut buf = Vec::new();
            std::io::Read::read_to_end(&mut std::io::stdin(), &mut buf)?;
            Ok(buf)
        }
    }
}

/// `kith sign`: frame the payload for `context` (`kith_core::signing`) and sign it with
/// this machine's device key or, with `session_key`, its session key. Either way the
/// device must be active and hold the `session` capability: a session key acts for its
/// device, so it signs only what the device could.
fn sign(home: &mut Home, context: &str, session_key: bool, file: Option<PathBuf>) -> Result<()> {
    let payload = read_input(&file)?;
    let msg = kith_core::signing::framed(context, &payload)?;
    let dev_id = home.device_id()?;
    let st = home.state()?;
    let dev = st.device(&dev_id).ok_or_else(|| anyhow!("device {dev_id} is not active in the KEL"))?.clone();
    if !dev.caps.iter().any(|c| c == "session") {
        bail!("device {dev_id} has no `session` capability, so it cannot sign");
    }
    if session_key {
        print(&agent::session_signature(&session(home)?, context, &payload)?);
        return Ok(());
    }
    if dev.kind == DeviceKind::Passkey {
        bail!("a passkey signs through WebAuthn, not `kith sign`; use --session");
    }
    let (_, key) = home.device()?;
    let sig = key.sign(&msg)?;
    print(&json!({
        "did": st.did,
        "device": dev_id,
        "key": dev.key,
        "context": context,
        "alg": sig.alg,
        "sig": sig.sig,
    }));
    Ok(())
}

fn bearer(home: &mut Home) -> Result<String> {
    Ok(format!("Bearer {}", cached_token(home, None)?))
}

/// `kith encrypt`: seal the payload to the recipient's device exchange key.
fn encrypt(to: &str, context: &str, file: Option<PathBuf>) -> Result<()> {
    let plaintext = read_input(&file)?;
    let boxed = kith_core::encryption::encrypt(to, context, &plaintext)?;
    print(&serde_json::to_value(&boxed)?);
    Ok(())
}

/// `kith decrypt`: open a box with this machine's device exchange key. The box must
/// have been sealed to that key, in the box's own context, or it fails.
fn decrypt(home: &Home, context: &str, file: Option<PathBuf>, out: Option<PathBuf>) -> Result<()> {
    let boxed: kith_core::encryption::Encrypted =
        serde_json::from_slice(&read_input(&file)?).context("input is not an encrypted box")?;
    let plaintext = kith_core::encryption::decrypt_in(&home.exchange_key()?, &boxed, context)?;
    match out {
        Some(p) => {
            use std::io::Write;
            let mut opts = std::fs::OpenOptions::new();
            opts.write(true).create(true).truncate(true);
            // The plaintext is a secret: not readable by other users.
            #[cfg(unix)]
            std::os::unix::fs::OpenOptionsExt::mode(&mut opts, 0o600);
            opts.open(&p)
                .and_then(|mut f| f.write_all(&plaintext))
                .with_context(|| format!("writing {}", p.display()))?
        }
        None => {
            use std::io::Write;
            std::io::stdout().write_all(&plaintext)?;
        }
    }
    Ok(())
}

fn print(v: &Value) {
    println!("{}", serde_json::to_string_pretty(v).unwrap());
}

fn main() -> Result<()> {
    use clap::{CommandFactory, FromArgMatches};
    let mut matches = Cli::command().get_matches();
    let command = command_name(&matches);
    let cli = Cli::from_arg_matches_mut(&mut matches)
        .map_err(|e| e.format(&mut Cli::command()))
        .unwrap_or_else(|e| e.exit());
    if matches!(cli.cmd, Cmd::Hub(HubCmd::Serve { .. })) {
        // The hub sets up its own telemetry, from its flags.
        return run(cli);
    }
    // KITH_TELEMETRY=1: one trace per command, which the hub's spans join. Traces
    // only, and nothing printed: the command's output stays as it is.
    let config = kith_hub::telemetry::TelemetryConfig::from_env("kith-cli");
    let Some(otel) = kith_hub::telemetry::init(&config, kith_hub::telemetry::Signals::TracesOnly)? else {
        return run(cli);
    };
    let span = tracing::info_span!("kith", otel.name = %command, otel.status_code = tracing::field::Empty);
    let result = span.in_scope(|| run(cli));
    if result.is_err() {
        span.record("otel.status_code", "ERROR");
    }
    drop(span);
    // A collector that is down must not change what the command prints or returns.
    let _ = otel.shutdown();
    result
}

/// `kith device add`: the subcommand names only, never their arguments.
fn command_name(m: &clap::ArgMatches) -> String {
    let mut name = String::from("kith");
    let mut m = m;
    while let Some((sub, next)) = m.subcommand() {
        name.push(' ');
        name.push_str(sub);
        m = next;
    }
    name
}

fn run(cli: Cli) -> Result<()> {
    let dir = cli.home.clone().unwrap_or_else(|| {
        // Windows has USERPROFILE, and HOME only under a Unix-like shell.
        let home = std::env::var_os("HOME").or_else(|| std::env::var_os("USERPROFILE"));
        home.map(PathBuf::from).unwrap_or_else(|| ".".into()).join(".kith")
    });

    if let Cmd::Hub(HubCmd::Serve {
        addr,
        issuer,
        data,
        bundle,
        rp_id,
        origins,
        clients,
        upstreams,
        registration_token,
        admin_token,
        behind_proxy,
        cloudfront_secret,
        signup,
        brand,
        policy_org,
        orgs,
        beacon,
        heartbeat,
        magic_links,
        contact_outbox,
        email_from,
        sms_from,
        sms_configuration_set,
        aws_region,
        phone_prefixes,
        telemetry,
        otlp_endpoint,
        otel_service_name,
        trace_sample_ratio,
    }) = cli.cmd
    {
        // Browsers only allow passkeys on "localhost", not "127.0.0.1", so default to it.
        let port = addr.rsplit(':').next().unwrap_or("7777");
        let local = ["127.0.0.1", "0.0.0.0", "localhost", "[::1]"]
            .iter()
            .any(|h| addr.starts_with(h));
        let issuer = issuer.unwrap_or_else(|| {
            if local {
                format!("http://localhost:{port}")
            } else {
                format!("http://{addr}")
            }
        });
        let mut cfg = kith_hub::HubConfig::new(issuer, data);
        cfg.bundle_path = bundle;
        cfg.policy_org = policy_org;
        for o in orgs {
            let (name, did) = o.split_once('=').ok_or_else(|| anyhow!("--org takes NAME=DID, not {o}"))?;
            if name.is_empty() || !name.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_') || !did.starts_with("did:kith:") {
                bail!("--org {o}: the name is letters, digits, - and _, and the DID a did:kith:");
            }
            if cfg.orgs.insert(name.to_string(), did.to_string()).is_some() {
                bail!("--org {name} is given twice");
            }
        }
        cfg.beacon = kith_hub::org::BeaconSource::parse(&beacon)?;
        cfg.heartbeat_secs = heartbeat;
        if let Some(rp) = rp_id {
            cfg.rp_id = rp;
        }
        if origins.is_empty() {
            // Soft passkeys created by `kith device add --kind passkey` use this origin.
            cfg.origins.push("http://localhost".into());
        } else {
            cfg.origins = origins;
        }
        if let Some(path) = clients {
            cfg.clients = serde_json::from_str(
                &std::fs::read_to_string(&path)
                    .with_context(|| format!("reading {}", path.display()))?,
            )?;
        }
        cfg.registration_token = registration_token.filter(|t| !t.is_empty());
        cfg.admin_token = admin_token.filter(|t| !t.is_empty());
        cfg.behind_proxy = behind_proxy;
        cfg.cloudfront_secrets = cloudfront_secret
            .into_iter()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
        if cfg
            .cloudfront_secrets
            .iter()
            .any(|s| s.len() < 32 || !s.bytes().all(|b| b.is_ascii_graphic()))
        {
            bail!("--cloudfront-secret: use at least 32 printable characters with no spaces, e.g. `openssl rand -hex 32`");
        }
        cfg.signup = signup;
        if let Some(b) = &brand {
            kith_hub::pages::set_brand(b);
        }
        if let Some(path) = upstreams {
            cfg.upstreams = serde_json::from_str(
                &std::fs::read_to_string(&path)
                    .with_context(|| format!("reading {}", path.display()))?,
            )?;
        }
        cfg.contacts.phone_prefixes = phone_prefixes;
        cfg.contacts.magic_links = magic_links;
        cfg.contacts.delivery = match (contact_outbox, email_from.is_some() || sms_from.is_some()) {
            (Some(_), true) => bail!(
                "--contact-outbox and AWS delivery (--email-from, --sms-from) exclude each other"
            ),
            (Some(path), false) => kith_hub::contacts::Delivery::Outbox(path),
            (None, true) => kith_hub::contacts::Delivery::Aws(kith_hub::contacts::AwsDelivery {
                region: aws_region,
                email_from,
                sms_from,
                sms_configuration_set,
            }),
            (None, false) => kith_hub::contacts::Delivery::None,
        };
        let telemetry = kith_hub::telemetry::TelemetryConfig {
            enabled: telemetry,
            otlp_endpoint,
            service_name: otel_service_name,
            sample_ratio: trace_sample_ratio,
        }
        .honour_sdk_disabled(|k| std::env::var(k).ok());
        let Some(otel) = kith_hub::telemetry::init(&telemetry, kith_hub::telemetry::Signals::All)? else {
            return tokio::runtime::Runtime::new()?.block_on(kith_hub::serve(cfg, &addr));
        };
        // With telemetry on, Ctrl-C and SIGTERM stop the hub so that what is buffered
        // is exported before it exits.
        let rt = tokio::runtime::Runtime::new()?;
        let served = rt.block_on(kith_hub::serve_until(cfg, &addr, kith_hub::telemetry::shutdown_signal()));
        if let Err(e) = &served {
            tracing::error!(
                exception.message = %format_args!("{e:#}"),
                exception.stacktrace = %format_args!("{e:?}"),
                "kith hub stopped"
            );
        }
        rt.shutdown_timeout(std::time::Duration::from_secs(2));
        if let Err(e) = otel.shutdown() {
            eprintln!("telemetry: {e:#}");
        }
        return served;
    }

    // Bundle files need no identity of their own.
    if let Cmd::Bundle(cmd) = cli.cmd {
        return bundle::run(cmd);
    }
    // Nor does an agent instance: it holds a key it made and the grant its parent signed.
    if let Cmd::Agent(cmd) = &cli.cmd {
        if let Some(done) = agent::run_child(cmd) {
            return done;
        }
    }

    let mut home = Home::load(dir)?;
    match cli.cmd {
        Cmd::Init {
            hub,
            device_name,
            wallet,
            keystore,
            no_secure_enclave,
            touch_id,
            tpm,
        } => {
            if home.v.get("did").is_some() {
                bail!("{} already holds an identity", home.dir.display());
            }
            let backend = keystore
                .as_deref()
                .map(Backend::parse)
                .transpose()?
                .unwrap_or_else(Backend::platform_default)
                .resolve();
            let root = LocalSigner::generate(KeyType::Ed25519);
            let mut recovery = vec![
                LocalSigner::generate(KeyType::Ed25519),
                LocalSigner::generate(KeyType::Ed25519),
            ];
            recovery.push(if wallet {
                LocalSigner::generate_eth_wallet(1)
            } else {
                LocalSigner::generate(KeyType::Ed25519)
            });
            let rotation = SignerPolicy::threshold(
                2,
                recovery
                    .iter()
                    .map(|s| SignerPolicy::single(&s.id))
                    .collect(),
            );
            // This device. A key alone is one possession factor, AAL1 (NIST 800-63B),
            // in software or in the Secure Enclave; step up with TOTP or a passkey. An
            // Enclave key that asks for Touch ID on every use is a multi-factor
            // hardware authenticator, AAL3.
            let dkey = new_device_key(backend, no_secure_enclave, touch_id, tpm)?;
            let xkey = ExchangeKey::generate();
            let (kind, aal) = if dkey.is_hardware() {
                (DeviceKind::Hardware, if touch_id { 3 } else { 1 })
            } else {
                (DeviceKind::Software, 1)
            };
            let dev = Device {
                id: format!("dev_{}", &random_id()[..8]),
                key: dkey.id().to_string(),
                name: device_name.clone(),
                kind,
                aal,
                caps: vec!["session".into(), "alias".into()],
                rp_id: None,
                xkey: Some(xkey.public_did_key()),
            };
            let mut inc =
                new_inception(SignerPolicy::single(&root.id), &rotation, vec![dev.clone()]);
            inc.sign(&root)?;
            dkey.sign_event(&mut inc)?;
            let st = verify_log(std::slice::from_ref(&inc), &VerifyOptions::default())?;
            home.v = json!({"did": st.did, "hub": hub, "keystore": backend.name(), "kel": [inc], "rotation_policy": rotation, "aliases": []});
            home.replace_signers("manage", std::slice::from_ref(&root))?;
            home.replace_signers("recovery", &recovery)?;
            home.v["device"] = home.device_json(&dev.id, &dkey, Some(&xkey.to_bytes()))?;
            home.save()?;
            if let Err(e) = publish(&home) {
                eprintln!("warning: could not publish to hub ({e}); run `kith publish` later");
            }
            println!("{}", st.did);
            eprintln!(
                "created identity with device {} ({}, {} key, aal {}) and 2-of-3 recovery keys{}",
                dev.id,
                device_name,
                kind_str(kind),
                aal,
                if wallet {
                    " (one is an Ethereum wallet)"
                } else {
                    ""
                }
            );
            match (backend, dkey.is_hardware()) {
                (Backend::Keychain, true) => eprintln!("keys: in your login keychain (service `kith`); this device's key is in the Secure Enclave{}", if touch_id { " and asks for Touch ID on every signature" } else { "" }),
                (Backend::Keychain, false) => eprintln!("keys: in your login keychain (service `kith`)"),
                (Backend::File, _) => eprintln!("warning: keys are stored in plaintext at {}{}", home.dir.join("identity.json").display(), if cfg!(target_os = "macos") { "; `kith keys migrate` moves them into your keychain" } else { "" }),
            }
        }
        Cmd::Status => {
            let st = home.state()?;
            let d = &home.v["device"]["signer"];
            print(&json!({
                "did": st.did, "hub": home.v["hub"], "seq": st.seq,
                "this_device": home.v["device"]["id"],
                "keystore": home.backend().name(),
                "this_device_key": home.location(&d["secret"], d["store"].as_str()),
                "devices": st.devices.values().map(|d| json!({"id": d.id, "name": d.name, "kind": d.kind, "aal": d.aal})).collect::<Vec<_>>(),
                "revoked": st.revoked, "public_aliases": st.aliases,
                "private_aliases": home.v["aliases"].as_array().map(|a| a.iter().map(|x| x["label"].clone()).collect::<Vec<_>>()),
                "manage": st.manage,
            }));
        }
        Cmd::Kel => print(&home.v["kel"]),
        Cmd::DidDoc => print(&home.state()?.did_document(home.v["hub"].as_str())),
        Cmd::Publish => {
            publish(&home)?;
            eprintln!("published");
        }
        Cmd::Device(DeviceCmd::List) => print(&json!(home.state()?.devices)),
        Cmd::Device(DeviceCmd::Join {
            hub,
            did,
            name,
            keystore,
            no_secure_enclave,
            touch_id,
            tpm,
            no_open,
            yes,
        }) => join::join(
            &mut home,
            join::JoinOpts {
                hub,
                did,
                name,
                keystore,
                no_secure_enclave,
                touch_id,
                tpm,
                no_open,
                yes,
            },
        )?,
        Cmd::Device(DeviceCmd::Approve { request, yes }) => {
            join::approve(&mut home, &request, yes)?
        }
        Cmd::Manage(ManageCmd::Show) => join::manage_show(&mut home)?,
        Cmd::Manage(ManageCmd::Set {
            threshold,
            signers,
            recovery_key,
            recovery_words,
            next,
            next_out,
            yes,
        }) => join::manage_set(
            &mut home,
            join::ManageSet {
                threshold,
                signers,
                recovery_key,
                recovery_words,
                next,
                next_out,
                yes,
            },
        )?,
        Cmd::Device(DeviceCmd::Add {
            name,
            key: Some(key),
            device_id,
            kind,
            aal,
            ..
        }) => {
            let kind = if kind == "passkey" {
                DeviceKind::Passkey
            } else {
                DeviceKind::Hardware
            };
            let st = home.synced_state()?;
            let dev = Device {
                id: device_id.unwrap_or_else(|| format!("dev_{}", &random_id()[..8])),
                key,
                name,
                kind,
                aal: aal.unwrap_or(2),
                caps: vec!["session".into()],
                rp_id: (kind == DeviceKind::Passkey).then(|| "localhost".to_string()),
                xkey: None,
            };
            let mut ev = next_event(
                &st,
                EventBody::AddDevice {
                    device: dev.clone(),
                },
            );
            home.sign_as_manage(&st, &mut ev)?;
            let msg = String::from_utf8(ev.signing_message()?)?;
            home.v["pending"] = serde_json::to_value(&ev)?;
            home.save()?;
            print(&json!({"device_id": dev.id, "signer": dev.key, "message": msg}));
        }
        Cmd::Device(DeviceCmd::Complete { sig }) => {
            let mut ev: Event = serde_json::from_value(home.v["pending"].take())
                .context("no pending device enrollment")?;
            ev.add_sig(serde_json::from_str(&sig)?);
            home.append(ev)?;
            home.v.as_object_mut().unwrap().remove("pending");
            home.save()?;
            publish(&home)?;
            eprintln!("device enrolled");
        }
        Cmd::Device(DeviceCmd::Add {
            name,
            kind,
            aal,
            out,
            ..
        }) => {
            let out =
                out.ok_or_else(|| anyhow!("--out is required when kith generates the device key"))?;
            let kind = match kind.as_str() {
                "software" => DeviceKind::Software,
                "passkey" => DeviceKind::Passkey,
                "hardware" => DeviceKind::Hardware,
                "agent" => DeviceKind::Agent,
                other => bail!("unknown device kind {other}"),
            };
            let aal = aal.unwrap_or(match kind {
                DeviceKind::Software | DeviceKind::Wallet | DeviceKind::Agent => 1,
                DeviceKind::Passkey => 2,
                DeviceKind::Hardware => 3,
            });
            let st = home.synced_state()?;
            let (dev, signer, xkey) = new_device(&name, kind, aal);
            let mut ev = next_event(
                &st,
                EventBody::AddDevice {
                    device: dev.clone(),
                },
            );
            home.sign_as_manage(&st, &mut ev)?;
            device_sign(&mut ev, &signer, kind)?;
            home.append(ev)?;
            publish(&home)?;
            let export = json!({"did": st.did, "hub": home.v["hub"], "kel": home.v["kel"], "device": {"id": dev.id, "signer": signer.to_json(), "xkey": b64u(xkey.to_bytes())}});
            std::fs::write(&out, serde_json::to_vec_pretty(&export)?)?;
            println!("{}", dev.id);
            eprintln!(
                "added {} device {}; import it elsewhere with `kith device import {}`",
                kind_str(kind),
                dev.id,
                out.display()
            );
        }
        Cmd::Device(DeviceCmd::Import { file, keystore }) => {
            if home.v.get("did").is_some() {
                bail!("{} already holds an identity", home.dir.display());
            }
            let v: Value = serde_json::from_str(&std::fs::read_to_string(&file)?)?;
            let backend = keystore
                .as_deref()
                .map(Backend::parse)
                .transpose()?
                .unwrap_or_else(Backend::platform_default)
                .resolve();
            home.v = json!({"did": v["did"], "hub": v["hub"], "keystore": backend.name(), "kel": v["kel"], "aliases": []});
            home.state()?;
            let dev_id = v["device"]["id"]
                .as_str()
                .ok_or_else(|| anyhow!("export has no device id"))?
                .to_string();
            let signer =
                DeviceKey::Software(Box::new(LocalSigner::from_json(&v["device"]["signer"])?));
            let xkey = v["device"]["xkey"].as_str().map(b64u_decode).transpose()?;
            home.v["device"] = home.device_json(&dev_id, &signer, xkey.as_deref())?;
            home.save()?;
            eprintln!(
                "imported device {dev_id} for {} (keys: {})",
                v["did"].as_str().unwrap_or("?"),
                backend.name()
            );
        }
        Cmd::Device(DeviceCmd::Revoke { id }) => {
            let st = home.synced_state()?;
            let mut ev = next_event(
                &st,
                EventBody::RevokeDevice {
                    device_id: id.clone(),
                    reason: None,
                },
            );
            home.sign_as_manage(&st, &mut ev)?;
            home.append(ev)?;
            publish(&home)?;
            eprintln!("revoked {id}");
        }
        Cmd::Keys(KeysCmd::NewManage { tpm, no_pin }) => {
            let did = home.did()?;
            let key = if tpm {
                #[cfg(any(windows, all(target_os = "linux", feature = "tpm")))]
                {
                    let pin = if no_pin { None } else { Some(tpm::new_pin()?) };
                    let k = tpm::TpmKey::generate(pin.as_deref())?;
                    // Sign once now, so a key that can't sign is never committed to.
                    let probe = b"kith: a new manage key checks that it signs";
                    let sig = Sig {
                        signer: k.id.clone(),
                        alg: kith_core::keys::key_sig_alg(KeyType::P256).into(),
                        sig: b64u(k.sign_with(probe, pin.as_deref())?),
                        webauthn: None,
                    };
                    kith_core::keys::verify_sig(&sig, probe, &VerifyOptions::default())?;
                    DeviceKey::Tpm(k)
                }
                #[cfg(not(any(windows, all(target_os = "linux", feature = "tpm"))))]
                {
                    let _ = no_pin;
                    bail!("--tpm needs Windows, or Linux and a kith built with `--features tpm`");
                }
            } else {
                DeviceKey::Software(Box::new(LocalSigner::generate(KeyType::Ed25519)))
            };
            let entry = home.held_json(&key)?;
            let mut list = home.v["manage"].as_array().cloned().unwrap_or_default();
            list.push(entry);
            home.v["manage"] = json!(list);
            home.save()?;
            println!("{}", key.id());
            eprintln!(
                "made a manage key for {did}{}. It signs nothing until a rotation names it; where the recovery keys are, run\n  kith rotate --manage {} [--manage <another signer> --manage-threshold 1]",
                if tpm { " inside the TPM" } else { "" },
                key.id()
            );
        }
        Cmd::Keys(KeysCmd::List) => print(
            &json!({"did": home.did()?, "keystore": home.backend().name(), "keys": home.key_inventory()?}),
        ),
        Cmd::Keys(KeysCmd::Migrate) => {
            home.did()?;
            let moved = home.migrate_to_keychain()?;
            eprintln!("moved {moved} secrets into your login keychain (service `kith`); {} now holds only public data and key ids", home.dir.join("identity.json").display());
        }
        Cmd::Keys(KeysCmd::Forget { yes }) => {
            let did = home.did()?;
            if home.backend() != Backend::Keychain {
                eprintln!(
                    "this identity keeps its keys in {}; nothing in the keychain to forget",
                    home.dir.join("identity.json").display()
                );
            } else if !yes {
                bail!("this deletes every key of {did} from your keychain, and this machine can then no longer sign for it; pass --yes if you mean it");
            } else {
                let n = home.forget_all()?;
                eprintln!("removed {n} keychain items for {did}");
            }
        }
        Cmd::Rotate {
            revoke_devices,
            add_cosigner,
            totp,
            manage,
            manage_threshold,
        } => {
            let st = home.synced_state()?;
            let rotation: SignerPolicy = serde_json::from_value(home.v["rotation_policy"].clone())
                .context("no rotation policy stored here")?;
            // The new manage policy: named signers, or a new software key kept here.
            let (new_manage, new_root) = if manage.is_empty() {
                let k = LocalSigner::generate(KeyType::Ed25519);
                (SignerPolicy::single(&k.id), Some(k))
            } else {
                (join::manage_policy(&st, manage_threshold, &manage)?, None)
            };
            let mut new_recovery = vec![
                LocalSigner::generate(KeyType::Ed25519),
                LocalSigner::generate(KeyType::Ed25519),
            ];
            let mut next_ids: Vec<String> = new_recovery.iter().map(|s| s.id.clone()).collect();
            if add_cosigner {
                let hub = home.hub()?;
                let auth = bearer(&mut home)?;
                let c = check(
                    http()
                        .post(format!("{hub}/v1/cosigner"))
                        .header("authorization", auth)
                        .send()?,
                )?;
                next_ids.push(c["signer"].as_str().unwrap_or_default().into());
            } else {
                new_recovery.push(LocalSigner::generate(KeyType::Ed25519));
                next_ids.push(new_recovery[2].id.clone());
            }
            let next = SignerPolicy::threshold(
                2,
                next_ids.into_iter().map(SignerPolicy::Signer).collect(),
            );
            let mut ev = next_event(
                &st,
                EventBody::Rotate {
                    rotation: rotation.clone(),
                    manage: new_manage.clone(),
                    next: next.digest(),
                    revoke_devices,
                },
            );
            // Sign with local recovery keys that the rotation policy names…
            let local = home.signers("recovery")?;
            let names = rotation.signers();
            for s in local.iter().filter(|s| names.contains(&s.id)) {
                ev.sign(s)?;
                let signed: std::collections::BTreeSet<String> =
                    ev.sigs.iter().map(|s| s.signer.clone()).collect();
                if rotation.is_satisfied_by(&signed) {
                    break;
                }
            }
            // …and, if needed, ask the hub co-signer (gated by TOTP).
            let signed: std::collections::BTreeSet<String> =
                ev.sigs.iter().map(|s| s.signer.clone()).collect();
            if !rotation.is_satisfied_by(&signed) {
                let code = totp.ok_or_else(|| anyhow!("recovery keys alone don't satisfy the rotation policy; pass --totp for the hub co-signer"))?;
                let hub = home.hub()?;
                let sig = check(
                    http()
                        .post(format!("{hub}/v1/cosign"))
                        .json(&json!({"did": st.did, "code": code, "event": ev}))
                        .send()?,
                )?;
                ev.add_sig(serde_json::from_value(sig)?);
            }
            let st = home.append(ev)?;
            match &new_root {
                Some(k) => home.replace_signers("manage", std::slice::from_ref(k))?,
                // Keep only manage keys here that the new policy still names.
                None => home.retain_manage(&new_manage)?,
            }
            home.replace_signers("recovery", &new_recovery)?;
            home.v["rotation_policy"] = serde_json::to_value(&next)?;
            if revoke_devices {
                home.forget(
                    &session_slot(&home.device_id()?),
                    &home.v["session"]["secret"],
                )?;
                home.v["session"] = json!(null);
                home.v["tokens"] = json!({});
            }
            home.save()?;
            publish(&home)?;
            eprintln!(
                "rotated to seq {}; manage is now {}{}",
                st.seq,
                new_root.as_ref().map_or_else(|| join::describe(&new_manage, &st), |k| format!("the new key {}", k.id)),
                if add_cosigner {
                    "; hub co-signer is now a recovery signer"
                } else {
                    ""
                }
            );
        }
        Cmd::Alias(AliasCmd::List) => print(&json!(home.v["aliases"].as_array().map(|a| a
            .iter()
            .map(|x| json!({"label": x["label"], "alias": x["signer"]["id"], "seq": x["seq"]}))
            .collect::<Vec<_>>()))),
        Cmd::Alias(AliasCmd::New { label }) => {
            // `prove` finds an alias by label, so a second one would never be reachable.
            // Refuse before anything is committed to the KEL.
            if home.v["aliases"]
                .as_array()
                .is_some_and(|a| a.iter().any(|x| x["label"] == label.as_str()))
            {
                bail!("you already have a private alias labelled {label:?}; labels are how `kith alias prove` finds one, so pick another");
            }
            let st = home.state()?;
            let alias = PrivateAlias::generate(&label);
            let mut ev = next_event(
                &st,
                EventBody::AliasCommit {
                    commitment: alias.commitment(&st.did),
                },
            );
            let (_, dsigner) = home.device()?;
            dsigner.sign_event(&mut ev)?;
            let st = home.append(ev)?;
            let signer = home.signer_json(&alias.signer)?;
            home.v["aliases"]
                .as_array_mut()
                .ok_or_else(|| anyhow!("bad state"))?
                .push(json!({"label": label, "signer": signer, "salt": alias.salt, "seq": st.seq}));
            home.save()?;
            publish(&home)?;
            println!("{}", alias.id());
        }
        Cmd::Alias(AliasCmd::Prove { label, aud, nonce }) => {
            let did = home.did()?;
            let a = home.v["aliases"]
                .as_array()
                .and_then(|a| a.iter().find(|x| x["label"] == label.as_str()))
                .ok_or_else(|| anyhow!("no alias {label}"))?;
            let alias = PrivateAlias {
                label: label.clone(),
                signer: home.signer_from_json(&a["signer"])?,
                salt: a["salt"].as_str().unwrap_or_default().into(),
            };
            print(&serde_json::to_value(alias.prove(
                &did,
                a["seq"].as_u64().unwrap_or(0),
                aud,
                nonce,
            )?)?);
        }
        Cmd::Alias(AliasCmd::Verify {
            file,
            aud,
            nonce,
            max_age,
        }) => {
            let proof: AliasProof = serde_json::from_str(&std::fs::read_to_string(file)?)?;
            let st = fetch_state(&home.hub()?, &proof.root)?;
            verify_alias_proof(
                &proof,
                &st,
                aud.as_deref(),
                nonce.as_deref(),
                now(),
                max_age,
            )?;
            println!("valid: {} is an alias of {}", proof.alias, proof.root);
        }
        Cmd::Alias(AliasCmd::Link { alias }) => {
            let st = home.synced_state()?;
            let mut ev = next_event(
                &st,
                EventBody::AliasLink {
                    alias: alias.clone(),
                },
            );
            home.sign_as_manage(&st, &mut ev)?;
            home.append(ev)?;
            publish(&home)?;
            eprintln!("linked {alias} (add a back-link on the alias side so others can check both directions)");
        }
        Cmd::Name(cmd) => names::run(&home, cmd)?,
        Cmd::Work { bits, seconds } => mine_work(&home, bits, seconds)?,
        Cmd::Resolve { alias } => print(&names::resolve(&home, &alias)?.json()),
        Cmd::Finger { name, hub } => {
            let hub = match hub {
                Some(h) => h.trim_end_matches('/').to_string(),
                None => home.hub()?,
            };
            print(&names::finger(&home, &name, &hub)?.json());
        }
        Cmd::Namespace(cmd) => {
            let hub = home.hub()?;
            let auth = bearer(&mut home)?;
            let split = |name: &str| -> Result<(String, String)> {
                let (local, domain) = name.trim_start_matches("acct:").trim_start_matches("mailto:").rsplit_once('@').ok_or_else(|| anyhow!("a name is local@domain, such as ada@example.com"))?;
                Ok((local.to_ascii_lowercase(), domain.to_ascii_lowercase()))
            };
            match cmd {
                NamespaceCmd::Add { name, to } => {
                    let (local, domain) = split(&name)?;
                    let did = names::principal(&home, &to)?;
                    let out = check(http().put(format!("{hub}/v1/namespaces/{domain}/{local}")).header("authorization", auth).json(&json!({"did": did})).send()?)?;
                    if out["linked"] == false {
                        eprintln!("{} has not linked it yet; they run `kith alias link mailto:{local}@{domain}`, and then it resolves", out["did"].as_str().unwrap_or("the root"));
                    }
                    print(&out);
                }
                NamespaceCmd::Remove { name } => {
                    let (local, domain) = split(&name)?;
                    print(&check(http().delete(format!("{hub}/v1/namespaces/{domain}/{local}")).header("authorization", auth).send()?)?);
                }
                NamespaceCmd::List { domain } => print(&check(http().get(format!("{hub}/v1/namespaces/{}", domain.to_ascii_lowercase())).header("authorization", auth).send()?)?),
            }
        }
        Cmd::Login {
            aud,
            method,
            totp,
            delegation,
            role,
            print: show,
        } => {
            let (aud, tok) = login(&mut home, aud, &method, totp, delegation, role)?;
            let c = jws::decode(&tok)?.claims;
            eprintln!(
                "logged in as {} for {aud} (aal {}, amr {}, groups {}, roles {})",
                c["sub"].as_str().unwrap_or("?"),
                c["aal"],
                c["amr"],
                c["groups"],
                c["roles"]
            );
            if let Some(r) = c["assumed"].as_str() {
                eprintln!("assumed {r} until {}", c["exp"]);
            }
            if show {
                println!("{tok}");
            }
        }
        Cmd::Token { audience, aud, bound } => {
            let aud = audience.or(aud);
            let tok = if bound { bound_token(&mut home, aud)? } else { cached_token(&mut home, aud)? };
            println!("{tok}");
        }
        Cmd::Sign { context, session, file } => sign(&mut home, &context, session, file)?,
        Cmd::Whoami { aud: _, full: true } => {
            let hub = home.hub()?;
            let auth = bearer(&mut home)?;
            let mut v = check(http().get(format!("{hub}/v1/whoami")).header("authorization", auth).send()?)?;
            // The hub sees only a hash of the recovery policy. This machine can say whether
            // the keys it holds are the ones that hash commits to.
            let keys = home.key_inventory()?;
            let policy: Option<SignerPolicy> = serde_json::from_value(home.v["rotation_policy"].clone()).ok();
            let mine: Vec<String> = home.v["recovery"].as_array().into_iter().flatten().filter_map(|s| s["id"].as_str().map(String::from)).collect();
            let named = policy.as_ref().map(SignerPolicy::signers);
            v["recovery"]["this_machine"] = json!({
                "matches_next": policy.as_ref().map(|p| Some(p.digest().as_str()) == v["recovery"]["next"].as_str()),
                "policy_signers": named,
                "held_here": mine.iter().filter(|id| named.as_ref().is_some_and(|n| n.contains(*id))).collect::<Vec<_>>(),
            });
            v["this_machine"] = json!({"device": home.device_id()?, "keystore": home.backend().name(), "keys": keys});
            print(&v);
        }
        Cmd::Whoami { aud, full: false } => {
            let tok = cached_token(&mut home, aud)?;
            print(&jws::decode(&tok)?.claims);
        }
        Cmd::Delegate { to, actions, ttl } => {
            let to = names::principal(&home, &to)?;
            let hub = home.hub()?;
            let sk = session(&mut home)?;
            println!(
                "{}",
                sk.delegate(
                    &to,
                    &hub,
                    actions.into_iter().map(Capability::new).collect(),
                    ttl
                )?
            );
        }
        Cmd::Totp(TotpCmd::Enroll) => {
            let hub = home.hub()?;
            let auth = bearer(&mut home)?;
            print(&check(
                http()
                    .post(format!("{hub}/v1/totp/enroll"))
                    .header("authorization", auth)
                    .send()?,
            )?);
        }
        Cmd::Totp(TotpCmd::Confirm { code }) => {
            let hub = home.hub()?;
            let auth = bearer(&mut home)?;
            print(&check(
                http()
                    .post(format!("{hub}/v1/totp/confirm"))
                    .header("authorization", auth)
                    .json(&json!({"code": code}))
                    .send()?,
            )?);
        }
        Cmd::Contact(cmd) => {
            let hub = home.hub()?;
            let out = match cmd {
                ContactCmd::Lookup { address } => check(
                    http()
                        .get(format!("{hub}/v1/contacts/lookup"))
                        .query(&[("address", address)])
                        .send()?,
                )?,
                cmd => {
                    let auth = bearer(&mut home)?;
                    let (method, path, body) = match cmd {
                        ContactCmd::Add { address } => {
                            (reqwest::Method::POST, "", json!({"address": address}))
                        }
                        ContactCmd::Confirm { address, code } => (
                            reqwest::Method::POST,
                            "/confirm",
                            json!({"address": address, "code": code}),
                        ),
                        ContactCmd::List => (reqwest::Method::GET, "", Value::Null),
                        ContactCmd::Publish { address } => (
                            reqwest::Method::PUT,
                            "/public",
                            json!({"address": address, "public": true}),
                        ),
                        ContactCmd::Unpublish { address } => (
                            reqwest::Method::PUT,
                            "/public",
                            json!({"address": address, "public": false}),
                        ),
                        ContactCmd::Remove { address } => {
                            (reqwest::Method::DELETE, "", json!({"address": address}))
                        }
                        ContactCmd::Lookup { .. } => unreachable!(),
                    };
                    let mut req = http()
                        .request(method, format!("{hub}/v1/contacts{path}"))
                        .header("authorization", auth);
                    if !body.is_null() {
                        req = req.json(&body);
                    }
                    check(req.send()?)?
                }
            };
            print(&out);
        }
        Cmd::Domain(cmd) => {
            let out = match cmd {
                DomainCmd::Attest { domain, did, hub } => {
                    let did = match did {
                        Some(d) => names::principal(&home, &d)?,
                        None => home.did()?,
                    };
                    let hub = match hub {
                        Some(h) => h.trim_end_matches('/').to_string(),
                        None => home.hub()?,
                    };
                    check(http().get(format!("{hub}/v1/domains/attest")).query(&[("domain", domain), ("did", did)]).send()?)?
                }
                cmd => {
                    let hub = home.hub()?;
                    let auth = bearer(&mut home)?;
                    let (path, body) = match cmd {
                        DomainCmd::Records { domain } => ("", json!({"domain": domain})),
                        DomainCmd::Verify { domain, method } => ("/verify", json!({"domain": domain, "method": method})),
                        DomainCmd::Attest { .. } => unreachable!(),
                    };
                    check(http().post(format!("{hub}/v1/domains{path}")).header("authorization", auth).json(&body).send()?)?
                }
            };
            print(&out);
        }
        Cmd::Passkey(PasskeyCmd::Enroll { name, no_open, qr, yes }) => {
            let hub = home.hub()?;
            let auth = bearer(&mut home)?;
            let e = check(
                http()
                    .post(format!("{hub}/v1/enroll"))
                    .header("authorization", &auth)
                    .json(&json!({"name": name}))
                    .send()?,
            )?;
            let id = e["id"].as_str().unwrap_or_default().to_string();
            let url = e["url"].as_str().unwrap_or_default().to_string();
            println!("{url}");
            if qr {
                // A photo of the code is the link, so the fingerprint check below still
                // decides; the code only saves typing the link into the phone.
                eprintln!("\n{}", qr_text(&url)?);
                eprintln!("scan this with your phone's camera to create the passkey there (link valid for 10 minutes)");
            } else {
                eprintln!("open {url} in a browser to create the passkey (link valid for 10 minutes)");
            }
            if !no_open && !qr {
                let _ = browser_command(&url).status();
            }
            let poll = |want: &str| -> Result<Value> {
                let deadline = now() + 600;
                loop {
                    let s = check(http().get(format!("{hub}/v1/enroll/{id}")).send()?)?;
                    if !s[want].is_null() {
                        return Ok(s);
                    }
                    if now() > deadline {
                        bail!("timed out waiting for the browser");
                    }
                    std::thread::sleep(std::time::Duration::from_millis(400));
                }
            };
            let s = poll("key")?;
            let key = s["key"].as_str().unwrap_or_default().to_string();
            // The link is a bearer secret and the hub reports the key, so look before signing.
            // The page shows the same code, computed in the browser from the key it made.
            eprintln!("browser created passkey {key}");
            eprintln!(
                "fingerprint {}  (the enrollment page shows the same code)",
                kith_core::util::key_fingerprint(&key)
            );
            if !confirm(
                "Add it as a device of your identity?",
                yes,
                &mut std::io::stdin().lock(),
                &mut std::io::stderr(),
            )? {
                bail!("not approved; nothing was added (pass --yes to skip the question)");
            }
            eprintln!("approving with your manage key");
            let st = home.synced_state()?;
            let dev = Device {
                id: format!("dev_{}", &random_id()[..8]),
                key,
                name: name.clone(),
                kind: DeviceKind::Passkey,
                aal: 2,
                caps: vec!["session".into()],
                rp_id: e["rp_id"].as_str().map(String::from),
                xkey: None,
            };
            let mut ev = next_event(
                &st,
                EventBody::AddDevice {
                    device: dev.clone(),
                },
            );
            home.sign_as_manage(&st, &mut ev)?;
            let message = String::from_utf8(ev.signing_message()?)?;
            check(
                http()
                    .post(format!("{hub}/v1/enroll/{id}/event"))
                    .header("authorization", &auth)
                    .json(&json!({"device_id": dev.id, "message": message}))
                    .send()?,
            )?;
            let s = poll("sig")?;
            ev.add_sig(serde_json::from_value(s["sig"].clone())?);
            home.append(ev)?;
            publish(&home)?;
            eprintln!("enrolled passkey as device {} ({name})", dev.id);
        }
        Cmd::Totp(TotpCmd::Reset { code }) => {
            let hub = home.hub()?;
            let auth = bearer(&mut home)?;
            let mut req = http()
                .delete(format!("{hub}/v1/totp"))
                .header("authorization", auth);
            if let Some(code) = code {
                req = req.json(&json!({"code": code}));
            }
            print(&check(req.send()?)?);
        }
        Cmd::Totp(TotpCmd::Code { secret }) => {
            println!("{}", totp::code_at(&totp::from_base32(&secret)?, now()))
        }
        Cmd::Cosigner => {
            let hub = home.hub()?;
            let auth = bearer(&mut home)?;
            print(&check(
                http()
                    .post(format!("{hub}/v1/cosigner"))
                    .header("authorization", auth)
                    .send()?,
            )?);
        }
        Cmd::Inspect { token } => {
            let t = jws::decode(&token)?;
            let mut header = t.header.clone();
            if let Some(g) = header.get("kith_grant").and_then(Value::as_str) {
                header["kith_grant"] = jws::decode(g)?.claims;
            }
            print(&json!({"header": header, "claims": t.claims}));
        }
        Cmd::Agent(cmd) => agent::certify(&home, &cmd)?,
        Cmd::Hub(_) | Cmd::Bundle(_) => unreachable!(),
        Cmd::Policy(cmd) => org::policy(&mut home, cmd)?,
        Cmd::Org(cmd) => org::org(&mut home, cmd)?,
        Cmd::Revoke(cmd) => org::revoke(&mut home, cmd)?,
        Cmd::Anchor(cmd) => org::anchor(&home, cmd)?,
        Cmd::Encrypt { to, context, file } => encrypt(&to, &context, file)?,
        Cmd::Decrypt { context, file, out } => decrypt(&home, &context, file, out)?,
        Cmd::Revocations {
            org,
            fresh_for,
            max_staleness,
            no_beacon,
            watch,
        } => org::status(
            &home,
            org,
            kith_core::revoke::FreshnessPolicy {
                fresh_for,
                max_staleness,
                require_beacon: !no_beacon,
            },
            watch,
        )?,
    }
    Ok(())
}

/// `kith work`: all cores search for nonces; the best proof goes to the hub as it improves.
fn mine_work(home: &Home, target: u32, seconds: Option<u64>) -> Result<()> {
    use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, Instant};

    let (did, hub) = (home.did()?, home.hub()?);
    let threads = std::thread::available_parallelism().map_or(1, |n| n.get()) as u64;
    let best = Arc::new(Mutex::new((0u32, 0u64)));
    let top = Arc::new(AtomicU32::new(0));
    let tried = Arc::new(AtomicU64::new(0));
    let stop = Arc::new(AtomicBool::new(false));
    let start = u64::from_be_bytes(
        kith_core::util::sha256(random_id())[..8]
            .try_into()
            .unwrap(),
    );
    for t in 0..threads {
        let (did, best, top, tried, stop) = (
            did.clone(),
            best.clone(),
            top.clone(),
            tried.clone(),
            stop.clone(),
        );
        std::thread::spawn(move || {
            let mut n = start.wrapping_add(t);
            while !stop.load(Ordering::Relaxed) {
                for _ in 0..20_000 {
                    let bits = kith_core::work::work_bits(&did, n);
                    if bits > top.load(Ordering::Relaxed) {
                        let mut b = best.lock().unwrap();
                        if bits > b.0 {
                            *b = (bits, n);
                            top.store(bits, Ordering::Relaxed);
                        }
                    }
                    n = n.wrapping_add(threads);
                }
                tried.fetch_add(20_000, Ordering::Relaxed);
            }
        });
    }
    let began = Instant::now();
    let mut sent = 0;
    loop {
        std::thread::sleep(Duration::from_millis(500));
        let (bits, nonce) = *best.lock().unwrap();
        let done = (target > 0 && bits >= target)
            || seconds.is_some_and(|s| began.elapsed().as_secs() >= s);
        if bits >= 12 && bits > sent {
            check(
                http()
                    .post(format!("{hub}/v1/work"))
                    .json(&json!({"did": did, "nonce": nonce}))
                    .send()?,
            )?;
            sent = bits;
        }
        let rate = tried.load(Ordering::Relaxed) as f64 / began.elapsed().as_secs_f64();
        eprint!(
            "\r{bits} bits (recorded {sent}), {:.1} M hashes/s on {threads} threads   ",
            rate / 1e6
        );
        if done {
            break;
        }
    }
    stop.store(true, Ordering::Relaxed);
    eprintln!();
    print(&json!({"did": did, "work": sent}));
    Ok(())
}

fn kind_str(k: DeviceKind) -> &'static str {
    match k {
        DeviceKind::Software => "software",
        DeviceKind::Passkey => "passkey",
        DeviceKind::Hardware => "hardware",
        DeviceKind::Wallet => "wallet",
        DeviceKind::Agent => "agent",
    }
}

/// Ask a yes/no question. `yes` answers it without asking; otherwise only a line that
/// starts with y or Y counts, so end of input, an empty line or anything else is no.
fn confirm(
    question: &str,
    yes: bool,
    input: &mut impl std::io::BufRead,
    out: &mut impl std::io::Write,
) -> Result<bool> {
    if yes {
        return Ok(true);
    }
    write!(out, "{question} [y/N] ")?;
    out.flush()?;
    let mut line = String::new();
    input.read_line(&mut line)?;
    Ok(line.trim_start().starts_with(['y', 'Y']))
}

/// `text` as a QR code drawn with half-block characters, two modules per character, with
/// the four-module quiet zone. Light modules are drawn and dark ones left blank, so the
/// code reads correctly as light text on a dark terminal; phone cameras also read it
/// inverted, on a light one.
fn qr_text(text: &str) -> Result<String> {
    use qrcode::{Color, QrCode};
    const QUIET: usize = 4;
    let code = QrCode::new(text.as_bytes())?;
    let n = code.width();
    let colors = code.to_colors();
    let size = n + 2 * QUIET;
    let light = |x: usize, y: usize| {
        let inside = |v: usize| (QUIET..QUIET + n).contains(&v);
        !(inside(x) && inside(y) && colors[(y - QUIET) * n + (x - QUIET)] == Color::Dark)
    };
    let mut out = String::new();
    for y in (0..size).step_by(2) {
        for x in 0..size {
            // An odd size leaves the last line's lower half outside the code: dark.
            let lower = y + 1 < size && light(x, y + 1);
            out.push(match (light(x, y), lower) {
                (true, true) => '█',
                (true, false) => '▀',
                (false, true) => '▄',
                (false, false) => ' ',
            });
        }
        out.push('\n');
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ask(yes: bool, typed: &str) -> bool {
        confirm("ok?", yes, &mut typed.as_bytes(), &mut Vec::new()).unwrap()
    }

    #[test]
    fn only_an_explicit_yes_approves() {
        assert!(ask(true, ""), "--yes needs no answer");
        assert!(
            ask(false, "y\n") && ask(false, "Y\n") && ask(false, "yes\n") && ask(false, "  yes\n")
        );
        for no in ["", "\n", "n\n", "no\n", "maybe\n", "x y\n"] {
            assert!(!ask(false, no), "{no:?} was taken as a yes");
        }
    }

    /// Read the terminal QR code back the way a camera would: two modules per character
    /// (upper and lower half), a drawn half is light, blank is dark.
    fn scan(text: &str) -> String {
        let rows: Vec<Vec<char>> = text.lines().map(|l| l.chars().collect()).collect();
        let w = rows[0].len();
        assert!(rows.iter().all(|r| r.len() == w), "every line is the same width");
        let lit = |c: char, upper: bool| match c {
            '█' => true,
            '▀' => upper,
            '▄' => !upper,
            ' ' => false,
            other => panic!("unexpected character {other:?}"),
        };
        let mut modules = Vec::new();
        for r in &rows {
            for upper in [true, false] {
                modules.push(r.iter().map(|&c| lit(c, upper)).collect::<Vec<_>>());
            }
        }
        const PX: usize = 4;
        let (iw, ih) = (w * PX, modules.len() * PX);
        let mut img = rqrr::PreparedImage::prepare_from_greyscale(iw, ih, |x, y| if modules[y / PX][x / PX] { 255 } else { 0 });
        let grids = img.detect_grids();
        assert_eq!(grids.len(), 1, "one QR code in the output");
        grids[0].decode().expect("decodes").1
    }

    #[test]
    fn the_enrollment_link_scans_from_the_terminal() {
        let url = "https://hub.example.com/enroll/3f9a1c0d5e7b2a4c6d8e0f1a2b3c4d5e";
        let qr = qr_text(url).unwrap();
        assert_eq!(scan(&qr), url);
    }

    #[test]
    fn the_question_is_asked_on_the_given_output() {
        let mut out = Vec::new();
        confirm("Add it?", false, &mut "n\n".as_bytes(), &mut out).unwrap();
        assert_eq!(String::from_utf8(out).unwrap(), "Add it? [y/N] ");
        let mut out = Vec::new();
        confirm("Add it?", true, &mut "".as_bytes(), &mut out).unwrap();
        assert!(out.is_empty(), "--yes asks nothing");
    }
}
