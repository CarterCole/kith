//! `kith agent …`: a swarm of short-lived instances under one agent device (spec §3.2.1).
//!
//! ```text
//! child:   kith agent key --out child.key        makes the key; prints the public half
//! parent:  kith agent certify --key '<public>' --label worker-7
//!                                                signs a grant naming that key and label
//! child:   kith agent login --key child.key --grant '<grant>' --hub https://hub.example
//!                                                signs in; prints an access token
//! child:   kith agent sign --key child.key --grant '<grant>' --context zeroflip/msg
//!                                                signs stdin with its key (kith-sign/v1)
//! ```
//!
//! The token `login` prints is bound to the child's key (`cnf.jkt`, spec §3.5.1), so it
//! goes with what `sign` signs, as `kith token --bound` goes with `kith sign --session`.
//!
//! The private half never leaves the child, and the parent's key log is not written to:
//! a grant never is. The parent is a home whose device is an agent device (`kith device
//! add --kind agent`, imported where the parent runs); the child needs no home at all.

use std::path::{Path, PathBuf};

use anyhow::{anyhow, bail, Context, Result};
use clap::Subcommand;
use serde_json::{json, Value};

use kith_core::kel::DeviceKind;
use kith_core::keys::{KeyType, PublicKey, SecretKey};
use kith_core::session::{certify_child, SessionKey};
use kith_core::jws;
use kith_core::util::{b64u, b64u_decode};

use super::{check, http, Home};

#[derive(Subcommand)]
pub enum AgentCmd {
    /// (instance) Make this instance's key. The private half is written to --out and goes
    /// no further; the public half is printed, for the parent to certify.
    Key {
        /// Where the private key goes. It must not exist yet; the file is private to you.
        #[arg(long)]
        out: PathBuf,
    },
    /// (parent) Certify an instance's key: sign a grant that names it and a label, and
    /// print the grant. Run it in the home of an agent device, which no one else's
    /// authority (aliases, revocations) rides on and whose sign-ins are AAL 1.
    Certify {
        /// The instance's public key, as `kith agent key` printed it, or `@file`.
        #[arg(long)]
        key: String,
        /// What the token will call this instance: 1 to 64 of A-Z a-z 0-9 . _ : -
        #[arg(long)]
        label: String,
        /// Seconds the grant lasts, 1 to 86400.
        #[arg(long, default_value_t = 3600)]
        ttl: i64,
        /// Write the grant here instead of printing it.
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// (instance) Sign in with the key and the grant the parent signed for it, and print
    /// an access token. Needs no identity of its own on this machine.
    Login {
        /// The key file `kith agent key` wrote.
        #[arg(long)]
        key: PathBuf,
        /// The grant, as `kith agent certify` printed it, or `@file`.
        #[arg(long)]
        grant: String,
        #[arg(long, env = "KITH_HUB")]
        hub: String,
        /// The resource server the token is for. Default: the hub.
        #[arg(long)]
        aud: Option<String>,
    },
    /// (instance) Sign a payload from stdin with the instance's key, framed as
    /// `kith-sign/v1` for `--context` (spec §3.6). Prints the same JSON as
    /// `kith sign --session`, with the grant that certifies the key.
    Sign {
        /// The key file `kith agent key` wrote.
        #[arg(long)]
        key: PathBuf,
        /// The grant, as `kith agent certify` printed it, or `@file`.
        #[arg(long)]
        grant: String,
        /// What the payload is, e.g. `zeroflip/msg`.
        #[arg(long)]
        context: String,
        /// Read the payload from this file instead of stdin.
        #[arg(long)]
        file: Option<PathBuf>,
    },
}

/// What `kith sign --session` and `kith agent sign` print: a `kith-sign/v1` signature by a
/// session key (spec §3.6), the key (`x`, and its thumbprint `jkt`, which a bound token
/// names) and the grant that certifies it, for a verifier that checks the chain instead.
pub fn session_signature(sk: &SessionKey, context: &str, payload: &[u8]) -> Result<Value> {
    let msg = kith_core::signing::framed(context, payload)?;
    let grant = jws::decode(&sk.grant)?.claims;
    let public = sk.secret.public();
    let mut out = json!({
        "did": sk.did,
        "device": grant["dev"],
        "context": context,
        "alg": "Ed25519",
        "x": public.to_jwk()["x"],
        "jkt": public.jwk_thumbprint(),
        "grant": sk.grant,
        "sig": b64u(sk.secret.sign(&msg)),
    });
    if let Some(inst) = grant["inst"].as_str() {
        out["inst"] = json!(inst);
    }
    Ok(out)
}

/// The instance's side of it, which needs no home. `None` for the parent's command.
pub fn run_child(cmd: &AgentCmd) -> Option<Result<()>> {
    match cmd {
        AgentCmd::Key { out } => Some(new_key(out).map(|public| println!("{public}"))),
        AgentCmd::Login { key, grant, hub, aud } => Some(login(key, grant, hub, aud.as_deref())),
        AgentCmd::Sign { key, grant, context, file } => Some(sign(key, grant, context, file)),
        AgentCmd::Certify { .. } => None,
    }
}

/// The parent's side: sign a grant for an instance's key with this home's device.
pub fn certify(home: &Home, cmd: &AgentCmd) -> Result<()> {
    let AgentCmd::Certify { key, label, ttl, out } = cmd else { unreachable!("not the parent's command") };
    let child = parse_public_key(&text_or_file(key)?)?;
    let did = home.did()?;
    let (dev_id, signer) = home.device()?;
    let dev = home.state()?.device(&dev_id).cloned().ok_or_else(|| anyhow!("this device ({dev_id}) is not active in the KEL"))?;
    // A child's key is a plain key in another process, so it is worth what an agent
    // device is worth (AAL 1). A person's device would hand its own assurance to it.
    if dev.kind != DeviceKind::Agent {
        bail!("this device ({dev_id}) is not an agent device; certify instances from one made with `kith device add --kind agent`");
    }
    let grant = signer.with_signer(&dev, |s| Ok(certify_child(&did, &dev, s, &child, label, *ttl)?))?;
    match out {
        Some(path) => std::fs::write(path, format!("{grant}\n")).with_context(|| format!("writing {}", path.display()))?,
        None => println!("{grant}"),
    }
    eprintln!("certified key {} as {label} on device {dev_id} for {ttl} s", child.jwk_thumbprint());
    Ok(())
}

/// Sign in as the instance: a session token over the key and the grant, exchanged at the hub.
fn login(key: &Path, grant: &str, hub: &str, aud: Option<&str>) -> Result<()> {
    let hub = hub.trim_end_matches('/');
    let session = SessionKey::from_grant(read_key(key)?, text_or_file(grant)?.trim())?;
    let aud = aud.unwrap_or(hub);
    let resp = check(
        http()
            .post(format!("{hub}/v1/oauth/token"))
            .form(&[
                ("grant_type", "urn:ietf:params:oauth:grant-type:token-exchange"),
                ("subject_token", session.session_token(hub, json!({}))?.as_str()),
                ("subject_token_type", kith_hub::TT_SESSION),
                ("audience", aud),
            ])
            .send()?,
    )?;
    let token = resp["access_token"].as_str().ok_or_else(|| anyhow!("no access_token in response"))?;
    let c = jws::decode(token)?.claims;
    eprintln!("logged in as {} for {aud} (instance {}, aal {}, amr {})", c["sub"].as_str().unwrap_or("?"), c["inst"].as_str().unwrap_or("none"), c["aal"], c["amr"]);
    println!("{token}");
    Ok(())
}

/// Sign as the instance. The grant must name the key; whether it is still in force is the
/// verifier's to check, through the chain or a token bound to the key.
fn sign(key: &Path, grant: &str, context: &str, file: &Option<PathBuf>) -> Result<()> {
    let session = SessionKey::from_grant(read_key(key)?, text_or_file(grant)?.trim())?;
    let out = session_signature(&session, context, &super::read_input(file)?)?;
    println!("{}", serde_json::to_string_pretty(&out)?);
    Ok(())
}

/// Make an instance's key: write it, as a private JWK (RFC 8037), to a new file only the
/// user can read, and return the public JWK.
fn new_key(out: &Path) -> Result<Value> {
    let secret = SecretKey::generate(KeyType::Ed25519);
    let public = secret.public().to_jwk();
    let mut private = public.clone();
    private["d"] = json!(b64u(secret.to_bytes()));
    write_private(out, &serde_json::to_vec_pretty(&private)?)?;
    Ok(public)
}

/// An instance's key back from the file `new_key` wrote.
fn read_key(path: &Path) -> Result<SecretKey> {
    let jwk: Value = serde_json::from_str(&std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?).context("the key file is not JSON")?;
    let field = |name: &str| jwk[name].as_str().ok_or_else(|| anyhow!("the key file has no {name}"));
    if jwk["kty"] != "OKP" || jwk["crv"] != "Ed25519" {
        bail!("the key file is not an Ed25519 key");
    }
    let secret = SecretKey::from_bytes(KeyType::Ed25519, &b64u_decode(field("d")?)?)?;
    if secret.public().to_jwk()["x"] != field("x")? {
        bail!("the key file's public half is not the private half's");
    }
    Ok(secret)
}

/// The public key an instance sent. Refuses a private one: the private half is not the
/// parent's to hold, and a grant that travels must not be made from it.
fn parse_public_key(text: &str) -> Result<PublicKey> {
    let jwk: Value = serde_json::from_str(text.trim()).context("the key is not JSON; give the public key `kith agent key` printed")?;
    if jwk.get("d").is_some() {
        bail!("that is a private key; give the parent only the public half");
    }
    Ok(PublicKey::from_jwk(&jwk)?)
}

/// `@path` is a file's contents, anything else is itself.
fn text_or_file(arg: &str) -> Result<String> {
    match arg.strip_prefix('@') {
        Some(path) => std::fs::read_to_string(path).with_context(|| format!("reading {path}")),
        None => Ok(arg.to_string()),
    }
}

/// Create `path`, which must not exist, readable by its owner alone.
fn write_private(path: &Path, bytes: &[u8]) -> Result<()> {
    use std::io::Write;
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts.open(path).with_context(|| format!("creating {} (it must not exist yet)", path.display()))?;
    file.write_all(bytes)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scratch(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("kith-agent-{}", kith_core::util::random_id()));
        std::fs::create_dir_all(&dir).unwrap();
        dir.join(name)
    }

    #[test]
    fn the_private_half_stays_in_a_file_only_its_owner_reads() {
        let path = scratch("child.key");
        let public = new_key(&path).unwrap();
        assert!(public.get("d").is_none(), "the public half has no private member: {public}");
        assert_eq!(read_key(&path).unwrap().public().to_jwk(), public, "the file gives the same key back");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(std::fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
        }
        assert!(new_key(&path).is_err(), "a key is never overwritten");
        assert_eq!(read_key(&path).unwrap().public().to_jwk(), public, "and the refusal left it alone");
    }

    #[test]
    fn a_key_file_is_checked_when_it_is_read() {
        let path = scratch("child.key");
        let good = {
            new_key(&path).unwrap();
            serde_json::from_str::<Value>(&std::fs::read_to_string(&path).unwrap()).unwrap()
        };
        let other = SecretKey::generate(KeyType::Ed25519);
        let cases = [
            ("a public half that is another's", other.public().to_jwk()["x"].clone(), "x"),
            ("a private half that is not a key", json!("AA"), "d"),
            ("a private half that is not base64", json!("***"), "d"),
            ("another curve", json!("P-256"), "crv"),
        ];
        for (what, value, field) in cases {
            let mut v = good.clone();
            v[field] = value;
            std::fs::write(&path, v.to_string()).unwrap();
            assert!(read_key(&path).is_err(), "{what}");
        }
        for junk in ["", "not json", "[]", "{}", "null", "\"d\""] {
            std::fs::write(&path, junk).unwrap();
            assert!(read_key(&path).is_err(), "{junk:?}");
        }
        assert!(read_key(&scratch("missing.key")).is_err());
    }

    #[test]
    fn the_parent_takes_the_public_key_and_nothing_else() {
        let path = scratch("child.key");
        let public = new_key(&path).unwrap();
        assert_eq!(parse_public_key(&public.to_string()).unwrap(), read_key(&path).unwrap().public());
        assert_eq!(parse_public_key(&format!(" {public}\n")).unwrap(), read_key(&path).unwrap().public(), "whitespace around it");
        // The key file by mistake: refused, and no grant is made from it.
        let err = parse_public_key(&std::fs::read_to_string(&path).unwrap()).unwrap_err();
        assert!(err.to_string().contains("private"), "{err}");
        for junk in ["", "x", "[]", "{}", "null", r#"{"kty":"OKP","crv":"Ed25519"}"#, r#"{"kty":"OKP","crv":"Ed25519","x":"AA"}"#, r#"{"kty":"OKP","crv":"Ed25519","x":7}"#, r#"{"crv":"X25519","x":"AA"}"#] {
            assert!(parse_public_key(junk).is_err(), "{junk:?}");
        }
        // `@file` reads a file, and a key that merely starts with something else is itself.
        let file = scratch("child.pub");
        std::fs::write(&file, public.to_string()).unwrap();
        assert_eq!(text_or_file(&format!("@{}", file.display())).unwrap(), public.to_string());
        assert_eq!(text_or_file("{}").unwrap(), "{}");
        assert!(text_or_file("@/nonexistent/kith-key").is_err());
    }

    /// The instance's commands run without a home; the parent's is left to `main`, which
    /// loads the home that holds the agent device.
    #[test]
    fn the_parents_command_is_left_for_the_home_that_holds_the_device() {
        let certify = AgentCmd::Certify { key: String::new(), label: String::new(), ttl: 1, out: None };
        assert!(run_child(&certify).is_none());
    }
}
