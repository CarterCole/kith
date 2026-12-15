# Kith for iPhone

A native iOS app that joins a Kith identity as a device whose key lives in the Secure
Enclave and signs only after Face ID: a `hardware` device at AAL 3
([spec §1.3.3](../../spec/01-identity.md)). With it the phone can:

- **join** an identity through a join request ([spec §7.13](../../spec/07-oidc.md)): the
  app shows a link and a code, a browser signed in to the hub (or `kith device approve`)
  claims and approves it, and the app checks the event and proves its key with Face ID;
- **sign in at AAL 3** on the phone itself, with a session key the device key certifies
  ([spec §2.2](../../spec/02-authentication.md)), and show the identity's devices and hub
  sessions;
- **sign a computer in** by scanning the QR code under "Sign in with your phone"
  ([spec §7.15](../../spec/07-oidc.md)). That session is capped at AAL 2, because a
  QR code can be relayed.

The protocol is in Rust, in [`crates/kith-mobile`](../../crates/kith-mobile), shared with
the Android app through UniFFI: it builds what the key signs and checks everything the hub
sends before it is signed. The Swift side keeps the key, shows Face ID, does the HTTP and
the UI.

The person picks what unlocks the key when the phone joins:

- **Face ID only** (the default): `.privateKeyUsage` and `.biometryCurrentSet`. There is
  no passcode fallback, and adding a face or resetting Face ID makes the key unusable,
  so someone who learns the passcode can't enroll their face and sign.
- **Face ID or passcode**: `.privateKeyUsage` and `.userPresence`, as `kith init
  --touch-id` does on a Mac. The key survives Face ID changes, but anyone who knows the
  passcode can sign.

Both are AAL 3: a biometric and a memorized secret are both activation factors NIST SP
800-63B accepts for a multi-factor cryptographic device. The choice is fixed when the key
is made, so changing it later makes a new key and the phone joins again as a new device.
The Simulator has no Secure Enclave; there the key is a software key in the
keychain and the app joins at AAL 1, which is enough to work on the UI against a local hub.

## Building

On a Mac with Xcode 15 or later, rustup and [XcodeGen](https://github.com/yonaskolb/XcodeGen)
(`brew install xcodegen`):

```bash
apps/ios/build-rust.sh                         # kith-mobile → KithMobile/kith_mobileFFI.xcframework + Swift bindings
cd apps/ios && KITH_TEAM_ID=<your team id> xcodegen   # → Kith.xcodeproj
open Kith.xcodeproj                            # run on an iPhone with Face ID
```

`KITH_TEAM_ID` is the Apple developer team that signs the app (Xcode → Settings →
Accounts). The bundle id is `com.cartertech.kith`; change it in `project.yml`.

## Not yet

- Approving a device that joins, when the phone is a manage signer.
- Opening the QR link from the Camera app (universal links need an
  `apple-app-site-association` file on the hub).
- App Attest, so that the hub can check the key is really in the Secure Enclave rather
  than take the declared AAL on trust ([spec §2.5](../../spec/02-authentication.md)).
- AAL 3 for a computer signed in by the phone, which needs a proximity-bound flow.
