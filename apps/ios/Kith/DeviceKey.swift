import Foundation
import KithMobile
import LocalAuthentication
import Security

/// This phone's device key: P-256, made in the Secure Enclave, never leaves it, and signs
/// only after Face ID (spec §1.3.3: a `hardware` key with a per-use activation factor is
/// AAL 3). The Simulator has no Secure Enclave, so there the key is a software key in the
/// keychain and the device joins at AAL 1.
final class DeviceKey {
    /// What unlocks the key for each signature. It is fixed when the key is made, so
    /// changing it means a new key, and the phone joins again as a new device.
    enum Unlock: String, Codable, CaseIterable, Identifiable {
        /// No passcode fallback, and adding a face or resetting Face ID makes the key
        /// unusable, so whoever learns the passcode can't enroll their face and sign.
        case faceID
        /// Face ID, or the device passcode when Face ID fails or is unavailable, as Touch
        /// ID does for the Mac CLI. Still AAL 3: a passcode is a memorized secret, the
        /// other activation factor NIST SP 800-63B accepts.
        case faceIDOrPasscode

        var id: String { rawValue }
        var label: String { self == .faceID ? "Face ID only" : "Face ID or passcode" }
        var flags: SecAccessControlCreateFlags {
            self == .faceID ? [.privateKeyUsage, .biometryCurrentSet] : [.privateKeyUsage, .userPresence]
        }
    }

    fileprivate static let tag = Data("com.cartertech.kith.device-key".utf8)

    let privateKey: SecKey
    /// The key's `did:key:zDn…`.
    let id: String

    static var isHardware: Bool {
        #if targetEnvironment(simulator)
        return false
        #else
        return true
        #endif
    }

    /// The AAL the device declares when it joins.
    static var aal: UInt8 { isHardware ? 3 : 1 }

    private init(_ key: SecKey) throws {
        guard let pub = SecKeyCopyPublicKey(key),
              let raw = SecKeyCopyExternalRepresentation(pub, nil) as Data? else {
            throw KeyError.message("could not read the device key's public key")
        }
        privateKey = key
        id = try deviceKeyId(publicKey: raw)
    }

    /// The key this phone already has, if any. Reading it needs no Face ID; signing does.
    static func load() throws -> DeviceKey? {
        let ctx = LAContext()
        ctx.interactionNotAllowed = true
        let q: [String: Any] = [
            kSecClass as String: kSecClassKey,
            kSecAttrApplicationTag as String: tag,
            kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
            kSecReturnRef as String: true,
            kSecUseAuthenticationContext as String: ctx,
        ]
        var out: CFTypeRef?
        let status = SecItemCopyMatching(q as CFDictionary, &out)
        if status == errSecItemNotFound { return nil }
        guard status == errSecSuccess, let ref = out else {
            throw KeyError.message("could not read the device key (\(status))")
        }
        return try DeviceKey(ref as! SecKey)
    }

    /// Make the key. Any old one is deleted first: a phone has one device key.
    static func create(unlock: Unlock) throws -> DeviceKey {
        try forget()
        var err: Unmanaged<CFError>?
        var priv: [String: Any] = [
            kSecAttrIsPermanent as String: true,
            kSecAttrApplicationTag as String: tag,
        ]
        var attrs: [String: Any] = [
            kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
            kSecAttrKeySizeInBits as String: 256,
        ]
        if isHardware {
            guard let acl = SecAccessControlCreateWithFlags(
                kCFAllocatorDefault, kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly, unlock.flags, &err)
            else { throw KeyError.cf(err) }
            priv[kSecAttrAccessControl as String] = acl
            attrs[kSecAttrTokenID as String] = kSecAttrTokenIDSecureEnclave
        } else {
            priv[kSecAttrAccessible as String] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
        }
        attrs[kSecPrivateKeyAttrs as String] = priv
        guard let key = SecKeyCreateRandomKey(attrs as CFDictionary, &err) else {
            throw KeyError.cf(err)
        }
        return try DeviceKey(key)
    }

    static func forget() throws {
        let q: [String: Any] = [
            kSecClass as String: kSecClassKey,
            kSecAttrApplicationTag as String: tag,
        ]
        let status = SecItemDelete(q as CFDictionary)
        guard status == errSecSuccess || status == errSecItemNotFound else {
            throw KeyError.message("could not delete the device key (\(status))")
        }
    }

    /// A signer for kith-mobile that shows Face ID with `reason`. kith-mobile calls it on
    /// the thread that called in, which is never the main thread (see `Kith.run`).
    func signer(reason: String, unlock: Unlock) -> DeviceKeySigner {
        FaceIDSigner(key: privateKey, reason: reason, unlock: unlock)
    }
}

enum KeyError: LocalizedError {
    case message(String)
    case cf(Unmanaged<CFError>?)

    static func describe(_ e: Unmanaged<CFError>?) -> String {
        e.map { ($0.takeRetainedValue() as Error).localizedDescription } ?? "unknown error"
    }

    var errorDescription: String? {
        switch self {
        case .message(let m): return m
        case .cf(let e): return KeyError.describe(e)
        }
    }
}

private final class FaceIDSigner: DeviceKeySigner, @unchecked Sendable {
    let key: SecKey
    let reason: String
    let unlock: DeviceKey.Unlock

    init(key: SecKey, reason: String, unlock: DeviceKey.Unlock) {
        self.key = key
        self.reason = reason
        self.unlock = unlock
    }

    func sign(message: Data) throws -> Data {
        precondition(!Thread.isMainThread, "the device key blocks on Face ID; sign off the main thread")
        // The prompt's text comes from the context the key is used with.
        let ctx = LAContext()
        ctx.localizedReason = reason
        ctx.localizedFallbackTitle = unlock == .faceID ? "" : nil
        var keyRef: CFTypeRef?
        let q: [String: Any] = [
            kSecClass as String: kSecClassKey,
            kSecAttrApplicationTag as String: DeviceKey.tag,
            kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
            kSecReturnRef as String: true,
            kSecUseAuthenticationContext as String: ctx,
        ]
        let key: SecKey
        if SecItemCopyMatching(q as CFDictionary, &keyRef) == errSecSuccess, let k = keyRef {
            key = k as! SecKey
        } else {
            key = self.key
        }
        var err: Unmanaged<CFError>?
        guard let sig = SecKeyCreateSignature(key, .ecdsaSignatureMessageX962SHA256, message as CFData, &err) else {
            throw KithError.Signer(reason: KeyError.describe(err))
        }
        return sig as Data
    }
}
