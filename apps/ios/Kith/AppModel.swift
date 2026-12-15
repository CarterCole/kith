import Foundation
import KithMobile

/// Run `f` off the main thread. kith-mobile calls the device key's signer on the thread
/// that called in, and the signer blocks while Face ID is up.
func offMain<T>(_ f: @escaping () throws -> T) async throws -> T {
    try await withCheckedThrowingContinuation { c in
        DispatchQueue.global(qos: .userInitiated).async { c.resume(with: Result { try f() }) }
    }
}

/// What the app shows: not joined, joining, or joined; and what it is doing.
@MainActor
final class AppModel: ObservableObject {
    /// An identity this phone joined. Nothing in it is secret; the key stays in the chip.
    struct Joined: Codable, Equatable {
        var hub: String
        var did: String
        var deviceId: String
        var key: String
        var name: String
        var unlock: DeviceKey.Unlock
    }

    struct Joining: Equatable {
        var hub: String
        var id: String
        var url: String
        var unlock: DeviceKey.Unlock
        var fingerprint: String
        var state: String
        /// The identity that claimed the request, once one has, and its device count.
        var did: String?
        var devices: UInt32?
        var signed = false
    }

    struct Device: Identifiable {
        let id: String
        let name: String
        let kind: String
        let aal: Int
        let isThisPhone: Bool
    }

    struct SessionRow: Identifiable {
        let id: String
        let device: String
        let aal: Int
        let amr: [String]
        let expires: Date?
    }

    struct SignedIn {
        let aal: Int
        let amr: [String]
        let expires: Date
        let devices: [Device]
        let sessions: [SessionRow]
    }

    @Published private(set) var joined: Joined?
    @Published private(set) var joining: Joining?
    @Published private(set) var signedIn: SignedIn?
    @Published var handoff: HandoffToApprove?
    @Published var notice: String?
    @Published var error: String?
    @Published private(set) var busy = false

    private var toSign: JoinToSign?
    private var pollTask: Task<Void, Never>?
    /// The session key, in memory only: a new one takes Face ID.
    private var session: Session?

    private static let storeKey = "joined"

    init() {
        if let d = UserDefaults.standard.data(forKey: Self.storeKey) {
            joined = try? JSONDecoder().decode(Joined.self, from: d)
        }
    }

    private func save(_ j: Joined?) {
        joined = j
        if let j, let d = try? JSONEncoder().encode(j) {
            UserDefaults.standard.set(d, forKey: Self.storeKey)
        } else {
            UserDefaults.standard.removeObject(forKey: Self.storeKey)
        }
    }

    private func attempt(_ f: () async throws -> Void) async {
        busy = true
        error = nil
        defer { busy = false }
        do { try await f() } catch {
            self.error = Self.describe(error)
        }
    }

    static func describe(_ e: Error) -> String {
        if let k = e as? KithError {
            switch k {
            case .Refused(let r): return "Refused: \(r)"
            case .Invalid(let r): return "Invalid: \(r)"
            case .Signer(let r): return r
            }
        }
        return e.localizedDescription
    }

    // MARK: joining (spec §7.13)

    func startJoin(hubURL: String, name: String, unlock: DeviceKey.Unlock) async {
        await attempt {
            guard let base = URL(string: hubURL.trimmingCharacters(in: .whitespaces)),
                  base.scheme == "https" || base.host == "localhost" else {
                throw KeyError.message("Enter the hub's https:// address")
            }
            let hub = Hub(base)
            let key = try DeviceKey.create(unlock: unlock)
            let body = try joinRequestBody(key: key.id, name: name, aal: DeviceKey.aal)
            let opened = try object(try await hub.post("/v1/join", json: body))
            guard let id = opened["id"] as? String, let url = opened["url"] as? String else {
                throw KeyError.message("the hub did not open a join request")
            }
            joining = Joining(hub: hub.origin, id: id, url: url, unlock: unlock, fingerprint: fingerprint(key: key.id), state: "waiting_for_identity")
            poll(hub: hub, key: key, name: name, unlock: unlock)
        }
    }

    private func poll(hub: Hub, key: DeviceKey, name: String, unlock: DeviceKey.Unlock) {
        pollTask?.cancel()
        pollTask = Task { [weak self] in
            while !Task.isCancelled {
                guard let self, let j = self.joining else { return }
                do {
                    let raw = try await hub.get("/v1/join/\(j.id)")
                    let status = try object(raw)
                    let state = status["state"] as? String ?? "?"
                    self.joining?.state = state
                    if state == "failed" {
                        throw KeyError.message("The join failed: \(status["error"] ?? "no reason given")")
                    }
                    if state == "done", let did = j.did, let toSign = self.toSign {
                        let kel = try await hub.kel(did)
                        try checkJoined(kelJson: kel, did: did, deviceId: toSign.deviceId(), key: key.id)
                        self.save(Joined(hub: hub.origin, did: did, deviceId: toSign.deviceId(), key: key.id, name: name, unlock: unlock))
                        self.joining = nil
                        self.toSign = nil
                        self.notice = "This phone joined \(did)."
                        return
                    }
                    if self.toSign == nil, let did = status["did"] as? String {
                        // Claimed: check the event before anyone is asked to sign it.
                        let kel = try await hub.kel(did)
                        let t = try checkJoin(statusJson: String(decoding: raw, as: UTF8.self), kelJson: kel,
                                              key: key.id, name: name, aal: DeviceKey.aal)
                        self.toSign = t
                        self.joining?.did = t.did()
                        self.joining?.devices = t.deviceCount()
                    }
                } catch is URLError {
                    // A dropped connection: keep polling until the request expires.
                } catch {
                    self.error = Self.describe(error)
                    self.cancelJoin()
                    return
                }
                try? await Task.sleep(nanoseconds: 2_000_000_000)
            }
        }
    }

    /// The person said yes to the identity the page claimed it for: Face ID, then proof.
    func confirmJoin() async {
        await attempt {
            guard let j = joining, let t = toSign, let base = URL(string: j.hub) else { return }
            guard let key = try DeviceKey.load() else { throw KeyError.message("the device key is gone") }
            let signer = key.signer(reason: "Add this iPhone to your Kith identity", unlock: j.unlock)
            let body = try await offMain { try t.sign(signer: signer) }
            _ = try await Hub(base).post("/v1/join/\(j.id)/pop", json: body)
            joining?.signed = true
        }
    }

    func cancelJoin() {
        pollTask?.cancel()
        joining = nil
        toSign = nil
        try? DeviceKey.forget()
    }

    /// Forget the identity here. The device stays in the log until it is revoked from the
    /// account page or the CLI.
    func leave() {
        try? DeviceKey.forget()
        session = nil
        signedIn = nil
        save(nil)
    }

    // MARK: signing in here (spec §2.2)

    private func currentSession(_ j: Joined, hub: Hub) async throws -> Session {
        if let s = session, s.expiresAt() > Int64(Date().timeIntervalSince1970) + 60 { return s }
        guard let key = try DeviceKey.load() else { throw KeyError.message("this phone's device key is gone; join again") }
        let kel = try await hub.kel(j.did)
        let signer = key.signer(reason: "Sign in to Kith", unlock: j.unlock)
        let s = try await offMain {
            try startSession(kelJson: kel, deviceId: j.deviceId, key: j.key, ttlSecs: 900, signer: signer)
        }
        session = s
        return s
    }

    func signIn() async {
        await attempt {
            guard let j = joined, let base = URL(string: j.hub) else { return }
            let hub = Hub(base)
            let s = try await currentSession(j, hub: hub)
            let form = try s.tokenExchangeForm(hub: hub.origin, audience: hub.origin).map { ($0.name, $0.value) }
            let tok = try object(try await hub.post("/v1/oauth/token", form: form))
            guard let access = tok["access_token"] as? String else { throw KeyError.message("no access token") }
            let me = try object(try await hub.get("/v1/whoami", bearer: access))
            signedIn = Self.parse(me, joined: j)
        }
    }

    private static func parse(_ me: [String: Any], joined j: Joined) -> SignedIn {
        let token = me["token"] as? [String: Any] ?? [:]
        let state = me["state"] as? [String: Any] ?? [:]
        let devs = (state["devices"] as? [String: [String: Any]] ?? [:]).values.map {
            Device(id: $0["id"] as? String ?? "", name: $0["name"] as? String ?? "",
                   kind: $0["kind"] as? String ?? "", aal: $0["aal"] as? Int ?? 0,
                   isThisPhone: ($0["id"] as? String) == j.deviceId)
        }.sorted { ($0.isThisPhone ? 0 : 1, $0.name) < ($1.isThisPhone ? 0 : 1, $1.name) }
        let sessions = (me["sessions"] as? [[String: Any]] ?? []).map {
            SessionRow(id: $0["sid"] as? String ?? UUID().uuidString, device: $0["device"] as? String ?? "",
                       aal: $0["aal"] as? Int ?? 0, amr: $0["amr"] as? [String] ?? [],
                       expires: ($0["expires"] as? Double).map { Date(timeIntervalSince1970: $0) })
        }
        return SignedIn(aal: token["aal"] as? Int ?? 0, amr: token["amr"] as? [String] ?? [],
                        expires: Date(timeIntervalSince1970: token["exp"] as? Double ?? 0),
                        devices: devs, sessions: sessions)
    }

    // MARK: signing a computer in (spec §7.15)

    /// A QR code was scanned: read the handoff page as JSON and check it.
    func scanned(_ code: String) async {
        await attempt {
            guard let j = joined, let base = URL(string: j.hub) else { return }
            let hub = Hub(base)
            guard code.hasPrefix(hub.origin + "/handoff/") else {
                throw KeyError.message("That code isn't a sign-in request from \(hub.origin).")
            }
            let page = try await hub.get(code)
            handoff = try checkHandoff(hub: hub.origin, url: code, pageJson: String(decoding: page, as: UTF8.self))
        }
    }

    func approve(_ h: HandoffToApprove) async {
        await attempt {
            guard let j = joined, let base = URL(string: j.hub) else { return }
            guard let key = try DeviceKey.load() else { throw KeyError.message("this phone's device key is gone") }
            let signer = key.signer(reason: "Sign in \(h.clientName() ?? "a computer")", unlock: j.unlock)
            let body = try await offMain { try h.approveBody(did: j.did, key: j.key, signer: signer) }
            _ = try await Hub(base).post("/v1/handoff/\(h.id())/approve", json: body)
            handoff = nil
            notice = "Signed in. That computer's session is AAL \(min(Int(h.maxAal()), Int(DeviceKey.aal)))."
        }
    }

    func deny(_ h: HandoffToApprove) async {
        await attempt {
            guard let j = joined, let base = URL(string: j.hub) else { return }
            _ = try await Hub(base).post("/v1/handoff/\(h.id())/deny", json: "{}")
            handoff = nil
        }
    }
}
