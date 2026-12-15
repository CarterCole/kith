import KithMobile
import SwiftUI

/// Joined: sign in here, and sign computers in.
struct HomeView: View {
    @EnvironmentObject var model: AppModel
    @State private var scanning = false
    @State private var confirmLeave = false
    @State private var confirmUnlock = false
    @AppStorage("unlock") private var unlockPref = DeviceKey.Unlock.faceID

    var body: some View {
        if let j = model.joined {
            List {
                Section("Identity") {
                    Text(j.did).font(.caption.monospaced()).textSelection(.enabled)
                    LabeledContent("This phone", value: j.name)
                    LabeledContent("Hub", value: j.hub)
                }
                Section {
                    LabeledContent("Unlock with", value: j.unlock.label)
                    Button("Change to \(other(j.unlock).label)") { confirmUnlock = true }
                } footer: {
                    Text("This is fixed when the key is made. Changing it makes a new key, and this phone joins again as a new device.")
                }
                Section {
                    Button {
                        scanning = true
                    } label: {
                        Label("Sign in a computer", systemImage: "qrcode.viewfinder")
                    }
                } footer: {
                    Text("Scan the QR code under \"Sign in with your phone\". A computer signed in this way is capped at AAL 2, because a QR code can be relayed.")
                }
                Section {
                    Button {
                        Task { await model.signIn() }
                    } label: {
                        Label(model.signedIn == nil ? "Sign in with Face ID" : "Refresh", systemImage: "faceid")
                    }
                    .disabled(model.busy)
                    if let s = model.signedIn {
                        LabeledContent("Signed in at", value: "AAL \(s.aal)")
                        LabeledContent("Methods", value: s.amr.joined(separator: ", "))
                    }
                }
                if let s = model.signedIn {
                    Section("Devices") {
                        ForEach(s.devices) { d in
                            HStack {
                                Text(d.name + (d.isThisPhone ? " (this phone)" : ""))
                                Spacer()
                                Text("\(d.kind), AAL \(d.aal)").foregroundStyle(.secondary)
                            }
                        }
                    }
                    Section("Hub sessions") {
                        ForEach(s.sessions) { x in
                            HStack {
                                Text(s.devices.first { $0.id == x.device }?.name ?? x.device)
                                Spacer()
                                Text("AAL \(x.aal)").foregroundStyle(.secondary)
                            }
                        }
                    }
                }
                Section {
                    Button("Forget this identity here", role: .destructive) { confirmLeave = true }
                } footer: {
                    Text("Deletes the key from this phone. Revoke the device from your account page too.")
                }
            }
            .sheet(isPresented: $scanning) {
                QRScanner { code in
                    scanning = false
                    Task { await model.scanned(code) }
                }
                .ignoresSafeArea()
            }
            .sheet(item: Binding(get: { model.handoff.map(HandoffBox.init) }, set: { if $0 == nil { model.handoff = nil } })) { box in
                HandoffSheet(handoff: box.handoff)
                    .environmentObject(model)
            }
            .confirmationDialog("Make a new key that unlocks with \(other(j.unlock).label.lowercased())?", isPresented: $confirmUnlock, titleVisibility: .visible) {
                Button("Delete this key and join again", role: .destructive) {
                    unlockPref = other(j.unlock)
                    model.leave()
                }
            } message: {
                Text("Then revoke \"\(j.name)\" on your account page; the new key joins as a new device.")
            }
            .confirmationDialog("Forget this identity on this phone?", isPresented: $confirmLeave, titleVisibility: .visible) {
                Button("Forget", role: .destructive) { model.leave() }
            }
        }
    }
}

private func other(_ u: DeviceKey.Unlock) -> DeviceKey.Unlock {
    u == .faceID ? .faceIDOrPasscode : .faceID
}

struct HandoffBox: Identifiable {
    let handoff: HandoffToApprove
    var id: String { handoff.id() }
}

/// What the person checks before Face ID: which app, which computer, from where.
struct HandoffSheet: View {
    @EnvironmentObject var model: AppModel
    let handoff: HandoffToApprove

    var body: some View {
        NavigationStack {
            Form {
                Section {
                    LabeledContent("App", value: handoff.clientName() ?? "Your Kith account page")
                    LabeledContent("Browser", value: handoff.browser())
                    LabeledContent("Computer's address", value: handoff.ip())
                    LabeledContent("This phone's address", value: handoff.phoneIp())
                } footer: {
                    Text(handoff.ip() == handoff.phoneIp()
                         ? "Same network as this phone."
                         : "The computer is on a different network than this phone. Approve only if you scanned the code from a screen in front of you.")
                }
                if handoff.minAal() > handoff.maxAal() {
                    Section {
                        Text("This app needs AAL \(handoff.minAal()). A phone can sign another device in at AAL \(handoff.maxAal()) at most, so the hub will refuse.")
                            .foregroundStyle(.red)
                    }
                }
                Section {
                    Button("Sign in with Face ID") { Task { await model.approve(handoff) } }
                        .disabled(model.busy)
                    Button("This wasn't me", role: .destructive) { Task { await model.deny(handoff) } }
                }
            }
            .navigationTitle("Sign in a computer?")
            .navigationBarTitleDisplayMode(.inline)
        }
    }
}
