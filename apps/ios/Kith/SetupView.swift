import SwiftUI
import UIKit

/// Not joined yet: which hub, and what to call this phone.
struct SetupView: View {
    @EnvironmentObject var model: AppModel
    @AppStorage("hub") private var hub = "https://accounts.cartercole.net"
    @AppStorage("unlock") private var unlock = DeviceKey.Unlock.faceID
    @State private var name = UIDevice.current.name

    var body: some View {
        Form {
            Section {
                TextField("https://hub.example", text: $hub)
                    .keyboardType(.URL)
                    .textInputAutocapitalization(.never)
                    .autocorrectionDisabled()
                TextField("Name", text: $name)
            } header: {
                Text("Join an identity")
            } footer: {
                Text(DeviceKey.isHardware
                     ? "This makes a key in the iPhone's Secure Enclave that never leaves it and signs only after you unlock it. The phone joins at AAL 3."
                     : "The Simulator has no Secure Enclave: the key is a software key and the phone joins at AAL 1.")
            }
            Section {
                Picker("Unlock with", selection: $unlock) {
                    ForEach(DeviceKey.Unlock.allCases) { Text($0.label).tag($0) }
                }
            } footer: {
                Text(unlock == .faceID
                     ? "Someone who learns your passcode still can't sign. If Face ID is reset or a face is added, the key stops working and the phone joins again."
                     : "If Face ID fails, your passcode unlocks the key, so anyone who knows it can sign. The key survives changes to Face ID.")
            }
            Button("Join") {
                Task { await model.startJoin(hubURL: hub, name: name, unlock: unlock) }
            }
            .disabled(model.busy || hub.isEmpty || name.isEmpty)
        }
    }
}

/// A join request is open: show its link and code, then ask before signing.
struct JoiningView: View {
    @EnvironmentObject var model: AppModel

    var body: some View {
        if let j = model.joining {
            Form {
                if let did = j.did, !j.signed {
                    Section {
                        LabeledContent("Identity") { Text(did).font(.caption.monospaced()).textSelection(.enabled) }
                        if let n = j.devices { LabeledContent("Devices it has", value: "\(n)") }
                        Button("Join this identity") { Task { await model.confirmJoin() } }
                            .disabled(model.busy)
                    } header: {
                        Text("Join this identity?")
                    } footer: {
                        Text("Someone signed in to the hub claimed this request. Join only if this is your identity.")
                    }
                } else if j.signed {
                    Section("Waiting for approval") {
                        Text("Approve the new device on the page that claimed it. Check that it shows the same code:")
                        Text(j.fingerprint).font(.title2.monospaced())
                    }
                } else {
                    Section {
                        Text(j.url).font(.caption.monospaced()).textSelection(.enabled)
                        ShareLink(item: URL(string: j.url)!)
                        Button("Copy link") { UIPasteboard.general.string = j.url }
                    } header: {
                        Text("Open this link where you're signed in")
                    } footer: {
                        Text("Open it in a browser signed in to your Kith account, or run `kith device approve` with it.")
                    }
                    Section("This phone's code") {
                        Text(j.fingerprint).font(.title2.monospaced())
                    }
                }
                Section {
                    LabeledContent("State", value: j.state)
                    Button("Cancel", role: .destructive) { model.cancelJoin() }
                }
            }
        }
    }
}
