import SwiftUI

@main
struct KithApp: App {
    @StateObject private var model = AppModel()

    var body: some Scene {
        WindowGroup {
            NavigationStack {
                Group {
                    if model.joined != nil {
                        HomeView()
                    } else if model.joining != nil {
                        JoiningView()
                    } else {
                        SetupView()
                    }
                }
                .navigationTitle("Kith")
            }
            .overlay(alignment: .bottom) { Banner() }
            // Last, so the banner and everything above it get the model.
            .environmentObject(model)
        }
    }
}

/// The last error or notice, until tapped.
struct Banner: View {
    @EnvironmentObject var model: AppModel

    var body: some View {
        if let text = model.error ?? model.notice {
            Text(text)
                .font(.callout)
                .padding()
                .frame(maxWidth: .infinity, alignment: .leading)
                .background(model.error != nil ? Color.red.opacity(0.9) : Color.green.opacity(0.9))
                .foregroundStyle(.white)
                .clipShape(RoundedRectangle(cornerRadius: 12))
                .padding()
                .onTapGesture { model.error = nil; model.notice = nil }
        }
    }
}
