import SwiftUI

@main
struct DalvikBoxApp: App {
    @StateObject private var workspace = APKWorkspaceModel()
    @Environment(\.scenePhase) private var scenePhase

    var body: some Scene {
        WindowGroup {
            ContentView(workspace: workspace)
                .onOpenURL { url in
                    if url.scheme?.lowercased() == "dalvikbox" {
                        workspace.refreshJITStatus()
                    } else {
                        workspace.importAPK(from: url)
                    }
                }
                .onChange(of: scenePhase) { _, newPhase in
                    if newPhase == .active {
                        workspace.refreshJITStatusWithDelayedRecheck()
                    }
                }
        }
    }
}
