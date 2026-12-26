import SwiftUI

@main
struct DalvikBoxApp: App {
    @StateObject private var workspace = APKWorkspaceModel()

    var body: some Scene {
        WindowGroup {
            ContentView(workspace: workspace)
                .onOpenURL { url in
                    workspace.importAPK(from: url)
                }
        }
    }
}
