import Foundation
import SwiftUI
import UniformTypeIdentifiers
import DalvikCore

extension UTType {
    static var androidAPK: UTType {
        UTType(filenameExtension: "apk") ?? .archive
    }
}

struct StoredAPKItem: Identifiable {
    let id = UUID()
    let package: APKPackage
    let isBuiltInDemo: Bool
}

@MainActor
final class APKWorkspaceModel: ObservableObject {
    @Published var library: [StoredAPKItem] = []
    @Published var selectedTab: Int = 0
    @Published var activePackage: APKPackage?
    @Published var activeRuntime: APKRuntime?
    @Published var renderTick: Int = 0
    @Published var toastBanner: String?
    @Published var errorMessage: String?
    @Published var showLogcat: Bool = false

    private var toastTask: Task<Void, Never>?

    init() {
        loadBuiltInDemo()
    }

    func loadBuiltInDemo() {
        do {
            let demoData = SampleAPKBuilder.buildDemoAPK()
            let pkg = try APKPackage.load(data: demoData, fileName: "HelloDalvik.apk")
            if !library.contains(where: { $0.isBuiltInDemo }) {
                library.insert(StoredAPKItem(package: pkg, isBuiltInDemo: true), at: 0)
            }
            if activePackage == nil {
                activePackage = pkg
            }
        } catch {
            errorMessage = "Demo APK oluşturulamadı: \(error.localizedDescription)"
        }
    }

    func importAPK(from url: URL) {
        let accessed = url.startAccessingSecurityScopedResource()
        defer {
            if accessed {
                url.stopAccessingSecurityScopedResource()
            }
        }
        do {
            let data = try Data(contentsOf: url)
            let pkg = try APKPackage.load(data: data, fileName: url.lastPathComponent)
            let item = StoredAPKItem(package: pkg, isBuiltInDemo: false)
            library.insert(item, at: 0)
            launch(package: pkg)
        } catch {
            errorMessage = "APK yüklenemedi: \(error.localizedDescription)"
        }
    }

    func launch(package: APKPackage) {
        errorMessage = nil
        activePackage = package
        let runtime = APKRuntime(package: package)
        runtime.bridge.onStateChanged = { [weak self] in
            Task { @MainActor [weak self] in
                guard let self else { return }
                self.renderTick &+= 1
                if let toast = runtime.bridge.latestToast, toast != self.toastBanner {
                    self.presentToast(toast)
                }
            }
        }
        activeRuntime = runtime
        selectedTab = 1

        do {
            try runtime.launchLauncherActivity()
            renderTick &+= 1
        } catch {
            errorMessage = "Çalıştırma hatası: \(error.localizedDescription)"
            runtime.bridge.log(level: .error, tag: "DalvikBox", message: error.localizedDescription)
            renderTick &+= 1
        }
    }

    func restartActiveApp() {
        guard let pkg = activePackage else { return }
        launch(package: pkg)
    }

    func triggerClick(on node: AndroidViewNode) {
        guard let runtime = activeRuntime else { return }
        do {
            runtime.bridge.latestToast = nil
            try runtime.dispatchClick(on: node)
            renderTick &+= 1
            if let toast = runtime.bridge.latestToast {
                presentToast(toast)
            }
        } catch {
            errorMessage = "Etkileşim hatası: \(error.localizedDescription)"
            runtime.bridge.log(level: .error, tag: "DalvikVM", message: error.localizedDescription)
            renderTick &+= 1
        }
    }

    func inspect(package: APKPackage) {
        activePackage = package
        selectedTab = 2
    }

    private func presentToast(_ message: String) {
        toastBanner = message
        toastTask?.cancel()
        toastTask = Task { [weak self] in
            try? await Task.sleep(nanoseconds: 2_200_000_000)
            guard !Task.isCancelled else { return }
            self?.toastBanner = nil
        }
    }
}
