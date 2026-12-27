import Foundation
import SwiftUI
import UIKit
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
    @Published var isLoading: Bool = false
    @Published var loadingStatus: String = ""
    @Published var jitStatus: JITStatus = ARM64JITEngine.probeStatus()
    @Published var logsCopiedRecently: Bool = false

    private var toastTask: Task<Void, Never>?
    private var copiedResetTask: Task<Void, Never>?
    private var activeImportTask: Task<Void, Never>?

    init() {
        loadBuiltInDemo()
    }

    var currentBundleIdentifier: String {
        Bundle.main.bundleIdentifier ?? "com.dalvikbox.app"
    }

    var currentPID: Int32 {
        getpid()
    }

    var isStikDebugInstalled: Bool {
        guard let probe = URL(string: "stikdebug://") else { return false }
        return UIApplication.shared.canOpenURL(probe)
    }

    func refreshJITStatus() {
        let previousActive = jitStatus.isActive
        let updated = ARM64JITEngine.probeStatus()
        jitStatus = updated
        if updated.isActive && !previousActive {
            presentToast("StikDebug JIT aktif edildi!")
        }
    }

    func refreshJITStatusWithDelayedRecheck() {
        refreshJITStatus()
        guard !jitStatus.isActive else { return }
        Task { [weak self] in
            try? await Task.sleep(nanoseconds: 1_500_000_000)
            self?.refreshJITStatus()
        }
    }

    func enableJITWithStikDebug() {
        guard let enableURL = ARM64JITEngine.stikDebugEnableURL(
            bundleIdentifier: currentBundleIdentifier,
            pid: currentPID
        ) else {
            errorMessage = "StikDebug bağlantı URL'si oluşturulamadı."
            return
        }

        if UIApplication.shared.canOpenURL(enableURL) {
            UIApplication.shared.open(enableURL) { [weak self] success in
                if !success {
                    Task { @MainActor [weak self] in
                        self?.errorMessage = "StikDebug açılamadı. Loopback VPN'in açık olduğundan ve StikDebug uygulamasının yüklü olduğundan emin olun."
                    }
                }
            }
            return
        }

        errorMessage = "StikDebug bulunamadı. StikDebug uygulamasını kurup loopback VPN'i açtıktan sonra tekrar deneyin veya StikDebug içinden '\(currentBundleIdentifier)' (PID \(currentPID)) için JIT etkinleştirin."
    }

    func copyAllLogs() {
        guard let runtime = activeRuntime else { return }
        UIPasteboard.general.string = runtime.formattedDiagnosticReport()
        logsCopiedRecently = true
        presentToast("Loglar panoya kopyalandı")
        copiedResetTask?.cancel()
        copiedResetTask = Task { [weak self] in
            try? await Task.sleep(nanoseconds: 1_800_000_000)
            guard !Task.isCancelled else { return }
            self?.logsCopiedRecently = false
        }
    }

    func copyLogLine(_ entry: LogEntry) {
        UIPasteboard.general.string = "[\(entry.level.rawValue)/\(entry.tag)] \(entry.message)"
        presentToast("Log satırı kopyalandı")
    }

    func clearLogs() {
        activeRuntime?.bridge.logs.removeAll()
        renderTick &+= 1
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

    /// Imports an `.apk` file asynchronously off the main thread using memory-mapped file I/O
    /// so even large real-world APKs never freeze the iOS UI or exceed memory limits.
    func importAPK(from url: URL) {
        activeImportTask?.cancel()
        isLoading = true
        loadingStatus = "APK dosyası okunuyor..."
        errorMessage = nil

        let fileName = url.lastPathComponent.isEmpty ? "Imported.apk" : url.lastPathComponent

        activeImportTask = Task { [weak self] in
            do {
                let pkg = try await Task.detached(priority: .userInitiated) { () throws -> APKPackage in
                    let accessed = url.startAccessingSecurityScopedResource()
                    defer {
                        if accessed {
                            url.stopAccessingSecurityScopedResource()
                        }
                    }

                    let stagingDir = FileManager.default.temporaryDirectory.appendingPathComponent("DalvikBoxAPKs", isDirectory: true)
                    try? FileManager.default.createDirectory(at: stagingDir, withIntermediateDirectories: true)
                    let stagedURL = stagingDir.appendingPathComponent("\(UUID().uuidString)_\(fileName)")
                    if FileManager.default.fileExists(atPath: stagedURL.path) {
                        try? FileManager.default.removeItem(at: stagedURL)
                    }

                    var copyError: Error?
                    var nsError: NSError?
                    let coordinator = NSFileCoordinator()
                    coordinator.coordinate(readingItemAt: url, options: [], error: &nsError) { readableURL in
                        do {
                            try FileManager.default.copyItem(at: readableURL, to: stagedURL)
                        } catch {
                            copyError = error
                        }
                    }
                    if let err = copyError ?? nsError {
                        let raw = try Data(contentsOf: url)
                        try raw.write(to: stagedURL, options: .atomic)
                        _ = err
                    }

                    let mappedData = try Data(contentsOf: stagedURL, options: .mappedIfSafe)
                    return try APKPackage.load(data: mappedData, fileName: fileName) { status in
                        Task { @MainActor [weak self] in
                            self?.loadingStatus = status
                        }
                    }
                }.value

                guard let self, !Task.isCancelled else { return }
                let item = StoredAPKItem(package: pkg, isBuiltInDemo: false)
                self.library.insert(item, at: 0)
                self.launch(package: pkg)
            } catch {
                guard let self, !Task.isCancelled else { return }
                self.isLoading = false
                self.loadingStatus = ""
                self.errorMessage = "APK yüklenemedi: \(error.localizedDescription)"
            }
        }
    }

    func launch(package: APKPackage) {
        errorMessage = nil
        activePackage = package
        refreshJITStatus()
        isLoading = true
        loadingStatus = "Activity başlatılıyor..."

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

        Task { [weak self] in
            let launchError: Error? = await Task.detached(priority: .userInitiated) {
                do {
                    try runtime.launchLauncherActivity()
                    return nil
                } catch {
                    return error
                }
            }.value

            guard let self else { return }
            self.isLoading = false
            self.loadingStatus = ""
            if let launchError {
                runtime.bridge.log(level: .error, tag: "DalvikBox", message: launchError.localizedDescription)
                self.showLogcat = true
            } else if runtime.bridge.rootView == nil {
                self.showLogcat = true
            }
            self.renderTick &+= 1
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
