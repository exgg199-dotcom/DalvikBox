import SwiftUI
import UniformTypeIdentifiers
import DalvikCore

struct ContentView: View {
    @ObservedObject var workspace: APKWorkspaceModel
    @State private var isImportingAPK = false

    var body: some View {
        ZStack {
            TabView(selection: $workspace.selectedTab) {
                LibraryView(workspace: workspace, isImportingAPK: $isImportingAPK)
                    .tabItem {
                        Label("Uygulamalar", systemImage: "square.grid.2x2.fill")
                    }
                    .tag(0)

                APKRunnerView(workspace: workspace)
                    .tabItem {
                        Label("Çalıştır", systemImage: "play.rectangle.fill")
                    }
                    .tag(1)

                APKInspectorView(workspace: workspace)
                    .tabItem {
                        Label("İncele", systemImage: "doc.text.magnifyingglass")
                    }
                    .tag(2)
            }

            if workspace.isLoading {
                ZStack {
                    Color.black.opacity(0.35)
                        .ignoresSafeArea()
                    VStack(spacing: 14) {
                        ProgressView()
                            .controlSize(.large)
                        Text(workspace.loadingStatus.isEmpty ? "Yükleniyor..." : workspace.loadingStatus)
                            .font(.subheadline.weight(.medium))
                            .multilineTextAlignment(.center)
                    }
                    .padding(24)
                    .frame(minWidth: 220)
                    .background(.regularMaterial, in: RoundedRectangle(cornerRadius: 18))
                    .shadow(radius: 12)
                }
                .transition(.opacity)
            }
        }
        .fileImporter(
            isPresented: $isImportingAPK,
            allowedContentTypes: [.androidAPK, .zip, .data],
            allowsMultipleSelection: false
        ) { result in
            switch result {
            case .success(let urls):
                if let url = urls.first {
                    workspace.importAPK(from: url)
                }
            case .failure(let error):
                workspace.errorMessage = "Dosya seçilemedi: \(error.localizedDescription)"
            }
        }
        .alert(
            "DalvikBox",
            isPresented: Binding(
                get: { workspace.errorMessage != nil },
                set: { if !$0 { workspace.errorMessage = nil } }
            )
        ) {
            Button("Tamam", role: .cancel) {
                workspace.errorMessage = nil
            }
        } message: {
            Text(workspace.errorMessage ?? "")
        }
    }
}

struct LibraryView: View {
    @ObservedObject var workspace: APKWorkspaceModel
    @Binding var isImportingAPK: Bool

    var body: some View {
        NavigationStack {
            List {
                Section {
                    Button {
                        isImportingAPK = true
                    } label: {
                        HStack(spacing: 14) {
                            Image(systemName: "plus.app.fill")
                                .font(.title2)
                                .foregroundStyle(.tint)
                            VStack(alignment: .leading, spacing: 2) {
                                Text("APK Dosyası İçe Aktar")
                                    .font(.headline)
                                Text("Dosyalar uygulamasından bir .apk seçin")
                                    .font(.caption)
                                    .foregroundStyle(.secondary)
                            }
                        }
                        .padding(.vertical, 4)
                    }
                }

                Section("StikDebug JIT Durumu") {
                    VStack(alignment: .leading, spacing: 8) {
                        HStack {
                            Label(
                                workspace.jitStatus.modeLabel,
                                systemImage: workspace.jitStatus.isActive ? "bolt.fill" : "tortoise.fill"
                            )
                            .font(.subheadline.weight(.semibold))
                            .foregroundStyle(workspace.jitStatus.isActive ? .green : .orange)
                            Spacer()
                            Button {
                                workspace.refreshJITStatus()
                            } label: {
                                Image(systemName: "arrow.clockwise")
                                    .font(.caption)
                            }
                            .buttonStyle(.bordered)
                        }

                        Text(workspace.jitStatus.detail)
                            .font(.caption)
                            .foregroundStyle(.secondary)

                        Text("Bundle ID: \(workspace.currentBundleIdentifier) · PID: \(workspace.currentPID)")
                            .font(.caption2.monospaced())
                            .foregroundStyle(.secondary)

                        if !workspace.jitStatus.isActive {
                            Button {
                                workspace.enableJITWithStikDebug()
                            } label: {
                                Label("StikDebug ile JIT Etkinleştir", systemImage: "bolt.badge.a.fill")
                                    .font(.subheadline.weight(.medium))
                                    .frame(maxWidth: .infinity)
                            }
                            .buttonStyle(.borderedProminent)
                        }
                    }
                    .padding(.vertical, 4)
                }

                Section("Yüklü APK Paketleri") {
                    ForEach(workspace.library) { item in
                        APKLibraryRow(item: item, workspace: workspace)
                    }
                }

                Section("Hakkında") {
                    VStack(alignment: .leading, spacing: 6) {
                        Text("DalvikBox v1.0.3 (Açık Kaynak — MIT)")
                            .font(.subheadline.bold())
                        Text("Sıfırdan saf Swift ile yazılmış APK çalıştırıcı ve inceleyici. StikDebug üzerinden JIT etkinleştirildiğinde ARM64 MAP_JIT motorunu, kapalıyken saf Swift yorumlayıcısını kullanır.")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                    .padding(.vertical, 4)
                }
            }
            .navigationTitle("DalvikBox")
            .toolbar {
                ToolbarItem(placement: .topBarTrailing) {
                    Button {
                        isImportingAPK = true
                    } label: {
                        Image(systemName: "folder.badge.plus")
                    }
                }
            }
        }
    }
}

private struct APKLibraryRow: View {
    let item: StoredAPKItem
    @ObservedObject var workspace: APKWorkspaceModel

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack {
                VStack(alignment: .leading, spacing: 2) {
                    HStack(spacing: 6) {
                        Text(item.package.manifest.applicationLabel)
                            .font(.headline)
                        if item.isBuiltInDemo {
                            Text("DEMO")
                                .font(.caption2.bold())
                                .padding(.horizontal, 6)
                                .padding(.vertical, 2)
                                .background(Color.accentColor.opacity(0.15))
                                .foregroundStyle(.tint)
                                .clipShape(Capsule())
                        }
                    }
                    Text(item.package.manifest.packageName)
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
                Spacer()
                Text("v\(item.package.manifest.versionName)")
                    .font(.caption.monospaced())
                    .foregroundStyle(.secondary)
            }

            HStack(spacing: 12) {
                Label("\(item.package.dexFiles.count) DEX", systemImage: "cpu")
                Label("\(item.package.totalClassCount) sınıf", systemImage: "cube")
                if item.package.hasNativeLibraries {
                    Label("\(item.package.nativeLibraries.count) .so", systemImage: "exclamationmark.triangle.fill")
                        .foregroundStyle(.orange)
                } else {
                    Label("Saf Dalvik", systemImage: "checkmark.seal.fill")
                        .foregroundStyle(.green)
                }
            }
            .font(.caption2)
            .foregroundStyle(.secondary)

            HStack(spacing: 10) {
                Button {
                    workspace.launch(package: item.package)
                } label: {
                    Label("Çalıştır", systemImage: "play.fill")
                        .font(.subheadline.weight(.semibold))
                        .frame(maxWidth: .infinity)
                }
                .buttonStyle(.borderedProminent)

                Button {
                    workspace.inspect(package: item.package)
                } label: {
                    Label("İncele", systemImage: "magnifyingglass")
                        .font(.subheadline)
                }
                .buttonStyle(.bordered)
            }
        }
        .padding(.vertical, 4)
    }
}
