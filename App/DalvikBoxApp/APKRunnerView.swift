import SwiftUI
import DalvikCore

struct APKRunnerView: View {
    @ObservedObject var workspace: APKWorkspaceModel

    var body: some View {
        NavigationStack {
            ZStack(alignment: .bottom) {
                if let runtime = workspace.activeRuntime {
                    VStack(spacing: 0) {
                        statusHeader(runtime: runtime)

                        if runtime.package.hasNativeLibraries {
                            compatibilityWarning(
                                "Bu APK \(runtime.package.nativeLibraries.count) adet yerel ARM/Linux (.so) kütüphanesi içeriyor. Yalnızca saf Dalvik bytecode çalıştırılır."
                            )
                        }

                        // Live Android Activity Canvas
                        ScrollView {
                            if let root = runtime.bridge.rootView {
                                AndroidNodeView(
                                    node: root,
                                    renderTick: workspace.renderTick,
                                    onClick: { clickedNode in
                                        workspace.triggerClick(on: clickedNode)
                                    },
                                    onTextChange: {
                                        workspace.renderTick &+= 1
                                    }
                                )
                                .frame(maxWidth: .infinity, alignment: .leading)
                                .padding()
                            } else {
                                VStack(spacing: 16) {
                                    Image(systemName: "rectangle.dashed")
                                        .font(.system(size: 44))
                                        .foregroundStyle(.secondary)
                                    Text("Görsel Arayüz Oluşturulamadı")
                                        .font(.headline)
                                    Text("Bu APK büyük olasılıkla yerel ARM/Linux (.so) motoru, Jetpack Compose veya henüz desteklenmeyen Android API'leri kullanıyor. Aşağıdan Logcat çıktılarını görebilir ya da APK içeriğini inceleyebilirsiniz.")
                                        .font(.caption)
                                        .foregroundStyle(.secondary)
                                        .multilineTextAlignment(.center)
                                        .padding(.horizontal)

                                    HStack(spacing: 12) {
                                        Button {
                                            workspace.showLogcat = true
                                        } label: {
                                            Label("Logcat'i Aç", systemImage: "terminal")
                                        }
                                        .buttonStyle(.bordered)

                                        Button {
                                            workspace.inspect(package: runtime.package)
                                        } label: {
                                            Label("APK'yı İncele", systemImage: "doc.text.magnifyingglass")
                                        }
                                        .buttonStyle(.borderedProminent)
                                    }
                                }
                                .frame(maxWidth: .infinity)
                                .padding(.vertical, 40)
                                .padding(.horizontal)
                            }
                        }
                        .background(Color(uiColor: .systemGroupedBackground))

                        if workspace.showLogcat {
                            Divider()
                            logcatDrawer(runtime: runtime)
                                .frame(height: 220)
                        }
                    }
                    .id(workspace.renderTick)
                } else {
                    ContentUnavailableView(
                        "Çalışan APK Yok",
                        systemImage: "play.slash",
                        description: Text("Uygulamalar sekmesinden demo APK'yı veya kendi .apk dosyanızı başlatın.")
                    )
                }

                if let toast = workspace.toastBanner {
                    Text(toast)
                        .font(.subheadline.weight(.medium))
                        .foregroundStyle(.white)
                        .padding(.horizontal, 18)
                        .padding(.vertical, 10)
                        .background(.black.opacity(0.82), in: Capsule())
                        .padding(.bottom, workspace.showLogcat ? 236 : 24)
                        .transition(.move(edge: .bottom).combined(with: .opacity))
                        .animation(.easeInOut(duration: 0.2), value: workspace.toastBanner)
                }
            }
            .navigationTitle(workspace.activeRuntime?.bridge.activityTitle ?? "Çalıştırıcı")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItemGroup(placement: .topBarTrailing) {
                    Button {
                        workspace.showLogcat.toggle()
                    } label: {
                        Image(systemName: workspace.showLogcat ? "terminal.fill" : "terminal")
                    }
                    Button {
                        workspace.restartActiveApp()
                    } label: {
                        Image(systemName: "arrow.clockwise")
                    }
                    .disabled(workspace.activePackage == nil)
                }
            }
        }
    }

    private func statusHeader(runtime: APKRuntime) -> some View {
        HStack(spacing: 8) {
            Label(runtime.package.manifest.packageName, systemImage: "cpu")
                .font(.caption.monospaced())
                .lineLimit(1)
            Spacer()
            Text(runtime.jitStatus.isActive ? "JIT" : "INT")
                .font(.caption2.monospaced().bold())
                .padding(.horizontal, 6)
                .padding(.vertical, 3)
                .background(
                    (runtime.jitStatus.isActive ? Color.green : Color.orange).opacity(0.18),
                    in: Capsule()
                )
                .foregroundStyle(runtime.jitStatus.isActive ? .green : .orange)
            Text("\(runtime.vm.executedInstructionCount) komut")
                .font(.caption2.monospaced())
                .padding(.horizontal, 8)
                .padding(.vertical, 3)
                .background(.ultraThinMaterial, in: Capsule())
        }
        .padding(.horizontal, 12)
        .padding(.vertical, 8)
        .background(Color(uiColor: .secondarySystemBackground))
    }

    private func compatibilityWarning(_ message: String) -> some View {
        HStack(spacing: 8) {
            Image(systemName: "exclamationmark.triangle.fill")
                .foregroundStyle(.orange)
            Text(message)
                .font(.caption)
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(10)
        .background(Color.orange.opacity(0.12))
    }

    private func logcatDrawer(runtime: APKRuntime) -> some View {
        VStack(alignment: .leading, spacing: 0) {
            HStack(spacing: 10) {
                Text("Logcat (\(runtime.bridge.logs.count))")
                    .font(.caption.bold())
                if !runtime.bridge.unimplementedCalls.isEmpty {
                    Text("\(runtime.bridge.unimplementedCalls.count) eksik API")
                        .font(.caption2)
                        .foregroundStyle(.orange)
                }
                Spacer()

                Button {
                    workspace.copyAllLogs()
                } label: {
                    Label(
                        workspace.logsCopiedRecently ? "Kopyalandı" : "Kopyala",
                        systemImage: workspace.logsCopiedRecently ? "checkmark" : "doc.on.doc"
                    )
                    .font(.caption2.weight(.semibold))
                }
                .buttonStyle(.bordered)
                .tint(workspace.logsCopiedRecently ? .green : .accentColor)

                ShareLink(item: runtime.formattedDiagnosticReport()) {
                    Image(systemName: "square.and.arrow.up")
                        .font(.caption)
                }
                .buttonStyle(.bordered)

                Button(role: .destructive) {
                    workspace.clearLogs()
                } label: {
                    Image(systemName: "trash")
                        .font(.caption)
                }
                .buttonStyle(.bordered)
            }
            .padding(.horizontal, 10)
            .padding(.vertical, 6)
            .background(Color(uiColor: .tertiarySystemBackground))

            ScrollView {
                LazyVStack(alignment: .leading, spacing: 4) {
                    ForEach(runtime.bridge.logs) { entry in
                        HStack(alignment: .top, spacing: 6) {
                            Text(entry.level.rawValue)
                                .font(.caption2.monospaced().bold())
                                .foregroundStyle(color(for: entry.level))
                            Text("[\(entry.tag)]")
                                .font(.caption2.monospaced())
                                .foregroundStyle(.secondary)
                            Text(entry.message)
                                .font(.caption2.monospaced())
                                .textSelection(.enabled)
                        }
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .contentShape(Rectangle())
                        .onTapGesture {
                            workspace.copyLogLine(entry)
                        }
                    }
                }
                .padding(8)
            }
            .background(Color(uiColor: .systemBackground))
        }
    }

    private func color(for level: LogLevel) -> Color {
        switch level {
        case .verbose: return .gray
        case .debug: return .blue
        case .info: return .green
        case .warning: return .orange
        case .error: return .red
        }
    }
}

/// Recursively maps a live `AndroidViewNode` tree into native SwiftUI controls.
struct AndroidNodeView: View {
    let node: AndroidViewNode
    let renderTick: Int
    let onClick: (AndroidViewNode) -> Void
    let onTextChange: () -> Void

    var body: some View {
        if node.isVisible {
            content
                .padding(EdgeInsets(
                    top: node.paddingTop / 2,
                    leading: node.paddingLeft / 2,
                    bottom: node.paddingBottom / 2,
                    trailing: node.paddingRight / 2
                ))
                .background(backgroundColor)
        }
    }

    @ViewBuilder
    private var content: some View {
        switch node.kind {
        case .linearLayout:
            if node.isHorizontal {
                HStack(alignment: .center, spacing: 12) {
                    ForEach(node.children) { child in
                        AndroidNodeView(node: child, renderTick: renderTick, onClick: onClick, onTextChange: onTextChange)
                    }
                }
            } else {
                VStack(alignment: .leading, spacing: 14) {
                    ForEach(node.children) { child in
                        AndroidNodeView(node: child, renderTick: renderTick, onClick: onClick, onTextChange: onTextChange)
                    }
                }
                .frame(maxWidth: .infinity, alignment: .leading)
                .background(Color(uiColor: .systemBackground), in: RoundedRectangle(cornerRadius: 16))
            }

        case .scrollView:
            ScrollView {
                VStack(alignment: .leading, spacing: 12) {
                    ForEach(node.children) { child in
                        AndroidNodeView(node: child, renderTick: renderTick, onClick: onClick, onTextChange: onTextChange)
                    }
                }
            }

        case .textView:
            Text(node.text)
                .font(.system(size: CGFloat(max(12, node.textSize)), weight: .medium))
                .foregroundStyle(foregroundColor ?? .primary)
                .frame(maxWidth: .infinity, alignment: .leading)

        case .button:
            Button {
                onClick(node)
            } label: {
                Text(node.text.isEmpty ? "Button" : node.text)
                    .font(.system(size: CGFloat(max(14, node.textSize)), weight: .semibold))
                    .frame(maxWidth: .infinity)
                    .padding(.vertical, 10)
            }
            .buttonStyle(.borderedProminent)

        case .editText:
            TextField(
                node.hint.isEmpty ? "Metin girin..." : node.hint,
                text: Binding(
                    get: { node.text },
                    set: { newVal in
                        node.text = newVal
                        onTextChange()
                    }
                )
            )
            .textFieldStyle(.roundedBorder)

        case .view:
            Rectangle()
                .fill(backgroundColor == .clear ? Color.secondary.opacity(0.15) : backgroundColor)
                .frame(minHeight: 8)
        }
    }

    private var foregroundColor: Color? {
        guard let argb = node.textColorARGB else { return nil }
        return Self.swiftUIColor(fromARGB: argb)
    }

    private var backgroundColor: Color {
        guard let argb = node.backgroundColorARGB else { return .clear }
        return Self.swiftUIColor(fromARGB: argb)
    }

    private static func swiftUIColor(fromARGB argb: UInt32) -> Color {
        let a = Double((argb >> 24) & 0xFF) / 255.0
        let r = Double((argb >> 16) & 0xFF) / 255.0
        let g = Double((argb >> 8) & 0xFF) / 255.0
        let b = Double(argb & 0xFF) / 255.0
        return Color(.sRGB, red: r, green: g, blue: b, opacity: a)
    }
}
