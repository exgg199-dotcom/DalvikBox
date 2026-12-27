import Foundation

/// High-level loaded Android `.apk` package combining archive, manifest, resources, and DEX files.
public struct APKPackage: Sendable {
    public let fileName: String
    public let fileSize: Int
    public let archive: APKArchive
    public let resources: ARSCResourceTable?
    public let manifest: APKManifest
    public let dexFiles: [DEXFile]
    public let nativeLibraries: [String]
    public let layoutXMLPaths: [String]

    public var totalClassCount: Int {
        dexFiles.reduce(0) { $0 + $1.classes.count }
    }

    public var totalMethodCount: Int {
        dexFiles.reduce(0) { $0 + $1.methods.count }
    }

    public var hasNativeLibraries: Bool {
        !nativeLibraries.isEmpty
    }

    public static func load(
        data: Data,
        fileName: String,
        progress: (@Sendable (String) -> Void)? = nil
    ) throws -> APKPackage {
        progress?("APK arşivi açılıyor...")
        let archive = try APKArchive(data: data)

        var resources: ARSCResourceTable?
        if archive.contains("resources.arsc") {
            progress?("Kaynaklar (resources.arsc) okunuyor...")
            if let arscData = try? archive.extract("resources.arsc", verifyCRC: false),
               arscData.count <= 32 * 1024 * 1024 {
                resources = try? ARSCParser.parse(data: arscData)
            }
        }

        progress?("AndroidManifest.xml çözümleniyor...")
        let manifestData = try archive.extract("AndroidManifest.xml", verifyCRC: false)
        let manifest = try AXMLParser.parseManifest(data: manifestData, resources: resources)

        let dexPaths = archive.dexEntryPaths
        var dexList: [DEXFile] = []
        dexList.reserveCapacity(dexPaths.count)
        for (idx, dexPath) in dexPaths.enumerated() {
            progress?("DEX yükleniyor (\(idx + 1)/\(dexPaths.count)): \(dexPath)")
            if let dexData = try? archive.extract(dexPath, verifyCRC: false),
               let parsed = try? DEXFile(data: dexData) {
                dexList.append(parsed)
            }
        }

        if dexList.isEmpty && !dexPaths.isEmpty {
            let dexData = try archive.extract(dexPaths[0], verifyCRC: false)
            dexList.append(try DEXFile(data: dexData))
        }

        return APKPackage(
            fileName: fileName,
            fileSize: data.count,
            archive: archive,
            resources: resources,
            manifest: manifest,
            dexFiles: dexList,
            nativeLibraries: archive.nativeLibraryPaths,
            layoutXMLPaths: archive.layoutXMLPaths
        )
    }
}

/// Manages executing an `APKPackage` inside an isolated `DalvikVM` + `AndroidRuntimeBridge` instance.
public final class APKRuntime: @unchecked Sendable {
    public let package: APKPackage
    public let vm: DalvikVM
    public let bridge: AndroidRuntimeBridge
    public let nativeRuntime: NativeRuntimeManager
    public let jitStatus: JITStatus
    public private(set) var activityObject: DalvikObject?

    public init(package: APKPackage) {
        self.package = package
        self.bridge = AndroidRuntimeBridge()
        self.bridge.activityTitle = package.manifest.applicationLabel
        self.bridge.packageName = package.manifest.packageName
        self.bridge.resources = package.resources

        self.nativeRuntime = NativeRuntimeManager(bridge: self.bridge, archive: package.archive)
        self.bridge.nativeRuntime = self.nativeRuntime

        let probedJIT = ARM64JITEngine.probeStatus()
        self.jitStatus = probedJIT
        let engine: ARM64JITEngine? = probedJIT.isActive
            ? ARM64JITEngine(allowNativeEmit: probedJIT.isNativeEmitAllowed)
            : nil
        self.vm = DalvikVM(
            dexFiles: package.dexFiles,
            hostBridge: self.bridge,
            jitEngine: engine,
            nativeRuntime: self.nativeRuntime
        )
        if probedJIT.isActive {
            self.vm.maxInstructionsPerInvocation = 5_000_000
            self.bridge.log(level: .info, tag: "JIT", message: "StikDebug JIT etkin (\(probedJIT.detail))")
        } else {
            self.bridge.log(level: .info, tag: "JIT", message: "Yorumlayıcı modu: \(probedJIT.detail)")
        }
        self.bridge.onLayoutResRequested = { [weak self] resId in
            guard resId != 0 else { return nil }
            return self?.inflatePrimaryLayoutFallback()
        }
    }

    /// Formats a complete copy/share-ready Logcat and runtime diagnostic report.
    public func formattedDiagnosticReport() -> String {
        let formatter = ISO8601DateFormatter()
        var lines: [String] = [
            "=== DalvikBox Diagnostic & Logcat Report ===",
            "APK: \(package.fileName) (\(package.fileSize) bytes)",
            "Package: \(package.manifest.packageName) v\(package.manifest.versionName) (\(package.manifest.versionCode))",
            "Launcher: \(package.manifest.launcherActivity ?? "none")",
            "DEX: \(package.dexFiles.count) file(s), \(package.totalClassCount) classes",
            "Native .so libs: \(package.nativeLibraries.count) (loaded ELF64: \(nativeRuntime.loadedModules.count))",
            "ARM64 HLE insns: \(nativeRuntime.emulator.executedInstructions), JNI natives: \(nativeRuntime.registeredNatives.count)",
            "JIT Mode: \(jitStatus.modeLabel) (\(jitStatus.detail))",
            "Executed Dalvik instructions: \(vm.executedInstructionCount)",
            "JIT compiled methods: \(vm.jitEngine?.compiledMethodCount ?? 0) (invocations: \(vm.jitEngine?.jitInvocationCount ?? 0))"
        ]
        if !nativeRuntime.missingNativeSymbols.isEmpty {
            lines.append("Missing Bionic/NDK symbols (\(nativeRuntime.missingNativeSymbols.count)):")
            for sym in nativeRuntime.missingNativeSymbols.sorted() {
                lines.append("  - \(sym)")
            }
        }
        if !bridge.unimplementedCalls.isEmpty {
            lines.append("Unimplemented Java/Android APIs (\(bridge.unimplementedCalls.count)):")
            for api in bridge.unimplementedCalls.sorted() {
                lines.append("  - \(api)")
            }
        }
        lines.append("--- Logcat (\(bridge.logs.count) entries) ---")
        for entry in bridge.logs {
            lines.append("\(formatter.string(from: entry.timestamp)) \(entry.level.rawValue)/\(entry.tag): \(entry.message)")
        }
        return lines.joined(separator: "\n")
    }

    /// Launches the APK's launcher `Activity` by instantiating it and invoking `<init>()` and `onCreate(Bundle)`.
    public func launchLauncherActivity() throws {
        guard let launcherClass = package.manifest.launcherActivity else {
            throw DalvikError.classNotFound("No launcher Activity declared in AndroidManifest.xml")
        }

        if package.hasNativeLibraries {
            bridge.log(
                level: .warning,
                tag: "DalvikBox",
                message: "APK contains \(package.nativeLibraries.count) native ARM/Linux .so libraries; pure Dalvik interpreter skips JNI native code."
            )
        }

        bridge.log(level: .info, tag: "ActivityManager", message: "Launching \(launcherClass)")
        let activity = vm.allocateObject(className: launcherClass)
        self.activityObject = activity

        try vm.invoke(className: launcherClass, methodName: "<init>", descriptor: "()V", arguments: [.object(activity)])
        try vm.invoke(
            className: launcherClass,
            methodName: "onCreate",
            descriptor: "(Landroid/os/Bundle;)V",
            arguments: [.object(activity), .null]
        )

        // If onCreate completed without constructing a View hierarchy, try inflating an app XML layout (skipping notification templates).
        if bridge.rootView == nil, let inflated = inflatePrimaryLayoutFallback() {
            bridge.rootView = inflated
            bridge.onStateChanged?()
        }
    }

    /// Dispatches a SwiftUI button tap into the Dalvik `View.OnClickListener.onClick(View)` bytecode.
    public func dispatchClick(on node: AndroidViewNode) throws {
        guard let listener = node.onClickListener else { return }
        let viewArg: DalvikValue = node.ownerObject.map { .object($0) } ?? .null
        try vm.invoke(
            className: listener.className,
            methodName: "onClick",
            descriptor: "(Landroid/view/View;)V",
            arguments: [.object(listener), viewArg]
        )
    }

    // MARK: - Clean-room Binary XML Layout Inflater

    private func inflatePrimaryLayoutFallback() -> AndroidViewNode? {
        let candidates = package.layoutXMLPaths.filter {
            !$0.contains("notification_") && !$0.contains("abc_") && !$0.contains("mtrl_")
        }
        guard !candidates.isEmpty else { return nil }

        let preferred = candidates.first(where: { $0.hasSuffix("/activity_main.xml") })
            ?? candidates.first(where: { $0.hasSuffix("/main.xml") })
            ?? candidates.first(where: { $0.contains("activity_") })
            ?? candidates[0]

        guard let xmlData = try? package.archive.extract(preferred, verifyCRC: false),
              let xmlRoot = try? AXMLParser.parseDocument(data: xmlData) else {
            return nil
        }
        bridge.log(level: .info, tag: "LayoutInflater", message: "Inflated binary XML layout: \(preferred)")
        return convertAXMLToViewNode(xmlRoot)
    }

    private func convertAXMLToViewNode(_ elem: AXMLNode) -> AndroidViewNode {
        let shortName = elem.name.components(separatedBy: ".").last ?? elem.name
        let kind: AndroidViewKind = switch shortName {
        case "TextView", "AppCompatTextView", "MaterialTextView":
            .textView
        case "Button", "AppCompatButton", "MaterialButton", "ImageButton":
            .button
        case "EditText", "AppCompatEditText", "TextInputEditText":
            .editText
        case "ScrollView", "NestedScrollView":
            .scrollView
        case "LinearLayout", "FrameLayout", "RelativeLayout", "ConstraintLayout", "CoordinatorLayout", "CardView":
            .linearLayout
        default:
            elem.children.isEmpty ? .view : .linearLayout
        }

        let dalvikObj = DalvikObject(className: "Landroid/view/View;")
        let node = AndroidViewNode(kind: kind, ownerObject: dalvikObj)
        dalvikObj.nativeAttachment = node

        if let idAttr = elem.attributes.first(where: { $0.name == "id" }) {
            node.viewId = Int32(bitPattern: idAttr.dataValue)
        }
        if let textAttr = elem.attributes.first(where: { $0.name == "text" }) {
            node.text = resolveAttrText(textAttr)
        }
        if let hintAttr = elem.attributes.first(where: { $0.name == "hint" }) {
            node.hint = resolveAttrText(hintAttr)
        }
        if let orientAttr = elem.attributes.first(where: { $0.name == "orientation" }) {
            node.isHorizontal = (orientAttr.dataValue == 0 || orientAttr.displayValue == "horizontal")
        }
        if kind == .linearLayout {
            node.paddingLeft = 16
            node.paddingTop = 16
            node.paddingRight = 16
            node.paddingBottom = 16
        }

        for child in elem.children {
            node.children.append(convertAXMLToViewNode(child))
        }
        return node
    }

    private func resolveAttrText(_ attr: AXMLAttribute) -> String {
        if attr.valueType == 0x01, let resolved = package.resources?.resolveString(resourceId: attr.dataValue) {
            return resolved
        }
        return attr.displayValue
    }
}
