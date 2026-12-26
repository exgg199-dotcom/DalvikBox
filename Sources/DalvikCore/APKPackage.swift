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

    public var totalClassCount: Int {
        dexFiles.reduce(0) { $0 + $1.classes.count }
    }

    public var totalMethodCount: Int {
        dexFiles.reduce(0) { $0 + $1.methods.count }
    }

    public var hasNativeLibraries: Bool {
        !nativeLibraries.isEmpty
    }

    public static func load(data: Data, fileName: String) throws -> APKPackage {
        let archive = try APKArchive(data: data)

        var resources: ARSCResourceTable?
        if archive.contains("resources.arsc") {
            let arscData = try archive.extract("resources.arsc", verifyCRC: false)
            resources = try? ARSCParser.parse(data: arscData)
        }

        let manifestData = try archive.extract("AndroidManifest.xml", verifyCRC: false)
        let manifest = try AXMLParser.parseManifest(data: manifestData, resources: resources)

        var dexList: [DEXFile] = []
        for dexPath in archive.dexEntryPaths {
            let dexData = try archive.extract(dexPath, verifyCRC: false)
            dexList.append(try DEXFile(data: dexData))
        }

        return APKPackage(
            fileName: fileName,
            fileSize: data.count,
            archive: archive,
            resources: resources,
            manifest: manifest,
            dexFiles: dexList,
            nativeLibraries: archive.nativeLibraryPaths
        )
    }
}

/// Manages executing an `APKPackage` inside an isolated `DalvikVM` + `AndroidRuntimeBridge` instance.
public final class APKRuntime {
    public let package: APKPackage
    public let vm: DalvikVM
    public let bridge: AndroidRuntimeBridge
    public private(set) var activityObject: DalvikObject?

    public init(package: APKPackage) {
        self.package = package
        self.bridge = AndroidRuntimeBridge()
        self.bridge.activityTitle = package.manifest.applicationLabel
        self.vm = DalvikVM(dexFiles: package.dexFiles, hostBridge: self.bridge)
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
}
