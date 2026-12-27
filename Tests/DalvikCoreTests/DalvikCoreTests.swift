import XCTest
@testable import DalvikCore

final class DalvikCoreTests: XCTestCase {
    func testCRC32KnownVector() {
        let data = Data("123456789".utf8)
        XCTAssertEqual(DeflateCodec.crc32(data), 0xCBF4_3926)
    }

    func testPureSwiftDeflateInflateStoredBlock() throws {
        // Raw RFC 1951 stored block containing "Hello" (5 bytes):
        // header=0x01 (BFINAL=1, BTYPE=00), LEN=0x0005, NLEN=0xFFFA, "Hello"
        let rawDeflate = Data([0x01, 0x05, 0x00, 0xFA, 0xFF, 0x48, 0x65, 0x6C, 0x6C, 0x6F])
        let inflated = try DeflateCodec.inflateRaw(rawDeflate, expectedSize: 5)
        XCTAssertEqual(String(decoding: inflated, as: UTF8.self), "Hello")
    }

    func testSampleAPKParseManifestAndDEX() throws {
        let apkData = SampleAPKBuilder.buildDemoAPK()
        let pkg = try APKPackage.load(data: apkData, fileName: "HelloDalvik.apk")

        XCTAssertEqual(pkg.manifest.packageName, "com.dalvikbox.demo")
        XCTAssertEqual(pkg.manifest.versionName, "1.0.0")
        XCTAssertEqual(pkg.manifest.versionCode, 1)
        XCTAssertEqual(pkg.manifest.minSdkVersion, 24)
        XCTAssertEqual(pkg.manifest.targetSdkVersion, 34)
        XCTAssertEqual(pkg.manifest.applicationLabel, "Hello DalvikBox")
        XCTAssertEqual(pkg.manifest.launcherActivity, "com.dalvikbox.demo.MainActivity")
        XCTAssertEqual(pkg.dexFiles.count, 1)
        XCTAssertEqual(pkg.dexFiles[0].classes.count, 2)
        XCTAssertFalse(pkg.hasNativeLibraries)
    }

    func testSampleAPKFullDalvikExecutionAndClickDispatch() throws {
        let apkData = SampleAPKBuilder.buildDemoAPK()
        let pkg = try APKPackage.load(data: apkData, fileName: "HelloDalvik.apk")
        let runtime = APKRuntime(package: pkg)

        try runtime.launchLauncherActivity()

        XCTAssertEqual(runtime.bridge.activityTitle, "DalvikBox Demo")
        let root = try XCTUnwrap(runtime.bridge.rootView)
        XCTAssertEqual(root.kind, .linearLayout)
        XCTAssertEqual(root.children.count, 3)

        let headerView = root.children[0]
        let counterView = root.children[1]
        let buttonView = root.children[2]

        XCTAssertEqual(headerView.text, "Hello from Pure-Swift Dalvik VM!")
        XCTAssertEqual(counterView.text, "Counter: 0")
        XCTAssertEqual(buttonView.text, "Increment Counter (+1)")
        XCTAssertNotNil(buttonView.onClickListener)

        // Dispatch real Dalvik bytecode clicks
        try runtime.dispatchClick(on: buttonView)
        XCTAssertEqual(counterView.text, "Counter: 1")
        XCTAssertEqual(runtime.bridge.latestToast, "Counter: 1")

        try runtime.dispatchClick(on: buttonView)
        try runtime.dispatchClick(on: buttonView)
        XCTAssertEqual(counterView.text, "Counter: 3")
        XCTAssertEqual(runtime.bridge.latestToast, "Counter: 3")
        XCTAssertTrue(runtime.vm.executedInstructionCount > 50)
        XCTAssertTrue(runtime.bridge.logs.contains(where: { $0.tag == "DalvikBox Demo" && $0.message == "Counter: 3" }))
    }

    func testDEXDisassemblerProducesReadableOutput() throws {
        let apkData = SampleAPKBuilder.buildDemoAPK()
        let pkg = try APKPackage.load(data: apkData, fileName: "HelloDalvik.apk")
        let dex = pkg.dexFiles[0]
        let mainClass = try XCTUnwrap(dex.classDef(named: "com.dalvikbox.demo.MainActivity"))
        let onCreate = try XCTUnwrap(mainClass.virtualMethods.first(where: { $0.method.name == "onCreate" }))

        let disasm = DEXDisassembler.disassemble(method: onCreate, in: dex)
        XCTAssertTrue(disasm.contains(".method onCreate(Landroid/os/Bundle;)V"))
        XCTAssertTrue(disasm.contains("invoke-super"))
        XCTAssertTrue(disasm.contains("return-void"))
    }

    func testJITProbeAndDiagnosticReport() throws {
        let status = ARM64JITEngine.probeStatus()
        XCTAssertFalse(status.modeLabel.isEmpty)
        XCTAssertFalse(status.detail.isEmpty)

        let stikURL = try XCTUnwrap(ARM64JITEngine.stikDebugEnableURL(bundleIdentifier: "com.dalvikbox.app", pid: 4242))
        XCTAssertEqual(stikURL.absoluteString, "stikdebug://enable-jit?bundle-id=com.dalvikbox.app&pid=4242")

        let apkData = SampleAPKBuilder.buildDemoAPK()
        let pkg = try APKPackage.load(data: apkData, fileName: "HelloDalvik.apk")
        let runtime = APKRuntime(package: pkg)
        try runtime.launchLauncherActivity()

        let report = runtime.formattedDiagnosticReport()
        XCTAssertTrue(report.contains("=== DalvikBox Diagnostic & Logcat Report ==="))
        XCTAssertTrue(report.contains("Package: com.dalvikbox.demo"))
        XCTAssertTrue(report.contains("JIT Mode:"))
        XCTAssertTrue(report.contains("Logcat"))
    }
}
