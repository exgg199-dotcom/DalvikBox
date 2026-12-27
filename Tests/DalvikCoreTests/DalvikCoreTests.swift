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

    func testARM64EmulatorAndELF64NativeJNIExecution() throws {
        // Synthesize a minimal spec-compliant 64-bit AArch64 ELF shared library exporting:
        //   - JNI_OnLoad (returns 0x00010006 = JNI_VERSION_1_6)
        //   - Java_com_dalvikbox_NativeMath_add (adds X2 + X3 using STP/ADD/LDP/RET)
        let elfData = buildMinimalAArch64ELF()
        let image = try ELF64Image(path: "lib/arm64-v8a/libtestmath.so", data: elfData)

        XCTAssertTrue(image.isAArch64)
        XCTAssertEqual(image.neededLibraries, ["liblog.so"])
        XCTAssertTrue(image.jniExportedSymbols.contains(where: { $0.name == "JNI_OnLoad" }))
        XCTAssertTrue(image.jniExportedSymbols.contains(where: { $0.name == "Java_com_dalvikbox_NativeMath_add" }))

        let bridge = AndroidRuntimeBridge()
        let nativeMgr = NativeRuntimeManager(bridge: bridge)
        let loaded = try XCTUnwrap(nativeMgr.loadELFImage(image, shortName: "libtestmath.so"))
        XCTAssertEqual(loaded.exports.count, 2)
        XCTAssertTrue(bridge.logs.contains(where: { $0.tag == "JNI" && $0.message.contains("returned 0x10006") }))

        // Invoke native ARM64 JNI method: Java_com_dalvikbox_NativeMath_add(env, cls, 19, 23) == 42
        let res = nativeMgr.invokeNative(
            className: "Lcom/dalvikbox/NativeMath;",
            methodName: "add",
            descriptor: "(II)I",
            arguments: [.null, .int(19), .int(23)]
        )
        XCTAssertEqual(res?.asInt, 42)
        XCTAssertGreaterThan(nativeMgr.emulator.executedInstructions, 5)
    }

    func testARM64BitfieldSXTWInstruction() {
        let emu = ARM64Emulator()
        let base: UInt64 = 0x1000_0000
        // Program:
        //   MOV W8, X0 (ORR W8, WZR, W0 = 0x2A0003E8)
        //   SXTW X21, W8 (0x93407D15 — exact opcode encountered in libmain.so!)
        //   MOV X0, X21 (ORR X0, XZR, X21 = 0xAA1503E0)
        //   RET (0xD65F03C0)
        emu.memory.writeUInt32(at: base, value: 0x2A00_03E8)
        emu.memory.writeUInt32(at: base + 4, value: 0x9340_7D15)
        emu.memory.writeUInt32(at: base + 8, value: 0xAA15_03E0)
        emu.memory.writeUInt32(at: base + 12, value: 0xD65F_03C0)

        let negResult = emu.call(address: base, arguments: [0x0000_0000_FFFF_FFF0]) // -16 in 32-bit
        XCTAssertEqual(Int64(bitPattern: negResult), -16)

        let posResult = emu.call(address: base, arguments: [1234])
        XCTAssertEqual(posResult, 1234)
    }

    func testARM64SIMDAdd2DAndCASAL() {
        let emu = ARM64Emulator()
        let base: UInt64 = 0x2000_2000

        // Test 0x4EE08443 (ADD V3.2D, V2.2D, V0.2D) from libunity.so!JNI_OnLoad
        // LDR Q2, [X0] ; LDR Q0, [X1] ; ADD V3.2D, V2.2D, V0.2D ; STR Q3, [X2] ; RET
        emu.memory.writeUInt32(at: base + 0, value: 0x3DC0_0002)
        emu.memory.writeUInt32(at: base + 4, value: 0x3DC0_0020)
        emu.memory.writeUInt32(at: base + 8, value: 0x4EE0_8443)
        emu.memory.writeUInt32(at: base + 12, value: 0x3D80_0043)
        emu.memory.writeUInt32(at: base + 16, value: 0xD65F_03C0)

        let vecA = emu.memory.allocateHeap(size: 16, alignment: 16)
        let vecB = emu.memory.allocateHeap(size: 16, alignment: 16)
        let vecOut = emu.memory.allocateHeap(size: 16, alignment: 16)
        emu.memory.writeUInt64(at: vecA, value: 100)
        emu.memory.writeUInt64(at: vecA + 8, value: 0x1_0000_0005)
        emu.memory.writeUInt64(at: vecB, value: 23)
        emu.memory.writeUInt64(at: vecB + 8, value: 0x2_0000_0007)

        emu.call(address: base, arguments: [vecA, vecB, vecOut])
        XCTAssertEqual(emu.memory.readUInt64(at: vecOut), 123)
        XCTAssertEqual(emu.memory.readUInt64(at: vecOut + 8), 0x3_0000_000C)

        // Test CASAL W0, W1, [X2] (0x88E0FC41)
        let casFn: UInt64 = 0x2000_3000
        emu.memory.writeUInt32(at: casFn + 0, value: 0x88E0_FC41)
        emu.memory.writeUInt32(at: casFn + 4, value: 0xD65F_03C0)

        let lockAddr = emu.memory.allocateHeap(size: 8)
        emu.memory.writeUInt32(at: lockAddr, value: 0)

        // Matching CAS: 0 -> 1, returns old value 0
        let old1 = emu.call(address: casFn, arguments: [0, 1, lockAddr])
        XCTAssertEqual(old1, 0)
        XCTAssertEqual(emu.memory.readUInt32(at: lockAddr), 1)

        // Non-matching CAS: expects 0, sees 1 -> keeps 1, returns old value 1
        let old2 = emu.call(address: casFn, arguments: [0, 2, lockAddr])
        XCTAssertEqual(old2, 1)
        XCTAssertEqual(emu.memory.readUInt32(at: lockAddr), 1)
    }

    func testBionicHLEPageSizeAndCxaGuard() {
        let runtime = NativeRuntimeManager()
        var missing: [String] = []

        let getpagesizeFn = runtime.resolveBionicHLESymbol("getpagesize", trackMissing: &missing)
        let schedYieldFn = runtime.resolveBionicHLESymbol("sched_yield", trackMissing: &missing)
        let mmapFn = runtime.resolveBionicHLESymbol("mmap", trackMissing: &missing)
        let guardAcqFn = runtime.resolveBionicHLESymbol("__cxa_guard_acquire", trackMissing: &missing)
        let guardRelFn = runtime.resolveBionicHLESymbol("__cxa_guard_release", trackMissing: &missing)

        XCTAssertTrue(missing.isEmpty)
        XCTAssertEqual(runtime.emulator.call(address: getpagesizeFn), 4096)
        XCTAssertEqual(runtime.emulator.call(address: schedYieldFn), 0)

        let mapped = runtime.emulator.call(address: mmapFn, arguments: [0, 8192, 3, 0x22, UInt64(bitPattern: -1), 0])
        XCTAssertNotEqual(mapped, 0)
        XCTAssertEqual(mapped % 4096, 0)

        let guardVar = runtime.memory.allocateHeap(size: 8)
        XCTAssertEqual(runtime.emulator.call(address: guardAcqFn, arguments: [guardVar]), 1)
        _ = runtime.emulator.call(address: guardRelFn, arguments: [guardVar])
        XCTAssertEqual(runtime.emulator.call(address: guardAcqFn, arguments: [guardVar]), 0)

        // Verify syscall(178 /* SYS_gettid */) -> 1000
        let syscallFn = runtime.resolveBionicHLESymbol("syscall", trackMissing: &missing)
        XCTAssertEqual(runtime.emulator.call(address: syscallFn, arguments: [178]), 1000)

        // Verify JNIEnv->GetJavaVM (slot 219, offset 1752) writes javaVMPtr into outVM
        let envTable = runtime.memory.readUInt64(at: runtime.jniEnvPtr)
        let getJavaVMFn = runtime.memory.readUInt64(at: envTable + 219 * 8)
        let outVMAddr = runtime.memory.allocateHeap(size: 16)
        let jniStatus = runtime.emulator.call(address: getJavaVMFn, arguments: [runtime.jniEnvPtr, outVMAddr])
        XCTAssertEqual(jniStatus, 0)
        XCTAssertEqual(runtime.memory.readUInt64(at: outVMAddr), runtime.javaVMPtr)
    }

    func testARM64UnitySIMDAndFloatSequence() {
        let emu = ARM64Emulator()
        let base: UInt64 = 0x2000_4000

        // 1. Test 0x3CA86923 (STR Q3, [X9, X8]) and 0x6E180400 (MOV V0.D[1], V0.D[0])
        // FMOV D0, X0 (0x9E670000); MOV V0.D[1], V0.D[0] (0x6E180400);
        // MOV V3.16B, V0.16B -> ORR V3.16B, V0.16B, V0.16B (0x4EA01C03);
        // MOV X9, X1 (0xAA0103E9); MOV X8, X2 (0xAA0203E8);
        // STR Q3, [X9, X8] (0x3CA86923); RET (0xD65F03C0)
        emu.memory.writeUInt32(at: base + 0, value: 0x9E67_0000)
        emu.memory.writeUInt32(at: base + 4, value: 0x6E18_0400)
        emu.memory.writeUInt32(at: base + 8, value: 0x4EA0_1C03)
        emu.memory.writeUInt32(at: base + 12, value: 0xAA01_03E9)
        emu.memory.writeUInt32(at: base + 16, value: 0xAA02_03E8)
        emu.memory.writeUInt32(at: base + 20, value: 0x3CA8_6923)
        emu.memory.writeUInt32(at: base + 24, value: 0xD65F_03C0)

        let buf = emu.memory.allocateHeap(size: 64, alignment: 16)
        _ = emu.call(address: base, arguments: [0x1122_3344_5566_7788, buf, 16])
        XCTAssertEqual(emu.memory.readUInt64(at: buf + 16), 0x1122_3344_5566_7788)
        XCTAssertEqual(emu.memory.readUInt64(at: buf + 24), 0x1122_3344_5566_7788)

        // 2. Test SCVTF D0, D0 (0x5E61D800), SCVTF D1, D1 (0x5E61D821),
        //    FMADD D8, D1, D9, D0 (0x1F490028), FMOV D0, D8 (0x1E604100),
        //    FNEG D0, D0 (0x1E614000), FMOV X0, D0 (0x9E660000), RET
        // Inputs: X0 = 10 (int64), X1 = 5 (int64), X2 = 3.0.bitPattern -> -(10.0 + 5.0 * 3.0) = -25.0
        let fpBase: UInt64 = 0x2000_5000
        emu.memory.writeUInt32(at: fpBase + 0, value: 0x9E67_0000)  // fmov d0, x0
        emu.memory.writeUInt32(at: fpBase + 4, value: 0x9E67_0021)  // fmov d1, x1
        emu.memory.writeUInt32(at: fpBase + 8, value: 0x9E67_0049)  // fmov d9, x2
        emu.memory.writeUInt32(at: fpBase + 12, value: 0x5E61_D800) // scvtf d0, d0
        emu.memory.writeUInt32(at: fpBase + 16, value: 0x5E61_D821) // scvtf d1, d1
        emu.memory.writeUInt32(at: fpBase + 20, value: 0x1F49_0028) // fmadd d8, d1, d9, d0
        emu.memory.writeUInt32(at: fpBase + 24, value: 0x1E60_4100) // fmov d0, d8
        emu.memory.writeUInt32(at: fpBase + 28, value: 0x1E61_4000) // fneg d0, d0
        emu.memory.writeUInt32(at: fpBase + 32, value: 0x9E66_0000) // fmov x0, d0
        emu.memory.writeUInt32(at: fpBase + 36, value: 0xD65F_03C0) // ret

        let rawBits = emu.call(address: fpBase, arguments: [10, 5, (3.0 as Double).bitPattern])
        XCTAssertEqual(Double(bitPattern: rawBits), -25.0, accuracy: 1e-9)
    }

    private func buildMinimalAArch64ELF() -> Data {
        // Layout (single PT_LOAD covering [0 ..< 0x400]):
        // 0x000: ELF64 header (64 bytes)
        // 0x040: Phdr 0 PT_LOAD (56 bytes)
        // 0x078: Phdr 1 PT_DYNAMIC (56 bytes)
        // 0x100: .dynstr ("", "liblog.so", "JNI_OnLoad", "Java_com_dalvikbox_NativeMath_add")
        // 0x180: .dynsym (3 x 24 bytes: null, JNI_OnLoad@0x280, Java_com_dalvikbox_NativeMath_add@0x2A0)
        // 0x200: .dynamic (DT_NEEDED, DT_STRTAB, DT_STRSZ, DT_SYMTAB, DT_SYMENT, DT_HASH, DT_NULL)
        // 0x270: .hash (nbucket=1, nchain=3, ...)
        // 0x280: JNI_OnLoad code (MOVZ W0, #6; MOVK W0, #1, LSL #16; RET)
        // 0x2A0: Java_com_dalvikbox_NativeMath_add code (STP X29,X30,[SP,#-16]!; ADD W0,W2,W3; LDP X29,X30,[SP],#16; RET)
        var bytes = [UInt8](repeating: 0, count: 0x300)
        func put16(_ off: Int, _ v: UInt16) {
            bytes[off] = UInt8(v & 0xFF); bytes[off + 1] = UInt8((v >> 8) & 0xFF)
        }
        func put32(_ off: Int, _ v: UInt32) {
            for i in 0..<4 { bytes[off + i] = UInt8((v >> (i * 8)) & 0xFF) }
        }
        func put64(_ off: Int, _ v: UInt64) {
            for i in 0..<8 { bytes[off + i] = UInt8((v >> (i * 8)) & 0xFF) }
        }

        // ELF header
        bytes[0] = 0x7F; bytes[1] = 0x45; bytes[2] = 0x4C; bytes[3] = 0x46
        bytes[4] = 2; bytes[5] = 1; bytes[6] = 1 // ELF64, little-endian, version 1
        put16(16, 3)   // ET_DYN
        put16(18, 183) // EM_AARCH64
        put32(20, 1)
        put64(32, 0x40) // e_phoff
        put16(52, 64)   // e_ehsize
        put16(54, 56)   // e_phentsize
        put16(56, 2)    // e_phnum

        // Phdr 0: PT_LOAD (RX)
        put32(0x40, 1); put32(0x44, 5)
        put64(0x48, 0); put64(0x50, 0); put64(0x58, 0)
        put64(0x60, 0x300); put64(0x68, 0x300); put64(0x70, 0x4000)

        // Phdr 1: PT_DYNAMIC
        put32(0x78, 2); put32(0x7C, 6)
        put64(0x80, 0x200); put64(0x88, 0x200); put64(0x90, 0x200)
        put64(0x98, 0x70); put64(0xA0, 0x70); put64(0xA8, 8)

        // .dynstr at 0x100
        let dynstr: [UInt8] = Array("\0liblog.so\0JNI_OnLoad\0Java_com_dalvikbox_NativeMath_add\0".utf8)
        for (i, b) in dynstr.enumerated() { bytes[0x100 + i] = b }
        // Offsets: liblog.so=1, JNI_OnLoad=11, Java_...=22

        // .dynsym at 0x180
        // sym 1: JNI_OnLoad at 0x280
        put32(0x180 + 24, 11); bytes[0x180 + 24 + 4] = 0x12; put16(0x180 + 24 + 6, 1); put64(0x180 + 24 + 8, 0x280)
        // sym 2: Java_com_dalvikbox_NativeMath_add at 0x2A0
        put32(0x180 + 48, 22); bytes[0x180 + 48 + 4] = 0x12; put16(0x180 + 48 + 6, 1); put64(0x180 + 48 + 8, 0x2A0)

        // .dynamic at 0x200
        let dynEntries: [(UInt64, UInt64)] = [
            (1, 1),                      // DT_NEEDED = "liblog.so"
            (5, 0x100),                  // DT_STRTAB
            (10, UInt64(dynstr.count)),  // DT_STRSZ
            (6, 0x180),                  // DT_SYMTAB
            (11, 24),                    // DT_SYMENT
            (4, 0x270),                  // DT_HASH
            (0, 0)                       // DT_NULL
        ]
        for (idx, (tag, val)) in dynEntries.enumerated() {
            put64(0x200 + idx * 16, tag)
            put64(0x200 + idx * 16 + 8, val)
        }

        // .hash at 0x270: nbucket=1, nchain=3
        put32(0x270, 1); put32(0x274, 3)

        // JNI_OnLoad at 0x280: MOVZ W0, #6; MOVK W0, #1, LSL #16; RET
        put32(0x280, 0x5280_00C0)
        put32(0x284, 0x72A0_0020)
        put32(0x288, 0xD65F_03C0)

        // Java_com_dalvikbox_NativeMath_add at 0x2A0:
        // STP X29, X30, [SP, #-16]! ; ADD W0, W2, W3 ; LDP X29, X30, [SP], #16 ; RET
        put32(0x2A0, 0xA9BF_7BFD)
        put32(0x2A4, 0x0B03_0040)
        put32(0x2A8, 0xA8C1_7BFD)
        put32(0x2AC, 0xD65F_03C0)

        return Data(bytes)
    }
}
