import Foundation
#if canImport(Darwin)
import Darwin
#endif

/// Snapshot describing the current StikDebug JIT state on iOS.
public struct JITStatus: Sendable, Equatable {
    public let isDebuggerAttached: Bool
    public let isWXExecutableSupported: Bool
    public let isNativeEmitAllowed: Bool
    public let detail: String

    /// True whenever StikDebug (or a debugger) has authorized JIT (`CS_DEBUGGED` or `P_TRACED`).
    public var isActive: Bool {
        isDebuggerAttached
    }

    public var modeLabel: String {
        if isActive {
            return isNativeEmitAllowed
                ? "StikDebug JIT Aktif (ARM64 W^X)"
                : "StikDebug JIT Aktif (TXM Güvenli Mod)"
        }
        return "Yorumlayıcı Modu (JIT Pasif)"
    }
}

/// Clean-room iOS StikDebug JIT detector and safe W^X ARM64 code emitter.
/// Never executes speculative machine code jumps during status probing so returning from StikDebug
/// cannot trigger EXC_BAD_ACCESS / SIGKILL on iOS 17, 18, or iOS 26+ TXM devices.
public final class ARM64JITEngine: @unchecked Sendable {
    public private(set) var compiledMethodCount: Int = 0
    public private(set) var jitInvocationCount: Int = 0
    private let allowNativeEmit: Bool
    private var compiledCache: [String: CompiledARM64Stub] = [:]

    private struct CompiledARM64Stub {
        let memory: UnsafeMutableRawPointer
        let size: Int
        let argCount: Int
    }

    public init(allowNativeEmit: Bool = false) {
        self.allowNativeEmit = allowNativeEmit
    }

    deinit {
        #if canImport(Darwin)
        for (_, stub) in compiledCache {
            munmap(stub.memory, stub.size)
        }
        #endif
    }

    /// Builds the canonical StikDebug URL (`stikdebug://enable-jit?bundle-id=<id>&pid=<pid>`)
    /// so StikDebug attaches directly to the running DalvikBox process and returns to the app.
    public static func stikDebugEnableURL(bundleIdentifier: String, pid: Int32) -> URL? {
        var components = URLComponents()
        components.scheme = "stikdebug"
        components.host = "enable-jit"
        components.queryItems = [
            URLQueryItem(name: "bundle-id", value: bundleIdentifier),
            URLQueryItem(name: "pid", value: String(pid))
        ]
        return components.url
    }

    /// Safely probes StikDebug debugger status (`CS_DEBUGGED`, `P_TRACED`) and W^X `mprotect` capability.
    /// Completely non-destructive: never jumps into unverified executable memory.
    public static func probeStatus() -> JITStatus {
        #if canImport(Darwin)
        let csDebugged = queryCSDebugged()
        let traced = queryIsTraced()
        let debuggerActive = csDebugged || traced
        let osVer = ProcessInfo.processInfo.operatingSystemVersion
        let osLabel = "iOS \(osVer.majorVersion).\(osVer.minorVersion)"

        #if os(iOS) && arch(arm64)
        guard debuggerActive else {
            return JITStatus(
                isDebuggerAttached: false,
                isWXExecutableSupported: false,
                isNativeEmitAllowed: false,
                detail: "StikDebug ile JIT etkinleştirin (\(osLabel) · PID \(getpid()))"
            )
        }

        let wxOK = testSafeWXTransition()
        // iOS 26+ enforces TXM/SPTM code-page authorization; avoid unprepared raw jumps on iOS 26+.
        let isTXMOS = osVer.majorVersion >= 26
        let allowNative = wxOK && !isTXMOS
        let summary = "\(osLabel) · CS_DEBUGGED=\(csDebugged ? "1" : "0") · P_TRACED=\(traced ? "1" : "0") · W^X=\(wxOK ? "OK" : "TXM")"
        return JITStatus(
            isDebuggerAttached: true,
            isWXExecutableSupported: wxOK,
            isNativeEmitAllowed: allowNative,
            detail: summary
        )
        #else
        return JITStatus(
            isDebuggerAttached: debuggerActive,
            isWXExecutableSupported: false,
            isNativeEmitAllowed: false,
            detail: "macOS/non-ARM64 ortam · CS_DEBUGGED=\(csDebugged ? "1" : "0")"
        )
        #endif
        #else
        return JITStatus(
            isDebuggerAttached: false,
            isWXExecutableSupported: false,
            isNativeEmitAllowed: false,
            detail: "Darwin dışı platform"
        )
        #endif
    }

    /// Attempts to JIT-compile simple pure-integer Dalvik leaf methods (`(I)I` or `()I`) into native AArch64
    /// using strict W^X (`mmap(RW)` -> write -> `mprotect(RX)`), only when `allowNativeEmit` is true.
    public func tryExecuteCompiled(
        methodKey: String,
        code: DEXCodeItem,
        arguments: [DalvikValue],
        isStatic: Bool
    ) -> DalvikValue? {
        #if canImport(Darwin) && os(iOS) && arch(arm64)
        guard allowNativeEmit else { return nil }
        if let cached = compiledCache[methodKey] {
            return invokeStub(cached, arguments: arguments)
        }
        guard isStatic, arguments.count <= 1 else { return nil }
        guard let stub = compileSimpleIntLeafMethod(code: code, argCount: arguments.count) else {
            return nil
        }
        compiledCache[methodKey] = stub
        compiledMethodCount += 1
        return invokeStub(stub, arguments: arguments)
        #else
        return nil
        #endif
    }

    // MARK: - Non-Destructive Darwin Probes

    #if canImport(Darwin)
    private static func queryCSDebugged() -> Bool {
        typealias CSOpsFn = @convention(c) (pid_t, UInt32, UnsafeMutableRawPointer, Int) -> Int32
        guard let handle = dlopen(nil, RTLD_LAZY),
              let sym = dlsym(handle, "csops") else {
            return false
        }
        let csops = unsafeBitCast(sym, to: CSOpsFn.self)
        var flags: UInt32 = 0
        let csOpsStatus: UInt32 = 0
        let csDebuggedFlag: UInt32 = 0x1000_0000
        let rc = csops(getpid(), csOpsStatus, &flags, MemoryLayout<UInt32>.size)
        return rc == 0 && (flags & csDebuggedFlag) != 0
    }

    private static func queryIsTraced() -> Bool {
        var info = kinfo_proc()
        var mib: [Int32] = [CTL_KERN, KERN_PROC, KERN_PROC_PID, getpid()]
        var size = MemoryLayout<kinfo_proc>.stride
        let rc = sysctl(&mib, UInt32(mib.count), &info, &size, nil, 0)
        return rc == 0 && (info.kp_proc.p_flag & P_TRACED) != 0
    }

    /// Safely tests whether the kernel allows transitioning an anonymous RW page to RX via `mprotect`,
    /// without ever jumping into the page.
    private static func testSafeWXTransition() -> Bool {
        let pageSize = Int(getpagesize())
        let mem = mmap(nil, pageSize, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0)
        guard let validMem = mem, validMem != MAP_FAILED else {
            return false
        }
        defer { munmap(validMem, pageSize) }
        return mprotect(validMem, pageSize, PROT_READ | PROT_EXEC) == 0
    }
    #endif

    #if canImport(Darwin) && os(iOS) && arch(arm64)
    private static func flushICache(_ ptr: UnsafeMutableRawPointer, size: Int) {
        typealias FlushFn = @convention(c) (UnsafeMutableRawPointer, Int) -> Void
        guard let handle = dlopen(nil, RTLD_LAZY),
              let sym = dlsym(handle, "sys_icache_invalidate") else {
            return
        }
        let fn = unsafeBitCast(sym, to: FlushFn.self)
        fn(ptr, size)
    }

    /// Allocates a strict W^X page: RW -> write instructions -> mprotect(RX) -> flush icache.
    private static func allocateWXPage(words: [UInt32]) -> (UnsafeMutableRawPointer, Int)? {
        let pageSize = Int(getpagesize())
        let byteLen = words.count * 4
        let allocSize = max(pageSize, ((byteLen + pageSize - 1) / pageSize) * pageSize)

        let mem = mmap(nil, allocSize, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0)
        guard let validMem = mem, validMem != MAP_FAILED else {
            return nil
        }

        let dst = validMem.bindMemory(to: UInt32.self, capacity: words.count)
        for (i, w) in words.enumerated() {
            dst[i] = w
        }

        guard mprotect(validMem, allocSize, PROT_READ | PROT_EXEC) == 0 else {
            munmap(validMem, allocSize)
            return nil
        }
        flushICache(validMem, size: byteLen)
        return (validMem, allocSize)
    }

    private func invokeStub(_ stub: CompiledARM64Stub, arguments: [DalvikValue]) -> DalvikValue {
        jitInvocationCount += 1
        if stub.argCount == 0 {
            typealias Fn0 = @convention(c) () -> Int32
            let fn = unsafeBitCast(stub.memory, to: Fn0.self)
            return .int(fn())
        } else {
            typealias Fn1 = @convention(c) (Int32) -> Int32
            let fn = unsafeBitCast(stub.memory, to: Fn1.self)
            return .int(fn(arguments[0].asInt))
        }
    }

    /// Compiles straight-line 32-bit integer Dalvik methods using registers v0..v7 directly to AArch64.
    private func compileSimpleIntLeafMethod(code: DEXCodeItem, argCount: Int) -> CompiledARM64Stub? {
        guard code.registersSize <= 8, code.triesSize == 0, !code.instructions.isEmpty else {
            return nil
        }

        var out: [UInt32] = []
        if argCount == 1 {
            let argReg = UInt32(max(0, code.registersSize - code.insSize))
            out.append(0x2A00_03E0 | (argReg + 1))
        }

        let insns = code.instructions
        var pc = 0
        var sawReturn = false

        while pc < insns.count {
            let w0 = insns[pc]
            let op = UInt8(w0 & 0xFF)
            let a4 = UInt32((w0 >> 8) & 0x0F)
            let b4 = UInt32((w0 >> 12) & 0x0F)
            let aa = UInt32((w0 >> 8) & 0xFF)

            switch op {
            case 0x00:
                out.append(0xD503_201F)
                pc += 1
            case 0x01:
                guard a4 < 8 && b4 < 8 else { return nil }
                out.append(0x2A00_03E0 | ((b4 + 1) << 16) | (a4 + 1))
                pc += 1
            case 0x0F:
                guard aa < 8 else { return nil }
                out.append(0x2A00_03E0 | ((aa + 1) << 16) | 0)
                out.append(0xD65F_03C0)
                sawReturn = true
                pc += 1
            case 0x12:
                guard a4 < 8 else { return nil }
                let lit = Int32(Int8(bitPattern: UInt8(w0 >> 8)) >> 4)
                emitMovImm32(rd: a4 + 1, value: lit, into: &out)
                pc += 1
            case 0x13:
                guard aa < 8, pc + 1 < insns.count else { return nil }
                let lit = Int32(Int16(bitPattern: insns[pc + 1]))
                emitMovImm32(rd: aa + 1, value: lit, into: &out)
                pc += 2
            case 0x90:
                guard aa < 8, pc + 1 < insns.count else { return nil }
                let bb = UInt32(insns[pc + 1] & 0xFF)
                let cc = UInt32((insns[pc + 1] >> 8) & 0xFF)
                guard bb < 8 && cc < 8 else { return nil }
                out.append(0x0B00_0000 | ((cc + 1) << 16) | ((bb + 1) << 5) | (aa + 1))
                pc += 2
            case 0x91:
                guard aa < 8, pc + 1 < insns.count else { return nil }
                let bb = UInt32(insns[pc + 1] & 0xFF)
                let cc = UInt32((insns[pc + 1] >> 8) & 0xFF)
                guard bb < 8 && cc < 8 else { return nil }
                out.append(0x4B00_0000 | ((cc + 1) << 16) | ((bb + 1) << 5) | (aa + 1))
                pc += 2
            case 0x92:
                guard aa < 8, pc + 1 < insns.count else { return nil }
                let bb = UInt32(insns[pc + 1] & 0xFF)
                let cc = UInt32((insns[pc + 1] >> 8) & 0xFF)
                guard bb < 8 && cc < 8 else { return nil }
                out.append(0x1B00_7C00 | ((cc + 1) << 16) | ((bb + 1) << 5) | (aa + 1))
                pc += 2
            case 0xB0:
                guard a4 < 8 && b4 < 8 else { return nil }
                out.append(0x0B00_0000 | ((b4 + 1) << 16) | ((a4 + 1) << 5) | (a4 + 1))
                pc += 1
            case 0xB1:
                guard a4 < 8 && b4 < 8 else { return nil }
                out.append(0x4B00_0000 | ((b4 + 1) << 16) | ((a4 + 1) << 5) | (a4 + 1))
                pc += 1
            case 0xD8:
                guard aa < 8, pc + 1 < insns.count else { return nil }
                let bb = UInt32(insns[pc + 1] & 0xFF)
                let lit = Int32(Int8(bitPattern: UInt8((insns[pc + 1] >> 8) & 0xFF)))
                guard bb < 8 else { return nil }
                if lit >= 0 {
                    out.append(0x1100_0000 | (UInt32(lit) << 10) | ((bb + 1) << 5) | (aa + 1))
                } else {
                    out.append(0x5100_0000 | (UInt32(-lit) << 10) | ((bb + 1) << 5) | (aa + 1))
                }
                pc += 2
            default:
                return nil
            }
        }

        guard sawReturn, let (mem, size) = Self.allocateWXPage(words: out) else {
            return nil
        }
        return CompiledARM64Stub(memory: mem, size: size, argCount: argCount)
    }

    private func emitMovImm32(rd: UInt32, value: Int32, into out: inout [UInt32]) {
        let bits = UInt32(bitPattern: value)
        let lo = bits & 0xFFFF
        let hi = (bits >> 16) & 0xFFFF
        out.append(0x5280_0000 | (lo << 5) | rd)
        if hi != 0 {
            out.append(0x72A0_0000 | (hi << 5) | rd)
        }
    }
    #endif
}
