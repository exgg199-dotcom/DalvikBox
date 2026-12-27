import Foundation
#if canImport(Darwin)
import Darwin
#endif

/// Snapshot describing the current SideStore / AltJIT / StikDebug JIT state on iOS.
public struct JITStatus: Sendable, Equatable {
    public let isDebuggerAttached: Bool
    public let isMapJITSupported: Bool
    public let selfTestPassed: Bool
    public let detail: String

    public var isActive: Bool {
        isMapJITSupported && selfTestPassed
    }

    public var modeLabel: String {
        if isActive {
            return "ARM64 JIT Aktif (SideStore)"
        }
        return "Yorumlayıcı Modu (JIT Pasif)"
    }
}

/// Clean-room iOS SideStore / StikDebug / AltJIT detector and ARM64 `MAP_JIT` code emitter.
/// Uses only public Darwin system calls (`csops`, `mmap`, `pthread_jit_write_protect_np`, `sys_icache_invalidate`)
/// with zero third-party code.
public final class ARM64JITEngine: @unchecked Sendable {
    public private(set) var compiledMethodCount: Int = 0
    public private(set) var jitInvocationCount: Int = 0
    private var compiledCache: [String: CompiledARM64Stub] = [:]

    private struct CompiledARM64Stub {
        let memory: UnsafeMutableRawPointer
        let size: Int
        let argCount: Int
    }

    public init() {}

    deinit {
        #if canImport(Darwin)
        for (_, stub) in compiledCache {
            munmap(stub.memory, stub.size)
        }
        #endif
    }

    /// Probes `CS_DEBUGGED` via `csops` and runs a real `MAP_JIT` AArch64 self-test (`f(x) = x + 42`).
    public static func probeStatus() -> JITStatus {
        #if canImport(Darwin)
        let csDebugged = queryCSDebugged()
        #if arch(arm64)
        let (mapOK, selfTestOK, reason) = runARM64SelfTest()
        if mapOK && selfTestOK {
            return JITStatus(
                isDebuggerAttached: csDebugged,
                isMapJITSupported: true,
                selfTestPassed: true,
                detail: "CS_DEBUGGED=\(csDebugged ? "1" : "0") · MAP_JIT RWX & ARM64 icache doğrulandı"
            )
        }
        return JITStatus(
            isDebuggerAttached: csDebugged,
            isMapJITSupported: mapOK,
            selfTestPassed: false,
            detail: reason
        )
        #else
        return JITStatus(
            isDebuggerAttached: csDebugged,
            isMapJITSupported: false,
            selfTestPassed: false,
            detail: "ARM64 dışı mimari (yalnızca yorumlayıcı modu)"
        )
        #endif
        #else
        return JITStatus(
            isDebuggerAttached: false,
            isMapJITSupported: false,
            selfTestPassed: false,
            detail: "Darwin dışı platform"
        )
        #endif
    }

    /// Attempts to JIT-compile simple pure-integer Dalvik leaf methods (`(I)I` or `()I`) into native AArch64 machine code.
    /// Returns `nil` for complex methods so `DalvikVM` seamlessly falls back to the pure-Swift interpreter.
    public func tryExecuteCompiled(
        methodKey: String,
        code: DEXCodeItem,
        arguments: [DalvikValue],
        isStatic: Bool
    ) -> DalvikValue? {
        #if canImport(Darwin) && arch(arm64)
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

    // MARK: - Darwin CS_DEBUGGED & MAP_JIT Helpers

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
    #endif

    #if canImport(Darwin) && arch(arm64)
    private static func setJITWriteProtect(_ enabled: Bool) {
        typealias ProtectFn = @convention(c) (Int32) -> Void
        guard let handle = dlopen(nil, RTLD_LAZY),
              let sym = dlsym(handle, "pthread_jit_write_protect_np") else {
            return
        }
        let fn = unsafeBitCast(sym, to: ProtectFn.self)
        fn(enabled ? 1 : 0)
    }

    private static func flushICache(_ ptr: UnsafeMutableRawPointer, size: Int) {
        typealias FlushFn = @convention(c) (UnsafeMutableRawPointer, Int) -> Void
        guard let handle = dlopen(nil, RTLD_LAZY),
              let sym = dlsym(handle, "sys_icache_invalidate") else {
            return
        }
        let fn = unsafeBitCast(sym, to: FlushFn.self)
        fn(ptr, size)
    }

    private static func allocateJITPage(words: [UInt32]) -> (UnsafeMutableRawPointer, Int)? {
        let pageSize = Int(getpagesize())
        let byteLen = words.count * 4
        let allocSize = max(pageSize, ((byteLen + pageSize - 1) / pageSize) * pageSize)

        let mapJITFlag: Int32 = 0x0800
        let prot = PROT_READ | PROT_WRITE | PROT_EXEC
        var mem = mmap(nil, allocSize, prot, MAP_PRIVATE | MAP_ANON | mapJITFlag, -1, 0)
        if mem == nil || mem == MAP_FAILED {
            mem = mmap(nil, allocSize, prot, MAP_PRIVATE | MAP_ANON, -1, 0)
        }
        guard let validMem = mem, validMem != MAP_FAILED else {
            return nil
        }

        setJITWriteProtect(false)
        let dst = validMem.bindMemory(to: UInt32.self, capacity: words.count)
        for (i, w) in words.enumerated() {
            dst[i] = w
        }
        setJITWriteProtect(true)
        flushICache(validMem, size: byteLen)
        return (validMem, allocSize)
    }

    private static func runARM64SelfTest() -> (Bool, Bool, String) {
        // Requires CS_DEBUGGED on iOS before executing MAP_JIT pages to avoid SIGBUS/EXC_BAD_ACCESS.
        let debugged = queryCSDebugged()
        #if os(iOS)
        guard debugged else {
            return (false, false, "SideStore'da DalvikBox üzerine basılı tutup 'Enable JIT' seçin (CS_DEBUGGED=0)")
        }
        #endif

        // AArch64: ADD W0, W0, #42 (0x1100A800) ; RET (0xD65F03C0)
        let machineCode: [UInt32] = [0x1100_A800, 0xD65F_03C0]
        guard let (mem, size) = allocateJITPage(words: machineCode) else {
            return (false, false, "MAP_JIT bellek sayfası ayrılamadı (SideStore JIT etkin değil)")
        }
        defer { munmap(mem, size) }

        typealias Add42Fn = @convention(c) (Int32) -> Int32
        let fn = unsafeBitCast(mem, to: Add42Fn.self)
        let result = fn(100)
        if result == 142 {
            return (true, true, "OK")
        }
        return (true, false, "ARM64 JIT self-test beklenen değeri döndürmedi (\(result))")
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

        // Map Dalvik registers v0..v7 -> AArch64 W1..W8 (W0 reserved for arg0/return)
        var out: [UInt32] = []
        if argCount == 1 {
            let argReg = UInt32(max(0, code.registersSize - code.insSize))
            // MOV W(argReg+1), W0  => ORR Wd, WZR, W0 (0x2A0003E0 | d)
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
            case 0x00: // nop
                out.append(0xD503_201F)
                pc += 1
            case 0x01: // move vA, vB
                guard a4 < 8 && b4 < 8 else { return nil }
                out.append(0x2A00_03E0 | ((b4 + 1) << 16) | (a4 + 1))
                pc += 1
            case 0x0F: // return vAA
                guard aa < 8 else { return nil }
                // MOV W0, W(aa+1)
                out.append(0x2A00_03E0 | ((aa + 1) << 16) | 0)
                out.append(0xD65F_03C0) // RET
                sawReturn = true
                pc += 1
            case 0x12: // const/4 vA, #+B
                guard a4 < 8 else { return nil }
                let lit = Int32(Int8(bitPattern: UInt8(w0 >> 8)) >> 4)
                emitMovImm32(rd: a4 + 1, value: lit, into: &out)
                pc += 1
            case 0x13: // const/16 vAA, #+BBBB
                guard aa < 8, pc + 1 < insns.count else { return nil }
                let lit = Int32(Int16(bitPattern: insns[pc + 1]))
                emitMovImm32(rd: aa + 1, value: lit, into: &out)
                pc += 2
            case 0x90: // add-int vAA, vBB, vCC
                guard aa < 8, pc + 1 < insns.count else { return nil }
                let bb = UInt32(insns[pc + 1] & 0xFF)
                let cc = UInt32((insns[pc + 1] >> 8) & 0xFF)
                guard bb < 8 && cc < 8 else { return nil }
                // ADD Wd, Wn, Wm => 0x0B000000 | (m<<16) | (n<<5) | d
                out.append(0x0B00_0000 | ((cc + 1) << 16) | ((bb + 1) << 5) | (aa + 1))
                pc += 2
            case 0x91: // sub-int vAA, vBB, vCC
                guard aa < 8, pc + 1 < insns.count else { return nil }
                let bb = UInt32(insns[pc + 1] & 0xFF)
                let cc = UInt32((insns[pc + 1] >> 8) & 0xFF)
                guard bb < 8 && cc < 8 else { return nil }
                out.append(0x4B00_0000 | ((cc + 1) << 16) | ((bb + 1) << 5) | (aa + 1))
                pc += 2
            case 0x92: // mul-int vAA, vBB, vCC
                guard aa < 8, pc + 1 < insns.count else { return nil }
                let bb = UInt32(insns[pc + 1] & 0xFF)
                let cc = UInt32((insns[pc + 1] >> 8) & 0xFF)
                guard bb < 8 && cc < 8 else { return nil }
                // MUL Wd, Wn, Wm => MADD Wd, Wn, Wm, WZR (0x1B007C00)
                out.append(0x1B00_7C00 | ((cc + 1) << 16) | ((bb + 1) << 5) | (aa + 1))
                pc += 2
            case 0xB0: // add-int/2addr vA, vB
                guard a4 < 8 && b4 < 8 else { return nil }
                out.append(0x0B00_0000 | ((b4 + 1) << 16) | ((a4 + 1) << 5) | (a4 + 1))
                pc += 1
            case 0xB1: // sub-int/2addr vA, vB
                guard a4 < 8 && b4 < 8 else { return nil }
                out.append(0x4B00_0000 | ((b4 + 1) << 16) | ((a4 + 1) << 5) | (a4 + 1))
                pc += 1
            case 0xD8: // add-int/lit8 vAA, vBB, #+CC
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

        guard sawReturn, let (mem, size) = Self.allocateJITPage(words: out) else {
            return nil
        }
        return CompiledARM64Stub(memory: mem, size: size, argCount: argCount)
    }

    private func emitMovImm32(rd: UInt32, value: Int32, into out: inout [UInt32]) {
        let bits = UInt32(bitPattern: value)
        let lo = bits & 0xFFFF
        let hi = (bits >> 16) & 0xFFFF
        // MOVZ Wd, #lo (0x52800000 | (lo << 5) | rd)
        out.append(0x5280_0000 | (lo << 5) | rd)
        if hi != 0 {
            // MOVK Wd, #hi, LSL #16 (0x72A00000 | (hi << 5) | rd)
            out.append(0x72A0_0000 | (hi << 5) | rd)
        }
    }
    #endif
}
