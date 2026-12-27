import Foundation

/// Loaded ELF64 module mapped into `VirtualMemory` with relocated base address and exported symbols.
public struct LoadedELFModule: Sendable {
    public let name: String
    public let baseAddress: UInt64
    public let image: ELF64Image
    public let exports: [String: UInt64]
    public let unresolvedImports: [String]
}

/// Clean-room Android Bionic + JNI (`JavaVM`/`JNIEnv`) + ELF64 Dynamic Linker HLE runtime.
/// Inspired by open-source translation layer architectures (ATL / bionic_translation / touchHLE)
/// using 100% original Swift code with zero external dependencies.
public final class NativeRuntimeManager: @unchecked Sendable {
    private static let trampolineBase: UInt64 = 0x4000_0000_0000
    private static let jniTableBase: UInt64 = 0x3000_0000_0000

    // AArch64 ELF relocation types
    private static let rAArch64Abs64: UInt32 = 257
    private static let rAArch64GlobDat: UInt32 = 1025
    private static let rAArch64JumpSlot: UInt32 = 1026
    private static let rAArch64Relative: UInt32 = 1027

    public let memory: VirtualMemory
    public let emulator: ARM64Emulator
    public weak var bridge: AndroidRuntimeBridge?

    public private(set) var loadedModules: [String: LoadedELFModule] = [:]
    public private(set) var registeredNatives: [String: UInt64] = [:]
    public private(set) var missingNativeSymbols: Set<String> = []
    public var apkArchive: APKArchive?

    private var nextLoadBase: UInt64 = 0x0000_0000_1000_0000
    private var nextTrapID: UInt16 = 1
    private var trapHandlers: [UInt16: (ARM64Emulator) -> Void] = [:]
    private var symbolStubAddresses: [String: UInt64] = [:]
    private var moduleHandles: [UInt64: LoadedELFModule] = [:]
    private var nextModuleHandle: UInt64 = 0x5000_0001

    // JNI handle tables
    public private(set) var javaVMPtr: UInt64 = 0
    public private(set) var jniEnvPtr: UInt64 = 0
    private var nextJNIHandle: UInt64 = 0x7000_0001
    private var jniClasses: [UInt64: String] = [:]
    private var jniStrings: [UInt64: String] = [:]
    private var jniMethods: [UInt64: (String, String, String)] = [:]
    private var errnoAddr: UInt64 = 0
    private var pthreadSpecific: [UInt64: UInt64] = [:]
    private var nextPthreadKey: UInt64 = 1

    public init(bridge: AndroidRuntimeBridge? = nil, archive: APKArchive? = nil) {
        self.memory = VirtualMemory()
        self.emulator = ARM64Emulator(memory: self.memory)
        self.bridge = bridge
        self.apkArchive = archive
        self.errnoAddr = memory.allocateHeap(size: 16)

        setupJNITables()
        setupCallbacks()
    }

    private func setupCallbacks() {
        emulator.onHLETrap = { [weak self] trapID, emu in
            guard let self, let handler = self.trapHandlers[trapID] else { return false }
            handler(emu)
            return true
        }
        emulator.onLinuxSyscall = { [weak self] num, emu in
            self?.handleLinuxSyscall(number: num, emu: emu)
        }
        emulator.onWarning = { [weak self] msg in
            self?.bridge?.log(level: .warning, tag: "ARM64Emu", message: msg)
        }
    }

    /// Allocates an HLE trampoline `BRK #id` in virtual memory and returns its executable address.
    private func registerTrap(_ handler: @escaping (ARM64Emulator) -> Void) -> UInt64 {
        let id = nextTrapID
        nextTrapID &+= 1
        trapHandlers[id] = handler
        let addr = Self.trampolineBase &+ UInt64(id) * 4
        // AArch64 BRK #imm16: 0xD4200000 | (imm16 << 5)
        let brkInsn: UInt32 = 0xD420_0000 | (UInt32(id) << 5)
        memory.writeUInt32(at: addr, value: brkInsn)
        return addr
    }

    // MARK: - Virtual JavaVM & JNIEnv Setup

    private func setupJNITables() {
        let vmTableAddr = Self.jniTableBase
        let envTableAddr = Self.jniTableBase &+ 0x1000
        self.javaVMPtr = Self.jniTableBase &+ 0x2000
        self.jniEnvPtr = Self.jniTableBase &+ 0x2010

        memory.writeUInt64(at: javaVMPtr, value: vmTableAddr)
        memory.writeUInt64(at: jniEnvPtr, value: envTableAddr)

        let defaultJNIFn = registerTrap { emu in emu.x[0] = 0 }
        for slot in 0..<8 {
            memory.writeUInt64(at: vmTableAddr &+ UInt64(slot * 8), value: defaultJNIFn)
        }
        for slot in 0..<236 {
            memory.writeUInt64(at: envTableAddr &+ UInt64(slot * 8), value: defaultJNIFn)
        }

        // JavaVM->AttachCurrentThread (slot 4) & GetEnv (slot 6)
        let getEnvTrap = registerTrap { [weak self] emu in
            guard let self else { return }
            let outEnvPtr = emu.x[1]
            if outEnvPtr != 0 {
                emu.memory.writeUInt64(at: outEnvPtr, value: self.jniEnvPtr)
            }
            emu.x[0] = 0 // JNI_OK
        }
        memory.writeUInt64(at: vmTableAddr &+ 4 * 8, value: getEnvTrap)
        memory.writeUInt64(at: vmTableAddr &+ 6 * 8, value: getEnvTrap)

        // JNIEnv->GetVersion (slot 4)
        memory.writeUInt64(at: envTableAddr &+ 4 * 8, value: registerTrap { emu in
            emu.x[0] = 0x0001_0006 // JNI_VERSION_1_6
        })

        // JNIEnv->FindClass (slot 6)
        memory.writeUInt64(at: envTableAddr &+ 6 * 8, value: registerTrap { [weak self] emu in
            guard let self else { return }
            let rawName = emu.memory.readCString(at: emu.x[1])
            let handle = self.nextJNIHandle
            self.nextJNIHandle &+= 1
            self.jniClasses[handle] = rawName
            self.bridge?.log(level: .debug, tag: "JNI", message: "FindClass(\"\(rawName)\") -> 0x\(String(handle, radix: 16))")
            emu.x[0] = handle
        })

        // JNIEnv->NewGlobalRef (slot 21) -> return same ref
        memory.writeUInt64(at: envTableAddr &+ 21 * 8, value: registerTrap { emu in
            emu.x[0] = emu.x[1]
        })

        // JNIEnv->GetMethodID (slot 33) & GetStaticMethodID (slot 113)
        let getMethodTrap = registerTrap { [weak self] emu in
            guard let self else { return }
            let clsName = self.jniClasses[emu.x[1]] ?? "Unknown"
            let name = emu.memory.readCString(at: emu.x[2])
            let sig = emu.memory.readCString(at: emu.x[3])
            let mid = self.nextJNIHandle
            self.nextJNIHandle &+= 1
            self.jniMethods[mid] = (clsName, name, sig)
            emu.x[0] = mid
        }
        memory.writeUInt64(at: envTableAddr &+ 33 * 8, value: getMethodTrap)
        memory.writeUInt64(at: envTableAddr &+ 113 * 8, value: getMethodTrap)

        // JNIEnv->NewStringUTF (slot 167)
        memory.writeUInt64(at: envTableAddr &+ 167 * 8, value: registerTrap { [weak self] emu in
            guard let self else { return }
            let str = emu.memory.readCString(at: emu.x[1])
            let handle = self.nextJNIHandle
            self.nextJNIHandle &+= 1
            self.jniStrings[handle] = str
            emu.x[0] = handle
        })

        // JNIEnv->GetStringUTFLength (slot 168)
        memory.writeUInt64(at: envTableAddr &+ 168 * 8, value: registerTrap { [weak self] emu in
            guard let self else { return }
            let str = self.jniStrings[emu.x[1]] ?? ""
            emu.x[0] = UInt64(str.utf8.count)
        })

        // JNIEnv->GetStringUTFChars (slot 169)
        memory.writeUInt64(at: envTableAddr &+ 169 * 8, value: registerTrap { [weak self] emu in
            guard let self else { return }
            let str = self.jniStrings[emu.x[1]] ?? ""
            let isCopyPtr = emu.x[2]
            if isCopyPtr != 0 { emu.memory.writeUInt8(at: isCopyPtr, value: 1) }
            emu.x[0] = emu.memory.writeCString(str)
        })

        // JNIEnv->ReleaseStringUTFChars (slot 170)
        memory.writeUInt64(at: envTableAddr &+ 170 * 8, value: registerTrap { _ in })

        // JNIEnv->ThrowNew (slot 14)
        memory.writeUInt64(at: envTableAddr &+ 14 * 8, value: registerTrap { [weak self] emu in
            let msg = emu.memory.readCString(at: emu.x[2])
            self?.bridge?.log(level: .error, tag: "JNI", message: "ThrowNew: \(msg)")
            emu.x[0] = 0
        })

        // JNIEnv->FatalError (slot 18, offset 144)
        memory.writeUInt64(at: envTableAddr &+ 18 * 8, value: registerTrap { [weak self] emu in
            let msg = emu.memory.readCString(at: emu.x[1])
            self?.bridge?.log(level: .error, tag: "JNI", message: "FatalError: \(msg)")
        })

        // JNIEnv->GetJavaVM (slot 219, offset 1752)
        memory.writeUInt64(at: envTableAddr &+ 219 * 8, value: registerTrap { [weak self] emu in
            guard let self else { return }
            let outVMPtr = emu.x[1]
            if outVMPtr != 0 {
                emu.memory.writeUInt64(at: outVMPtr, value: self.javaVMPtr)
            }
            emu.x[0] = 0 // JNI_OK
        })

        // JNIEnv->ExceptionCheck (slot 228)
        memory.writeUInt64(at: envTableAddr &+ 228 * 8, value: registerTrap { emu in
            emu.x[0] = 0
        })

        // JNIEnv->RegisterNatives (slot 215)
        memory.writeUInt64(at: envTableAddr &+ 215 * 8, value: registerTrap { [weak self] emu in
            guard let self else { return }
            let clsHandle = emu.x[1]
            let methodsPtr = emu.x[2]
            let count = Int(Int32(truncatingIfNeeded: emu.x[3]))
            let rawCls = self.jniClasses[clsHandle] ?? "Unknown"
            let javaCls = DEXFile.javaNameToDescriptor(rawCls.replacingOccurrences(of: "/", with: "."))

            for i in 0..<max(0, min(count, 2048)) {
                let entryAddr = methodsPtr &+ UInt64(i * 24)
                let namePtr = emu.memory.readUInt64(at: entryAddr)
                let sigPtr = emu.memory.readUInt64(at: entryAddr &+ 8)
                let fnPtr = emu.memory.readUInt64(at: entryAddr &+ 16)
                let mName = emu.memory.readCString(at: namePtr)
                let mSig = emu.memory.readCString(at: sigPtr)
                let key = "\(javaCls).\(mName)\(mSig)"
                self.registeredNatives[key] = fnPtr
                self.bridge?.log(
                    level: .info,
                    tag: "JNI",
                    message: String(format: "RegisterNatives: %@ -> 0x%llX", key, fnPtr)
                )
            }
            emu.x[0] = 0 // JNI_OK
        })
    }

    // MARK: - ELF64 Loading & Relocation

    /// Resolves and loads a `.so` library from the active APK (`lib/arm64-v8a/...`) or raw ELF64 data.
    @discardableResult
    public func loadLibrary(named nameOrPath: String, runJNIOnLoad: Bool = true) -> LoadedELFModule? {
        let shortName = normalizeLibName(nameOrPath)
        if let existing = loadedModules[shortName] {
            return existing
        }

        guard let archive = apkArchive else { return nil }
        let candidatePaths = [
            nameOrPath,
            "lib/arm64-v8a/\(shortName)",
            "lib/arm64-v8a/lib\(shortName).so"
        ]
        guard let foundPath = candidatePaths.first(where: { archive.contains($0) }),
              let elfData = try? archive.extract(foundPath, verifyCRC: false),
              let image = try? ELF64Image(path: foundPath, data: elfData) else {
            bridge?.log(level: .warning, tag: "ELF64Loader", message: "Native library not found in APK arm64-v8a: \(nameOrPath)")
            return nil
        }
        return loadELFImage(image, shortName: shortName, runJNIOnLoad: runJNIOnLoad)
    }

    /// Maps an `ELF64Image` into `VirtualMemory`, applies relocations, optionally runs `JNI_OnLoad`, and caches exports.
    @discardableResult
    public func loadELFImage(_ image: ELF64Image, shortName: String? = nil, runJNIOnLoad: Bool = true) -> LoadedELFModule? {
        let libName = shortName ?? normalizeLibName(image.path)
        if let existing = loadedModules[libName] {
            return existing
        }
        guard image.isAArch64 else {
            bridge?.log(level: .warning, tag: "ELF64Loader", message: "Skipping non-ARM64 ELF \(libName) (\(image.architectureName))")
            return nil
        }

        // Load APK-bundled DT_NEEDED dependencies first (skipping Android system libraries provided by HLE).
        for dep in image.neededLibraries {
            if !isSystemAndroidLibrary(dep) && loadedModules[dep] == nil {
                _ = loadLibrary(named: dep, runJNIOnLoad: false)
            }
        }

        let base = nextLoadBase
        let span = max(UInt64(0x1_0000), (image.virtualSpan + 0xFFFF) & ~UInt64(0xFFFF))
        nextLoadBase = base &+ span &+ 0x1_0000

        // 1. Map PT_LOAD segments into VirtualMemory
        for ph in image.programHeaders where ph.isLoad {
            let fileOff = Int(ph.offset)
            let fileLen = Int(ph.filesz)
            if fileLen > 0 && fileOff >= 0 && fileOff + fileLen <= image.rawData.count {
                let segData = image.rawData.subdata(in: fileOff..<(fileOff + fileLen))
                memory.writeData(at: base &+ ph.vaddr, data: segData)
            }
        }

        // 2. Collect exported symbols
        var exports: [String: UInt64] = [:]
        for sym in image.exportedSymbols {
            exports[sym.name] = base &+ sym.value
        }

        // 3. Apply DT_RELR packed relative relocations
        for relrOff in image.relrRelocations {
            let targetAddr = base &+ relrOff
            let existing = memory.readUInt64(at: targetAddr)
            memory.writeUInt64(at: targetAddr, value: base &+ existing)
        }

        // 4. Apply RELA & JMPREL relocations
        var unresolved: [String] = []
        for rel in image.relocations {
            let patchAddr = base &+ rel.offset
            switch rel.type {
            case Self.rAArch64Relative:
                let val = UInt64(bitPattern: Int64(bitPattern: base) &+ rel.addend)
                memory.writeUInt64(at: patchAddr, value: val)

            case Self.rAArch64GlobDat, Self.rAArch64JumpSlot, Self.rAArch64Abs64:
                guard rel.symbolIndex < image.symbols.count else { continue }
                let sym = image.symbols[rel.symbolIndex]
                let resolvedAddr: UInt64
                if sym.isExported {
                    resolvedAddr = UInt64(bitPattern: Int64(bitPattern: base &+ sym.value) &+ rel.addend)
                } else if let loadedAddr = lookupExportAcrossModules(sym.name) {
                    resolvedAddr = UInt64(bitPattern: Int64(bitPattern: loadedAddr) &+ rel.addend)
                } else {
                    resolvedAddr = resolveBionicHLESymbol(sym.name, trackMissing: &unresolved)
                }
                memory.writeUInt64(at: patchAddr, value: resolvedAddr)

            default:
                break
            }
        }

        let module = LoadedELFModule(
            name: libName,
            baseAddress: base,
            image: image,
            exports: exports,
            unresolvedImports: unresolved
        )
        loadedModules[libName] = module
        let handle = nextModuleHandle
        nextModuleHandle &+= 1
        moduleHandles[handle] = module

        bridge?.log(
            level: .info,
            tag: "ELF64Loader",
            message: String(
                format: "Loaded %@ at 0x%llX (%d exports, %d relocs, 16KiB=%@)",
                libName,
                base,
                exports.count,
                image.relocations.count + image.relrRelocations.count,
                image.pageReport16K.is16KClean ? "clean" : "\(image.pageReport16K.conflictingRWXPages) RWX overlap"
            )
        )

        // 5. Execute JNI_OnLoad(JavaVM*, void*) when loaded via System.load/loadLibrary (not POSIX dlopen)
        if runJNIOnLoad, let jniOnLoadAddr = exports["JNI_OnLoad"] {
            bridge?.log(level: .info, tag: "JNI", message: String(format: "Executing %@!JNI_OnLoad at 0x%llX", libName, jniOnLoadAddr))
            let ver = emulator.call(address: jniOnLoadAddr, arguments: [javaVMPtr, 0], maxSteps: 500_000)
            bridge?.log(level: .info, tag: "JNI", message: String(format: "%@!JNI_OnLoad returned 0x%llX (%d ARM64 insns)", libName, ver, emulator.executedInstructions))
        }

        return module
    }

    /// Invokes a native JNI method registered via `RegisterNatives` or exported with `Java_<pkg>_<cls>_<method>`.
    public func invokeNative(
        className: String,
        methodName: String,
        descriptor: String,
        arguments: [DalvikValue],
        isStatic: Bool = false
    ) -> DalvikValue? {
        let key = "\(className).\(methodName)\(descriptor)"
        let fnAddr: UInt64
        if let registered = registeredNatives[key] {
            fnAddr = registered
        } else {
            let mangled = jniMangledName(className: className, methodName: methodName)
            guard let exported = lookupExportAcrossModules(mangled) else {
                return nil
            }
            fnAddr = exported
        }

        // Marshal Dalvik arguments to AArch64 JNI calling convention:
        // Instance: X0=JNIEnv*, X1=this, X2..X7=args
        // Static:   X0=JNIEnv*, X1=jclass, X2..X7=args
        var nativeArgs: [UInt64] = [jniEnvPtr]
        if isStatic {
            let clsHandle = nextJNIHandle
            nextJNIHandle &+= 1
            jniClasses[clsHandle] = DEXFile.descriptorToJavaName(className).replacingOccurrences(of: ".", with: "/")
            nativeArgs.append(clsHandle)
        } else if arguments.isEmpty {
            nativeArgs.append(0)
        }

        for arg in arguments {
            guard nativeArgs.count < 8 else { break }
            switch arg {
            case .int(let v): nativeArgs.append(UInt64(bitPattern: Int64(v)))
            case .long(let v): nativeArgs.append(UInt64(bitPattern: v))
            case .string(let s):
                let h = nextJNIHandle
                nextJNIHandle &+= 1
                jniStrings[h] = s
                nativeArgs.append(h)
            default:
                nativeArgs.append(0)
            }
        }

        let rawReturn = emulator.call(address: fnAddr, arguments: nativeArgs, maxSteps: 1_000_000)
        guard let paren = descriptor.lastIndex(of: ")") else { return .void }
        let retType = descriptor[descriptor.index(after: paren)...]
        switch retType.first {
        case "V": return .void
        case "I", "Z", "B", "S", "C": return .int(Int32(truncatingIfNeeded: rawReturn))
        case "J": return .long(Int64(bitPattern: rawReturn))
        case "L":
            if retType == "Ljava/lang/String;", let str = jniStrings[rawReturn] {
                return .string(str)
            }
            return .null
        default:
            return .int(Int32(truncatingIfNeeded: rawReturn))
        }
    }

    // MARK: - Bionic libc / liblog / libdl HLE Shims

    internal func resolveBionicHLESymbol(_ name: String, trackMissing: inout [String]) -> UInt64 {
        if let cached = symbolStubAddresses[name] {
            return cached
        }

        let stubAddr: UInt64
        switch name {
        case "__android_log_print":
            stubAddr = registerTrap { [weak self] emu in
                let prio = Int(emu.x[0])
                let tag = emu.memory.readCString(at: emu.x[1])
                let fmt = emu.memory.readCString(at: emu.x[2])
                let formatted = Self.formatSimplePrintf(fmt: fmt, args: [emu.x[3], emu.x[4], emu.x[5], emu.x[6]], memory: emu.memory)
                self?.bridge?.log(level: Self.androidPriorityToLogLevel(prio), tag: tag.isEmpty ? "Native" : tag, message: formatted)
                emu.x[0] = UInt64(formatted.utf8.count)
            }

        case "__android_log_write":
            stubAddr = registerTrap { [weak self] emu in
                let prio = Int(emu.x[0])
                let tag = emu.memory.readCString(at: emu.x[1])
                let msg = emu.memory.readCString(at: emu.x[2])
                self?.bridge?.log(level: Self.androidPriorityToLogLevel(prio), tag: tag.isEmpty ? "Native" : tag, message: msg)
                emu.x[0] = UInt64(msg.utf8.count)
            }

        case "malloc", "_Znwm", "_Znam":
            stubAddr = registerTrap { emu in
                let size = Int(min(emu.x[0], 64 * 1024 * 1024))
                emu.x[0] = emu.memory.allocateHeap(size: size)
            }

        case "calloc":
            stubAddr = registerTrap { emu in
                let total = Int(min(emu.x[0] &* emu.x[1], 64 * 1024 * 1024))
                emu.x[0] = emu.memory.allocateHeap(size: total)
            }

        case "realloc":
            stubAddr = registerTrap { emu in
                let oldPtr = emu.x[0]
                let newSize = Int(min(emu.x[1], 64 * 1024 * 1024))
                let newPtr = emu.memory.allocateHeap(size: newSize)
                if oldPtr != 0 && newSize > 0 {
                    let copied = emu.memory.readBytes(at: oldPtr, count: newSize)
                    emu.memory.writeBytes(at: newPtr, bytes: copied)
                }
                emu.x[0] = newPtr
            }

        case "posix_memalign":
            stubAddr = registerTrap { emu in
                let outPtrAddr = emu.x[0]
                let rawAlign = max(UInt64(16), min(emu.x[1], 65_536))
                let size = Int(min(emu.x[2], 64 * 1024 * 1024))
                let ptr = emu.memory.allocateHeap(size: size, alignment: rawAlign)
                if outPtrAddr != 0 {
                    emu.memory.writeUInt64(at: outPtrAddr, value: ptr)
                }
                emu.x[0] = 0
            }

        case "aligned_alloc", "memalign":
            stubAddr = registerTrap { emu in
                let rawAlign = max(UInt64(16), min(emu.x[0], 65_536))
                let size = Int(min(emu.x[1], 64 * 1024 * 1024))
                emu.x[0] = emu.memory.allocateHeap(size: size, alignment: rawAlign)
            }

        case "mmap", "mmap64":
            stubAddr = registerTrap { emu in
                let size = max(4096, Int(min(emu.x[1], 64 * 1024 * 1024)))
                emu.x[0] = emu.memory.allocateHeap(size: size, alignment: 4096)
            }

        case "munmap", "mprotect", "madvise":
            stubAddr = registerTrap { emu in emu.x[0] = 0 }

        case "free", "_ZdlPv", "_ZdaPv":
            stubAddr = registerTrap { _ in }

        case "memcpy", "memmove", "__memcpy_chk":
            stubAddr = registerTrap { emu in
                let dst = emu.x[0], src = emu.x[1], len = Int(min(emu.x[2], 32 * 1024 * 1024))
                let data = emu.memory.readBytes(at: src, count: len)
                emu.memory.writeBytes(at: dst, bytes: data)
                emu.x[0] = dst
            }

        case "memset", "__memset_chk":
            stubAddr = registerTrap { emu in
                let dst = emu.x[0], val = UInt8(emu.x[1] & 0xFF), len = Int(min(emu.x[2], 32 * 1024 * 1024))
                emu.memory.writeBytes(at: dst, bytes: [UInt8](repeating: val, count: len))
                emu.x[0] = dst
            }

        case "memcmp":
            stubAddr = registerTrap { emu in
                let len = Int(min(emu.x[2], 1024 * 1024))
                let a = emu.memory.readBytes(at: emu.x[0], count: len)
                let b = emu.memory.readBytes(at: emu.x[1], count: len)
                var diff: Int64 = 0
                for i in 0..<len {
                    if a[i] != b[i] {
                        diff = Int64(a[i]) - Int64(b[i])
                        break
                    }
                }
                emu.x[0] = UInt64(bitPattern: diff)
            }

        case "strlen":
            stubAddr = registerTrap { emu in
                emu.x[0] = UInt64(emu.memory.readCString(at: emu.x[0]).utf8.count)
            }

        case "strnlen":
            stubAddr = registerTrap { emu in
                let maxLen = Int(min(emu.x[1], 65_536))
                emu.x[0] = UInt64(emu.memory.readCString(at: emu.x[0], maxLength: maxLen).utf8.count)
            }

        case "strcmp":
            stubAddr = registerTrap { emu in
                let a = emu.memory.readCString(at: emu.x[0])
                let b = emu.memory.readCString(at: emu.x[1])
                emu.x[0] = a == b ? 0 : (a < b ? UInt64(bitPattern: -1) : 1)
            }

        case "strncmp":
            stubAddr = registerTrap { emu in
                let n = Int(emu.x[2])
                let a = String(emu.memory.readCString(at: emu.x[0]).prefix(n))
                let b = String(emu.memory.readCString(at: emu.x[1]).prefix(n))
                emu.x[0] = a == b ? 0 : (a < b ? UInt64(bitPattern: -1) : 1)
            }

        case "strcpy", "strncpy", "__strcpy_chk", "__strncpy_chk":
            stubAddr = registerTrap { emu in
                let dst = emu.x[0]
                let src = emu.memory.readCString(at: emu.x[1])
                var bytes = Array(src.utf8)
                bytes.append(0)
                emu.memory.writeBytes(at: dst, bytes: bytes)
                emu.x[0] = dst
            }

        case "strcat", "strncat", "__strcat_chk":
            stubAddr = registerTrap { emu in
                let dst = emu.x[0]
                let existing = emu.memory.readCString(at: dst)
                let extra = emu.memory.readCString(at: emu.x[1])
                var bytes = Array((existing + extra).utf8)
                bytes.append(0)
                emu.memory.writeBytes(at: dst, bytes: bytes)
                emu.x[0] = dst
            }

        case "strdup":
            stubAddr = registerTrap { emu in
                let s = emu.memory.readCString(at: emu.x[0])
                emu.x[0] = emu.memory.writeCString(s)
            }

        case "strchr":
            stubAddr = registerTrap { emu in
                let base = emu.x[0]
                let target = UInt8(emu.x[1] & 0xFF)
                let s = emu.memory.readCString(at: base)
                let bytes = Array(s.utf8)
                if let idx = bytes.firstIndex(of: target) {
                    emu.x[0] = base &+ UInt64(idx)
                } else {
                    emu.x[0] = 0
                }
            }

        case "strrchr":
            stubAddr = registerTrap { emu in
                let base = emu.x[0]
                let target = UInt8(emu.x[1] & 0xFF)
                let s = emu.memory.readCString(at: base)
                let bytes = Array(s.utf8)
                if let idx = bytes.lastIndex(of: target) {
                    emu.x[0] = base &+ UInt64(idx)
                } else {
                    emu.x[0] = 0
                }
            }

        case "snprintf":
            stubAddr = registerTrap { emu in
                let dst = emu.x[0]
                let cap = Int(min(emu.x[1], 65_536))
                let fmt = emu.memory.readCString(at: emu.x[2])
                let formatted = Self.formatSimplePrintf(fmt: fmt, args: [emu.x[3], emu.x[4], emu.x[5], emu.x[6]], memory: emu.memory)
                var outBytes = Array(formatted.utf8)
                if cap > 0 {
                    let keep = min(outBytes.count, cap - 1)
                    outBytes = Array(outBytes.prefix(keep)) + [0]
                    emu.memory.writeBytes(at: dst, bytes: outBytes)
                }
                emu.x[0] = UInt64(formatted.utf8.count)
            }

        case "sprintf":
            stubAddr = registerTrap { emu in
                let dst = emu.x[0]
                let fmt = emu.memory.readCString(at: emu.x[1])
                let formatted = Self.formatSimplePrintf(fmt: fmt, args: [emu.x[2], emu.x[3], emu.x[4], emu.x[5]], memory: emu.memory)
                var outBytes = Array(formatted.utf8)
                outBytes.append(0)
                emu.memory.writeBytes(at: dst, bytes: outBytes)
                emu.x[0] = UInt64(formatted.utf8.count)
            }

        case "getenv":
            stubAddr = registerTrap { emu in emu.x[0] = 0 }

        case "access":
            stubAddr = registerTrap { emu in emu.x[0] = 0 }

        case "open", "openat":
            stubAddr = registerTrap { emu in emu.x[0] = UInt64(bitPattern: -1) }

        case "close", "sched_yield", "usleep", "nanosleep", "sigaction", "prctl", "dl_iterate_phdr":
            stubAddr = registerTrap { emu in emu.x[0] = 0 }

        case "__errno":
            stubAddr = registerTrap { [weak self] emu in
                emu.x[0] = self?.errnoAddr ?? 0
            }

        case "android_get_device_api_level":
            stubAddr = registerTrap { emu in emu.x[0] = 34 }

        case "__system_property_get":
            stubAddr = registerTrap { emu in
                let propName = emu.memory.readCString(at: emu.x[0])
                let dst = emu.x[1]
                let val: String
                switch propName {
                case "ro.build.version.sdk": val = "34"
                case "ro.build.version.release": val = "14"
                case "ro.product.cpu.abi", "ro.product.cpu.abilist": val = "arm64-v8a"
                case "ro.product.model", "ro.hardware", "ro.product.brand", "ro.product.manufacturer": val = "DalvikBox"
                default: val = ""
                }
                if dst != 0 {
                    var bytes = Array(val.utf8)
                    bytes.append(0)
                    emu.memory.writeBytes(at: dst, bytes: bytes)
                }
                emu.x[0] = UInt64(val.utf8.count)
            }

        case "getpid", "gettid":
            stubAddr = registerTrap { emu in emu.x[0] = 1000 }

        case "getpagesize":
            stubAddr = registerTrap { emu in emu.x[0] = 4096 }

        case "getauxval":
            stubAddr = registerTrap { emu in
                // AT_PAGESZ (6) -> 4096
                emu.x[0] = (emu.x[0] == 6) ? 4096 : 0
            }

        case "sysconf":
            stubAddr = registerTrap { emu in
                // _SC_PAGESIZE / _SC_NPROCESSORS_ONLN
                let sc = emu.x[0]
                emu.x[0] = (sc == 39 || sc == 30) ? 4096 : 4
            }

        case "clock_gettime":
            stubAddr = registerTrap { emu in
                let tpPtr = emu.x[1]
                if tpPtr != 0 {
                    let now = Date().timeIntervalSince1970
                    let sec = Int64(now)
                    let nsec = Int64((now - Double(sec)) * 1_000_000_000.0)
                    emu.memory.writeUInt64(at: tpPtr, value: UInt64(bitPattern: sec))
                    emu.memory.writeUInt64(at: tpPtr &+ 8, value: UInt64(bitPattern: max(0, nsec)))
                }
                emu.x[0] = 0
            }

        case "gettimeofday":
            stubAddr = registerTrap { emu in
                let tvPtr = emu.x[0]
                if tvPtr != 0 {
                    let now = Date().timeIntervalSince1970
                    let sec = Int64(now)
                    let usec = Int64((now - Double(sec)) * 1_000_000.0)
                    emu.memory.writeUInt64(at: tvPtr, value: UInt64(bitPattern: sec))
                    emu.memory.writeUInt64(at: tvPtr &+ 8, value: UInt64(bitPattern: max(0, usec)))
                }
                emu.x[0] = 0
            }

        case "__cxa_guard_acquire":
            stubAddr = registerTrap { emu in
                let guardPtr = emu.x[0]
                let alreadyInit = (guardPtr != 0) && (emu.memory.readUInt8(at: guardPtr) != 0)
                emu.x[0] = alreadyInit ? 0 : 1
            }

        case "__cxa_guard_release":
            stubAddr = registerTrap { emu in
                let guardPtr = emu.x[0]
                if guardPtr != 0 {
                    emu.memory.writeUInt8(at: guardPtr, value: 1)
                }
                emu.x[0] = 0
            }

        case "__cxa_guard_abort":
            stubAddr = registerTrap { _ in }

        case "pthread_once":
            stubAddr = registerTrap { emu in
                let oncePtr = emu.x[0]
                let initFn = emu.x[1]
                if oncePtr != 0 && emu.memory.readUInt32(at: oncePtr) == 0 {
                    emu.memory.writeUInt32(at: oncePtr, value: 1)
                    if initFn != 0 {
                        emu.call(address: initFn, maxSteps: 200_000)
                    }
                }
                emu.x[0] = 0
            }

        case "pthread_self":
            stubAddr = registerTrap { emu in emu.x[0] = 1 }

        case "pthread_equal":
            stubAddr = registerTrap { emu in emu.x[0] = (emu.x[0] == emu.x[1]) ? 1 : 0 }

        case "syscall":
            stubAddr = registerTrap { emu in
                let num = emu.x[0]
                switch num {
                case 172, 178: // SYS_getpid, SYS_gettid
                    emu.x[0] = 1000
                default:
                    emu.x[0] = 0
                }
            }

        case "ALooper_forThread", "ALooper_prepare", "ALooper_acquire", "ALooper_release",
             "ALooper_addFd", "ALooper_removeFd", "ALooper_wake", "ALooper_pollAll", "ALooper_pollOnce":
            stubAddr = registerTrap { emu in emu.x[0] = 0 }

        case "vsnprintf":
            stubAddr = registerTrap { emu in
                let dst = emu.x[0]
                let cap = Int(min(emu.x[1], 65_536))
                let fmt = emu.memory.readCString(at: emu.x[2])
                var outBytes = Array(fmt.utf8)
                if cap > 0 && dst != 0 {
                    let keep = min(outBytes.count, cap - 1)
                    outBytes = Array(outBytes.prefix(keep)) + [0]
                    emu.memory.writeBytes(at: dst, bytes: outBytes)
                }
                emu.x[0] = UInt64(fmt.utf8.count)
            }

        case "puts":
            stubAddr = registerTrap { [weak self] emu in
                let msg = emu.memory.readCString(at: emu.x[0])
                self?.bridge?.log(level: .info, tag: "NativeStdout", message: msg)
                emu.x[0] = UInt64(msg.utf8.count)
            }

        case "fopen":
            stubAddr = registerTrap { emu in emu.x[0] = 0 }

        case "fclose", "fputc", "fwrite", "__register_atfork", "__stack_chk_fail":
            stubAddr = registerTrap { emu in emu.x[0] = 0 }

        case "pthread_mutex_init", "pthread_mutex_lock", "pthread_mutex_trylock", "pthread_mutex_unlock", "pthread_mutex_destroy",
             "pthread_mutexattr_init", "pthread_mutexattr_settype", "pthread_mutexattr_destroy",
             "pthread_rwlock_init", "pthread_rwlock_rdlock", "pthread_rwlock_wrlock",
             "pthread_rwlock_tryrdlock", "pthread_rwlock_trywrlock", "pthread_rwlock_unlock", "pthread_rwlock_destroy",
             "pthread_cond_init", "pthread_cond_destroy", "pthread_cond_signal", "pthread_cond_broadcast",
             "pthread_cond_wait", "pthread_cond_timedwait",
             "pthread_attr_init", "pthread_attr_destroy", "pthread_attr_setdetachstate", "pthread_attr_setstacksize",
             "pthread_setname_np", "__cxa_atexit", "__cxa_finalize":
            stubAddr = registerTrap { emu in emu.x[0] = 0 }

        case "pthread_key_create":
            stubAddr = registerTrap { [weak self] emu in
                guard let self else { return }
                let key = self.nextPthreadKey
                self.nextPthreadKey &+= 1
                if emu.x[0] != 0 { emu.memory.writeUInt32(at: emu.x[0], value: UInt32(key)) }
                emu.x[0] = 0
            }

        case "pthread_setspecific":
            stubAddr = registerTrap { [weak self] emu in
                self?.pthreadSpecific[emu.x[0]] = emu.x[1]
                emu.x[0] = 0
            }

        case "pthread_getspecific":
            stubAddr = registerTrap { [weak self] emu in
                emu.x[0] = self?.pthreadSpecific[emu.x[0]] ?? 0
            }

        case "dlopen":
            stubAddr = registerTrap { [weak self] emu in
                guard let self else { return }
                let path = emu.memory.readCString(at: emu.x[0])
                self.bridge?.log(level: .info, tag: "libdl", message: "dlopen(\"\(path)\")")
                if let mod = self.loadLibrary(named: path, runJNIOnLoad: false),
                   let pair = self.moduleHandles.first(where: { $0.value.name == mod.name }) {
                    emu.x[0] = pair.key
                } else {
                    emu.x[0] = 0
                }
            }

        case "dlsym":
            stubAddr = registerTrap { [weak self] emu in
                guard let self else { return }
                let handle = emu.x[0]
                let sym = emu.memory.readCString(at: emu.x[1])
                if let mod = self.moduleHandles[handle], let addr = mod.exports[sym] {
                    emu.x[0] = addr
                } else if let addr = self.lookupExportAcrossModules(sym) {
                    emu.x[0] = addr
                } else {
                    var ignored: [String] = []
                    emu.x[0] = self.resolveBionicHLESymbol(sym, trackMissing: &ignored)
                }
            }

        case "dlclose", "dlerror":
            stubAddr = registerTrap { emu in emu.x[0] = 0 }

        default:
            trackMissing.append(name)
            stubAddr = registerTrap { [weak self] emu in
                guard let self else { return }
                if !self.missingNativeSymbols.contains(name) {
                    self.missingNativeSymbols.insert(name)
                    self.bridge?.log(level: .warning, tag: "BionicHLE", message: "Unimplemented native symbol stubbed: \(name)")
                }
                emu.x[0] = 0
            }
        }

        symbolStubAddresses[name] = stubAddr
        return stubAddr
    }

    private func handleLinuxSyscall(number: UInt64, emu: ARM64Emulator) {
        switch number {
        case 64: // write(fd, buf, count)
            let len = Int(min(emu.x[2], 1024))
            let text = String(decoding: emu.memory.readBytes(at: emu.x[1], count: len), as: UTF8.self)
            bridge?.log(level: .info, tag: "LinuxSys", message: text.trimmingCharacters(in: .newlines))
            emu.x[0] = emu.x[2]
        case 172, 178: // getpid, gettid
            emu.x[0] = 1000
        case 222: // mmap
            let size = Int(min(emu.x[1], 64 * 1024 * 1024))
            emu.x[0] = emu.memory.allocateHeap(size: size, alignment: 4096)
        case 215: // munmap
            emu.x[0] = 0
        default:
            bridge?.log(level: .warning, tag: "LinuxSys", message: "Stubbed Linux ARM64 syscall #\(number)")
            emu.x[0] = 0
        }
    }

    // MARK: - Helpers

    private func lookupExportAcrossModules(_ symbolName: String) -> UInt64? {
        for (_, mod) in loadedModules {
            if let addr = mod.exports[symbolName] {
                return addr
            }
        }
        return nil
    }

    private func normalizeLibName(_ raw: String) -> String {
        let base = raw.components(separatedBy: "/").last ?? raw
        if base.hasSuffix(".so") { return base }
        return base.hasPrefix("lib") ? "\(base).so" : "lib\(base).so"
    }

    private func isSystemAndroidLibrary(_ name: String) -> Bool {
        let systemLibs: Set<String> = [
            "libc.so", "libm.so", "libdl.so", "liblog.so", "libz.so",
            "libandroid.so", "libEGL.so", "libGLESv1_CM.so", "libGLESv2.so", "libGLESv3.so",
            "libOpenSLES.so", "libaaudio.so", "libjnigraphics.so", "libstdc++.so", "libc++_shared.so",
            "libvulkan.so", "libmediandk.so", "libcamera2ndk.so"
        ]
        return systemLibs.contains(name)
    }

    private func jniMangledName(className: String, methodName: String) -> String {
        let dotted = DEXFile.descriptorToJavaName(className)
            .replacingOccurrences(of: "_", with: "_1")
            .replacingOccurrences(of: ".", with: "_")
        let cleanMethod = methodName.replacingOccurrences(of: "_", with: "_1")
        return "Java_\(dotted)_\(cleanMethod)"
    }

    private static func androidPriorityToLogLevel(_ prio: Int) -> LogLevel {
        switch prio {
        case 2: return .verbose
        case 3: return .debug
        case 4: return .info
        case 5: return .warning
        case 6, 7: return .error
        default: return .info
        }
    }

    private static func formatSimplePrintf(fmt: String, args: [UInt64], memory: VirtualMemory) -> String {
        var out = ""
        var argIdx = 0
        var i = fmt.startIndex
        while i < fmt.endIndex {
            if fmt[i] == "%", fmt.index(after: i) < fmt.endIndex {
                let next = fmt.index(after: i)
                let spec = fmt[next]
                let val = argIdx < args.count ? args[argIdx] : 0
                switch spec {
                case "s":
                    out += memory.readCString(at: val)
                    argIdx += 1
                    i = fmt.index(after: next)
                    continue
                case "d", "i":
                    out += String(Int32(truncatingIfNeeded: val))
                    argIdx += 1
                    i = fmt.index(after: next)
                    continue
                case "u":
                    out += String(UInt32(truncatingIfNeeded: val))
                    argIdx += 1
                    i = fmt.index(after: next)
                    continue
                case "x", "X", "p":
                    out += String(format: "0x%llX", val)
                    argIdx += 1
                    i = fmt.index(after: next)
                    continue
                case "%":
                    out.append("%")
                    i = fmt.index(after: next)
                    continue
                default:
                    break
                }
            }
            out.append(fmt[i])
            i = fmt.index(after: i)
        }
        return out
    }
}
