import Foundation

/// Runtime value stored in a Dalvik register, object field, or array element.
public enum DalvikValue: CustomStringConvertible {
    case void
    case null
    case int(Int32)
    case long(Int64)
    case float(Float)
    case double(Double)
    case string(String)
    case object(DalvikObject)
    case array(DalvikArray)

    public var asInt: Int32 {
        switch self {
        case .int(let v): return v
        case .long(let v): return Int32(truncatingIfNeeded: v)
        case .float(let v): return Int32(v)
        case .double(let v): return Int32(v)
        default: return 0
        }
    }

    public var asLong: Int64 {
        switch self {
        case .long(let v): return v
        case .int(let v): return Int64(v)
        case .float(let v): return Int64(v)
        case .double(let v): return Int64(v)
        default: return 0
        }
    }

    public var asFloat: Float {
        switch self {
        case .float(let v): return v
        case .int(let v): return Float(bitPattern: UInt32(bitPattern: v))
        case .double(let v): return Float(v)
        default: return 0
        }
    }

    public var asDouble: Double {
        switch self {
        case .double(let v): return v
        case .long(let v): return Double(bitPattern: UInt64(bitPattern: v))
        case .float(let v): return Double(v)
        default: return 0
        }
    }

    public var asString: String {
        switch self {
        case .void: return "void"
        case .null: return "null"
        case .int(let v): return String(v)
        case .long(let v): return String(v)
        case .float(let v): return String(v)
        case .double(let v): return String(v)
        case .string(let s): return s
        case .object(let obj):
            if let text = obj.nativeAttachment as? String {
                return text
            }
            if let sb = obj.nativeAttachment as? StringBuilderBox {
                return sb.buffer
            }
            return "\(obj.className)@\(ObjectIdentifier(obj).hashValue & 0xFFFF)"
        case .array(let arr):
            return "\(arr.elementType)[\(arr.elements.count)]"
        }
    }

    public var isNull: Bool {
        if case .null = self { return true }
        return false
    }

    public var description: String { asString }
}

/// Mutable backing box for `java.lang.StringBuilder`.
public final class StringBuilderBox {
    public var buffer: String = ""
    public init(_ initial: String = "") {
        self.buffer = initial
    }
}

/// Heap-allocated Dalvik object instance.
public final class DalvikObject {
    public let className: String
    public var fields: [String: DalvikValue] = [:]
    public var nativeAttachment: AnyObject?

    public init(className: String, nativeAttachment: AnyObject? = nil) {
        self.className = className
        self.nativeAttachment = nativeAttachment
    }
}

/// Heap-allocated Dalvik array instance.
public final class DalvikArray {
    public let elementType: String
    public var elements: [DalvikValue]

    public init(elementType: String, length: Int) {
        self.elementType = elementType
        let defaultVal: DalvikValue = switch elementType {
        case "I", "B", "S", "C", "Z": .int(0)
        case "J": .long(0)
        case "F": .float(0)
        case "D": .double(0)
        default: .null
        }
        self.elements = Array(repeating: defaultVal, count: max(0, length))
    }
}

/// Delegate protocol allowing the Android runtime shim to intercept framework & stdlib calls.
public protocol DalvikHostBridge: AnyObject {
    func handleInvoke(
        className: String,
        methodName: String,
        descriptor: String,
        arguments: [DalvikValue],
        vm: DalvikVM
    ) throws -> DalvikValue?

    func resolveStaticField(className: String, fieldName: String) -> DalvikValue?
    func log(level: LogLevel, tag: String, message: String)
}

/// Clean-room pure-Swift Dalvik bytecode interpreter.
/// Runs without JIT compilation so it operates cleanly on non-jailbroken iOS devices.
public final class DalvikVM {
    public let dexFiles: [DEXFile]
    public weak var hostBridge: DalvikHostBridge?
    public var jitEngine: ARM64JITEngine?
    public var nativeRuntime: NativeRuntimeManager?
    public var maxInstructionsPerInvocation: Int = 250_000
    public private(set) var executedInstructionCount: Int = 0

    private var staticFields: [String: DalvikValue] = [:]
    private var initializedClasses: Set<String> = []
    private var classLookup: [String: (DEXFile, DEXClassDef)] = [:]
    private var codeItemCache: [String: DEXCodeItem] = [:]

    public init(
        dexFiles: [DEXFile],
        hostBridge: DalvikHostBridge? = nil,
        jitEngine: ARM64JITEngine? = nil,
        nativeRuntime: NativeRuntimeManager? = nil
    ) {
        self.dexFiles = dexFiles
        self.hostBridge = hostBridge
        self.jitEngine = jitEngine
        self.nativeRuntime = nativeRuntime
        for dex in dexFiles {
            for cls in dex.classes {
                classLookup[cls.className] = (dex, cls)
            }
        }
    }

    public func allocateObject(className: String) -> DalvikObject {
        DalvikObject(className: DEXFile.javaNameToDescriptor(className))
    }

    public func ensureClassInitialized(_ descriptor: String) throws {
        let norm = DEXFile.javaNameToDescriptor(descriptor)
        guard !initializedClasses.contains(norm) else { return }
        initializedClasses.insert(norm)

        if let (dex, cls) = classLookup[norm],
           let clinit = cls.directMethods.first(where: { $0.method.name == "<clinit>" }) {
            _ = try executeMethod(clinit, in: dex, arguments: [])
        }
    }

    /// Invokes a method by class name, method name, and optional descriptor.
    @discardableResult
    public func invoke(
        className: String,
        methodName: String,
        descriptor: String? = nil,
        arguments: [DalvikValue] = [],
        superLookup: Bool = false
    ) throws -> DalvikValue {
        let startClass = DEXFile.javaNameToDescriptor(className)

        // Check DEX class hierarchy first (unless invoking superclass directly).
        var currentClass: String? = startClass
        if superLookup, let (_, cls) = classLookup[startClass] {
            currentClass = cls.superclassName
        }

        while let clsDesc = currentClass {
            if let (dex, cls) = classLookup[clsDesc] {
                if let match = cls.allMethods.first(where: { m in
                    m.method.name == methodName && (descriptor == nil || m.method.descriptor == descriptor)
                }) {
                    if match.hasCode {
                        return try executeMethod(match, in: dex, arguments: arguments)
                    }
                    if match.isNative, let native = nativeRuntime,
                       let nativeResult = native.invokeNative(
                           className: clsDesc,
                           methodName: methodName,
                           descriptor: match.method.descriptor,
                           arguments: arguments,
                           isStatic: match.isStatic
                       ) {
                        return nativeResult
                    }
                }
                currentClass = cls.superclassName
            } else {
                break
            }
        }

        // Also check dynamically registered JNI natives by exact descriptor.
        if let native = nativeRuntime,
           let nativeResult = native.invokeNative(
               className: startClass,
               methodName: methodName,
               descriptor: descriptor ?? "()V",
               arguments: arguments
           ) {
            return nativeResult
        }

        // Delegate to Android/Java host bridge for framework and stdlib classes.
        let bridgeClass = currentClass ?? startClass
        if let bridge = hostBridge {
            let desc = descriptor ?? "()V"
            if let handled = try bridge.handleInvoke(
                className: bridgeClass,
                methodName: methodName,
                descriptor: desc,
                arguments: arguments,
                vm: self
            ) {
                return handled
            }
        }

        // Graceful fallback for common Object/Activity lifecycle stubs.
        if methodName == "<init>" {
            return .void
        }
        hostBridge?.log(
            level: .warning,
            tag: "DalvikVM",
            message: "Unimplemented method stubbed: \(DEXFile.descriptorToJavaName(startClass)).\(methodName)\(descriptor ?? "")"
        )
        return defaultReturnValue(forDescriptor: descriptor)
    }

    private func defaultReturnValue(forDescriptor descriptor: String?) -> DalvikValue {
        guard let descriptor, let parenIdx = descriptor.lastIndex(of: ")") else { return .void }
        let ret = descriptor[descriptor.index(after: parenIdx)...]
        switch ret.first {
        case "V": return .void
        case "I", "Z", "B", "S", "C": return .int(0)
        case "J": return .long(0)
        case "F": return .float(0)
        case "D": return .double(0)
        default: return .null
        }
    }

    private func executeMethod(
        _ method: DEXEncodedMethod,
        in dex: DEXFile,
        arguments: [DalvikValue]
    ) throws -> DalvikValue {
        let code: DEXCodeItem
        if let cached = codeItemCache[method.id] {
            code = cached
        } else if let decoded = dex.codeItem(for: method) {
            codeItemCache[method.id] = decoded
            code = decoded
        } else {
            return .void
        }
        try ensureClassInitialized(method.method.className)

        if let jit = jitEngine,
           method.method.proto.returnType == "I",
           let jitResult = jit.tryExecuteCompiled(
               methodKey: method.id,
               code: code,
               arguments: arguments,
               isStatic: method.isStatic
           ) {
            executedInstructionCount += code.instructions.count
            return jitResult
        }

        var regs = Array(repeating: DalvikValue.int(0), count: max(code.registersSize, 1))
        let argStart = max(0, code.registersSize - code.insSize)
        var regCursor = argStart
        for arg in arguments {
            guard regCursor < regs.count else { break }
            regs[regCursor] = arg
            switch arg {
            case .long, .double:
                regCursor += 2
            default:
                regCursor += 1
            }
        }

        let insns = code.instructions
        var pc = 0
        var lastResult: DalvikValue = .void
        var steps = 0

        while pc < insns.count {
            steps += 1
            executedInstructionCount += 1
            if steps > maxInstructionsPerInvocation {
                throw DalvikError.executionLimitExceeded(maxInstructionsPerInvocation)
            }

            let w0 = insns[pc]
            let op = UInt8(w0 & 0xFF)
            let a4 = Int((w0 >> 8) & 0x0F)
            let b4 = Int((w0 >> 12) & 0x0F)
            let aa = Int((w0 >> 8) & 0xFF)

            switch op {
            case 0x00: // nop (or pseudo-instruction payload skipped if reached)
                pc += 1

            // MARK: Moves
            case 0x01, 0x07: // move, move-object
                regs[a4] = regs[b4]
                pc += 1
            case 0x02, 0x08: // move/from16, move-object/from16
                let src = Int(insns[pc + 1])
                regs[aa] = regs[src]
                pc += 2
            case 0x03, 0x09: // move/16, move-object/16
                let dst = Int(insns[pc + 1])
                let src = Int(insns[pc + 2])
                regs[dst] = regs[src]
                pc += 3
            case 0x04: // move-wide
                regs[a4] = regs[b4]
                pc += 1
            case 0x05: // move-wide/from16
                regs[aa] = regs[Int(insns[pc + 1])]
                pc += 2
            case 0x06: // move-wide/16
                regs[Int(insns[pc + 1])] = regs[Int(insns[pc + 2])]
                pc += 3
            case 0x0A, 0x0B, 0x0C: // move-result*
                regs[aa] = lastResult
                pc += 1
            case 0x0D: // move-exception
                regs[aa] = lastResult
                pc += 1

            // MARK: Returns
            case 0x0E: // return-void
                return .void
            case 0x0F, 0x10, 0x11: // return, return-wide, return-object
                return regs[aa]

            // MARK: Constants
            case 0x12: // const/4 vA, #+B
                let lit = Int32(Int8(bitPattern: UInt8(w0 >> 8)) >> 4)
                regs[a4] = .int(lit)
                pc += 1
            case 0x13: // const/16 vAA, #+BBBB
                let lit = Int32(Int16(bitPattern: insns[pc + 1]))
                regs[aa] = .int(lit)
                pc += 2
            case 0x14: // const vAA, #+BBBBBBBB
                let bits = UInt32(insns[pc + 1]) | (UInt32(insns[pc + 2]) << 16)
                regs[aa] = .int(Int32(bitPattern: bits))
                pc += 3
            case 0x15: // const/high16 vAA, #+BBBB0000
                let bits = UInt32(insns[pc + 1]) << 16
                regs[aa] = .int(Int32(bitPattern: bits))
                pc += 2
            case 0x16: // const-wide/16
                let lit = Int64(Int16(bitPattern: insns[pc + 1]))
                regs[aa] = .long(lit)
                pc += 2
            case 0x17: // const-wide/32
                let bits = UInt32(insns[pc + 1]) | (UInt32(insns[pc + 2]) << 16)
                regs[aa] = .long(Int64(Int32(bitPattern: bits)))
                pc += 3
            case 0x18: // const-wide
                let w1 = UInt64(insns[pc + 1])
                let w2 = UInt64(insns[pc + 2]) << 16
                let w3 = UInt64(insns[pc + 3]) << 32
                let w4 = UInt64(insns[pc + 4]) << 48
                regs[aa] = .long(Int64(bitPattern: w1 | w2 | w3 | w4))
                pc += 5
            case 0x19: // const-wide/high16
                let bits = UInt64(insns[pc + 1]) << 48
                regs[aa] = .long(Int64(bitPattern: bits))
                pc += 2
            case 0x1A: // const-string
                let idx = Int(insns[pc + 1])
                regs[aa] = .string(idx < dex.strings.count ? dex.strings[idx] : "")
                pc += 2
            case 0x1B: // const-string/jumbo
                let idx = Int(UInt32(insns[pc + 1]) | (UInt32(insns[pc + 2]) << 16))
                regs[aa] = .string(idx < dex.strings.count ? dex.strings[idx] : "")
                pc += 3
            case 0x1C: // const-class
                let idx = Int(insns[pc + 1])
                let typeName = idx < dex.types.count ? dex.types[idx] : "Ljava/lang/Object;"
                let clsObj = DalvikObject(className: "Ljava/lang/Class;")
                clsObj.fields["name"] = .string(DEXFile.descriptorToJavaName(typeName))
                regs[aa] = .object(clsObj)
                pc += 2

            // MARK: Monitors, Casts, Allocation
            case 0x1D, 0x1E: // monitor-enter, monitor-exit
                pc += 1
            case 0x1F: // check-cast
                pc += 2
            case 0x20: // instance-of
                let typeIdx = Int(insns[pc + 1])
                let targetType = typeIdx < dex.types.count ? dex.types[typeIdx] : ""
                let matches: Bool
                switch regs[b4] {
                case .object(let obj):
                    matches = isInstanceOf(obj.className, targetType: targetType)
                case .string:
                    matches = targetType == "Ljava/lang/String;" || targetType == "Ljava/lang/CharSequence;" || targetType == "Ljava/lang/Object;"
                default:
                    matches = false
                }
                regs[a4] = .int(matches ? 1 : 0)
                pc += 2
            case 0x21: // array-length
                if case .array(let arr) = regs[b4] {
                    regs[a4] = .int(Int32(arr.elements.count))
                } else {
                    regs[a4] = .int(0)
                }
                pc += 1
            case 0x22: // new-instance
                let typeIdx = Int(insns[pc + 1])
                let typeName = typeIdx < dex.types.count ? dex.types[typeIdx] : "Ljava/lang/Object;"
                try ensureClassInitialized(typeName)
                regs[aa] = .object(DalvikObject(className: typeName))
                pc += 2
            case 0x23: // new-array
                let typeIdx = Int(insns[pc + 1])
                let arrType = typeIdx < dex.types.count ? dex.types[typeIdx] : "[Ljava/lang/Object;"
                let elemType = arrType.hasPrefix("[") ? String(arrType.dropFirst()) : arrType
                let length = Int(regs[b4].asInt)
                regs[a4] = .array(DalvikArray(elementType: elemType, length: length))
                pc += 2
            case 0x24: // filled-new-array
                let typeIdx = Int(insns[pc + 1])
                let arrType = typeIdx < dex.types.count ? dex.types[typeIdx] : "[I"
                let elemType = arrType.hasPrefix("[") ? String(arrType.dropFirst()) : arrType
                let w2 = insns[pc + 2]
                let regIdxs = [Int(w2 & 0xF), Int((w2 >> 4) & 0xF), Int((w2 >> 8) & 0xF), Int((w2 >> 12) & 0xF), a4]
                let arr = DalvikArray(elementType: elemType, length: b4)
                for i in 0..<min(b4, 5) {
                    let r = regIdxs[i]
                    if r < regs.count { arr.elements[i] = regs[r] }
                }
                lastResult = .array(arr)
                pc += 3
            case 0x25: // filled-new-array/range
                let typeIdx = Int(insns[pc + 1])
                let arrType = typeIdx < dex.types.count ? dex.types[typeIdx] : "[I"
                let elemType = arrType.hasPrefix("[") ? String(arrType.dropFirst()) : arrType
                let startReg = Int(insns[pc + 2])
                let arr = DalvikArray(elementType: elemType, length: aa)
                for i in 0..<aa where startReg + i < regs.count {
                    arr.elements[i] = regs[startReg + i]
                }
                lastResult = .array(arr)
                pc += 3
            case 0x26: // fill-array-data
                pc += 3
            case 0x27: // throw
                let msg = regs[aa].asString
                throw DalvikError.runtimeException(className: "java.lang.Throwable", message: msg)

            // MARK: Branches & Comparisons
            case 0x28: // goto
                let delta = Int(Int8(bitPattern: UInt8(aa)))
                pc += delta
            case 0x29: // goto/16
                let delta = Int(Int16(bitPattern: insns[pc + 1]))
                pc += delta
            case 0x2A: // goto/32
                let bits = UInt32(insns[pc + 1]) | (UInt32(insns[pc + 2]) << 16)
                pc += Int(Int32(bitPattern: bits))
            case 0x2B: // packed-switch
                let relOff = Int(Int32(bitPattern: UInt32(insns[pc + 1]) | (UInt32(insns[pc + 2]) << 16)))
                let tablePC = pc + relOff
                if tablePC >= 0 && tablePC + 4 < insns.count && insns[tablePC] == 0x0100 {
                    let size = Int(insns[tablePC + 1])
                    let firstKey = Int32(bitPattern: UInt32(insns[tablePC + 2]) | (UInt32(insns[tablePC + 3]) << 16))
                    let key = regs[aa].asInt
                    let idx = Int(key &- firstKey)
                    if idx >= 0 && idx < size && tablePC + 4 + idx * 2 + 1 < insns.count {
                        let targetOff = Int(Int32(bitPattern: UInt32(insns[tablePC + 4 + idx * 2]) | (UInt32(insns[tablePC + 4 + idx * 2 + 1]) << 16)))
                        pc += targetOff
                    } else {
                        pc += 3
                    }
                } else {
                    pc += 3
                }
            case 0x2C: // sparse-switch
                let relOff = Int(Int32(bitPattern: UInt32(insns[pc + 1]) | (UInt32(insns[pc + 2]) << 16)))
                let tablePC = pc + relOff
                if tablePC >= 0 && tablePC + 2 < insns.count && insns[tablePC] == 0x0200 {
                    let size = Int(insns[tablePC + 1])
                    let key = regs[aa].asInt
                    var matched = false
                    for i in 0..<size {
                        let kOff = tablePC + 2 + i * 2
                        let tOff = tablePC + 2 + size * 2 + i * 2
                        guard tOff + 1 < insns.count else { break }
                        let k = Int32(bitPattern: UInt32(insns[kOff]) | (UInt32(insns[kOff + 1]) << 16))
                        if k == key {
                            let targetOff = Int(Int32(bitPattern: UInt32(insns[tOff]) | (UInt32(insns[tOff + 1]) << 16)))
                            pc += targetOff
                            matched = true
                            break
                        }
                    }
                    if !matched { pc += 3 }
                } else {
                    pc += 3
                }
            case 0x2D, 0x2E: // cmpl-float, cmpg-float
                let bb = Int(insns[pc + 1] & 0xFF)
                let cc = Int((insns[pc + 1] >> 8) & 0xFF)
                let lhs = regs[bb].asFloat
                let rhs = regs[cc].asFloat
                if lhs.isNaN || rhs.isNaN {
                    regs[aa] = .int(op == 0x2D ? -1 : 1)
                } else if lhs == rhs {
                    regs[aa] = .int(0)
                } else {
                    regs[aa] = .int(lhs < rhs ? -1 : 1)
                }
                pc += 2
            case 0x2F, 0x30: // cmpl-double, cmpg-double
                let bb = Int(insns[pc + 1] & 0xFF)
                let cc = Int((insns[pc + 1] >> 8) & 0xFF)
                let lhs = regs[bb].asDouble
                let rhs = regs[cc].asDouble
                if lhs.isNaN || rhs.isNaN {
                    regs[aa] = .int(op == 0x2F ? -1 : 1)
                } else if lhs == rhs {
                    regs[aa] = .int(0)
                } else {
                    regs[aa] = .int(lhs < rhs ? -1 : 1)
                }
                pc += 2
            case 0x31: // cmp-long
                let bb = Int(insns[pc + 1] & 0xFF)
                let cc = Int((insns[pc + 1] >> 8) & 0xFF)
                let lhs = regs[bb].asLong
                let rhs = regs[cc].asLong
                regs[aa] = .int(lhs == rhs ? 0 : (lhs < rhs ? -1 : 1))
                pc += 2
            case 0x32...0x37: // if-eq..if-le
                let delta = Int(Int16(bitPattern: insns[pc + 1]))
                let take = evaluateCompare(op: op, lhs: regs[a4], rhs: regs[b4])
                pc += take ? delta : 2
            case 0x38...0x3D: // if-eqz..if-lez
                let delta = Int(Int16(bitPattern: insns[pc + 1]))
                let take = evaluateCompareZero(op: op, value: regs[aa])
                pc += take ? delta : 2

            // MARK: Array Access
            case 0x44...0x4A: // aget*
                let bb = Int(insns[pc + 1] & 0xFF)
                let cc = Int((insns[pc + 1] >> 8) & 0xFF)
                let idx = Int(regs[cc].asInt)
                if case .array(let arr) = regs[bb], idx >= 0 && idx < arr.elements.count {
                    regs[aa] = arr.elements[idx]
                } else {
                    regs[aa] = .null
                }
                pc += 2
            case 0x4B...0x51: // aput*
                let bb = Int(insns[pc + 1] & 0xFF)
                let cc = Int((insns[pc + 1] >> 8) & 0xFF)
                let idx = Int(regs[cc].asInt)
                if case .array(let arr) = regs[bb], idx >= 0 && idx < arr.elements.count {
                    arr.elements[idx] = regs[aa]
                }
                pc += 2

            // MARK: Instance Fields
            case 0x52...0x58: // iget*
                let fieldIdx = Int(insns[pc + 1])
                let field = dex.fields[fieldIdx]
                if case .object(let obj) = regs[b4] {
                    regs[a4] = obj.fields[field.name] ?? defaultFieldValue(typeName: field.typeName)
                } else {
                    regs[a4] = defaultFieldValue(typeName: field.typeName)
                }
                pc += 2
            case 0x59...0x5F: // iput*
                let fieldIdx = Int(insns[pc + 1])
                let field = dex.fields[fieldIdx]
                if case .object(let obj) = regs[b4] {
                    obj.fields[field.name] = regs[a4]
                }
                pc += 2

            // MARK: Static Fields
            case 0x60...0x66: // sget*
                let fieldIdx = Int(insns[pc + 1])
                let field = dex.fields[fieldIdx]
                let key = "\(field.className).\(field.name)"
                try ensureClassInitialized(field.className)
                if let val = staticFields[key] {
                    regs[aa] = val
                } else if let bridged = hostBridge?.resolveStaticField(className: field.className, fieldName: field.name) {
                    regs[aa] = bridged
                } else {
                    regs[aa] = defaultFieldValue(typeName: field.typeName)
                }
                pc += 2
            case 0x67...0x6D: // sput*
                let fieldIdx = Int(insns[pc + 1])
                let field = dex.fields[fieldIdx]
                let key = "\(field.className).\(field.name)"
                staticFields[key] = regs[aa]
                pc += 2

            // MARK: Method Invocations
            case 0x6E...0x72: // invoke-{virtual,super,direct,static,interface}
                let methodIdx = Int(insns[pc + 1])
                let targetMethod = dex.methods[methodIdx]
                let argCount = b4
                let w2 = insns[pc + 2]
                let argRegs = [
                    Int(w2 & 0xF),
                    Int((w2 >> 4) & 0xF),
                    Int((w2 >> 8) & 0xF),
                    Int((w2 >> 12) & 0xF),
                    a4
                ]
                let args = collectInvokeArgs(
                    argRegs: Array(argRegs.prefix(min(argCount, 5))),
                    regs: regs,
                    isStatic: op == 0x71,
                    paramTypes: targetMethod.proto.parameterTypes
                )
                lastResult = try dispatchInvoke(op: op, targetMethod: targetMethod, args: args)
                pc += 3

            case 0x74...0x78: // invoke-*/range
                let methodIdx = Int(insns[pc + 1])
                let targetMethod = dex.methods[methodIdx]
                let firstReg = Int(insns[pc + 2])
                let argRegs = (0..<aa).map { firstReg + $0 }
                let args = collectInvokeArgs(
                    argRegs: argRegs,
                    regs: regs,
                    isStatic: op == 0x77,
                    paramTypes: targetMethod.proto.parameterTypes
                )
                lastResult = try dispatchInvoke(op: op - 6, targetMethod: targetMethod, args: args)
                pc += 3

            // MARK: Unary & Conversions
            case 0x7B: regs[a4] = .int(-regs[b4].asInt); pc += 1
            case 0x7C: regs[a4] = .int(~regs[b4].asInt); pc += 1
            case 0x7D: regs[a4] = .long(-regs[b4].asLong); pc += 1
            case 0x7E: regs[a4] = .long(~regs[b4].asLong); pc += 1
            case 0x7F: regs[a4] = .float(-regs[b4].asFloat); pc += 1
            case 0x80: regs[a4] = .double(-regs[b4].asDouble); pc += 1
            case 0x81: regs[a4] = .long(Int64(regs[b4].asInt)); pc += 1
            case 0x82: regs[a4] = .float(Float(regs[b4].asInt)); pc += 1
            case 0x83: regs[a4] = .double(Double(regs[b4].asInt)); pc += 1
            case 0x84: regs[a4] = .int(Int32(truncatingIfNeeded: regs[b4].asLong)); pc += 1
            case 0x85: regs[a4] = .float(Float(regs[b4].asLong)); pc += 1
            case 0x86: regs[a4] = .double(Double(regs[b4].asLong)); pc += 1
            case 0x87: regs[a4] = .int(Int32(regs[b4].asFloat)); pc += 1
            case 0x88: regs[a4] = .long(Int64(regs[b4].asFloat)); pc += 1
            case 0x89: regs[a4] = .double(Double(regs[b4].asFloat)); pc += 1
            case 0x8A: regs[a4] = .int(Int32(regs[b4].asDouble)); pc += 1
            case 0x8B: regs[a4] = .long(Int64(regs[b4].asDouble)); pc += 1
            case 0x8C: regs[a4] = .float(Float(regs[b4].asDouble)); pc += 1
            case 0x8D: regs[a4] = .int(Int32(Int8(truncatingIfNeeded: regs[b4].asInt))); pc += 1
            case 0x8E: regs[a4] = .int(Int32(UInt16(truncatingIfNeeded: regs[b4].asInt))); pc += 1
            case 0x8F: regs[a4] = .int(Int32(Int16(truncatingIfNeeded: regs[b4].asInt))); pc += 1

            // MARK: Binary Operations (23x)
            case 0x90...0xAF:
                let bb = Int(insns[pc + 1] & 0xFF)
                let cc = Int((insns[pc + 1] >> 8) & 0xFF)
                regs[aa] = try evalBinaryOp(baseOp: op - 0x90, lhs: regs[bb], rhs: regs[cc])
                pc += 2

            // MARK: Binary Operations (/2addr)
            case 0xB0...0xCF:
                regs[a4] = try evalBinaryOp(baseOp: op - 0xB0, lhs: regs[a4], rhs: regs[b4])
                pc += 1

            // MARK: Binary Operations (/lit16)
            case 0xD0...0xD7:
                let lit = Int32(Int16(bitPattern: insns[pc + 1]))
                regs[a4] = try evalIntLitOp(subOp: op - 0xD0, lhs: regs[b4].asInt, lit: lit)
                pc += 2

            // MARK: Binary Operations (/lit8)
            case 0xD8...0xE2:
                let bb = Int(insns[pc + 1] & 0xFF)
                let lit = Int32(Int8(bitPattern: UInt8((insns[pc + 1] >> 8) & 0xFF)))
                regs[aa] = try evalIntLitOp(subOp: op - 0xD8, lhs: regs[bb].asInt, lit: lit)
                pc += 2

            default:
                hostBridge?.log(
                    level: .warning,
                    tag: "DalvikVM",
                    message: String(format: "Skipped unsupported opcode 0x%02X at pc=%d in %@.%@", op, pc, method.method.className, method.method.name)
                )
                return .void
            }
        }

        return .void
    }

    private func collectInvokeArgs(
        argRegs: [Int],
        regs: [DalvikValue],
        isStatic: Bool,
        paramTypes: [String]
    ) -> [DalvikValue] {
        var result: [DalvikValue] = []
        var idx = 0
        if !isStatic && idx < argRegs.count {
            result.append(regs[argRegs[idx]])
            idx += 1
        }
        for param in paramTypes {
            guard idx < argRegs.count else { break }
            result.append(regs[argRegs[idx]])
            if param == "J" || param == "D" {
                idx += 2
            } else {
                idx += 1
            }
        }
        return result
    }

    private func dispatchInvoke(op: UInt8, targetMethod: DEXMethodID, args: [DalvikValue]) throws -> DalvikValue {
        // Dynamic dispatch for virtual/interface calls based on runtime receiver class.
        var dispatchClass = targetMethod.className
        let isSuper = (op == 0x6F)
        if (op == 0x6E || op == 0x72), let first = args.first, case .object(let receiver) = first {
            dispatchClass = receiver.className
        }
        return try invoke(
            className: dispatchClass,
            methodName: targetMethod.name,
            descriptor: targetMethod.descriptor,
            arguments: args,
            superLookup: isSuper
        )
    }

    private func isInstanceOf(_ className: String, targetType: String) -> Bool {
        if className == targetType || targetType == "Ljava/lang/Object;" {
            return true
        }
        var current: String? = className
        while let clsDesc = current, let (_, cls) = classLookup[clsDesc] {
            if cls.className == targetType || cls.interfaces.contains(targetType) {
                return true
            }
            current = cls.superclassName
        }
        return false
    }

    private func defaultFieldValue(typeName: String) -> DalvikValue {
        switch typeName {
        case "I", "Z", "B", "S", "C": return .int(0)
        case "J": return .long(0)
        case "F": return .float(0)
        case "D": return .double(0)
        default: return .null
        }
    }

    private func evaluateCompare(op: UInt8, lhs: DalvikValue, rhs: DalvikValue) -> Bool {
        switch (lhs, rhs) {
        case (.object(let a), .object(let b)):
            return op == 0x32 ? (a === b) : (a !== b)
        case (.null, .null):
            return op == 0x32
        case (.null, _), (_, .null):
            return op == 0x33
        default:
            let a = lhs.asInt
            let b = rhs.asInt
            switch op {
            case 0x32: return a == b
            case 0x33: return a != b
            case 0x34: return a < b
            case 0x35: return a >= b
            case 0x36: return a > b
            case 0x37: return a <= b
            default: return false
            }
        }
    }

    private func evaluateCompareZero(op: UInt8, value: DalvikValue) -> Bool {
        switch value {
        case .null:
            return op == 0x38
        case .object, .string, .array:
            return op == 0x39
        default:
            let v = value.asInt
            switch op {
            case 0x38: return v == 0
            case 0x39: return v != 0
            case 0x3A: return v < 0
            case 0x3B: return v >= 0
            case 0x3C: return v > 0
            case 0x3D: return v <= 0
            default: return false
            }
        }
    }

    private func evalBinaryOp(baseOp: UInt8, lhs: DalvikValue, rhs: DalvikValue) throws -> DalvikValue {
        switch baseOp {
        // Int ops (0x00..0x0A)
        case 0x00: return .int(lhs.asInt &+ rhs.asInt)
        case 0x01: return .int(lhs.asInt &- rhs.asInt)
        case 0x02: return .int(lhs.asInt &* rhs.asInt)
        case 0x03:
            let d = rhs.asInt
            guard d != 0 else { throw DalvikError.runtimeException(className: "java.lang.ArithmeticException", message: "/ by zero") }
            return .int(lhs.asInt / d)
        case 0x04:
            let d = rhs.asInt
            guard d != 0 else { throw DalvikError.runtimeException(className: "java.lang.ArithmeticException", message: "/ by zero") }
            return .int(lhs.asInt % d)
        case 0x05: return .int(lhs.asInt & rhs.asInt)
        case 0x06: return .int(lhs.asInt | rhs.asInt)
        case 0x07: return .int(lhs.asInt ^ rhs.asInt)
        case 0x08: return .int(lhs.asInt << (rhs.asInt & 0x1F))
        case 0x09: return .int(lhs.asInt >> (rhs.asInt & 0x1F))
        case 0x0A: return .int(Int32(bitPattern: UInt32(bitPattern: lhs.asInt) >> (UInt32(bitPattern: rhs.asInt) & 0x1F)))

        // Long ops (0x0B..0x15)
        case 0x0B: return .long(lhs.asLong &+ rhs.asLong)
        case 0x0C: return .long(lhs.asLong &- rhs.asLong)
        case 0x0D: return .long(lhs.asLong &* rhs.asLong)
        case 0x0E:
            let d = rhs.asLong
            guard d != 0 else { throw DalvikError.runtimeException(className: "java.lang.ArithmeticException", message: "/ by zero") }
            return .long(lhs.asLong / d)
        case 0x0F:
            let d = rhs.asLong
            guard d != 0 else { throw DalvikError.runtimeException(className: "java.lang.ArithmeticException", message: "/ by zero") }
            return .long(lhs.asLong % d)
        case 0x10: return .long(lhs.asLong & rhs.asLong)
        case 0x11: return .long(lhs.asLong | rhs.asLong)
        case 0x12: return .long(lhs.asLong ^ rhs.asLong)
        case 0x13: return .long(lhs.asLong << (rhs.asInt & 0x3F))
        case 0x14: return .long(lhs.asLong >> (rhs.asInt & 0x3F))
        case 0x15: return .long(Int64(bitPattern: UInt64(bitPattern: lhs.asLong) >> (UInt64(rhs.asInt & 0x3F))))

        // Float ops (0x16..0x1A)
        case 0x16: return .float(lhs.asFloat + rhs.asFloat)
        case 0x17: return .float(lhs.asFloat - rhs.asFloat)
        case 0x18: return .float(lhs.asFloat * rhs.asFloat)
        case 0x19: return .float(lhs.asFloat / rhs.asFloat)
        case 0x1A: return .float(lhs.asFloat.truncatingRemainder(dividingBy: rhs.asFloat))

        // Double ops (0x1B..0x1F)
        case 0x1B: return .double(lhs.asDouble + rhs.asDouble)
        case 0x1C: return .double(lhs.asDouble - rhs.asDouble)
        case 0x1D: return .double(lhs.asDouble * rhs.asDouble)
        case 0x1E: return .double(lhs.asDouble / rhs.asDouble)
        case 0x1F: return .double(lhs.asDouble.truncatingRemainder(dividingBy: rhs.asDouble))

        default:
            return .int(0)
        }
    }

    private func evalIntLitOp(subOp: UInt8, lhs: Int32, lit: Int32) throws -> DalvikValue {
        switch subOp {
        case 0x00: return .int(lhs &+ lit)
        case 0x01: return .int(lit &- lhs) // rsub-int
        case 0x02: return .int(lhs &* lit)
        case 0x03:
            guard lit != 0 else { throw DalvikError.runtimeException(className: "java.lang.ArithmeticException", message: "/ by zero") }
            return .int(lhs / lit)
        case 0x04:
            guard lit != 0 else { throw DalvikError.runtimeException(className: "java.lang.ArithmeticException", message: "/ by zero") }
            return .int(lhs % lit)
        case 0x05: return .int(lhs & lit)
        case 0x06: return .int(lhs | lit)
        case 0x07: return .int(lhs ^ lit)
        case 0x08: return .int(lhs << (lit & 0x1F))
        case 0x09: return .int(lhs >> (lit & 0x1F))
        case 0x0A: return .int(Int32(bitPattern: UInt32(bitPattern: lhs) >> (UInt32(bitPattern: lit) & 0x1F)))
        default: return .int(0)
        }
    }
}
