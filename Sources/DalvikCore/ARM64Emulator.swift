import Foundation

/// Sparse 64 KiB paged virtual memory space for executing relocated Android ARM64 ELF binaries safely on iOS.
public final class VirtualMemory {
    private static let pageShift: UInt64 = 16
    private static let pageSize: Int = 65_536
    private static let pageMask: UInt64 = 65_535

    private var pages: [UInt64: [UInt8]] = [:]
    private var nextHeapAddress: UInt64 = 0x2000_0000_0000

    public init() {}

    public func allocateHeap(size: Int, alignment: UInt64 = 16) -> UInt64 {
        let aligned = (nextHeapAddress + alignment - 1) & ~(alignment - 1)
        let allocLen = UInt64(max(16, size))
        nextHeapAddress = aligned &+ ((allocLen + alignment - 1) & ~(alignment - 1))
        return aligned
    }

    public func writeBytes(at address: UInt64, bytes: [UInt8]) {
        guard !bytes.isEmpty else { return }
        var curAddr = address
        var srcIdx = 0
        let total = bytes.count
        while srcIdx < total {
            let pageKey = curAddr >> Self.pageShift
            let offset = Int(curAddr & Self.pageMask)
            let chunk = min(total - srcIdx, Self.pageSize - offset)
            if pages[pageKey] == nil {
                pages[pageKey] = [UInt8](repeating: 0, count: Self.pageSize)
            }
            pages[pageKey]!.replaceSubrange(offset..<(offset + chunk), with: bytes[srcIdx..<(srcIdx + chunk)])
            curAddr &+= UInt64(chunk)
            srcIdx += chunk
        }
    }

    public func writeData(at address: UInt64, data: Data) {
        writeBytes(at: address, bytes: Array(data))
    }

    public func readBytes(at address: UInt64, count: Int) -> [UInt8] {
        guard count > 0 else { return [] }
        var result = [UInt8](repeating: 0, count: count)
        var curAddr = address
        var dstIdx = 0
        while dstIdx < count {
            let pageKey = curAddr >> Self.pageShift
            let offset = Int(curAddr & Self.pageMask)
            let chunk = min(count - dstIdx, Self.pageSize - offset)
            if let page = pages[pageKey] {
                for i in 0..<chunk {
                    result[dstIdx + i] = page[offset + i]
                }
            }
            curAddr &+= UInt64(chunk)
            dstIdx += chunk
        }
        return result
    }

    public func readUInt8(at address: UInt64) -> UInt8 {
        let pageKey = address >> Self.pageShift
        let offset = Int(address & Self.pageMask)
        return pages[pageKey]?[offset] ?? 0
    }

    public func writeUInt8(at address: UInt64, value: UInt8) {
        let pageKey = address >> Self.pageShift
        let offset = Int(address & Self.pageMask)
        if pages[pageKey] == nil {
            pages[pageKey] = [UInt8](repeating: 0, count: Self.pageSize)
        }
        pages[pageKey]![offset] = value
    }

    public func readUInt16(at address: UInt64) -> UInt16 {
        let b = readBytes(at: address, count: 2)
        return UInt16(b[0]) | (UInt16(b[1]) << 8)
    }

    public func writeUInt16(at address: UInt64, value: UInt16) {
        writeBytes(at: address, bytes: [UInt8(value & 0xFF), UInt8((value >> 8) & 0xFF)])
    }

    public func readUInt32(at address: UInt64) -> UInt32 {
        let pageKey = address >> Self.pageShift
        let offset = Int(address & Self.pageMask)
        if offset <= Self.pageSize - 4, let page = pages[pageKey] {
            return UInt32(page[offset])
                | (UInt32(page[offset + 1]) << 8)
                | (UInt32(page[offset + 2]) << 16)
                | (UInt32(page[offset + 3]) << 24)
        }
        let b = readBytes(at: address, count: 4)
        return UInt32(b[0]) | (UInt32(b[1]) << 8) | (UInt32(b[2]) << 16) | (UInt32(b[3]) << 24)
    }

    public func writeUInt32(at address: UInt64, value: UInt32) {
        writeBytes(at: address, bytes: [
            UInt8(value & 0xFF),
            UInt8((value >> 8) & 0xFF),
            UInt8((value >> 16) & 0xFF),
            UInt8((value >> 24) & 0xFF)
        ])
    }

    public func readUInt64(at address: UInt64) -> UInt64 {
        let lo = UInt64(readUInt32(at: address))
        let hi = UInt64(readUInt32(at: address &+ 4))
        return lo | (hi << 32)
    }

    public func writeUInt64(at address: UInt64, value: UInt64) {
        writeUInt32(at: address, value: UInt32(value & 0xFFFF_FFFF))
        writeUInt32(at: address &+ 4, value: UInt32(value >> 32))
    }

    public func readCString(at address: UInt64, maxLength: Int = 4096) -> String {
        guard address != 0 else { return "" }
        var bytes: [UInt8] = []
        var cur = address
        for _ in 0..<maxLength {
            let b = readUInt8(at: cur)
            if b == 0 { break }
            bytes.append(b)
            cur &+= 1
        }
        return String(decoding: bytes, as: UTF8.self)
    }

    public func writeCString(_ text: String) -> UInt64 {
        var bytes = Array(text.utf8)
        bytes.append(0)
        let addr = allocateHeap(size: bytes.count)
        writeBytes(at: addr, bytes: bytes)
        return addr
    }
}

/// Clean-room in-process AArch64 CPU interpreter for executing Android ARM64 `.so` code inside DalvikBox.
/// Operates entirely on `VirtualMemory` data pages so it is 100% immune to iOS TXM/SPTM and 16 KiB W^X restrictions.
public final class ARM64Emulator {
    public static let returnSentinel: UInt64 = 0xFFFF_FFFF_FFFF_0000

    public let memory: VirtualMemory
    public var x: [UInt64] = Array(repeating: 0, count: 31)
    public var sp: UInt64 = 0x7FFF_000F_0000
    public var pc: UInt64 = 0
    public var tpidrEl0: UInt64 = 0x6000_0000_0000
    public var flagN: Bool = false
    public var flagZ: Bool = false
    public var flagC: Bool = false
    public var flagV: Bool = false
    public private(set) var executedInstructions: Int = 0

    /// Called when an HLE trampoline `BRK #imm` executes. Returns `true` if handled (returns to LR automatically).
    public var onHLETrap: ((UInt16, ARM64Emulator) -> Bool)?
    /// Called when a Linux ARM64 `SVC #0` syscall executes.
    public var onLinuxSyscall: ((UInt64, ARM64Emulator) -> Void)?
    /// Optional logger for unsupported opcodes / traps.
    public var onWarning: ((String) -> Void)?

    public init(memory: VirtualMemory = VirtualMemory()) {
        self.memory = memory
        // Reserve a clean virtual TLS block (TPIDR_EL0) with a stack canary at [TPIDR_EL0 + 40]
        memory.writeUInt64(at: tpidrEl0 &+ 40, value: 0x0054_4143_4B43_414E)
    }

    @discardableResult
    public func call(address: UInt64, arguments: [UInt64] = [], maxSteps: Int = 200_000) -> UInt64 {
        let savedX = x
        let savedSP = sp
        let savedPC = pc
        defer {
            x = savedX
            sp = savedSP
            pc = savedPC
        }

        // Allocate fresh aligned stack frame for nested call safety
        sp = (savedSP &- 0x1000) & ~UInt64(0xF)
        for i in 0..<min(arguments.count, 8) {
            x[i] = arguments[i]
        }
        x[30] = Self.returnSentinel
        pc = address

        var steps = 0
        while pc != Self.returnSentinel && pc != 0 && steps < maxSteps {
            let insn = memory.readUInt32(at: pc)
            steps += 1
            executedInstructions += 1
            if !step(insn: insn) {
                break
            }
        }
        return x[0]
    }

    private func readReg(_ idx: Int, is64: Bool, spFor31: Bool = false) -> UInt64 {
        let val: UInt64 = (idx == 31) ? (spFor31 ? sp : 0) : x[idx]
        return is64 ? val : (val & 0xFFFF_FFFF)
    }

    private func writeReg(_ idx: Int, value: UInt64, is64: Bool, spFor31: Bool = false) {
        let masked = is64 ? value : (value & 0xFFFF_FFFF)
        if idx == 31 {
            if spFor31 { sp = masked }
        } else {
            x[idx] = masked
        }
    }

    private func evalCond(_ cond: UInt32) -> Bool {
        let base: Bool = switch cond >> 1 {
        case 0: flagZ
        case 1: flagC
        case 2: flagN
        case 3: flagV
        case 4: flagC && !flagZ
        case 5: flagN == flagV
        case 6: !flagZ && (flagN == flagV)
        default: true
        }
        return (cond & 1) == 1 && (cond < 14) ? !base : base
    }

    private func addWithFlags(_ a: UInt64, _ b: UInt64, is64: Bool, setFlags: Bool) -> UInt64 {
        if is64 {
            let (res, carry) = a.addingReportingOverflow(b)
            if setFlags {
                flagN = (res >> 63) != 0
                flagZ = (res == 0)
                flagC = carry
                let sa = Int64(bitPattern: a), sb = Int64(bitPattern: b), sr = Int64(bitPattern: res)
                flagV = ((sa ^ sr) & (sb ^ sr)) < 0
            }
            return res
        } else {
            let a32 = UInt32(truncatingIfNeeded: a)
            let b32 = UInt32(truncatingIfNeeded: b)
            let (res, carry) = a32.addingReportingOverflow(b32)
            if setFlags {
                flagN = (res >> 31) != 0
                flagZ = (res == 0)
                flagC = carry
                let sa = Int32(bitPattern: a32), sb = Int32(bitPattern: b32), sr = Int32(bitPattern: res)
                flagV = ((sa ^ sr) & (sb ^ sr)) < 0
            }
            return UInt64(res)
        }
    }

    private func subWithFlags(_ a: UInt64, _ b: UInt64, is64: Bool, setFlags: Bool) -> UInt64 {
        if is64 {
            let (res, borrow) = a.subtractingReportingOverflow(b)
            if setFlags {
                flagN = (res >> 63) != 0
                flagZ = (res == 0)
                flagC = !borrow
                let sa = Int64(bitPattern: a), sb = Int64(bitPattern: b), sr = Int64(bitPattern: res)
                flagV = ((sa ^ sb) & (sa ^ sr)) < 0
            }
            return res
        } else {
            let a32 = UInt32(truncatingIfNeeded: a)
            let b32 = UInt32(truncatingIfNeeded: b)
            let (res, borrow) = a32.subtractingReportingOverflow(b32)
            if setFlags {
                flagN = (res >> 31) != 0
                flagZ = (res == 0)
                flagC = !borrow
                let sa = Int32(bitPattern: a32), sb = Int32(bitPattern: b32), sr = Int32(bitPattern: res)
                flagV = ((sa ^ sb) & (sa ^ sr)) < 0
            }
            return UInt64(res)
        }
    }

    private func signExtend(_ value: UInt64, bits: Int) -> Int64 {
        let shift = 64 - bits
        return Int64(bitPattern: value << shift) >> shift
    }

    /// Executes one 32-bit AArch64 instruction. Returns `true` to keep running.
    private func step(insn: UInt32) -> Bool {
        // NOP / HINT
        if (insn & 0xFFFF_F01F) == 0xD503_201F {
            pc &+= 4
            return true
        }

        // BRK #imm16 (HLE Trampoline Trap)
        if (insn & 0xFFE0_001F) == 0xD420_0000 {
            let imm = UInt16((insn >> 5) & 0xFFFF)
            if let handler = onHLETrap, handler(imm, self) {
                pc = x[30]
                return true
            }
            onWarning?(String(format: "Unhandled ARM64 BRK #0x%04X at 0x%llX", imm, pc))
            return false
        }

        // SVC #imm16 (Linux ARM64 syscall)
        if (insn & 0xFFE0_001F) == 0xD400_0001 {
            onLinuxSyscall?(x[8], self)
            pc &+= 4
            return true
        }

        // MRS Xt, TPIDR_EL0
        if (insn & 0xFFFF_FFE0) == 0xD53B_D040 {
            let rt = Int(insn & 0x1F)
            writeReg(rt, value: tpidrEl0, is64: true)
            pc &+= 4
            return true
        }

        // RET / BR / BLR
        if (insn & 0xFFFF_FC1F) == 0xD65F_0000 {
            let rn = Int((insn >> 5) & 0x1F)
            pc = readReg(rn, is64: true)
            return true
        }
        if (insn & 0xFFFF_FC1F) == 0xD61F_0000 {
            let rn = Int((insn >> 5) & 0x1F)
            pc = readReg(rn, is64: true)
            return true
        }
        if (insn & 0xFFFF_FC1F) == 0xD63F_0000 {
            let rn = Int((insn >> 5) & 0x1F)
            let target = readReg(rn, is64: true)
            x[30] = pc &+ 4
            pc = target
            return true
        }

        // Unconditional Branch B / BL
        if (insn & 0x7C00_0000) == 0x1400_0000 {
            let isLink = (insn & 0x8000_0000) != 0
            let delta = signExtend(UInt64(insn & 0x03FF_FFFF), bits: 26) * 4
            if isLink { x[30] = pc &+ 4 }
            pc = UInt64(bitPattern: Int64(bitPattern: pc) &+ delta)
            return true
        }

        // Conditional Branch B.cond
        if (insn & 0xFF00_0010) == 0x5400_0000 {
            let cond = insn & 0xF
            if evalCond(cond) {
                let delta = signExtend(UInt64((insn >> 5) & 0x7FFFF), bits: 19) * 4
                pc = UInt64(bitPattern: Int64(bitPattern: pc) &+ delta)
            } else {
                pc &+= 4
            }
            return true
        }

        // CBZ / CBNZ
        if (insn & 0x7E00_0000) == 0x3400_0000 {
            let is64 = (insn & 0x8000_0000) != 0
            let isNZ = (insn & 0x0100_0000) != 0
            let rt = Int(insn & 0x1F)
            let val = readReg(rt, is64: is64)
            let take = isNZ ? (val != 0) : (val == 0)
            if take {
                let delta = signExtend(UInt64((insn >> 5) & 0x7FFFF), bits: 19) * 4
                pc = UInt64(bitPattern: Int64(bitPattern: pc) &+ delta)
            } else {
                pc &+= 4
            }
            return true
        }

        // TBZ / TBNZ
        if (insn & 0x7E00_0000) == 0x3600_0000 {
            let isNZ = (insn & 0x0100_0000) != 0
            let bit = Int(((insn >> 31) << 5) | ((insn >> 19) & 0x1F))
            let rt = Int(insn & 0x1F)
            let set = ((readReg(rt, is64: true) >> bit) & 1) != 0
            if set == isNZ {
                let delta = signExtend(UInt64((insn >> 5) & 0x3FFF), bits: 14) * 4
                pc = UInt64(bitPattern: Int64(bitPattern: pc) &+ delta)
            } else {
                pc &+= 4
            }
            return true
        }

        // ADR / ADRP
        if (insn & 0x1F00_0000) == 0x1000_0000 {
            let isPage = (insn & 0x8000_0000) != 0
            let rd = Int(insn & 0x1F)
            let immlo = UInt64((insn >> 29) & 0x3)
            let immhi = UInt64((insn >> 5) & 0x7FFFF)
            let imm = signExtend((immhi << 2) | immlo, bits: 21)
            let base = isPage ? (pc & ~UInt64(0xFFF)) : pc
            let shifted = isPage ? (imm << 12) : imm
            writeReg(rd, value: UInt64(bitPattern: Int64(bitPattern: base) &+ shifted), is64: true)
            pc &+= 4
            return true
        }

        // MOVZ / MOVN / MOVK
        if (insn & 0x1F80_0000) == 0x1280_0000 {
            let is64 = (insn & 0x8000_0000) != 0
            let opc = (insn >> 29) & 0x3
            let hw = Int((insn >> 21) & 0x3) * 16
            let imm16 = UInt64((insn >> 5) & 0xFFFF)
            let rd = Int(insn & 0x1F)
            let result: UInt64
            switch opc {
            case 0: // MOVN
                result = ~(imm16 << hw)
            case 2: // MOVZ
                result = imm16 << hw
            case 3: // MOVK
                let cur = readReg(rd, is64: is64)
                let clearMask = ~(UInt64(0xFFFF) << hw)
                result = (cur & clearMask) | (imm16 << hw)
            default:
                result = 0
            }
            writeReg(rd, value: result, is64: is64)
            pc &+= 4
            return true
        }

        // ADD / ADDS / SUB / SUBS (immediate)
        if (insn & 0x1F00_0000) == 0x1100_0000 {
            let is64 = (insn & 0x8000_0000) != 0
            let isSub = (insn & 0x4000_0000) != 0
            let setFlags = (insn & 0x2000_0000) != 0
            let sh = (insn & 0x0040_0000) != 0
            let imm12 = UInt64((insn >> 10) & 0xFFF) << (sh ? 12 : 0)
            let rn = Int((insn >> 5) & 0x1F)
            let rd = Int(insn & 0x1F)
            let lhs = readReg(rn, is64: is64, spFor31: true)
            let res = isSub
                ? subWithFlags(lhs, imm12, is64: is64, setFlags: setFlags)
                : addWithFlags(lhs, imm12, is64: is64, setFlags: setFlags)
            writeReg(rd, value: res, is64: is64, spFor31: !setFlags)
            pc &+= 4
            return true
        }

        // ADD / ADDS / SUB / SUBS (shifted register)
        if (insn & 0x1F20_0000) == 0x0B00_0000 {
            let is64 = (insn & 0x8000_0000) != 0
            let isSub = (insn & 0x4000_0000) != 0
            let setFlags = (insn & 0x2000_0000) != 0
            let shiftType = (insn >> 22) & 0x3
            let rm = Int((insn >> 16) & 0x1F)
            let imm6 = Int((insn >> 10) & 0x3F)
            let rn = Int((insn >> 5) & 0x1F)
            let rd = Int(insn & 0x1F)
            let lhs = readReg(rn, is64: is64)
            let rhs = applyShift(readReg(rm, is64: is64), type: shiftType, amount: imm6, is64: is64)
            let res = isSub
                ? subWithFlags(lhs, rhs, is64: is64, setFlags: setFlags)
                : addWithFlags(lhs, rhs, is64: is64, setFlags: setFlags)
            writeReg(rd, value: res, is64: is64)
            pc &+= 4
            return true
        }

        // Logical (shifted register): AND / ORR / EOR / ANDS / BIC / ORN / EON (includes MOV Rd, Rm)
        if (insn & 0x1F00_0000) == 0x0A00_0000 {
            let is64 = (insn & 0x8000_0000) != 0
            let opc = (insn >> 29) & 0x3
            let shiftType = (insn >> 22) & 0x3
            let invert = (insn & 0x0020_0000) != 0
            let rm = Int((insn >> 16) & 0x1F)
            let imm6 = Int((insn >> 10) & 0x3F)
            let rn = Int((insn >> 5) & 0x1F)
            let rd = Int(insn & 0x1F)
            let lhs = readReg(rn, is64: is64)
            var rhs = applyShift(readReg(rm, is64: is64), type: shiftType, amount: imm6, is64: is64)
            if invert { rhs = ~rhs }
            let res: UInt64
            switch opc {
            case 0: res = lhs & rhs
            case 1: res = lhs | rhs
            case 2: res = lhs ^ rhs
            default:
                res = lhs & rhs
                let masked = is64 ? res : (res & 0xFFFF_FFFF)
                flagN = is64 ? ((masked >> 63) != 0) : ((masked >> 31) != 0)
                flagZ = (masked == 0)
                flagC = false
                flagV = false
            }
            writeReg(rd, value: res, is64: is64)
            pc &+= 4
            return true
        }

        // MADD / MSUB (includes MUL)
        if (insn & 0x7FE0_0000) == 0x1B00_0000 {
            let is64 = (insn & 0x8000_0000) != 0
            let o0 = (insn & 0x0000_8000) != 0
            let rm = Int((insn >> 16) & 0x1F)
            let ra = Int((insn >> 10) & 0x1F)
            let rn = Int((insn >> 5) & 0x1F)
            let rd = Int(insn & 0x1F)
            let a = readReg(ra, is64: is64)
            let n = readReg(rn, is64: is64)
            let m = readReg(rm, is64: is64)
            let prod = n &* m
            writeReg(rd, value: o0 ? (a &- prod) : (a &+ prod), is64: is64)
            pc &+= 4
            return true
        }

        // CSEL / CSINC / CSINV / CSNEG
        if (insn & 0x1FE0_0800) == 0x1A80_0000 {
            let is64 = (insn & 0x8000_0000) != 0
            let op = (insn >> 30) & 1
            let o2 = (insn >> 10) & 1
            let rm = Int((insn >> 16) & 0x1F)
            let cond = (insn >> 12) & 0xF
            let rn = Int((insn >> 5) & 0x1F)
            let rd = Int(insn & 0x1F)
            let res: UInt64
            if evalCond(cond) {
                res = readReg(rn, is64: is64)
            } else {
                var rhs = readReg(rm, is64: is64)
                if op == 1 { rhs = ~rhs }
                if o2 == 1 { rhs &+= 1 }
                res = rhs
            }
            writeReg(rd, value: res, is64: is64)
            pc &+= 4
            return true
        }

        // LDP / STP (signed offset, pre-index, post-index)
        if (insn & 0x3A00_0000) == 0x2800_0000 {
            let opc = (insn >> 30) & 0x3
            let isLoad = (insn & 0x0040_0000) != 0
            let mode = (insn >> 23) & 0x3 // 1=post, 2=signed, 3=pre
            let imm7 = signExtend(UInt64((insn >> 15) & 0x7F), bits: 7)
            let rt2 = Int((insn >> 10) & 0x1F)
            let rn = Int((insn >> 5) & 0x1F)
            let rt = Int(insn & 0x1F)
            let is64 = (opc == 2)
            let scale: Int64 = is64 ? 8 : 4
            let offset = imm7 * scale
            let base = readReg(rn, is64: true, spFor31: true)
            let addr = (mode == 1) ? base : UInt64(bitPattern: Int64(bitPattern: base) &+ offset)

            if isLoad {
                if is64 {
                    writeReg(rt, value: memory.readUInt64(at: addr), is64: true)
                    writeReg(rt2, value: memory.readUInt64(at: addr &+ 8), is64: true)
                } else {
                    writeReg(rt, value: UInt64(memory.readUInt32(at: addr)), is64: false)
                    writeReg(rt2, value: UInt64(memory.readUInt32(at: addr &+ 4)), is64: false)
                }
            } else {
                if is64 {
                    memory.writeUInt64(at: addr, value: readReg(rt, is64: true))
                    memory.writeUInt64(at: addr &+ 8, value: readReg(rt2, is64: true))
                } else {
                    memory.writeUInt32(at: addr, value: UInt32(truncatingIfNeeded: readReg(rt, is64: false)))
                    memory.writeUInt32(at: addr &+ 4, value: UInt32(truncatingIfNeeded: readReg(rt2, is64: false)))
                }
            }

            if mode == 1 || mode == 3 {
                writeReg(rn, value: UInt64(bitPattern: Int64(bitPattern: base) &+ offset), is64: true, spFor31: true)
            }
            pc &+= 4
            return true
        }

        // LDR / STR (unsigned scaled offset)
        if (insn & 0x3B00_0000) == 0x3900_0000 {
            let sizeBits = Int((insn >> 30) & 0x3)
            let opc = (insn >> 22) & 0x3
            let imm12 = UInt64((insn >> 10) & 0xFFF) << sizeBits
            let rn = Int((insn >> 5) & 0x1F)
            let rt = Int(insn & 0x1F)
            let addr = readReg(rn, is64: true, spFor31: true) &+ imm12
            performMemAccess(addr: addr, rt: rt, sizeBits: sizeBits, opc: opc)
            pc &+= 4
            return true
        }

        // LDR / STR (unscaled / pre-index / post-index)
        if (insn & 0x3B20_0000) == 0x3800_0000 {
            let sizeBits = Int((insn >> 30) & 0x3)
            let opc = (insn >> 22) & 0x3
            let imm9 = signExtend(UInt64((insn >> 12) & 0x1FF), bits: 9)
            let mode = (insn >> 10) & 0x3 // 0=unscaled, 1=post, 3=pre
            let rn = Int((insn >> 5) & 0x1F)
            let rt = Int(insn & 0x1F)
            let base = readReg(rn, is64: true, spFor31: true)
            let addr = (mode == 1) ? base : UInt64(bitPattern: Int64(bitPattern: base) &+ imm9)
            performMemAccess(addr: addr, rt: rt, sizeBits: sizeBits, opc: opc)
            if mode == 1 || mode == 3 {
                writeReg(rn, value: UInt64(bitPattern: Int64(bitPattern: base) &+ imm9), is64: true, spFor31: true)
            }
            pc &+= 4
            return true
        }

        // LDR (PC-relative literal)
        if (insn & 0x3F00_0000) == 0x1800_0000 {
            let opc = (insn >> 30) & 0x3
            let delta = signExtend(UInt64((insn >> 5) & 0x7FFFF), bits: 19) * 4
            let rt = Int(insn & 0x1F)
            let addr = UInt64(bitPattern: Int64(bitPattern: pc) &+ delta)
            if opc == 1 {
                writeReg(rt, value: memory.readUInt64(at: addr), is64: true)
            } else {
                writeReg(rt, value: UInt64(memory.readUInt32(at: addr)), is64: false)
            }
            pc &+= 4
            return true
        }

        onWarning?(String(format: "Unsupported AArch64 instruction 0x%08X at pc=0x%llX", insn, pc))
        return false
    }

    private func applyShift(_ value: UInt64, type: UInt32, amount: Int, is64: Bool) -> UInt64 {
        if amount == 0 { return value }
        if is64 {
            switch type {
            case 0: return value << amount
            case 1: return value >> amount
            case 2: return UInt64(bitPattern: Int64(bitPattern: value) >> amount)
            default: return value
            }
        } else {
            let v32 = UInt32(truncatingIfNeeded: value)
            switch type {
            case 0: return UInt64(v32 << amount)
            case 1: return UInt64(v32 >> amount)
            case 2: return UInt64(UInt32(bitPattern: Int32(bitPattern: v32) >> amount))
            default: return UInt64(v32)
            }
        }
    }

    private func performMemAccess(addr: UInt64, rt: Int, sizeBits: Int, opc: UInt32) {
        if opc == 0 {
            // Store
            let val = readReg(rt, is64: true)
            switch sizeBits {
            case 0: memory.writeUInt8(at: addr, value: UInt8(val & 0xFF))
            case 1: memory.writeUInt16(at: addr, value: UInt16(val & 0xFFFF))
            case 2: memory.writeUInt32(at: addr, value: UInt32(val & 0xFFFF_FFFF))
            default: memory.writeUInt64(at: addr, value: val)
            }
        } else {
            // Load (unsigned or signed)
            let isSigned = (opc >= 2)
            let is64 = (sizeBits == 3) || (opc == 2)
            switch sizeBits {
            case 0:
                let b = memory.readUInt8(at: addr)
                writeReg(rt, value: isSigned ? UInt64(bitPattern: Int64(Int8(bitPattern: b))) : UInt64(b), is64: is64)
            case 1:
                let h = memory.readUInt16(at: addr)
                writeReg(rt, value: isSigned ? UInt64(bitPattern: Int64(Int16(bitPattern: h))) : UInt64(h), is64: is64)
            case 2:
                let w = memory.readUInt32(at: addr)
                writeReg(rt, value: isSigned ? UInt64(bitPattern: Int64(Int32(bitPattern: w))) : UInt64(w), is64: is64)
            default:
                writeReg(rt, value: memory.readUInt64(at: addr), is64: true)
            }
        }
    }
}
