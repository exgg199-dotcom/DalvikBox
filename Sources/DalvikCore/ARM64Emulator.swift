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
    public var v: [(UInt64, UInt64)] = Array(repeating: (0, 0), count: 32)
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
    public func call(address: UInt64, arguments: [UInt64] = [], maxSteps: Int = 300_000) -> UInt64 {
        let savedX = x
        let savedSP = sp
        let savedPC = pc
        defer {
            x = savedX
            sp = savedSP
            pc = savedPC
        }

        // Allocate fresh aligned stack frame for nested call safety
        sp = (savedSP &- 0x2000) & ~UInt64(0xF)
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

    private func rotateRight(_ value: UInt64, by shift: Int, width: Int) -> UInt64 {
        let s = shift % width
        if s == 0 { return width == 64 ? value : (value & 0xFFFF_FFFF) }
        if width == 64 {
            return (value >> s) | (value << (64 - s))
        } else {
            let v32 = UInt32(truncatingIfNeeded: value)
            return UInt64((v32 >> s) | (v32 << (32 - s)))
        }
    }

    /// ARMv8-A `DecodeBitMasks` returning `(wmask, tmask)` for logical-immediate and bitfield instructions.
    private func decodeBitMasks(n: UInt32, imms: UInt32, immr: UInt32, regSize: Int) -> (UInt64, UInt64)? {
        let combined = (n << 6) | (~imms & 0x3F)
        var len = -1
        for bit in stride(from: 6, through: 0, by: -1) {
            if ((combined >> bit) & 1) != 0 {
                len = bit
                break
            }
        }
        guard len >= 1 else { return nil }
        let esize = 1 << len
        let levels = UInt32(esize - 1)
        let s = imms & levels
        let r = immr & levels
        let diff = (s &- r) & levels

        let welem: UInt64 = (s + 1 == 64) ? UInt64.max : ((UInt64(1) << (s + 1)) &- 1)
        let telem: UInt64 = (diff + 1 == 64) ? UInt64.max : ((UInt64(1) << (diff + 1)) &- 1)

        let rotWelem: UInt64
        if r == 0 {
            rotWelem = welem
        } else {
            let eMask: UInt64 = (esize == 64) ? UInt64.max : ((UInt64(1) << esize) &- 1)
            rotWelem = ((welem >> r) | (welem << (UInt32(esize) - r))) & eMask
        }

        var wmask: UInt64 = 0
        var tmask: UInt64 = 0
        var pos = 0
        while pos < regSize {
            wmask |= rotWelem << pos
            tmask |= telem << pos
            pos += esize
        }
        return (wmask, tmask)
    }

    private func extendReg(_ value: UInt64, option: UInt32, shift: Int, is64: Bool) -> UInt64 {
        let extended: UInt64
        switch option {
        case 0: extended = value & 0xFF
        case 1: extended = value & 0xFFFF
        case 2: extended = value & 0xFFFF_FFFF
        case 3: extended = value
        case 4: extended = UInt64(bitPattern: Int64(Int8(truncatingIfNeeded: value)))
        case 5: extended = UInt64(bitPattern: Int64(Int16(truncatingIfNeeded: value)))
        case 6: extended = UInt64(bitPattern: Int64(Int32(truncatingIfNeeded: value)))
        default: extended = value
        }
        let shifted = extended << shift
        return is64 ? shifted : (shifted & 0xFFFF_FFFF)
    }

    /// Executes one 32-bit AArch64 instruction. Returns `true` to keep running.
    private func step(insn: UInt32) -> Bool {
        // NOP / HINT / PACIASP / AUTIASP / BTI / DMB / DSB / ISB / CLREX
        if (insn & 0xFFFF_F01F) == 0xD503_201F || (insn & 0xFFFF_F01F) == 0xD503_301F {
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

        // MRS Xt, TPIDR_EL0 (and fallback MRS system reg reads returning 0)
        if (insn & 0xFFF0_0000) == 0xD530_0000 {
            let rt = Int(insn & 0x1F)
            if (insn & 0xFFFF_FFE0) == 0xD53B_D040 {
                writeReg(rt, value: tpidrEl0, is64: true)
            } else {
                writeReg(rt, value: 0, is64: true)
            }
            pc &+= 4
            return true
        }

        // RET / BR / BLR (including RETAA/RETAB/BRAA/BLRAA variants)
        if (insn & 0xFFFF_FC1F) == 0xD65F_0000 || insn == 0xD65F_0BFF || insn == 0xD65F_0FFF {
            let rn = (insn & 0xFFFF_FC1F) == 0xD65F_0000 ? Int((insn >> 5) & 0x1F) : 30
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

        // Logical (immediate): AND / ORR / EOR / ANDS
        if (insn & 0x1F80_0000) == 0x1200_0000 {
            let is64 = (insn & 0x8000_0000) != 0
            let opc = (insn >> 29) & 0x3
            let n = (insn >> 22) & 1
            let immr = (insn >> 16) & 0x3F
            let imms = (insn >> 10) & 0x3F
            let rn = Int((insn >> 5) & 0x1F)
            let rd = Int(insn & 0x1F)
            if let (imm, _) = decodeBitMasks(n: n, imms: imms, immr: immr, regSize: is64 ? 64 : 32) {
                let lhs = readReg(rn, is64: is64)
                let res: UInt64
                switch opc {
                case 0: res = lhs & imm
                case 1: res = lhs | imm
                case 2: res = lhs ^ imm
                default:
                    res = lhs & imm
                    let masked = is64 ? res : (res & 0xFFFF_FFFF)
                    flagN = is64 ? ((masked >> 63) != 0) : ((masked >> 31) != 0)
                    flagZ = (masked == 0)
                    flagC = false
                    flagV = false
                }
                writeReg(rd, value: res, is64: is64, spFor31: opc != 3)
                pc &+= 4
                return true
            }
        }

        // Bitfield: SBFM / BFM / UBFM (SXTB/SXTH/SXTW/UXTB/UXTH/LSL/LSR/ASR/UBFX/SBFX/BFI)
        if (insn & 0x1F80_0000) == 0x1300_0000 {
            let is64 = (insn & 0x8000_0000) != 0
            let regSize = is64 ? 64 : 32
            let opc = (insn >> 29) & 0x3
            let n = (insn >> 22) & 1
            let immr = (insn >> 16) & 0x3F
            let imms = (insn >> 10) & 0x3F
            let rn = Int((insn >> 5) & 0x1F)
            let rd = Int(insn & 0x1F)
            if let (wmask, tmask) = decodeBitMasks(n: n, imms: imms, immr: immr, regSize: regSize) {
                let src = readReg(rn, is64: is64)
                let dst = (opc == 1) ? readReg(rd, is64: is64) : 0
                let bot = (dst & ~wmask) | (rotateRight(src, by: Int(immr), width: regSize) & wmask)
                let top: UInt64
                if opc == 0 { // SBFM: replicate bit[imms]
                    let signBit = (src >> imms) & 1
                    top = signBit != 0 ? (is64 ? UInt64.max : 0xFFFF_FFFF) : 0
                } else if opc == 1 { // BFM
                    top = dst
                } else { // UBFM
                    top = 0
                }
                let result = (top & ~tmask) | (bot & tmask)
                writeReg(rd, value: result, is64: is64)
                pc &+= 4
                return true
            }
        }

        // EXTR (ROR immediate / bit extract)
        if (insn & 0x1FA0_0000) == 0x1380_0000 {
            let is64 = (insn & 0x8000_0000) != 0
            let rm = Int((insn >> 16) & 0x1F)
            let imms = Int((insn >> 10) & 0x3F)
            let rn = Int((insn >> 5) & 0x1F)
            let rd = Int(insn & 0x1F)
            let hi = readReg(rn, is64: is64)
            let lo = readReg(rm, is64: is64)
            let res: UInt64
            if is64 {
                res = imms == 0 ? lo : ((lo >> imms) | (hi << (64 - imms)))
            } else {
                let lo32 = UInt32(truncatingIfNeeded: lo)
                let hi32 = UInt32(truncatingIfNeeded: hi)
                res = imms == 0 ? UInt64(lo32) : UInt64((lo32 >> imms) | (hi32 << (32 - imms)))
            }
            writeReg(rd, value: res, is64: is64)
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
            case 0: result = ~(imm16 << hw)
            case 2: result = imm16 << hw
            case 3:
                let cur = readReg(rd, is64: is64)
                result = (cur & ~(UInt64(0xFFFF) << hw)) | (imm16 << hw)
            default: result = 0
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

        // ADD / ADDS / SUB / SUBS (extended register)
        if (insn & 0x1FE0_0000) == 0x0B20_0000 {
            let is64 = (insn & 0x8000_0000) != 0
            let isSub = (insn & 0x4000_0000) != 0
            let setFlags = (insn & 0x2000_0000) != 0
            let rm = Int((insn >> 16) & 0x1F)
            let option = (insn >> 13) & 0x7
            let imm3 = Int((insn >> 10) & 0x7)
            let rn = Int((insn >> 5) & 0x1F)
            let rd = Int(insn & 0x1F)
            let lhs = readReg(rn, is64: is64, spFor31: true)
            let rhs = extendReg(readReg(rm, is64: true), option: option, shift: imm3, is64: is64)
            let res = isSub
                ? subWithFlags(lhs, rhs, is64: is64, setFlags: setFlags)
                : addWithFlags(lhs, rhs, is64: is64, setFlags: setFlags)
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

        // Logical (shifted register): AND / ORR / EOR / ANDS / BIC / ORN / EON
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

        // Data-processing (2-source): UDIV / SDIV / LSLV / LSRV / ASRV / RORV
        if (insn & 0x5FE0_0000) == 0x1AC0_0000 {
            let is64 = (insn & 0x8000_0000) != 0
            let rm = Int((insn >> 16) & 0x1F)
            let op2 = (insn >> 10) & 0x3F
            let rn = Int((insn >> 5) & 0x1F)
            let rd = Int(insn & 0x1F)
            let a = readReg(rn, is64: is64)
            let b = readReg(rm, is64: is64)
            let res: UInt64
            switch op2 {
            case 2: // UDIV
                res = b == 0 ? 0 : (a / b)
            case 3: // SDIV
                if is64 {
                    let sa = Int64(bitPattern: a), sb = Int64(bitPattern: b)
                    res = sb == 0 ? 0 : UInt64(bitPattern: (sa == Int64.min && sb == -1) ? Int64.min : (sa / sb))
                } else {
                    let sa = Int32(truncatingIfNeeded: a), sb = Int32(truncatingIfNeeded: b)
                    res = sb == 0 ? 0 : UInt64(UInt32(bitPattern: (sa == Int32.min && sb == -1) ? Int32.min : (sa / sb)))
                }
            case 8: // LSLV
                res = applyShift(a, type: 0, amount: Int(b) & (is64 ? 63 : 31), is64: is64)
            case 9: // LSRV
                res = applyShift(a, type: 1, amount: Int(b) & (is64 ? 63 : 31), is64: is64)
            case 10: // ASRV
                res = applyShift(a, type: 2, amount: Int(b) & (is64 ? 63 : 31), is64: is64)
            case 11: // RORV
                res = rotateRight(a, by: Int(b) & (is64 ? 63 : 31), width: is64 ? 64 : 32)
            default:
                res = 0
            }
            writeReg(rd, value: res, is64: is64)
            pc &+= 4
            return true
        }

        // Data-processing (1-source): RBIT / REV16 / REV32 / REV / CLZ / CLS
        if (insn & 0x5FE0_0000) == 0x5AC0_0000 {
            let is64 = (insn & 0x8000_0000) != 0
            let opcode = (insn >> 10) & 0x3F
            let rn = Int((insn >> 5) & 0x1F)
            let rd = Int(insn & 0x1F)
            let val = readReg(rn, is64: is64)
            let res: UInt64
            switch opcode {
            case 2: // REV32 (or REV for 32-bit)
                res = is64
                    ? (UInt64(UInt32(truncatingIfNeeded: val).byteSwapped) | (UInt64(UInt32(truncatingIfNeeded: val >> 32).byteSwapped) << 32))
                    : UInt64(UInt32(truncatingIfNeeded: val).byteSwapped)
            case 3: // REV (64-bit)
                res = val.byteSwapped
            case 4: // CLZ
                res = is64 ? UInt64(val.leadingZeroBitCount) : UInt64(UInt32(truncatingIfNeeded: val).leadingZeroBitCount)
            default:
                res = val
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

        // Load/Store Exclusive & Ordered (LDXR/STXR/LDAXR/STLXR/LDAR/STLR/CAS)
        if (insn & 0x3F00_0000) == 0x0800_0000 {
            let sizeBits = Int((insn >> 30) & 0x3)
            let isLoad = (insn & 0x0040_0000) != 0
            let isExclusive = (insn & 0x0080_0000) == 0
            let rs = Int((insn >> 16) & 0x1F)
            let rn = Int((insn >> 5) & 0x1F)
            let rt = Int(insn & 0x1F)
            let addr = readReg(rn, is64: true, spFor31: true)
            if isLoad {
                performMemAccess(addr: addr, rt: rt, sizeBits: sizeBits, opc: 1)
            } else {
                performMemAccess(addr: addr, rt: rt, sizeBits: sizeBits, opc: 0)
                if isExclusive {
                    writeReg(rs, value: 0, is64: false) // 0 = store-exclusive succeeded
                }
            }
            pc &+= 4
            return true
        }

        // LDP / STP GPR (signed offset, pre-index, post-index)
        if (insn & 0x3E00_0000) == 0x2800_0000 {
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

        // LDP / STP SIMD/FP (Q/D/S vector registers)
        if (insn & 0x3E00_0000) == 0x2C00_0000 {
            let opc = (insn >> 30) & 0x3 // 0=S(4), 1=D(8), 2=Q(16)
            let isLoad = (insn & 0x0040_0000) != 0
            let mode = (insn >> 23) & 0x3
            let imm7 = signExtend(UInt64((insn >> 15) & 0x7F), bits: 7)
            let rt2 = Int((insn >> 10) & 0x1F)
            let rn = Int((insn >> 5) & 0x1F)
            let rt = Int(insn & 0x1F)
            let scale: Int64 = (opc == 2) ? 16 : (opc == 1 ? 8 : 4)
            let offset = imm7 * scale
            let base = readReg(rn, is64: true, spFor31: true)
            let addr = (mode == 1) ? base : UInt64(bitPattern: Int64(bitPattern: base) &+ offset)

            if isLoad {
                v[rt] = readVec(at: addr, size: Int(scale))
                v[rt2] = readVec(at: addr &+ UInt64(scale), size: Int(scale))
            } else {
                writeVec(v[rt], at: addr, size: Int(scale))
                writeVec(v[rt2], at: addr &+ UInt64(scale), size: Int(scale))
            }
            if mode == 1 || mode == 3 {
                writeReg(rn, value: UInt64(bitPattern: Int64(bitPattern: base) &+ offset), is64: true, spFor31: true)
            }
            pc &+= 4
            return true
        }

        // LDR / STR SIMD/FP (unsigned scaled offset & unscaled)
        if (insn & 0x3F00_0000) == 0x3D00_0000 || (insn & 0x3F20_0000) == 0x3C00_0000 {
            let sizeBits = Int((insn >> 30) & 0x3)
            let opc = (insn >> 22) & 0x3
            let isLoad = (opc & 1) != 0
            let is128 = (sizeBits == 0) && ((opc & 2) != 0)
            let byteSize = is128 ? 16 : (1 << sizeBits)
            let rn = Int((insn >> 5) & 0x1F)
            let rt = Int(insn & 0x1F)
            let base = readReg(rn, is64: true, spFor31: true)
            let addr: UInt64
            if (insn & 0x0100_0000) != 0 {
                let imm12 = UInt64((insn >> 10) & 0xFFF) * UInt64(byteSize)
                addr = base &+ imm12
            } else {
                let imm9 = signExtend(UInt64((insn >> 12) & 0x1FF), bits: 9)
                let mode = (insn >> 10) & 0x3
                addr = (mode == 1) ? base : UInt64(bitPattern: Int64(bitPattern: base) &+ imm9)
                if mode == 1 || mode == 3 {
                    writeReg(rn, value: UInt64(bitPattern: Int64(bitPattern: base) &+ imm9), is64: true, spFor31: true)
                }
            }
            if isLoad {
                v[rt] = readVec(at: addr, size: byteSize)
            } else {
                writeVec(v[rt], at: addr, size: byteSize)
            }
            pc &+= 4
            return true
        }

        // LDR / STR GPR (unsigned scaled offset, including PRFM as NOP)
        if (insn & 0x3F00_0000) == 0x3900_0000 {
            let sizeBits = Int((insn >> 30) & 0x3)
            let opc = (insn >> 22) & 0x3
            if sizeBits == 3 && opc == 2 {
                pc &+= 4 // PRFM
                return true
            }
            let imm12 = UInt64((insn >> 10) & 0xFFF) << sizeBits
            let rn = Int((insn >> 5) & 0x1F)
            let rt = Int(insn & 0x1F)
            let addr = readReg(rn, is64: true, spFor31: true) &+ imm12
            performMemAccess(addr: addr, rt: rt, sizeBits: sizeBits, opc: opc)
            pc &+= 4
            return true
        }

        // LDR / STR GPR (register offset)
        if (insn & 0x3F20_0C00) == 0x3820_0800 {
            let sizeBits = Int((insn >> 30) & 0x3)
            let opc = (insn >> 22) & 0x3
            let rm = Int((insn >> 16) & 0x1F)
            let option = (insn >> 13) & 0x7
            let scaled = (insn & 0x0000_1000) != 0
            let rn = Int((insn >> 5) & 0x1F)
            let rt = Int(insn & 0x1F)
            let base = readReg(rn, is64: true, spFor31: true)
            let idx = extendReg(readReg(rm, is64: true), option: option, shift: scaled ? sizeBits : 0, is64: true)
            performMemAccess(addr: base &+ idx, rt: rt, sizeBits: sizeBits, opc: opc)
            pc &+= 4
            return true
        }

        // LDR / STR GPR (unscaled / pre-index / post-index)
        if (insn & 0x3F20_0000) == 0x3800_0000 {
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

        // Common SIMD zeroing (MOVI Vd.2D/4S, #0 or EOR Vd.16B, Vd, Vd)
        if (insn & 0xBF00_0000) == 0x0F00_0000 || (insn & 0xBFE0_FC00) == 0x2E20_1C00 {
            let rd = Int(insn & 0x1F)
            v[rd] = (0, 0)
            pc &+= 4
            return true
        }

        // DUP Vd.2D, Xn (used by Clang for zeroing / struct copy with XZR)
        if (insn & 0xFFFF_FC00) == 0x4E08_0C00 {
            let rn = Int((insn >> 5) & 0x1F)
            let rd = Int(insn & 0x1F)
            let val = readReg(rn, is64: true)
            v[rd] = (val, val)
            pc &+= 4
            return true
        }

        onWarning?(String(format: "Unsupported AArch64 instruction 0x%08X at pc=0x%llX", insn, pc))
        return false
    }

    private func readVec(at addr: UInt64, size: Int) -> (UInt64, UInt64) {
        switch size {
        case 4: return (UInt64(memory.readUInt32(at: addr)), 0)
        case 8: return (memory.readUInt64(at: addr), 0)
        default: return (memory.readUInt64(at: addr), memory.readUInt64(at: addr &+ 8))
        }
    }

    private func writeVec(_ vec: (UInt64, UInt64), at addr: UInt64, size: Int) {
        switch size {
        case 4: memory.writeUInt32(at: addr, value: UInt32(truncatingIfNeeded: vec.0))
        case 8: memory.writeUInt64(at: addr, value: vec.0)
        default:
            memory.writeUInt64(at: addr, value: vec.0)
            memory.writeUInt64(at: addr &+ 8, value: vec.1)
        }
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
            let val = readReg(rt, is64: true)
            switch sizeBits {
            case 0: memory.writeUInt8(at: addr, value: UInt8(val & 0xFF))
            case 1: memory.writeUInt16(at: addr, value: UInt16(val & 0xFFFF))
            case 2: memory.writeUInt32(at: addr, value: UInt32(val & 0xFFFF_FFFF))
            default: memory.writeUInt64(at: addr, value: val)
            }
        } else {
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
