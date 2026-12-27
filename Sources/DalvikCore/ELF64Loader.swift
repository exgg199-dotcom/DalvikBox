import Foundation

/// Parsed ELF64 program header (`Elf64_Phdr`).
public struct ELF64ProgramHeader: Sendable {
    public let type: UInt32
    public let flags: UInt32
    public let offset: UInt64
    public let vaddr: UInt64
    public let paddr: UInt64
    public let filesz: UInt64
    public let memsz: UInt64
    public let align: UInt64

    public var isLoad: Bool { type == 1 }      // PT_LOAD
    public var isDynamic: Bool { type == 2 }   // PT_DYNAMIC
    public var isRelRO: Bool { type == 0x6474_E552 } // PT_GNU_RELRO
    public var isExecutable: Bool { (flags & 0x1) != 0 }
    public var isWritable: Bool { (flags & 0x2) != 0 }
    public var isReadable: Bool { (flags & 0x4) != 0 }
}

/// Parsed ELF64 dynamic symbol entry (`Elf64_Sym`).
public struct ELF64Symbol: Identifiable, Hashable, Sendable {
    public var id: String { "\(index):\(name)" }
    public let index: Int
    public let name: String
    public let info: UInt8
    public let shndx: UInt16
    public let value: UInt64
    public let size: UInt64

    public var isUndefined: Bool { shndx == 0 }
    public var isExported: Bool { !isUndefined && value != 0 && !name.isEmpty }
    public var symbolType: UInt8 { info & 0x0F }
}

/// Parsed ELF64 relocation entry (`Elf64_Rela`).
public struct ELF64Relocation: Sendable {
    public let offset: UInt64
    public let type: UInt32
    public let symbolIndex: Int
    public let addend: Int64
}

/// iOS 16 KiB page compatibility analysis for a 4 KiB-linked Android `.so` library.
public struct ELF16KPageReport: Sendable {
    public let totalMapped16KPages: Int
    public let conflictingRWXPages: Int
    public let minSegmentAlign: UInt64

    public var is16KClean: Bool {
        conflictingRWXPages == 0
    }
}

/// Clean-room ELF64 binary parser & analyzer for Android `lib/arm64-v8a/*.so` libraries.
/// Inspired by open-source translation layer linkers (100% original Swift from the ELF64 & AArch64 ABI specs).
public struct ELF64Image: Sendable {
    public static let emAArch64: UInt16 = 183
    public static let emARM32: UInt16 = 40

    // Dynamic tags
    private static let dtNeeded: Int64 = 1
    private static let dtPltRelSz: Int64 = 2
    private static let dtHash: Int64 = 4
    private static let dtStrTab: Int64 = 5
    private static let dtSymTab: Int64 = 6
    private static let dtRela: Int64 = 7
    private static let dtRelaSz: Int64 = 8
    private static let dtRelaEnt: Int64 = 9
    private static let dtStrSz: Int64 = 10
    private static let dtSymEnt: Int64 = 11
    private static let dtInitArray: Int64 = 25
    private static let dtInitArraySz: Int64 = 27
    private static let dtJmpRel: Int64 = 23
    private static let dtRelrSz: Int64 = 35
    private static let dtRelr: Int64 = 36
    private static let dtGnuHash: Int64 = 0x6FFF_FEF5

    public let path: String
    public let fileSize: Int
    public let is64Bit: Bool
    public let machine: UInt16
    public let entryPoint: UInt64
    public let programHeaders: [ELF64ProgramHeader]
    public let neededLibraries: [String]
    public let symbols: [ELF64Symbol]
    public let relocations: [ELF64Relocation]
    public let relrRelocations: [UInt64]
    public let initArrayVAddrs: [UInt64]
    public let pageReport16K: ELF16KPageReport
    public let rawData: Data

    public var architectureName: String {
        switch machine {
        case Self.emAArch64: return "arm64-v8a (AArch64)"
        case Self.emARM32: return "armeabi-v7a (ARM32)"
        case 62: return "x86_64"
        case 3: return "x86"
        default: return "ELF machine \(machine)"
        }
    }

    public var isAArch64: Bool {
        is64Bit && machine == Self.emAArch64
    }

    public var exportedSymbols: [ELF64Symbol] {
        symbols.filter(\.isExported)
    }

    public var jniExportedSymbols: [ELF64Symbol] {
        exportedSymbols.filter { $0.name == "JNI_OnLoad" || $0.name.hasPrefix("Java_") }
    }

    public var importedSymbolNames: [String] {
        symbols.filter { $0.isUndefined && !$0.name.isEmpty }.map(\.name)
    }

    public var virtualSpan: UInt64 {
        var maxEnd: UInt64 = 0
        for ph in programHeaders where ph.isLoad {
            let end = ph.vaddr &+ ph.memsz
            if end > maxEnd { maxEnd = end }
        }
        return (maxEnd + 0x3FFF) & ~UInt64(0x3FFF)
    }

    public init(path: String, data: Data) throws {
        self.path = path
        self.fileSize = data.count
        self.rawData = data

        let storage = ByteStorage(data: data)
        var reader = BinaryReader(storage: storage)
        guard storage.count >= 64 else {
            throw DalvikError.invalidArchive("ELF too small: \(path)")
        }

        let ident = try reader.readBytes(16)
        guard ident[0] == 0x7F, ident[1] == 0x45, ident[2] == 0x4C, ident[3] == 0x46 else {
            throw DalvikError.invalidArchive("Invalid ELF magic in \(path)")
        }
        let elfClass = ident[4] // 1 = ELF32, 2 = ELF64
        self.is64Bit = (elfClass == 2)

        _ = try reader.readUInt16() // e_type
        let eMachine = try reader.readUInt16()
        self.machine = eMachine

        guard elfClass == 2 else {
            // Non-64-bit ELF (e.g. armeabi-v7a): record header metadata cleanly without failing
            self.entryPoint = 0
            self.programHeaders = []
            self.neededLibraries = []
            self.symbols = []
            self.relocations = []
            self.relrRelocations = []
            self.initArrayVAddrs = []
            self.pageReport16K = ELF16KPageReport(totalMapped16KPages: 0, conflictingRWXPages: 0, minSegmentAlign: 4096)
            return
        }

        _ = try reader.readUInt32() // e_version
        self.entryPoint = try reader.readUInt64()
        let phoff = Int(try reader.readUInt64())
        _ = try reader.readUInt64() // shoff
        _ = try reader.readUInt32() // flags
        _ = try reader.readUInt16() // ehsize
        let phentsize = Int(try reader.readUInt16())
        let phnum = Int(try reader.readUInt16())

        var phdrs: [ELF64ProgramHeader] = []
        phdrs.reserveCapacity(phnum)
        for i in 0..<phnum {
            let off = phoff + i * phentsize
            guard off + 56 <= storage.count else { break }
            try reader.seek(to: off)
            phdrs.append(ELF64ProgramHeader(
                type: try reader.readUInt32(),
                flags: try reader.readUInt32(),
                offset: try reader.readUInt64(),
                vaddr: try reader.readUInt64(),
                paddr: try reader.readUInt64(),
                filesz: try reader.readUInt64(),
                memsz: try reader.readUInt64(),
                align: try reader.readUInt64()
            ))
        }
        self.programHeaders = phdrs
        self.pageReport16K = Self.analyze16KPages(phdrs)

        func vaddrToFileOffset(_ vaddr: UInt64) -> Int? {
            for ph in phdrs where ph.isLoad {
                if vaddr >= ph.vaddr && vaddr < ph.vaddr &+ ph.filesz {
                    let off = Int(ph.offset &+ (vaddr &- ph.vaddr))
                    if off >= 0 && off < storage.count {
                        return off
                    }
                }
            }
            return nil
        }

        // Parse PT_DYNAMIC
        var neededOffsets: [UInt64] = []
        var strTabVAddr: UInt64 = 0
        var strTabSize: Int = 0
        var symTabVAddr: UInt64 = 0
        var symEntSize: Int = 24
        var hashVAddr: UInt64 = 0
        var gnuHashVAddr: UInt64 = 0
        var relaVAddr: UInt64 = 0
        var relaSize: Int = 0
        var relaEntSize: Int = 24
        var jmpRelVAddr: UInt64 = 0
        var pltRelSize: Int = 0
        var relrVAddr: UInt64 = 0
        var relrSize: Int = 0
        var initArrayVAddr: UInt64 = 0
        var initArraySize: Int = 0

        if let dynPh = phdrs.first(where: \.isDynamic) {
            let dynStart = Int(dynPh.offset)
            let dynCount = Int(dynPh.filesz) / 16
            for i in 0..<dynCount {
                let off = dynStart + i * 16
                guard off + 16 <= storage.count else { break }
                try reader.seek(to: off)
                let tag = Int64(bitPattern: try reader.readUInt64())
                let val = try reader.readUInt64()
                if tag == 0 { break }
                switch tag {
                case Self.dtNeeded: neededOffsets.append(val)
                case Self.dtStrTab: strTabVAddr = val
                case Self.dtStrSz: strTabSize = Int(val)
                case Self.dtSymTab: symTabVAddr = val
                case Self.dtSymEnt: symEntSize = max(24, Int(val))
                case Self.dtHash: hashVAddr = val
                case Self.dtGnuHash: gnuHashVAddr = val
                case Self.dtRela: relaVAddr = val
                case Self.dtRelaSz: relaSize = Int(val)
                case Self.dtRelaEnt: relaEntSize = max(24, Int(val))
                case Self.dtJmpRel: jmpRelVAddr = val
                case Self.dtPltRelSz: pltRelSize = Int(val)
                case Self.dtRelr: relrVAddr = val
                case Self.dtRelrSz: relrSize = Int(val)
                case Self.dtInitArray: initArrayVAddr = val
                case Self.dtInitArraySz: initArraySize = Int(val)
                default: break
                }
            }
        }

        let strTabOff = vaddrToFileOffset(strTabVAddr)
        func readDynString(_ offset: Int) -> String {
            guard let base = strTabOff, offset >= 0 else { return "" }
            let abs = base + offset
            guard abs < storage.count else { return "" }
            let endLimit = strTabSize > 0 ? min(storage.count, base + strTabSize) : storage.count
            var end = abs
            let bytes = storage.bytes
            while end < endLimit && bytes[end] != 0 {
                end += 1
            }
            return String(decoding: bytes[abs..<end], as: UTF8.self)
        }

        self.neededLibraries = neededOffsets.map { readDynString(Int($0)) }.filter { !$0.isEmpty }

        // Parse RELA and JMPREL relocations first so we also know the maximum symbol index referenced.
        var parsedRelocs: [ELF64Relocation] = []
        var maxSymIdx = 0

        func parseRelaTable(vaddr: UInt64, byteSize: Int) throws {
            guard vaddr != 0, byteSize > 0, let off = vaddrToFileOffset(vaddr) else { return }
            let count = byteSize / relaEntSize
            parsedRelocs.reserveCapacity(parsedRelocs.count + count)
            for i in 0..<count {
                let entryOff = off + i * relaEntSize
                guard entryOff + 24 <= storage.count else { break }
                try reader.seek(to: entryOff)
                let rOffset = try reader.readUInt64()
                let rInfo = try reader.readUInt64()
                let rAddend = Int64(bitPattern: try reader.readUInt64())
                let symIdx = Int(rInfo >> 32)
                let rType = UInt32(rInfo & 0xFFFF_FFFF)
                if symIdx > maxSymIdx { maxSymIdx = symIdx }
                parsedRelocs.append(ELF64Relocation(offset: rOffset, type: rType, symbolIndex: symIdx, addend: rAddend))
            }
        }

        try parseRelaTable(vaddr: relaVAddr, byteSize: relaSize)
        try parseRelaTable(vaddr: jmpRelVAddr, byteSize: pltRelSize)
        self.relocations = parsedRelocs

        // Decode DT_RELR packed relative relocations (modern Android NDK r23+ / Android 11+ binaries)
        var relrAddrs: [UInt64] = []
        if relrVAddr != 0, relrSize >= 8, let relrOff = vaddrToFileOffset(relrVAddr) {
            let entries = relrSize / 8
            var whereAddr: UInt64 = 0
            for i in 0..<entries {
                let entryOff = relrOff + i * 8
                guard entryOff + 8 <= storage.count else { break }
                try reader.seek(to: entryOff)
                let entry = try reader.readUInt64()
                if (entry & 1) == 0 {
                    whereAddr = entry
                    relrAddrs.append(whereAddr)
                    whereAddr &+= 8
                } else {
                    var bitmap = entry >> 1
                    for bit in 0..<63 {
                        if (bitmap & 1) != 0 {
                            relrAddrs.append(whereAddr &+ UInt64(bit * 8))
                        }
                        bitmap >>= 1
                    }
                    whereAddr &+= 63 * 8
                }
            }
        }
        self.relrRelocations = relrAddrs

        // Determine dynamic symbol table size from DT_HASH, DT_GNU_HASH, or table gap / reloc max index.
        var symCount = maxSymIdx + 1
        if hashVAddr != 0, let hashOff = vaddrToFileOffset(hashVAddr), hashOff + 8 <= storage.count {
            try reader.seek(to: hashOff + 4)
            let nchain = Int(try reader.readUInt32())
            if nchain > symCount && nchain < 1_000_000 {
                symCount = nchain
            }
        } else if gnuHashVAddr != 0, let ghOff = vaddrToFileOffset(gnuHashVAddr), ghOff + 16 <= storage.count {
            try reader.seek(to: ghOff)
            let nbuckets = Int(try reader.readUInt32())
            let symoffset = Int(try reader.readUInt32())
            let bloomSize = Int(try reader.readUInt32())
            _ = try reader.readUInt32() // bloom_shift
            let bucketsOff = ghOff + 16 + bloomSize * 8
            let chainsOff = bucketsOff + nbuckets * 4
            var maxBucket = 0
            if bucketsOff + nbuckets * 4 <= storage.count {
                try reader.seek(to: bucketsOff)
                for _ in 0..<nbuckets {
                    let b = Int(try reader.readUInt32())
                    if b > maxBucket { maxBucket = b }
                }
            }
            if maxBucket >= symoffset {
                var idx = maxBucket
                while idx < 1_000_000 {
                    let cOff = chainsOff + (idx - symoffset) * 4
                    guard cOff + 4 <= storage.count else { break }
                    try reader.seek(to: cOff)
                    let chainVal = try reader.readUInt32()
                    idx += 1
                    if (chainVal & 1) != 0 { break }
                }
                if idx > symCount { symCount = idx }
            }
        } else if let sOff = vaddrToFileOffset(symTabVAddr), let stOff = strTabOff, stOff > sOff {
            let inferred = (stOff - sOff) / symEntSize
            if inferred > symCount && inferred < 200_000 {
                symCount = inferred
            }
        }

        // Parse DT_SYMTAB
        var parsedSymbols: [ELF64Symbol] = []
        if let symOff = vaddrToFileOffset(symTabVAddr), symCount > 0 {
            let capped = min(symCount, 250_000)
            parsedSymbols.reserveCapacity(capped)
            for idx in 0..<capped {
                let entryOff = symOff + idx * symEntSize
                guard entryOff + 24 <= storage.count else { break }
                try reader.seek(to: entryOff)
                let stName = Int(try reader.readUInt32())
                let stInfo = try reader.readUInt8()
                _ = try reader.readUInt8() // st_other
                let stShndx = try reader.readUInt16()
                let stValue = try reader.readUInt64()
                let stSize = try reader.readUInt64()
                parsedSymbols.append(ELF64Symbol(
                    index: idx,
                    name: readDynString(stName),
                    info: stInfo,
                    shndx: stShndx,
                    value: stValue,
                    size: stSize
                ))
            }
        }
        self.symbols = parsedSymbols

        // Parse DT_INIT_ARRAY
        var initAddrs: [UInt64] = []
        if initArrayVAddr != 0, initArraySize >= 8, let iaOff = vaddrToFileOffset(initArrayVAddr) {
            let count = min(initArraySize / 8, 4096)
            for i in 0..<count {
                let off = iaOff + i * 8
                guard off + 8 <= storage.count else { break }
                try reader.seek(to: off)
                let fnAddr = try reader.readUInt64()
                if fnAddr != 0 && fnAddr != UInt64.max {
                    initAddrs.append(fnAddr)
                }
            }
        }
        self.initArrayVAddrs = initAddrs
    }

    private static func analyze16KPages(_ phdrs: [ELF64ProgramHeader]) -> ELF16KPageReport {
        let pageSize: UInt64 = 16_384
        var execPages: Set<UInt64> = []
        var writePages: Set<UInt64> = []
        var allPages: Set<UInt64> = []
        var minAlign: UInt64 = UInt64.max

        let relro = phdrs.first(where: \.isRelRO)
        let relroStart = relro?.vaddr ?? 0
        let relroEnd = relro.map { $0.vaddr &+ $0.memsz } ?? 0

        for ph in phdrs where ph.isLoad && ph.memsz > 0 {
            if ph.align > 0 && ph.align < minAlign {
                minAlign = ph.align
            }
            let firstPage = ph.vaddr / pageSize
            let lastPage = (ph.vaddr &+ ph.memsz &- 1) / pageSize
            guard lastPage >= firstPage && (lastPage - firstPage) < 100_000 else { continue }
            for p in firstPage...lastPage {
                allPages.insert(p)
                if ph.isExecutable { execPages.insert(p) }
                if ph.isWritable {
                    let pageStart = p * pageSize
                    let pageEnd = pageStart &+ pageSize
                    let fullyInsideRelro = relro != nil && pageStart >= relroStart && pageEnd <= relroEnd
                    if !fullyInsideRelro {
                        writePages.insert(p)
                    }
                }
            }
        }
        let conflicts = execPages.intersection(writePages).count
        return ELF16KPageReport(
            totalMapped16KPages: allPages.count,
            conflictingRWXPages: conflicts,
            minSegmentAlign: minAlign == UInt64.max ? 4096 : minAlign
        )
    }
}
