import Foundation

/// Clean-room parser for Android's compiled `resources.arsc` table.
/// Uses shared zero-copy `ByteStorage` so even multi-megabyte resource tables parse quickly.
public struct ARSCResourceTable: Sendable {
    public let globalStrings: [String]
    public let stringResources: [UInt32: String]

    public init(globalStrings: [String] = [], stringResources: [UInt32: String] = [:]) {
        self.globalStrings = globalStrings
        self.stringResources = stringResources
    }

    public func resolveString(resourceId: UInt32) -> String? {
        stringResources[resourceId]
    }
}

public enum ARSCParser {
    private static let resStringPoolType: UInt16 = 0x0001
    private static let resTableType: UInt16 = 0x0002
    private static let resTablePackageType: UInt16 = 0x0200
    private static let resTableTypeType: UInt16 = 0x0201

    public static func parse(data: Data) throws -> ARSCResourceTable {
        let storage = ByteStorage(data: data)
        var reader = BinaryReader(storage: storage)
        let chunkType = try reader.readUInt16()
        let headerSize = Int(try reader.readUInt16())
        let chunkSize = Int(try reader.readUInt32())
        guard chunkType == resTableType else {
            throw DalvikError.invalidARSC(String(format: "Unexpected root chunk type 0x%04X", chunkType))
        }

        let endOffset = min(chunkSize, storage.count)
        try reader.seek(to: headerSize)

        var globalStrings: [String] = []
        var stringResources: [UInt32: String] = [:]

        while reader.offset + 8 <= endOffset {
            let chunkStart = reader.offset
            let type = try reader.readUInt16()
            let subHeaderSize = Int(try reader.readUInt16())
            let size = Int(try reader.readUInt32())
            guard size >= 8 && chunkStart + size <= endOffset else { break }

            switch type {
            case resStringPoolType:
                globalStrings = try AXMLParser.parseStringPool(
                    storage: storage,
                    chunkStart: chunkStart,
                    headerSize: subHeaderSize,
                    chunkSize: size
                )

            case resTablePackageType:
                try parsePackageChunk(
                    storage: storage,
                    chunkStart: chunkStart,
                    headerSize: subHeaderSize,
                    chunkSize: size,
                    globalStrings: globalStrings,
                    into: &stringResources
                )

            default:
                break
            }

            try reader.seek(to: chunkStart + size)
        }

        return ARSCResourceTable(globalStrings: globalStrings, stringResources: stringResources)
    }

    private static func parsePackageChunk(
        storage: ByteStorage,
        chunkStart: Int,
        headerSize: Int,
        chunkSize: Int,
        globalStrings: [String],
        into outResources: inout [UInt32: String]
    ) throws {
        var reader = BinaryReader(storage: storage, offset: chunkStart + 8)
        let packageId = try reader.readUInt32()
        let endOffset = chunkStart + chunkSize
        try reader.seek(to: chunkStart + headerSize)

        while reader.offset + 8 <= endOffset {
            let subStart = reader.offset
            let type = try reader.readUInt16()
            let subHeaderSize = Int(try reader.readUInt16())
            let size = Int(try reader.readUInt32())
            guard size >= 8 && subStart + size <= endOffset else { break }

            if type == resTableTypeType {
                try reader.seek(to: subStart + 8)
                let typeId = UInt32(try reader.readUInt8())
                _ = try reader.readUInt8()
                _ = try reader.readUInt16()
                let entryCount = Int(try reader.readUInt32())
                let entriesStart = Int(try reader.readUInt32())

                let offsetsStart = subStart + subHeaderSize
                let entriesBase = subStart + entriesStart
                guard entryCount >= 0 && offsetsStart + entryCount * 4 <= subStart + size else {
                    try reader.seek(to: subStart + size)
                    continue
                }

                for entryIdx in 0..<entryCount {
                    try reader.seek(to: offsetsStart + entryIdx * 4)
                    let relOffset = try reader.readUInt32()
                    if relOffset == 0xFFFF_FFFF { continue }

                    let entryOffset = entriesBase + Int(relOffset)
                    guard entryOffset + 16 <= subStart + size else { continue }
                    try reader.seek(to: entryOffset)
                    let entrySize = Int(try reader.readUInt16())
                    let flags = try reader.readUInt16()
                    _ = try reader.readUInt32()

                    let isComplex = (flags & 0x0001) != 0
                    if !isComplex && entryOffset + entrySize + 8 <= subStart + size {
                        try reader.seek(to: entryOffset + entrySize)
                        _ = try reader.readUInt16()
                        _ = try reader.readUInt8()
                        let valueType = try reader.readUInt8()
                        let valueData = try reader.readUInt32()
                        if valueType == 0x03 {
                            let idx = Int(valueData)
                            if idx >= 0 && idx < globalStrings.count {
                                let resId = (packageId << 24) | (typeId << 16) | UInt32(entryIdx)
                                if outResources[resId] == nil {
                                    outResources[resId] = globalStrings[idx]
                                }
                            }
                        }
                    }
                }
            }

            try reader.seek(to: subStart + size)
        }
    }
}
