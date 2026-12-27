import Foundation

/// Metadata for a single file entry inside a ZIP/APK archive.
public struct APKEntry: Identifiable, Hashable, Sendable {
    public var id: String { path }
    public let path: String
    public let compressionMethod: UInt16
    public let crc32: UInt32
    public let compressedSize: UInt32
    public let uncompressedSize: UInt32
    public let localHeaderOffset: UInt32

    public var isDirectory: Bool {
        path.hasSuffix("/")
    }
}

/// Clean-room PKZIP reader tailored for Android `.apk` packages.
/// Slices only the EOCD, Central Directory, and requested entry ranges without copying the entire archive.
public struct APKArchive: Sendable {
    private static let eocdSignature: UInt32 = 0x0605_4B50
    private static let centralDirSignature: UInt32 = 0x0201_4B50
    private static let localHeaderSignature: UInt32 = 0x0403_4B50

    public let rawData: Data
    public let entries: [APKEntry]
    private let entryMap: [String: APKEntry]

    public init(data: Data) throws {
        self.rawData = data
        let totalCount = data.count
        guard totalCount >= 22 else {
            throw DalvikError.invalidArchive("File is smaller than minimum ZIP EOCD size (22 bytes)")
        }

        // Scan only the final <=65,557 bytes for the End of Central Directory (EOCD) record.
        let tailStart = max(0, totalCount - 65_557)
        let tailBytes = Array(data.subdata(in: tailStart..<totalCount))

        var eocdTailOffset: Int?
        var cursor = tailBytes.count - 22
        while cursor >= 0 {
            let sig = UInt32(tailBytes[cursor])
                | (UInt32(tailBytes[cursor + 1]) << 8)
                | (UInt32(tailBytes[cursor + 2]) << 16)
                | (UInt32(tailBytes[cursor + 3]) << 24)
            if sig == Self.eocdSignature {
                eocdTailOffset = cursor
                break
            }
            cursor -= 1
        }

        guard let foundTailEOCD = eocdTailOffset else {
            throw DalvikError.invalidArchive("End of Central Directory (EOCD) signature not found")
        }

        var eocdReader = BinaryReader(bytes: tailBytes, offset: foundTailEOCD + 4)
        _ = try eocdReader.readUInt16() // disk number
        _ = try eocdReader.readUInt16() // disk with central directory
        _ = try eocdReader.readUInt16() // entries on this disk
        let totalEntriesField = Int(try eocdReader.readUInt16())
        let centralDirSize = Int(try eocdReader.readUInt32())
        let centralDirOffset = Int(try eocdReader.readUInt32())

        guard centralDirOffset >= 0 && centralDirOffset <= totalCount else {
            throw DalvikError.invalidArchive("Central Directory offset out of bounds (\(centralDirOffset))")
        }

        let cdEnd = min(totalCount, centralDirOffset + centralDirSize)
        var reader = BinaryReader(data: data.subdata(in: centralDirOffset..<cdEnd))

        var parsedEntries: [APKEntry] = []
        if totalEntriesField < 0xFFFF {
            parsedEntries.reserveCapacity(totalEntriesField)
        }
        var map: [String: APKEntry] = [:]

        while reader.remaining >= 46 {
            let sig = try reader.readUInt32()
            guard sig == Self.centralDirSignature else {
                break
            }
            _ = try reader.readUInt16() // version made by
            _ = try reader.readUInt16() // version needed
            _ = try reader.readUInt16() // general purpose bit flag
            let compression = try reader.readUInt16()
            _ = try reader.readUInt16() // mod time
            _ = try reader.readUInt16() // mod date
            let crc = try reader.readUInt32()
            let compSize = try reader.readUInt32()
            let uncompSize = try reader.readUInt32()
            let nameLen = Int(try reader.readUInt16())
            let extraLen = Int(try reader.readUInt16())
            let commentLen = Int(try reader.readUInt16())
            _ = try reader.readUInt16() // disk number start
            _ = try reader.readUInt16() // internal attrs
            _ = try reader.readUInt32() // external attrs
            let localOffset = try reader.readUInt32()

            let nameBytes = try reader.readBytes(nameLen)
            let path = String(decoding: nameBytes, as: UTF8.self)
            try reader.skip(extraLen + commentLen)

            let entry = APKEntry(
                path: path,
                compressionMethod: compression,
                crc32: crc,
                compressedSize: compSize,
                uncompressedSize: uncompSize,
                localHeaderOffset: localOffset
            )
            parsedEntries.append(entry)
            map[path] = entry
        }

        self.entries = parsedEntries
        self.entryMap = map
    }

    public func contains(_ path: String) -> Bool {
        entryMap[path] != nil
    }

    /// Extracts and optionally CRC-verifies an entry from the APK archive without copying the full archive.
    public func extract(_ path: String, verifyCRC: Bool = true) throws -> Data {
        guard let entry = entryMap[path] else {
            throw DalvikError.invalidArchive("Entry not found in APK: \(path)")
        }
        return try extract(entry, verifyCRC: verifyCRC)
    }

    public func extract(_ entry: APKEntry, verifyCRC: Bool = true) throws -> Data {
        let localStart = Int(entry.localHeaderOffset)
        guard localStart >= 0 && localStart + 30 <= rawData.count else {
            throw DalvikError.invalidArchive("Local file header out of bounds for \(entry.path)")
        }
        var headerReader = BinaryReader(data: rawData.subdata(in: localStart..<(localStart + 30)))
        let sig = try headerReader.readUInt32()
        guard sig == Self.localHeaderSignature else {
            throw DalvikError.invalidArchive("Invalid local file header for \(entry.path)")
        }
        try headerReader.skip(22)
        let nameLen = Int(try headerReader.readUInt16())
        let extraLen = Int(try headerReader.readUInt16())

        let payloadStart = localStart + 30 + nameLen + extraLen
        let payloadEnd = payloadStart + Int(entry.compressedSize)
        guard payloadStart >= 0 && payloadEnd <= rawData.count else {
            throw DalvikError.invalidArchive("Compressed payload out of bounds for \(entry.path)")
        }

        let rawPayload = rawData.subdata(in: payloadStart..<payloadEnd)
        let output: Data
        switch entry.compressionMethod {
        case 0:
            output = rawPayload
        case 8:
            output = try DeflateCodec.inflateRaw(rawPayload, expectedSize: Int(entry.uncompressedSize))
        default:
            throw DalvikError.unsupportedCompression(entry.compressionMethod)
        }

        if verifyCRC && entry.crc32 != 0 {
            let actual = DeflateCodec.crc32(output)
            if actual != entry.crc32 {
                throw DalvikError.crcMismatch(entry: entry.path, expected: entry.crc32, actual: actual)
            }
        }
        return output
    }

    /// Returns all DEX entry paths ordered (`classes.dex`, `classes2.dex`, ...).
    public var dexEntryPaths: [String] {
        entries
            .map(\.path)
            .filter { $0.hasPrefix("classes") && $0.hasSuffix(".dex") && !$0.contains("/") }
            .sorted { lhs, rhs in
                if lhs == "classes.dex" { return true }
                if rhs == "classes.dex" { return false }
                return lhs.localizedStandardCompare(rhs) == .orderedAscending
            }
    }

    /// Returns any native Linux ELF shared libraries bundled in `lib/`.
    public var nativeLibraryPaths: [String] {
        entries
            .map(\.path)
            .filter { $0.hasPrefix("lib/") && $0.hasSuffix(".so") }
            .sorted()
    }

    /// Returns compiled layout XML entry paths under `res/layout/`.
    public var layoutXMLPaths: [String] {
        entries
            .map(\.path)
            .filter { $0.hasPrefix("res/layout") && $0.hasSuffix(".xml") }
            .sorted()
    }
}
