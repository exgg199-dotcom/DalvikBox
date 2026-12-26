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
public struct APKArchive: Sendable {
    private static let eocdSignature: UInt32 = 0x0605_4B50
    private static let centralDirSignature: UInt32 = 0x0201_4B50
    private static let localHeaderSignature: UInt32 = 0x0403_4B50

    public let rawData: Data
    public let entries: [APKEntry]
    private let entryMap: [String: APKEntry]

    public init(data: Data) throws {
        self.rawData = data
        let bytes = Array(data)
        guard bytes.count >= 22 else {
            throw DalvikError.invalidArchive("File is smaller than minimum ZIP EOCD size (22 bytes)")
        }

        // Locate End of Central Directory (EOCD) scanning backwards up to 65,557 bytes.
        let minOffset = max(0, bytes.count - 65_557)
        var eocdOffset: Int?
        var cursor = bytes.count - 22
        while cursor >= minOffset {
            let sig = UInt32(bytes[cursor])
                | (UInt32(bytes[cursor + 1]) << 8)
                | (UInt32(bytes[cursor + 2]) << 16)
                | (UInt32(bytes[cursor + 3]) << 24)
            if sig == Self.eocdSignature {
                eocdOffset = cursor
                break
            }
            cursor -= 1
        }

        guard let foundEOCD = eocdOffset else {
            throw DalvikError.invalidArchive("End of Central Directory (EOCD) signature not found")
        }

        var reader = BinaryReader(bytes: bytes, offset: foundEOCD + 4)
        _ = try reader.readUInt16() // disk number
        _ = try reader.readUInt16() // disk with central directory
        _ = try reader.readUInt16() // entries on this disk
        let totalEntries = Int(try reader.readUInt16())
        _ = try reader.readUInt32() // central directory size
        let centralDirOffset = Int(try reader.readUInt32())

        try reader.seek(to: centralDirOffset)
        var parsedEntries: [APKEntry] = []
        parsedEntries.reserveCapacity(totalEntries)
        var map: [String: APKEntry] = [:]

        for _ in 0..<totalEntries {
            let sig = try reader.readUInt32()
            guard sig == Self.centralDirSignature else {
                throw DalvikError.invalidArchive("Invalid Central Directory header signature")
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

    /// Extracts and optionally CRC-verifies an entry from the APK archive.
    public func extract(_ path: String, verifyCRC: Bool = true) throws -> Data {
        guard let entry = entryMap[path] else {
            throw DalvikError.invalidArchive("Entry not found in APK: \(path)")
        }
        return try extract(entry, verifyCRC: verifyCRC)
    }

    public func extract(_ entry: APKEntry, verifyCRC: Bool = true) throws -> Data {
        var reader = BinaryReader(data: rawData, offset: Int(entry.localHeaderOffset))
        let sig = try reader.readUInt32()
        guard sig == Self.localHeaderSignature else {
            throw DalvikError.invalidArchive("Invalid local file header for \(entry.path)")
        }
        try reader.skip(22) // version..uncompressedSize
        let nameLen = Int(try reader.readUInt16())
        let extraLen = Int(try reader.readUInt16())
        try reader.skip(nameLen + extraLen)

        let rawPayload = try reader.readData(Int(entry.compressedSize))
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
            .sorted()
    }

    /// Returns any native Linux ELF shared libraries bundled in `lib/`.
    public var nativeLibraryPaths: [String] {
        entries
            .map(\.path)
            .filter { $0.hasPrefix("lib/") && $0.hasSuffix(".so") }
            .sorted()
    }
}
