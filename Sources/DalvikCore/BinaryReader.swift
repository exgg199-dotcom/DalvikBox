import Foundation

/// Errors thrown by the DalvikBox runtime and binary parsers.
public enum DalvikError: Error, LocalizedError, Sendable {
    case unexpectedEOF(offset: Int, needed: Int, total: Int)
    case invalidArchive(String)
    case unsupportedCompression(UInt16)
    case crcMismatch(entry: String, expected: UInt32, actual: UInt32)
    case decompressionFailed(String)
    case invalidAXML(String)
    case invalidARSC(String)
    case invalidDEX(String)
    case classNotFound(String)
    case methodNotFound(className: String, methodName: String, descriptor: String)
    case executionLimitExceeded(Int)
    case runtimeException(className: String, message: String)
    case unsupportedOpcode(UInt8, pc: Int)

    public var errorDescription: String? {
        switch self {
        case .unexpectedEOF(let offset, let needed, let total):
            return "Unexpected end of data at offset \(offset) (needed \(needed) bytes, total \(total))"
        case .invalidArchive(let detail):
            return "Invalid APK/ZIP archive: \(detail)"
        case .unsupportedCompression(let method):
            return "Unsupported ZIP compression method: \(method)"
        case .crcMismatch(let entry, let expected, let actual):
            return String(format: "CRC-32 mismatch for %@ (expected 0x%08X, got 0x%08X)", entry, expected, actual)
        case .decompressionFailed(let detail):
            return "DEFLATE decompression failed: \(detail)"
        case .invalidAXML(let detail):
            return "Invalid Android Binary XML: \(detail)"
        case .invalidARSC(let detail):
            return "Invalid Android resources.arsc: \(detail)"
        case .invalidDEX(let detail):
            return "Invalid DEX file: \(detail)"
        case .classNotFound(let name):
            return "Class not found: \(name)"
        case .methodNotFound(let cls, let method, let desc):
            return "Method not found: \(cls).\(method)\(desc)"
        case .executionLimitExceeded(let limit):
            return "Dalvik VM instruction limit exceeded (\(limit) steps)"
        case .runtimeException(let cls, let message):
            return "Dalvik exception \(cls): \(message)"
        case .unsupportedOpcode(let op, let pc):
            return String(format: "Unsupported Dalvik opcode 0x%02X at pc=%d", op, pc)
        }
    }
}

/// Shared immutable byte buffer allowing zero-copy sub-readers across large DEX/AXML/ARSC buffers.
public final class ByteStorage: @unchecked Sendable {
    public let bytes: [UInt8]
    public var count: Int { bytes.count }

    public init(data: Data) {
        self.bytes = Array(data)
    }

    public init(bytes: [UInt8]) {
        self.bytes = bytes
    }
}

/// Safe, bounds-checked little-endian binary reader backed by shared `ByteStorage` (zero-copy sub-readers).
public struct BinaryReader: Sendable {
    public let storage: ByteStorage
    public var offset: Int

    public var bytes: [UInt8] { storage.bytes }
    public var count: Int { storage.count }
    public var remaining: Int { max(0, storage.count - offset) }

    public init(storage: ByteStorage, offset: Int = 0) {
        self.storage = storage
        self.offset = offset
    }

    public init(data: Data, offset: Int = 0) {
        self.storage = ByteStorage(data: data)
        self.offset = offset
    }

    public init(bytes: [UInt8], offset: Int = 0) {
        self.storage = ByteStorage(bytes: bytes)
        self.offset = offset
    }

    /// Creates a new cursor sharing the same underlying byte buffer in O(1) time (0 bytes copied).
    public func subReader(at newOffset: Int) -> BinaryReader {
        BinaryReader(storage: storage, offset: newOffset)
    }

    public mutating func seek(to newOffset: Int) throws {
        guard newOffset >= 0 && newOffset <= storage.count else {
            throw DalvikError.unexpectedEOF(offset: newOffset, needed: 0, total: storage.count)
        }
        self.offset = newOffset
    }

    public mutating func skip(_ count: Int) throws {
        try seek(to: offset + count)
    }

    @inline(__always)
    private func ensureAvailable(_ count: Int) throws {
        guard count >= 0 && offset + count <= storage.count else {
            throw DalvikError.unexpectedEOF(offset: offset, needed: count, total: storage.count)
        }
    }

    @inline(__always)
    public mutating func readUInt8() throws -> UInt8 {
        try ensureAvailable(1)
        let value = storage.bytes[offset]
        offset += 1
        return value
    }

    public mutating func readInt8() throws -> Int8 {
        Int8(bitPattern: try readUInt8())
    }

    @inline(__always)
    public mutating func readUInt16() throws -> UInt16 {
        try ensureAvailable(2)
        let b = storage.bytes
        let v = UInt16(b[offset]) | (UInt16(b[offset + 1]) << 8)
        offset += 2
        return v
    }

    public mutating func readInt16() throws -> Int16 {
        Int16(bitPattern: try readUInt16())
    }

    @inline(__always)
    public mutating func readUInt32() throws -> UInt32 {
        try ensureAvailable(4)
        let b = storage.bytes
        let v = UInt32(b[offset])
            | (UInt32(b[offset + 1]) << 8)
            | (UInt32(b[offset + 2]) << 16)
            | (UInt32(b[offset + 3]) << 24)
        offset += 4
        return v
    }

    public mutating func readInt32() throws -> Int32 {
        Int32(bitPattern: try readUInt32())
    }

    public mutating func readUInt64() throws -> UInt64 {
        let low = UInt64(try readUInt32())
        let high = UInt64(try readUInt32())
        return low | (high << 32)
    }

    public mutating func readBytes(_ count: Int) throws -> [UInt8] {
        try ensureAvailable(count)
        let slice = Array(storage.bytes[offset..<(offset + count)])
        offset += count
        return slice
    }

    public mutating func readData(_ count: Int) throws -> Data {
        try ensureAvailable(count)
        let slice = Data(storage.bytes[offset..<(offset + count)])
        offset += count
        return slice
    }

    /// Reads an unsigned LEB128 integer as defined by the DEX specification.
    @inline(__always)
    public mutating func readULEB128() throws -> UInt32 {
        var result: UInt32 = 0
        var shift: UInt32 = 0
        for _ in 0..<5 {
            let byte = try readUInt8()
            result |= UInt32(byte & 0x7F) << shift
            if (byte & 0x80) == 0 {
                return result
            }
            shift += 7
        }
        throw DalvikError.invalidDEX("Malformed ULEB128 value exceeding 5 bytes")
    }

    /// Reads a signed LEB128 integer as defined by the DEX specification.
    public mutating func readSLEB128() throws -> Int32 {
        var result: UInt32 = 0
        var shift: UInt32 = 0
        var byte: UInt8 = 0
        for _ in 0..<5 {
            byte = try readUInt8()
            result |= UInt32(byte & 0x7F) << shift
            shift += 7
            if (byte & 0x80) == 0 {
                break
            }
        }
        if shift < 32 && (byte & 0x40) != 0 {
            result |= ~UInt32(0) << shift
        }
        return Int32(bitPattern: result)
    }

    /// Reads a null-terminated Modified UTF-8 string used inside DEX string data items.
    public mutating func readMUTF8String() throws -> String {
        let b = storage.bytes
        let limit = b.count
        let start = offset
        var isASCII = true
        var cursor = start
        while cursor < limit {
            let byte = b[cursor]
            if byte == 0 {
                if isASCII {
                    offset = cursor + 1
                    return String(decoding: b[start..<cursor], as: UTF8.self)
                }
                break
            }
            if (byte & 0x80) != 0 {
                isASCII = false
            }
            cursor += 1
        }

        var utf16Units: [UInt16] = []
        while true {
            let a = try readUInt8()
            if a == 0 {
                break
            }
            if (a & 0x80) == 0 {
                utf16Units.append(UInt16(a))
            } else if (a & 0xE0) == 0xC0 {
                let b2 = try readUInt8()
                let codeUnit = (UInt16(a & 0x1F) << 6) | UInt16(b2 & 0x3F)
                utf16Units.append(codeUnit)
            } else if (a & 0xF0) == 0xE0 {
                let b2 = try readUInt8()
                let c = try readUInt8()
                let codeUnit = (UInt16(a & 0x0F) << 12)
                    | (UInt16(b2 & 0x3F) << 6)
                    | UInt16(c & 0x3F)
                utf16Units.append(codeUnit)
            } else {
                let b2 = try readUInt8()
                let c = try readUInt8()
                let d = try readUInt8()
                let scalar = (UInt32(a & 0x07) << 18)
                    | (UInt32(b2 & 0x3F) << 12)
                    | (UInt32(c & 0x3F) << 6)
                    | UInt32(d & 0x3F)
                if let unicode = UnicodeScalar(scalar) {
                    for unit in String(unicode).utf16 {
                        utf16Units.append(unit)
                    }
                }
            }
        }
        return String(decoding: utf16Units, as: UTF16.self)
    }

    /// Reads a UTF-16LE string of the specified number of 16-bit code units.
    public mutating func readUTF16LE(codeUnitCount: Int) throws -> String {
        var units: [UInt16] = []
        units.reserveCapacity(codeUnitCount)
        for _ in 0..<codeUnitCount {
            units.append(try readUInt16())
        }
        return String(decoding: units, as: UTF16.self)
    }
}
