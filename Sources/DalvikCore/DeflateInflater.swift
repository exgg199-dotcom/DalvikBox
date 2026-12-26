import Foundation
#if canImport(Compression)
import Compression
#endif

/// Clean-room raw RFC 1951 DEFLATE decompressor and IEEE 802.3 CRC-32 calculator.
/// Uses Apple's system Compression framework when available for maximum performance on iOS,
/// with a 100% pure-Swift RFC 1951 fallback.
public enum DeflateCodec {
    private static let crc32Table: [UInt32] = {
        (0..<256).map { index -> UInt32 in
            var c = UInt32(index)
            for _ in 0..<8 {
                if (c & 1) != 0 {
                    c = 0xEDB8_8320 ^ (c >> 1)
                } else {
                    c >>= 1
                }
            }
            return c
        }
    }()

    /// Computes IEEE 802.3 CRC-32 over raw bytes.
    public static func crc32(_ data: Data) -> UInt32 {
        var crc: UInt32 = 0xFFFF_FFFF
        for byte in data {
            let idx = Int((crc ^ UInt32(byte)) & 0xFF)
            crc = crc32Table[idx] ^ (crc >> 8)
        }
        return crc ^ 0xFFFF_FFFF
    }

    /// Inflates raw DEFLATE (RFC 1951, no zlib/gzip wrapper) data as stored in ZIP/APK files.
    public static func inflateRaw(_ compressed: Data, expectedSize: Int) throws -> Data {
        if expectedSize == 0 && compressed.isEmpty {
            return Data()
        }
        #if canImport(Compression)
        if expectedSize > 0 {
            let capacity = max(expectedSize, 64)
            var output = [UInt8](repeating: 0, count: capacity)
            let decodedCount: Int = compressed.withUnsafeBytes { srcPtr in
                guard let srcBase = srcPtr.bindMemory(to: UInt8.self).baseAddress else { return 0 }
                return compression_decode_buffer(
                    &output,
                    capacity,
                    srcBase,
                    compressed.count,
                    nil,
                    COMPRESSION_ZLIB
                )
            }
            if decodedCount == expectedSize || (decodedCount > 0 && decodedCount < capacity) {
                return Data(output.prefix(decodedCount))
            }
        }
        #endif
        return try pureSwiftInflateRaw(Array(compressed), expectedSize: expectedSize)
    }

    // MARK: - Pure Swift RFC 1951 Inflater

    private struct BitStream {
        let bytes: [UInt8]
        var byteIndex: Int = 0
        var bitBuffer: UInt32 = 0
        var bitCount: Int = 0

        mutating func ensureBits(_ count: Int) throws {
            while bitCount < count {
                guard byteIndex < bytes.count else {
                    throw DalvikError.decompressionFailed("Unexpected end of DEFLATE bitstream")
                }
                bitBuffer |= UInt32(bytes[byteIndex]) << bitCount
                byteIndex += 1
                bitCount += 8
            }
        }

        mutating func readBits(_ count: Int) throws -> Int {
            if count == 0 { return 0 }
            try ensureBits(count)
            let mask = (UInt32(1) << count) - 1
            let value = Int(bitBuffer & mask)
            bitBuffer >>= count
            bitCount -= count
            return value
        }

        mutating func alignToByte() {
            let discard = bitCount & 7
            bitBuffer >>= discard
            bitCount -= discard
        }

        mutating func readAlignedUInt16() throws -> UInt16 {
            alignToByte()
            let lo = try readBits(8)
            let hi = try readBits(8)
            return UInt16(lo | (hi << 8))
        }

        mutating func readAlignedBytes(_ count: Int) throws -> [UInt8] {
            alignToByte()
            var result: [UInt8] = []
            result.reserveCapacity(count)
            for _ in 0..<count {
                result.append(UInt8(try readBits(8)))
            }
            return result
        }
    }

    private struct HuffmanTree {
        let counts: [Int]
        let symbols: [Int]
        let maxBits: Int

        init(codeLengths: [Int]) throws {
            let maxLen = codeLengths.max() ?? 0
            guard maxLen <= 15 else {
                throw DalvikError.decompressionFailed("Huffman code length exceeds 15 bits")
            }
            self.maxBits = maxLen
            var count = [Int](repeating: 0, count: maxLen + 1)
            for len in codeLengths where len > 0 {
                count[len] += 1
            }

            var offsets = [Int](repeating: 0, count: maxLen + 1)
            var total = 0
            if maxLen >= 1 {
                for bits in 1...maxLen {
                    offsets[bits] = total
                    total += count[bits]
                }
            }

            var syms = [Int](repeating: 0, count: total)
            for (symbol, len) in codeLengths.enumerated() where len > 0 {
                syms[offsets[len]] = symbol
                offsets[len] += 1
            }

            self.counts = count
            self.symbols = syms
        }

        func decode(from stream: inout BitStream) throws -> Int {
            var code = 0
            var first = 0
            var index = 0
            guard maxBits >= 1 else {
                throw DalvikError.decompressionFailed("Empty Huffman tree")
            }
            for len in 1...maxBits {
                code |= try stream.readBits(1)
                let count = counts[len]
                if code - count < first {
                    return symbols[index + (code - first)]
                }
                index += count
                first = (first + count) << 1
                code <<= 1
            }
            throw DalvikError.decompressionFailed("Invalid Huffman code in DEFLATE stream")
        }
    }

    private static let lengthBase: [Int] = [
        3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31,
        35, 43, 51, 59, 67, 83, 99, 115, 131, 163, 195, 227, 258
    ]
    private static let lengthExtra: [Int] = [
        0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2,
        3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0
    ]
    private static let distBase: [Int] = [
        1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193,
        257, 385, 513, 769, 1025, 1537, 2049, 3073, 4097, 6145,
        8193, 12289, 16385, 24577
    ]
    private static let distExtra: [Int] = [
        0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6,
        7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13
    ]
    private static let codeLengthOrder: [Int] = [
        16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15
    ]

    private static func fixedTrees() throws -> (HuffmanTree, HuffmanTree) {
        var litLengths = [Int](repeating: 0, count: 288)
        for i in 0...143 { litLengths[i] = 8 }
        for i in 144...255 { litLengths[i] = 9 }
        for i in 256...279 { litLengths[i] = 7 }
        for i in 280...287 { litLengths[i] = 8 }
        let distLengths = [Int](repeating: 5, count: 32)
        return (try HuffmanTree(codeLengths: litLengths), try HuffmanTree(codeLengths: distLengths))
    }

    private static func dynamicTrees(from stream: inout BitStream) throws -> (HuffmanTree, HuffmanTree) {
        let hlit = try stream.readBits(5) + 257
        let hdist = try stream.readBits(5) + 1
        let hclen = try stream.readBits(4) + 4

        var clLengths = [Int](repeating: 0, count: 19)
        for i in 0..<hclen {
            clLengths[codeLengthOrder[i]] = try stream.readBits(3)
        }
        let clTree = try HuffmanTree(codeLengths: clLengths)

        var lengths: [Int] = []
        lengths.reserveCapacity(hlit + hdist)
        while lengths.count < hlit + hdist {
            let sym = try clTree.decode(from: &stream)
            if sym < 16 {
                lengths.append(sym)
            } else if sym == 16 {
                guard let prev = lengths.last else {
                    throw DalvikError.decompressionFailed("Repeat code 16 with no previous length")
                }
                let repeatCount = try stream.readBits(2) + 3
                lengths.append(contentsOf: repeatElement(prev, count: repeatCount))
            } else if sym == 17 {
                let repeatCount = try stream.readBits(3) + 3
                lengths.append(contentsOf: repeatElement(0, count: repeatCount))
            } else if sym == 18 {
                let repeatCount = try stream.readBits(7) + 11
                lengths.append(contentsOf: repeatElement(0, count: repeatCount))
            } else {
                throw DalvikError.decompressionFailed("Invalid code length symbol \(sym)")
            }
        }

        let litTree = try HuffmanTree(codeLengths: Array(lengths[0..<hlit]))
        let distTree = try HuffmanTree(codeLengths: Array(lengths[hlit..<(hlit + hdist)]))
        return (litTree, distTree)
    }

    private static func pureSwiftInflateRaw(_ input: [UInt8], expectedSize: Int) throws -> Data {
        var stream = BitStream(bytes: input)
        var output: [UInt8] = []
        if expectedSize > 0 {
            output.reserveCapacity(expectedSize)
        }

        var isFinal = false
        while !isFinal {
            isFinal = (try stream.readBits(1)) != 0
            let blockType = try stream.readBits(2)

            switch blockType {
            case 0:
                let len = try stream.readAlignedUInt16()
                let nlen = try stream.readAlignedUInt16()
                guard (len ^ 0xFFFF) == nlen else {
                    throw DalvikError.decompressionFailed("Stored block LEN/NLEN mismatch")
                }
                let raw = try stream.readAlignedBytes(Int(len))
                output.append(contentsOf: raw)

            case 1, 2:
                let (litTree, distTree) = blockType == 1
                    ? try fixedTrees()
                    : try dynamicTrees(from: &stream)

                while true {
                    let sym = try litTree.decode(from: &stream)
                    if sym < 256 {
                        output.append(UInt8(sym))
                    } else if sym == 256 {
                        break
                    } else {
                        let lenIdx = sym - 257
                        guard lenIdx >= 0 && lenIdx < lengthBase.count else {
                            throw DalvikError.decompressionFailed("Invalid length symbol \(sym)")
                        }
                        let length = lengthBase[lenIdx] + (try stream.readBits(lengthExtra[lenIdx]))

                        let distSym = try distTree.decode(from: &stream)
                        guard distSym >= 0 && distSym < distBase.count else {
                            throw DalvikError.decompressionFailed("Invalid distance symbol \(distSym)")
                        }
                        let distance = distBase[distSym] + (try stream.readBits(distExtra[distSym]))
                        guard distance > 0 && distance <= output.count else {
                            throw DalvikError.decompressionFailed("Invalid LZ77 back-reference distance \(distance)")
                        }

                        for _ in 0..<length {
                            output.append(output[output.count - distance])
                        }
                    }
                }

            default:
                throw DalvikError.decompressionFailed("Reserved DEFLATE block type \(blockType)")
            }
        }

        return Data(output)
    }
}
