import Foundation

/// Parsed DEX method prototype (`(ParamTypes)ReturnType`).
public struct DEXProto: Hashable, Sendable {
    public let shorty: String
    public let returnType: String
    public let parameterTypes: [String]

    public var descriptor: String {
        "(\(parameterTypes.joined()))\(returnType)"
    }
}

/// Parsed DEX field identifier.
public struct DEXFieldID: Hashable, Sendable {
    public let className: String
    public let typeName: String
    public let name: String
}

/// Parsed DEX method identifier.
public struct DEXMethodID: Hashable, Sendable {
    public let className: String
    public let name: String
    public let proto: DEXProto

    public var descriptor: String { proto.descriptor }
}

/// Parsed DEX `code_item` holding bytecode instructions and register layout.
public struct DEXCodeItem: Sendable {
    public let registersSize: Int
    public let insSize: Int
    public let outsSize: Int
    public let triesSize: Int
    public let instructions: [UInt16]
}

/// Encoded field belonging to a DEX class.
public struct DEXEncodedField: Identifiable, Sendable {
    public var id: String { "\(field.className).\(field.name)" }
    public let field: DEXFieldID
    public let accessFlags: UInt32

    public var isStatic: Bool { (accessFlags & 0x0008) != 0 }
}

/// Encoded method belonging to a DEX class. Bytecode (`code_item`) is decoded lazily on demand via `DEXFile.codeItem(for:)`.
public struct DEXEncodedMethod: Identifiable, Sendable {
    public var id: String { "\(method.className).\(method.name)\(method.descriptor)" }
    public let method: DEXMethodID
    public let accessFlags: UInt32
    public let codeOffset: Int

    public var hasCode: Bool { codeOffset > 0 }
    public var isStatic: Bool { (accessFlags & 0x0008) != 0 }
    public var isNative: Bool { (accessFlags & 0x0100) != 0 }
    public var isAbstract: Bool { (accessFlags & 0x0400) != 0 }
}

/// Parsed DEX class definition.
public struct DEXClassDef: Identifiable, Sendable {
    public var id: String { className }
    public let className: String
    public let accessFlags: UInt32
    public let superclassName: String?
    public let interfaces: [String]
    public let sourceFile: String?
    public let staticFields: [DEXEncodedField]
    public let instanceFields: [DEXEncodedField]
    public let directMethods: [DEXEncodedMethod]
    public let virtualMethods: [DEXEncodedMethod]

    public var allMethods: [DEXEncodedMethod] {
        directMethods + virtualMethods
    }

    /// Converts JVM/DEX descriptor `Lcom/example/Main;` into dotted Java name `com.example.Main`.
    public var displayName: String {
        DEXFile.descriptorToJavaName(className)
    }
}

/// Clean-room parser for Dalvik Executable (`.dex`) files (versions 035 through 041).
/// Uses shared zero-copy `ByteStorage` and lazy `code_item` decoding so large real-world APKs load in milliseconds.
public struct DEXFile: Sendable {
    public let version: String
    public let checksum: UInt32
    public let strings: [String]
    public let types: [String]
    public let protos: [DEXProto]
    public let fields: [DEXFieldID]
    public let methods: [DEXMethodID]
    public let classes: [DEXClassDef]

    private let rawStorage: ByteStorage
    private let classIndex: [String: DEXClassDef]

    public static func descriptorToJavaName(_ descriptor: String) -> String {
        if descriptor.hasPrefix("L") && descriptor.hasSuffix(";") {
            return String(descriptor.dropFirst().dropLast()).replacingOccurrences(of: "/", with: ".")
        }
        return descriptor
    }

    public static func javaNameToDescriptor(_ name: String) -> String {
        if name.hasPrefix("L") && name.hasSuffix(";") {
            return name
        }
        if name.hasPrefix("[") {
            return name
        }
        return "L\(name.replacingOccurrences(of: ".", with: "/"));"
    }

    public init(data: Data) throws {
        let storage = ByteStorage(data: data)
        self.rawStorage = storage
        var reader = BinaryReader(storage: storage)

        guard storage.count >= 112 else {
            throw DalvikError.invalidDEX("DEX file smaller than 112-byte header")
        }

        let magicBytes = try reader.readBytes(8)
        guard magicBytes[0] == 0x64, magicBytes[1] == 0x65, magicBytes[2] == 0x78, magicBytes[3] == 0x0A, magicBytes[7] == 0x00 else {
            throw DalvikError.invalidDEX("Invalid DEX magic header")
        }
        self.version = String(decoding: magicBytes[4...6], as: UTF8.self)

        self.checksum = try reader.readUInt32()
        _ = try reader.readBytes(20) // SHA-1 signature
        _ = try reader.readUInt32()  // file_size
        let headerSize = try reader.readUInt32()
        guard headerSize == 0x70 else {
            throw DalvikError.invalidDEX(String(format: "Unexpected DEX header size 0x%X", headerSize))
        }
        let endianTag = try reader.readUInt32()
        guard endianTag == 0x1234_5678 else {
            throw DalvikError.invalidDEX(String(format: "Unsupported endian tag 0x%08X", endianTag))
        }

        _ = try reader.readUInt32() // link_size
        _ = try reader.readUInt32() // link_off
        _ = try reader.readUInt32() // map_off

        let stringIdsSize = Int(try reader.readUInt32())
        let stringIdsOff = Int(try reader.readUInt32())
        let typeIdsSize = Int(try reader.readUInt32())
        let typeIdsOff = Int(try reader.readUInt32())
        let protoIdsSize = Int(try reader.readUInt32())
        let protoIdsOff = Int(try reader.readUInt32())
        let fieldIdsSize = Int(try reader.readUInt32())
        let fieldIdsOff = Int(try reader.readUInt32())
        let methodIdsSize = Int(try reader.readUInt32())
        let methodIdsOff = Int(try reader.readUInt32())
        let classDefsSize = Int(try reader.readUInt32())
        let classDefsOff = Int(try reader.readUInt32())

        // 1. Parse strings
        var parsedStrings: [String] = []
        parsedStrings.reserveCapacity(stringIdsSize)
        if stringIdsSize > 0 {
            try reader.seek(to: stringIdsOff)
            var stringDataOffsets: [Int] = []
            stringDataOffsets.reserveCapacity(stringIdsSize)
            for _ in 0..<stringIdsSize {
                stringDataOffsets.append(Int(try reader.readUInt32()))
            }
            for strOff in stringDataOffsets {
                try reader.seek(to: strOff)
                _ = try reader.readULEB128() // utf16_size
                parsedStrings.append(try reader.readMUTF8String())
            }
        }
        self.strings = parsedStrings

        // 2. Parse types
        var parsedTypes: [String] = []
        parsedTypes.reserveCapacity(typeIdsSize)
        if typeIdsSize > 0 {
            try reader.seek(to: typeIdsOff)
            for _ in 0..<typeIdsSize {
                let descIdx = Int(try reader.readUInt32())
                parsedTypes.append(descIdx < parsedStrings.count ? parsedStrings[descIdx] : "Ljava/lang/Object;")
            }
        }
        self.types = parsedTypes

        // 3. Parse protos
        var parsedProtos: [DEXProto] = []
        parsedProtos.reserveCapacity(protoIdsSize)
        if protoIdsSize > 0 {
            try reader.seek(to: protoIdsOff)
            var rawProtos: [(Int, Int, Int)] = []
            rawProtos.reserveCapacity(protoIdsSize)
            for _ in 0..<protoIdsSize {
                let shortyIdx = Int(try reader.readUInt32())
                let returnIdx = Int(try reader.readUInt32())
                let paramsOff = Int(try reader.readUInt32())
                rawProtos.append((shortyIdx, returnIdx, paramsOff))
            }
            for (shortyIdx, returnIdx, paramsOff) in rawProtos {
                let shorty = shortyIdx < parsedStrings.count ? parsedStrings[shortyIdx] : ""
                let retType = returnIdx < parsedTypes.count ? parsedTypes[returnIdx] : "V"
                var params: [String] = []
                if paramsOff > 0 && paramsOff + 4 <= storage.count {
                    try reader.seek(to: paramsOff)
                    let count = Int(try reader.readUInt32())
                    params.reserveCapacity(count)
                    for _ in 0..<count {
                        let tIdx = Int(try reader.readUInt16())
                        params.append(tIdx < parsedTypes.count ? parsedTypes[tIdx] : "Ljava/lang/Object;")
                    }
                }
                parsedProtos.append(DEXProto(shorty: shorty, returnType: retType, parameterTypes: params))
            }
        }
        self.protos = parsedProtos

        // 4. Parse field IDs
        var parsedFields: [DEXFieldID] = []
        parsedFields.reserveCapacity(fieldIdsSize)
        if fieldIdsSize > 0 {
            try reader.seek(to: fieldIdsOff)
            for _ in 0..<fieldIdsSize {
                let clsIdx = Int(try reader.readUInt16())
                let typeIdx = Int(try reader.readUInt16())
                let nameIdx = Int(try reader.readUInt32())
                parsedFields.append(DEXFieldID(
                    className: clsIdx < parsedTypes.count ? parsedTypes[clsIdx] : "",
                    typeName: typeIdx < parsedTypes.count ? parsedTypes[typeIdx] : "",
                    name: nameIdx < parsedStrings.count ? parsedStrings[nameIdx] : ""
                ))
            }
        }
        self.fields = parsedFields

        // 5. Parse method IDs
        var parsedMethods: [DEXMethodID] = []
        parsedMethods.reserveCapacity(methodIdsSize)
        if methodIdsSize > 0 {
            try reader.seek(to: methodIdsOff)
            for _ in 0..<methodIdsSize {
                let clsIdx = Int(try reader.readUInt16())
                let protoIdx = Int(try reader.readUInt16())
                let nameIdx = Int(try reader.readUInt32())
                let proto = protoIdx < parsedProtos.count
                    ? parsedProtos[protoIdx]
                    : DEXProto(shorty: "V", returnType: "V", parameterTypes: [])
                parsedMethods.append(DEXMethodID(
                    className: clsIdx < parsedTypes.count ? parsedTypes[clsIdx] : "",
                    name: nameIdx < parsedStrings.count ? parsedStrings[nameIdx] : "",
                    proto: proto
                ))
            }
        }
        self.methods = parsedMethods

        // 6. Parse class definitions (metadata only; method bytecode is decoded lazily on demand)
        var parsedClasses: [DEXClassDef] = []
        parsedClasses.reserveCapacity(classDefsSize)
        var map: [String: DEXClassDef] = [:]
        map.reserveCapacity(classDefsSize)

        if classDefsSize > 0 {
            for idx in 0..<classDefsSize {
                let defOffset = classDefsOff + idx * 32
                guard defOffset + 32 <= storage.count else { break }
                try reader.seek(to: defOffset)
                let classIdx = Int(try reader.readUInt32())
                let accessFlags = try reader.readUInt32()
                let superIdx = try reader.readUInt32()
                let interfacesOff = Int(try reader.readUInt32())
                let sourceFileIdx = try reader.readUInt32()
                _ = try reader.readUInt32() // annotations_off
                let classDataOff = Int(try reader.readUInt32())
                _ = try reader.readUInt32() // static_values_off

                let className = classIdx < parsedTypes.count ? parsedTypes[classIdx] : "LUnknown;"
                let superName: String? = (superIdx != 0xFFFF_FFFF && Int(superIdx) < parsedTypes.count)
                    ? parsedTypes[Int(superIdx)]
                    : nil
                let sourceFile: String? = (sourceFileIdx != 0xFFFF_FFFF && Int(sourceFileIdx) < parsedStrings.count)
                    ? parsedStrings[Int(sourceFileIdx)]
                    : nil

                var interfaces: [String] = []
                if interfacesOff > 0 && interfacesOff + 4 <= storage.count {
                    try reader.seek(to: interfacesOff)
                    let ifCount = Int(try reader.readUInt32())
                    interfaces.reserveCapacity(ifCount)
                    for _ in 0..<ifCount {
                        let tIdx = Int(try reader.readUInt16())
                        if tIdx < parsedTypes.count {
                            interfaces.append(parsedTypes[tIdx])
                        }
                    }
                }

                var staticFields: [DEXEncodedField] = []
                var instanceFields: [DEXEncodedField] = []
                var directMethods: [DEXEncodedMethod] = []
                var virtualMethods: [DEXEncodedMethod] = []

                if classDataOff > 0 && classDataOff < storage.count {
                    try reader.seek(to: classDataOff)
                    let sfCount = Int(try reader.readULEB128())
                    let ifCount = Int(try reader.readULEB128())
                    let dmCount = Int(try reader.readULEB128())
                    let vmCount = Int(try reader.readULEB128())

                    staticFields = try Self.readEncodedFields(&reader, count: sfCount, fields: parsedFields)
                    instanceFields = try Self.readEncodedFields(&reader, count: ifCount, fields: parsedFields)
                    directMethods = try Self.readEncodedMethods(&reader, count: dmCount, methods: parsedMethods)
                    virtualMethods = try Self.readEncodedMethods(&reader, count: vmCount, methods: parsedMethods)
                }

                let classDef = DEXClassDef(
                    className: className,
                    accessFlags: accessFlags,
                    superclassName: superName,
                    interfaces: interfaces,
                    sourceFile: sourceFile,
                    staticFields: staticFields,
                    instanceFields: instanceFields,
                    directMethods: directMethods,
                    virtualMethods: virtualMethods
                )
                parsedClasses.append(classDef)
                map[className] = classDef
            }
        }

        self.classes = parsedClasses
        self.classIndex = map
    }

    public func classDef(named descriptorOrJavaName: String) -> DEXClassDef? {
        let desc = Self.javaNameToDescriptor(descriptorOrJavaName)
        return classIndex[desc]
    }

    /// Lazily decodes the `code_item` for a specific method in O(1) without copying DEX bytes.
    public func codeItem(for method: DEXEncodedMethod) -> DEXCodeItem? {
        let offset = method.codeOffset
        guard offset > 0 && offset + 16 <= rawStorage.count else { return nil }
        do {
            var reader = BinaryReader(storage: rawStorage, offset: offset)
            let registersSize = Int(try reader.readUInt16())
            let insSize = Int(try reader.readUInt16())
            let outsSize = Int(try reader.readUInt16())
            let triesSize = Int(try reader.readUInt16())
            _ = try reader.readUInt32() // debug_info_off
            let insnsSize = Int(try reader.readUInt32())

            guard insnsSize >= 0 && reader.offset + insnsSize * 2 <= rawStorage.count else {
                return nil
            }
            var instructions: [UInt16] = []
            instructions.reserveCapacity(insnsSize)
            for _ in 0..<insnsSize {
                instructions.append(try reader.readUInt16())
            }
            return DEXCodeItem(
                registersSize: registersSize,
                insSize: insSize,
                outsSize: outsSize,
                triesSize: triesSize,
                instructions: instructions
            )
        } catch {
            return nil
        }
    }

    private static func readEncodedFields(
        _ reader: inout BinaryReader,
        count: Int,
        fields: [DEXFieldID]
    ) throws -> [DEXEncodedField] {
        var result: [DEXEncodedField] = []
        result.reserveCapacity(count)
        var fieldIdx = 0
        for _ in 0..<count {
            fieldIdx += Int(try reader.readULEB128())
            let flags = try reader.readULEB128()
            if fieldIdx < fields.count {
                result.append(DEXEncodedField(field: fields[fieldIdx], accessFlags: flags))
            }
        }
        return result
    }

    private static func readEncodedMethods(
        _ reader: inout BinaryReader,
        count: Int,
        methods: [DEXMethodID]
    ) throws -> [DEXEncodedMethod] {
        var result: [DEXEncodedMethod] = []
        result.reserveCapacity(count)
        var methodIdx = 0
        for _ in 0..<count {
            methodIdx += Int(try reader.readULEB128())
            let flags = try reader.readULEB128()
            let codeOff = Int(try reader.readULEB128())
            if methodIdx < methods.count {
                result.append(DEXEncodedMethod(method: methods[methodIdx], accessFlags: flags, codeOffset: codeOff))
            }
        }
        return result
    }
}
