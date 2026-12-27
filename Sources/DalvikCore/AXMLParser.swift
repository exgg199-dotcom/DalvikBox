import Foundation

/// Decoded attribute inside an Android Binary XML (AXML) element.
public struct AXMLAttribute: Hashable, Sendable {
    public let namespace: String?
    public let name: String
    public let rawValue: String?
    public let valueType: UInt8
    public let dataValue: UInt32

    public var displayValue: String {
        if let rawValue, !rawValue.isEmpty {
            return rawValue
        }
        switch valueType {
        case 0x01: // TYPE_REFERENCE
            return String(format: "@0x%08X", dataValue)
        case 0x10: // TYPE_INT_DEC
            return String(Int32(bitPattern: dataValue))
        case 0x11: // TYPE_INT_HEX
            return String(format: "0x%X", dataValue)
        case 0x12: // TYPE_INT_BOOLEAN
            return dataValue != 0 ? "true" : "false"
        default:
            return String(format: "0x%08X", dataValue)
        }
    }
}

/// Tree node representing a decoded Android Binary XML element.
public final class AXMLNode: @unchecked Sendable {
    public let name: String
    public let namespace: String?
    public var attributes: [AXMLAttribute]
    public var children: [AXMLNode]

    public init(name: String, namespace: String? = nil, attributes: [AXMLAttribute] = [], children: [AXMLNode] = []) {
        self.name = name
        self.namespace = namespace
        self.attributes = attributes
        self.children = children
    }

    public func attributeValue(named attrName: String) -> String? {
        attributes.first(where: { $0.name == attrName })?.displayValue
    }

    public func attributeInt(named attrName: String) -> Int? {
        guard let attr = attributes.first(where: { $0.name == attrName }) else { return nil }
        if attr.valueType == 0x10 || attr.valueType == 0x11 {
            return Int(Int32(bitPattern: attr.dataValue))
        }
        return Int(attr.displayValue)
    }

    public func prettyXML(indent: Int = 0) -> String {
        let pad = String(repeating: "  ", count: indent)
        let attrStr = attributes.map { attr in
            let prefix = (attr.namespace?.contains("schemas.android.com/apk/res/android") == true) ? "android:" : ""
            return "\(prefix)\(attr.name)=\"\(attr.displayValue)\""
        }.joined(separator: " ")

        let openTag = attrStr.isEmpty ? "<\(name)" : "<\(name) \(attrStr)"
        if children.isEmpty {
            return "\(pad)\(openTag) />"
        }
        var lines: [String] = ["\(pad)\(openTag)>"]
        for child in children {
            lines.append(child.prettyXML(indent: indent + 1))
        }
        lines.append("\(pad)</\(name)>")
        return lines.joined(separator: "\n")
    }
}

/// High-level parsed metadata extracted from `AndroidManifest.xml`.
public struct APKManifest: Sendable {
    public let packageName: String
    public let versionName: String
    public let versionCode: Int
    public let minSdkVersion: Int?
    public let targetSdkVersion: Int?
    public let applicationLabel: String
    public let launcherActivity: String?
    public let activities: [String]
    public let permissions: [String]
    public let rootNode: AXMLNode

    public var prettyXML: String {
        rootNode.prettyXML()
    }
}

/// Clean-room parser for Android's compiled Binary XML format (`AndroidManifest.xml` & layouts).
public enum AXMLParser {
    private static let resStringPoolType: UInt16 = 0x0001
    private static let resXMLType: UInt16 = 0x0003
    private static let resXMLStartNamespaceType: UInt16 = 0x0100
    private static let resXMLEndNamespaceType: UInt16 = 0x0101
    private static let resXMLStartElementType: UInt16 = 0x0102
    private static let resXMLEndElementType: UInt16 = 0x0103
    private static let resXMLResourceMapType: UInt16 = 0x0180
    private static let utf8Flag: UInt32 = 1 << 8

    public static func parseDocument(data: Data) throws -> AXMLNode {
        var reader = BinaryReader(data: data)
        let chunkType = try reader.readUInt16()
        let headerSize = try reader.readUInt16()
        let chunkSize = Int(try reader.readUInt32())

        guard chunkType == resXMLType else {
            throw DalvikError.invalidAXML(String(format: "Unexpected root chunk type 0x%04X (expected 0x0003)", chunkType))
        }
        let endOffset = min(chunkSize, data.count)
        try reader.seek(to: Int(headerSize))

        var strings: [String] = []
        var stack: [AXMLNode] = []
        var rootNode: AXMLNode?

        while reader.offset + 8 <= endOffset {
            let chunkStart = reader.offset
            let type = try reader.readUInt16()
            let subHeaderSize = Int(try reader.readUInt16())
            let size = Int(try reader.readUInt32())
            guard size >= 8 && chunkStart + size <= endOffset else {
                break
            }

            switch type {
            case resStringPoolType:
                strings = try parseStringPool(storage: reader.storage, chunkStart: chunkStart, headerSize: subHeaderSize, chunkSize: size)

            case resXMLResourceMapType, resXMLStartNamespaceType, resXMLEndNamespaceType:
                break

            case resXMLStartElementType:
                try reader.seek(to: chunkStart + subHeaderSize)
                let nsIdx = Int(try reader.readInt32())
                let nameIdx = Int(try reader.readInt32())
                _ = try reader.readUInt16() // attributeStart
                let attrSize = Int(try reader.readUInt16())
                let attrCount = Int(try reader.readUInt16())
                _ = try reader.readUInt16() // idIndex
                _ = try reader.readUInt16() // classIndex
                _ = try reader.readUInt16() // styleIndex

                let elemName = stringAt(strings, nameIdx) ?? "unknown"
                let elemNS = stringAt(strings, nsIdx)
                var attrs: [AXMLAttribute] = []
                attrs.reserveCapacity(attrCount)

                for _ in 0..<attrCount {
                    let attrStart = reader.offset
                    let aNsIdx = Int(try reader.readInt32())
                    let aNameIdx = Int(try reader.readInt32())
                    let aRawIdx = Int(try reader.readInt32())
                    _ = try reader.readUInt16() // typedValue size
                    _ = try reader.readUInt8()  // res0
                    let valueType = try reader.readUInt8()
                    let dataValue = try reader.readUInt32()

                    var resolvedRaw = stringAt(strings, aRawIdx)
                    if resolvedRaw == nil && valueType == 0x03 { // TYPE_STRING
                        resolvedRaw = stringAt(strings, Int(dataValue))
                    }

                    attrs.append(AXMLAttribute(
                        namespace: stringAt(strings, aNsIdx),
                        name: stringAt(strings, aNameIdx) ?? "attr",
                        rawValue: resolvedRaw,
                        valueType: valueType,
                        dataValue: dataValue
                    ))

                    if attrSize > 20 {
                        try reader.seek(to: attrStart + attrSize)
                    }
                }

                let node = AXMLNode(name: elemName, namespace: elemNS, attributes: attrs)
                if let parent = stack.last {
                    parent.children.append(node)
                } else {
                    rootNode = node
                }
                stack.append(node)

            case resXMLEndElementType:
                if !stack.isEmpty {
                    stack.removeLast()
                }

            default:
                break
            }

            try reader.seek(to: chunkStart + size)
        }

        guard let root = rootNode else {
            throw DalvikError.invalidAXML("No root XML element found in AXML stream")
        }
        return root
    }

    /// Parses `AndroidManifest.xml` binary data into structured `APKManifest` metadata.
    public static func parseManifest(data: Data, resources: ARSCResourceTable? = nil) throws -> APKManifest {
        let root = try parseDocument(data: data)
        guard root.name == "manifest" else {
            throw DalvikError.invalidAXML("Root element is <\(root.name)>, expected <manifest>")
        }

        let packageName = root.attributeValue(named: "package") ?? "unknown.package"
        let versionName = root.attributeValue(named: "versionName") ?? "1.0"
        let versionCode = root.attributeInt(named: "versionCode") ?? 1

        var minSdk: Int?
        var targetSdk: Int?
        var permissions: [String] = []
        var activities: [String] = []
        var launcherActivity: String?
        var appLabel = packageName

        for child in root.children {
            switch child.name {
            case "uses-sdk":
                minSdk = child.attributeInt(named: "minSdkVersion")
                targetSdk = child.attributeInt(named: "targetSdkVersion")

            case "uses-permission":
                if let perm = child.attributeValue(named: "name") {
                    permissions.append(perm)
                }

            case "application":
                if let labelAttr = child.attributes.first(where: { $0.name == "label" }) {
                    if labelAttr.valueType == 0x01, let resolved = resources?.resolveString(resourceId: labelAttr.dataValue) {
                        appLabel = resolved
                    } else {
                        appLabel = labelAttr.displayValue
                    }
                }
                for appChild in child.children where appChild.name == "activity" || appChild.name == "activity-alias" {
                    guard let rawName = appChild.attributeValue(named: "name") else { continue }
                    let fullName = resolveClassName(rawName, packageName: packageName)
                    activities.append(fullName)

                    if launcherActivity == nil && isLauncherActivity(appChild) {
                        launcherActivity = fullName
                    }
                }

            default:
                break
            }
        }

        if launcherActivity == nil {
            launcherActivity = activities.first
        }

        return APKManifest(
            packageName: packageName,
            versionName: versionName,
            versionCode: versionCode,
            minSdkVersion: minSdk,
            targetSdkVersion: targetSdk,
            applicationLabel: appLabel,
            launcherActivity: launcherActivity,
            activities: activities,
            permissions: permissions,
            rootNode: root
        )
    }

    /// Parses a `ResStringPool_header` chunk (shared by AXML and ARSC).
    public static func parseStringPool(data: Data, chunkStart: Int, headerSize: Int, chunkSize: Int) throws -> [String] {
        try parseStringPool(storage: ByteStorage(data: data), chunkStart: chunkStart, headerSize: headerSize, chunkSize: chunkSize)
    }

    public static func parseStringPool(storage: ByteStorage, chunkStart: Int, headerSize: Int, chunkSize: Int) throws -> [String] {
        var reader = BinaryReader(storage: storage, offset: chunkStart + 8)
        let stringCount = Int(try reader.readUInt32())
        _ = try reader.readUInt32() // styleCount
        let flags = try reader.readUInt32()
        let stringsStart = Int(try reader.readUInt32())
        _ = try reader.readUInt32() // stylesStart

        let isUTF8 = (flags & utf8Flag) != 0
        try reader.seek(to: chunkStart + headerSize)

        var offsets: [Int] = []
        offsets.reserveCapacity(min(stringCount, 200_000))
        for _ in 0..<stringCount {
            offsets.append(Int(try reader.readUInt32()))
        }

        let poolBase = chunkStart + stringsStart
        let poolEnd = min(storage.count, chunkStart + chunkSize)
        var result: [String] = []
        result.reserveCapacity(offsets.count)

        for relOffset in offsets {
            let absOffset = poolBase + relOffset
            guard absOffset >= poolBase && absOffset < poolEnd else {
                result.append("")
                continue
            }
            try reader.seek(to: absOffset)
            if isUTF8 {
                _ = try readUTF8Length(&reader) // UTF-16 char length
                let byteLen = try readUTF8Length(&reader)
                if absOffset + byteLen <= poolEnd {
                    let raw = try reader.readBytes(byteLen)
                    result.append(String(decoding: raw, as: UTF8.self))
                } else {
                    result.append("")
                }
            } else {
                let charLen = try readUTF16Length(&reader)
                if reader.offset + charLen * 2 <= poolEnd {
                    result.append(try reader.readUTF16LE(codeUnitCount: charLen))
                } else {
                    result.append("")
                }
            }
        }

        return result
    }

    private static func readUTF8Length(_ reader: inout BinaryReader) throws -> Int {
        let first = Int(try reader.readUInt8())
        if (first & 0x80) != 0 {
            let second = Int(try reader.readUInt8())
            return ((first & 0x7F) << 8) | second
        }
        return first
    }

    private static func readUTF16Length(_ reader: inout BinaryReader) throws -> Int {
        let first = Int(try reader.readUInt16())
        if (first & 0x8000) != 0 {
            let second = Int(try reader.readUInt16())
            return ((first & 0x7FFF) << 16) | second
        }
        return first
    }

    private static func stringAt(_ strings: [String], _ index: Int) -> String? {
        guard index >= 0 && index < strings.count else { return nil }
        return strings[index]
    }

    private static func resolveClassName(_ name: String, packageName: String) -> String {
        if name.hasPrefix(".") {
            return packageName + name
        }
        if !name.contains(".") {
            return "\(packageName).\(name)"
        }
        return name
    }

    private static func isLauncherActivity(_ activityNode: AXMLNode) -> Bool {
        for child in activityNode.children where child.name == "intent-filter" {
            var hasMain = false
            var hasLauncher = false
            for item in child.children {
                if item.name == "action", item.attributeValue(named: "name") == "android.intent.action.MAIN" {
                    hasMain = true
                }
                if item.name == "category", item.attributeValue(named: "name") == "android.intent.category.LAUNCHER" {
                    hasLauncher = true
                }
            }
            if hasMain && hasLauncher {
                return true
            }
        }
        return false
    }
}
