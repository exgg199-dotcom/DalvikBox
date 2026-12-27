import Foundation

/// Android Logcat severity levels.
public enum LogLevel: String, CaseIterable, Sendable {
    case verbose = "V"
    case debug = "D"
    case info = "I"
    case warning = "W"
    case error = "E"
}

/// Single entry emitted to the runtime Logcat stream.
public struct LogEntry: Identifiable, Sendable {
    public let id = UUID()
    public let timestamp: Date
    public let level: LogLevel
    public let tag: String
    public let message: String

    public init(timestamp: Date = Date(), level: LogLevel, tag: String, message: String) {
        self.timestamp = timestamp
        self.level = level
        self.tag = tag
        self.message = message
    }
}

/// Widget category rendered by the SwiftUI host layer.
public enum AndroidViewKind: String, Sendable {
    case view
    case linearLayout
    case scrollView
    case textView
    case button
    case editText
}

/// Live Android UI widget backing an `android.view.View` Dalvik object.
public final class AndroidViewNode: Identifiable {
    public let id = UUID()
    public let kind: AndroidViewKind
    public var viewId: Int32 = -1
    public var text: String = ""
    public var hint: String = ""
    public var textSize: Double = 16
    public var textColorARGB: UInt32?
    public var backgroundColorARGB: UInt32?
    public var paddingLeft: Double = 0
    public var paddingTop: Double = 0
    public var paddingRight: Double = 0
    public var paddingBottom: Double = 0
    public var isHorizontal: Bool = false
    public var isVisible: Bool = true
    public var children: [AndroidViewNode] = []
    public var onClickListener: DalvikObject?
    public weak var ownerObject: DalvikObject?

    public init(kind: AndroidViewKind, ownerObject: DalvikObject? = nil) {
        self.kind = kind
        self.ownerObject = ownerObject
    }

    public func findViewById(_ targetId: Int32) -> AndroidViewNode? {
        if viewId == targetId { return self }
        for child in children {
            if let found = child.findViewById(targetId) {
                return found
            }
        }
        return nil
    }
}

/// Mutable backing box for `java.util.ArrayList`.
public final class ArrayListBox {
    public var items: [DalvikValue] = []
}

/// Mutable backing box for `java.util.HashMap`.
public final class HashMapBox {
    public var map: [String: DalvikValue] = [:]
}

/// Backing box for `android.widget.Toast`.
public final class ToastBox {
    public let text: String
    public let duration: Int32
    public init(text: String, duration: Int32) {
        self.text = text
        self.duration = duration
    }
}

/// Clean-room Android Framework & Java Standard Library bridge for `DalvikVM`.
/// Translates core `android.*` and `java.*` invocations into native Swift state and a live UI tree.
public final class AndroidRuntimeBridge: DalvikHostBridge {
    public var activityTitle: String = "Android App"
    public var packageName: String = "unknown.package"
    public var resources: ARSCResourceTable?
    public var rootView: AndroidViewNode?
    public var latestToast: String?
    public var logs: [LogEntry] = []
    public var isFinished: Bool = false
    public var unimplementedCalls: Set<String> = []
    public weak var nativeRuntime: NativeRuntimeManager?
    public var onStateChanged: (() -> Void)?
    public var onLayoutResRequested: ((Int32) -> AndroidViewNode?)?

    private lazy var defaultIntent: DalvikObject = DalvikObject(className: "Landroid/content/Intent;")
    private lazy var defaultResources: DalvikObject = DalvikObject(className: "Landroid/content/res/Resources;")

    public init() {}

    public func log(level: LogLevel, tag: String, message: String) {
        logs.append(LogEntry(level: level, tag: tag, message: message))
        if logs.count > 500 {
            logs.removeFirst(logs.count - 500)
        }
        if tag == "DalvikVM" && message.hasPrefix("Unimplemented method stubbed: ") {
            let sig = String(message.dropFirst("Unimplemented method stubbed: ".count))
            unimplementedCalls.insert(sig)
        }
        onStateChanged?()
    }

    public func resolveStaticField(className: String, fieldName: String) -> DalvikValue? {
        switch (className, fieldName) {
        case ("Landroid/widget/LinearLayout;", "HORIZONTAL"): return .int(0)
        case ("Landroid/widget/LinearLayout;", "VERTICAL"): return .int(1)
        case ("Landroid/widget/Toast;", "LENGTH_SHORT"): return .int(0)
        case ("Landroid/widget/Toast;", "LENGTH_LONG"): return .int(1)
        case ("Landroid/view/View;", "VISIBLE"): return .int(0)
        case ("Landroid/view/View;", "INVISIBLE"): return .int(4)
        case ("Landroid/view/View;", "GONE"): return .int(8)
        case ("Landroid/graphics/Color;", "BLACK"): return .int(Int32(bitPattern: 0xFF00_0000))
        case ("Landroid/graphics/Color;", "DKGRAY"): return .int(Int32(bitPattern: 0xFF44_4444))
        case ("Landroid/graphics/Color;", "GRAY"): return .int(Int32(bitPattern: 0xFF88_8888))
        case ("Landroid/graphics/Color;", "LTGRAY"): return .int(Int32(bitPattern: 0xFFCC_CCCC))
        case ("Landroid/graphics/Color;", "WHITE"): return .int(Int32(bitPattern: 0xFFFF_FFFF))
        case ("Landroid/graphics/Color;", "RED"): return .int(Int32(bitPattern: 0xFFFF_0000))
        case ("Landroid/graphics/Color;", "GREEN"): return .int(Int32(bitPattern: 0xFF00_FF00))
        case ("Landroid/graphics/Color;", "BLUE"): return .int(Int32(bitPattern: 0xFF00_00FF))
        case ("Landroid/graphics/Color;", "YELLOW"): return .int(Int32(bitPattern: 0xFFFF_FF00))
        case ("Landroid/graphics/Color;", "CYAN"): return .int(Int32(bitPattern: 0xFF00_FFFF))
        case ("Landroid/graphics/Color;", "MAGENTA"): return .int(Int32(bitPattern: 0xFFFF_00FF))
        case ("Landroid/graphics/Color;", "TRANSPARENT"): return .int(0)
        default: return nil
        }
    }

    public func handleInvoke(
        className: String,
        methodName: String,
        descriptor: String,
        arguments: [DalvikValue],
        vm: DalvikVM
    ) throws -> DalvikValue? {
        switch className {
        // MARK: - Java Core
        case "Ljava/lang/Object;":
            switch methodName {
            case "<init>": return .void
            case "toString": return .string(arguments.first?.asString ?? "null")
            case "getClass":
                let clsObj = DalvikObject(className: "Ljava/lang/Class;")
                if case .object(let obj) = arguments.first {
                    clsObj.fields["name"] = .string(DEXFile.descriptorToJavaName(obj.className))
                }
                return .object(clsObj)
            case "equals":
                guard arguments.count >= 2 else { return .int(0) }
                return .int(arguments[0].asString == arguments[1].asString ? 1 : 0)
            case "hashCode":
                return .int(Int32(truncatingIfNeeded: (arguments.first?.asString ?? "").hashValue))
            default:
                return nil
            }

        case "Ljava/lang/Thread;":
            switch methodName {
            case "currentThread":
                return .object(DalvikObject(className: "Ljava/lang/Thread;"))
            case "getDefaultUncaughtExceptionHandler":
                return .null
            case "setDefaultUncaughtExceptionHandler", "start":
                return .void
            case "getClass":
                let clsObj = DalvikObject(className: "Ljava/lang/Class;")
                clsObj.fields["name"] = .string("java.lang.Thread")
                return .object(clsObj)
            default:
                return nil
            }

        case "Ljava/lang/Class;":
            switch methodName {
            case "forName":
                let clsObj = DalvikObject(className: "Ljava/lang/Class;")
                clsObj.fields["name"] = .string(arguments.first?.asString ?? "java.lang.Object")
                return .object(clsObj)
            case "getName", "getSimpleName":
                if case .object(let obj) = arguments.first {
                    return obj.fields["name"] ?? .string("java.lang.Object")
                }
                return .string("java.lang.Object")
            default:
                return nil
            }

        case "Ljava/util/concurrent/CountDownLatch;":
            switch methodName {
            case "<init>", "countDown", "await": return .void
            case "getCount": return .long(0)
            default: return nil
            }

        case "Landroid/view/SurfaceHolder;":
            switch methodName {
            case "setFormat", "addCallback", "removeCallback", "setFixedSize": return .void
            default: return nil
            }

        case "Landroid/view/WindowManager;":
            switch methodName {
            case "getDefaultDisplay":
                return .object(DalvikObject(className: "Landroid/view/Display;"))
            default:
                return nil
            }

        case "Landroid/view/Display;":
            switch methodName {
            case "getRotation": return .int(0)
            case "getWidth": return .int(1170)
            case "getHeight": return .int(2532)
            default: return nil
            }

        case "Landroid/content/Intent;":
            guard case .object(let intentObj) = arguments.first else { return nil }
            switch methodName {
            case "<init>": return .void
            case "putExtra":
                if arguments.count >= 3 {
                    intentObj.fields[arguments[1].asString] = arguments[2]
                }
                return .object(intentObj)
            case "getStringExtra":
                let key = arguments.count > 1 ? arguments[1].asString : ""
                return intentObj.fields[key] ?? .null
            case "getIntExtra":
                let key = arguments.count > 1 ? arguments[1].asString : ""
                let fallback = arguments.count > 2 ? arguments[2] : .int(0)
                return intentObj.fields[key] ?? fallback
            case "getBooleanExtra":
                let key = arguments.count > 1 ? arguments[1].asString : ""
                let fallback = arguments.count > 2 ? arguments[2] : .int(0)
                return intentObj.fields[key] ?? fallback
            default:
                return nil
            }

        case "Landroid/content/res/Resources;":
            switch methodName {
            case "getString":
                let resId = UInt32(bitPattern: arguments.count > 1 ? arguments[1].asInt : 0)
                return .string(resources?.resolveString(resourceId: resId) ?? "")
            case "getIdentifier":
                return .int(0)
            case "getConfiguration":
                return .object(DalvikObject(className: "Landroid/content/res/Configuration;"))
            default:
                return nil
            }

        case "Landroid/app/AlertDialog$Builder;":
            guard case .object(let builderObj) = arguments.first else { return nil }
            switch methodName {
            case "<init>": return .void
            case "setTitle":
                if arguments.count > 1 { builderObj.fields["title"] = .string(arguments[1].asString) }
                return .object(builderObj)
            case "setMessage":
                if arguments.count > 1 { builderObj.fields["message"] = .string(arguments[1].asString) }
                return .object(builderObj)
            case "setPositiveButton", "setNegativeButton", "setNeutralButton":
                if arguments.count > 1 { builderObj.fields["button"] = .string(arguments[1].asString) }
                return .object(builderObj)
            case "create":
                let dialog = DalvikObject(className: "Landroid/app/AlertDialog;")
                dialog.fields["title"] = builderObj.fields["title"] ?? .string(activityTitle)
                dialog.fields["message"] = builderObj.fields["message"] ?? .string("")
                return .object(dialog)
            case "show":
                let title = builderObj.fields["title"]?.asString ?? activityTitle
                let msg = builderObj.fields["message"]?.asString ?? ""
                presentAlertDialog(title: title, message: msg)
                return .object(builderObj)
            default:
                return nil
            }

        case "Landroid/app/Dialog;", "Landroid/app/AlertDialog;":
            guard case .object(let dialogObj) = arguments.first else { return nil }
            switch methodName {
            case "<init>", "setCancelable", "dismiss": return .void
            case "show":
                let title = dialogObj.fields["title"]?.asString ?? activityTitle
                let msg = dialogObj.fields["message"]?.asString ?? ""
                presentAlertDialog(title: title, message: msg)
                return .void
            default:
                return nil
            }

        case "Ljava/lang/String;", "Ljava/lang/CharSequence;":
            return handleString(methodName: methodName, arguments: arguments)

        case "Ljava/lang/StringBuilder;", "Ljava/lang/StringBuffer;":
            return handleStringBuilder(methodName: methodName, arguments: arguments)

        case "Ljava/lang/Integer;":
            switch methodName {
            case "valueOf":
                let obj = DalvikObject(className: "Ljava/lang/Integer;")
                obj.fields["value"] = .int(arguments.first?.asInt ?? 0)
                return .object(obj)
            case "intValue":
                if case .object(let obj) = arguments.first {
                    return obj.fields["value"] ?? .int(0)
                }
                return .int(0)
            case "parseInt":
                return .int(Int32(arguments.first?.asString ?? "0") ?? 0)
            case "toString":
                return .string(String(arguments.first?.asInt ?? 0))
            default:
                return nil
            }

        case "Ljava/lang/Math;":
            switch methodName {
            case "abs": return .int(abs(arguments.first?.asInt ?? 0))
            case "max":
                guard arguments.count >= 2 else { return .int(0) }
                return .int(max(arguments[0].asInt, arguments[1].asInt))
            case "min":
                guard arguments.count >= 2 else { return .int(0) }
                return .int(min(arguments[0].asInt, arguments[1].asInt))
            case "sqrt": return .double(sqrt(arguments.first?.asDouble ?? 0))
            default: return nil
            }

        case "Ljava/lang/System;":
            switch methodName {
            case "currentTimeMillis":
                return .long(Int64(Date().timeIntervalSince1970 * 1000))
            case "load", "loadLibrary":
                if let libPath = arguments.first?.asString {
                    log(level: .info, tag: "System", message: "System.\(methodName)(\"\(libPath)\")")
                    _ = nativeRuntime?.loadLibrary(named: libPath)
                }
                return .void
            default:
                return nil
            }

        case "Ljava/util/ArrayList;", "Ljava/util/List;":
            return handleArrayList(methodName: methodName, arguments: arguments)

        case "Ljava/util/HashMap;", "Ljava/util/Map;":
            return handleHashMap(methodName: methodName, arguments: arguments)

        // MARK: - Android Logging & Color
        case "Landroid/util/Log;":
            let tag = arguments.count > 0 ? arguments[0].asString : "App"
            let msg = arguments.count > 1 ? arguments[1].asString : ""
            let level: LogLevel = switch methodName {
            case "v": .verbose
            case "d": .debug
            case "i": .info
            case "w": .warning
            case "e": .error
            default: .info
            }
            log(level: level, tag: tag, message: msg)
            return .int(Int32(msg.utf8.count))

        case "Landroid/graphics/Color;":
            switch methodName {
            case "rgb":
                guard arguments.count >= 3 else { return .int(Int32(bitPattern: 0xFF00_0000)) }
                let r = UInt32(arguments[0].asInt & 0xFF)
                let g = UInt32(arguments[1].asInt & 0xFF)
                let b = UInt32(arguments[2].asInt & 0xFF)
                return .int(Int32(bitPattern: 0xFF00_0000 | (r << 16) | (g << 8) | b))
            case "argb":
                guard arguments.count >= 4 else { return .int(Int32(bitPattern: 0xFF00_0000)) }
                let a = UInt32(arguments[0].asInt & 0xFF)
                let r = UInt32(arguments[1].asInt & 0xFF)
                let g = UInt32(arguments[2].asInt & 0xFF)
                let b = UInt32(arguments[3].asInt & 0xFF)
                return .int(Int32(bitPattern: (a << 24) | (r << 16) | (g << 8) | b))
            case "parseColor":
                return .int(Int32(bitPattern: parseHexColor(arguments.first?.asString ?? "#FF000000")))
            default:
                return nil
            }

        // MARK: - Android Activity & Context
        case "Landroid/app/Activity;",
             "Landroidx/appcompat/app/AppCompatActivity;",
             "Landroid/support/v7/app/AppCompatActivity;",
             "Landroid/content/Context;",
             "Landroid/content/ContextWrapper;":
            return handleActivity(methodName: methodName, arguments: arguments)

        // MARK: - Android Views & Widgets
        case "Landroid/view/View;", "Landroid/view/SurfaceView;":
            return handleView(kind: .view, methodName: methodName, arguments: arguments)

        case "Landroid/view/ViewGroup;",
             "Landroid/widget/LinearLayout;",
             "Landroid/widget/FrameLayout;",
             "Landroid/widget/RelativeLayout;":
            return handleLinearLayout(methodName: methodName, arguments: arguments)

        case "Landroid/widget/ScrollView;":
            return handleScrollView(methodName: methodName, arguments: arguments)

        case "Landroid/widget/TextView;":
            return handleTextView(kind: .textView, methodName: methodName, arguments: arguments)

        case "Landroid/widget/Button;":
            return handleTextView(kind: .button, methodName: methodName, arguments: arguments)

        case "Landroid/widget/EditText;":
            return handleTextView(kind: .editText, methodName: methodName, arguments: arguments)

        case "Landroid/widget/Toast;":
            return handleToast(methodName: methodName, arguments: arguments)

        default:
            return nil
        }
    }

    // MARK: - Helpers

    private func handleString(methodName: String, arguments: [DalvikValue]) -> DalvikValue? {
        let base = arguments.first?.asString ?? ""
        switch methodName {
        case "length": return .int(Int32(base.utf16.count))
        case "isEmpty": return .int(base.isEmpty ? 1 : 0)
        case "toString": return .string(base)
        case "equals":
            let other = arguments.count > 1 ? arguments[1].asString : ""
            return .int(base == other ? 1 : 0)
        case "concat":
            let other = arguments.count > 1 ? arguments[1].asString : ""
            return .string(base + other)
        case "toUpperCase": return .string(base.uppercased())
        case "toLowerCase": return .string(base.lowercased())
        case "trim": return .string(base.trimmingCharacters(in: .whitespacesAndNewlines))
        case "contains":
            let sub = arguments.count > 1 ? arguments[1].asString : ""
            return .int(base.contains(sub) ? 1 : 0)
        case "valueOf":
            return .string(arguments.first?.asString ?? "null")
        default:
            return nil
        }
    }

    private func handleStringBuilder(methodName: String, arguments: [DalvikValue]) -> DalvikValue? {
        guard case .object(let obj) = arguments.first else { return nil }
        let box: StringBuilderBox
        if let existing = obj.nativeAttachment as? StringBuilderBox {
            box = existing
        } else {
            box = StringBuilderBox()
            obj.nativeAttachment = box
        }

        switch methodName {
        case "<init>":
            if arguments.count > 1 {
                box.buffer = arguments[1].asString
            }
            return .void
        case "append":
            if arguments.count > 1 {
                box.buffer += arguments[1].asString
            }
            return .object(obj)
        case "toString":
            return .string(box.buffer)
        case "length":
            return .int(Int32(box.buffer.utf16.count))
        default:
            return nil
        }
    }

    private func handleArrayList(methodName: String, arguments: [DalvikValue]) -> DalvikValue? {
        guard case .object(let obj) = arguments.first else { return nil }
        let box: ArrayListBox
        if let existing = obj.nativeAttachment as? ArrayListBox {
            box = existing
        } else {
            box = ArrayListBox()
            obj.nativeAttachment = box
        }

        switch methodName {
        case "<init>": return .void
        case "add":
            if arguments.count > 1 {
                box.items.append(arguments[1])
            }
            return .int(1)
        case "get":
            let idx = Int(arguments.count > 1 ? arguments[1].asInt : 0)
            guard idx >= 0 && idx < box.items.count else { return .null }
            return box.items[idx]
        case "size":
            return .int(Int32(box.items.count))
        case "clear":
            box.items.removeAll()
            return .void
        default:
            return nil
        }
    }

    private func handleHashMap(methodName: String, arguments: [DalvikValue]) -> DalvikValue? {
        guard case .object(let obj) = arguments.first else { return nil }
        let box: HashMapBox
        if let existing = obj.nativeAttachment as? HashMapBox {
            box = existing
        } else {
            box = HashMapBox()
            obj.nativeAttachment = box
        }

        switch methodName {
        case "<init>": return .void
        case "put":
            guard arguments.count >= 3 else { return .null }
            let key = arguments[1].asString
            let prev = box.map[key] ?? .null
            box.map[key] = arguments[2]
            return prev
        case "get":
            let key = arguments.count > 1 ? arguments[1].asString : ""
            return box.map[key] ?? .null
        case "size":
            return .int(Int32(box.map.count))
        default:
            return nil
        }
    }

    private func handleActivity(methodName: String, arguments: [DalvikValue]) -> DalvikValue? {
        switch methodName {
        case "<init>", "onCreate", "onStart", "onResume", "onPause", "onStop", "onDestroy":
            return .void
        case "setContentView":
            if arguments.count > 1, case .object(let viewObj) = arguments[1],
               let node = viewObj.nativeAttachment as? AndroidViewNode {
                self.rootView = node
                onStateChanged?()
            } else if arguments.count > 1 {
                let resId = arguments[1].asInt
                log(level: .info, tag: "Activity", message: String(format: "setContentView(layoutResID=0x%08X)", UInt32(bitPattern: resId)))
                if let inflated = onLayoutResRequested?(resId) {
                    self.rootView = inflated
                    onStateChanged?()
                }
            }
            return .void
        case "setTitle":
            if arguments.count > 1 {
                self.activityTitle = arguments[1].asString
                onStateChanged?()
            }
            return .void
        case "findViewById":
            let targetId = arguments.count > 1 ? arguments[1].asInt : -1
            if let found = rootView?.findViewById(targetId), let owner = found.ownerObject {
                return .object(owner)
            }
            return .null
        case "getApplicationContext":
            return arguments.first ?? .null
        case "getPackageName":
            return .string(packageName)
        case "getIntent":
            return .object(defaultIntent)
        case "getResources":
            return .object(defaultResources)
        case "getApplicationInfo":
            let info = DalvikObject(className: "Landroid/content/pm/ApplicationInfo;")
            info.fields["packageName"] = .string(packageName)
            info.fields["nativeLibraryDir"] = .string("/data/app/\(packageName)/lib/arm64")
            return .object(info)
        case "requestWindowFeature":
            return .int(1)
        case "getSystemService":
            let svc = arguments.count > 1 ? arguments[1].asString : ""
            if svc == "window" {
                return .object(DalvikObject(className: "Landroid/view/WindowManager;"))
            }
            return .object(DalvikObject(className: "Ljava/lang/Object;"))
        case "finish":
            isFinished = true
            log(level: .info, tag: "Activity", message: "Activity.finish() called")
            onStateChanged?()
            return .void
        default:
            return nil
        }
    }

    private func presentAlertDialog(title: String, message: String) {
        log(level: .warning, tag: "AlertDialog", message: "\(title): \(message)")
        let combined = message.isEmpty ? title : "\(title) — \(message)"
        self.latestToast = combined
        if rootView == nil {
            let container = AndroidViewNode(kind: .linearLayout)
            container.paddingLeft = 24
            container.paddingTop = 24
            container.paddingRight = 24
            container.paddingBottom = 24
            let titleNode = AndroidViewNode(kind: .textView)
            titleNode.text = title
            titleNode.textSize = 20
            let msgNode = AndroidViewNode(kind: .textView)
            msgNode.text = message
            msgNode.textSize = 15
            container.children = [titleNode, msgNode]
            self.rootView = container
        }
        onStateChanged?()
    }

    private func ensureViewNode(for value: DalvikValue, defaultKind: AndroidViewKind) -> AndroidViewNode? {
        guard case .object(let obj) = value else { return nil }
        if let existing = obj.nativeAttachment as? AndroidViewNode {
            return existing
        }
        let node = AndroidViewNode(kind: defaultKind, ownerObject: obj)
        obj.nativeAttachment = node
        return node
    }

    private func handleView(kind: AndroidViewKind, methodName: String, arguments: [DalvikValue]) -> DalvikValue? {
        guard let first = arguments.first, let node = ensureViewNode(for: first, defaultKind: kind) else {
            return nil
        }
        switch methodName {
        case "<init>":
            return .void
        case "setId":
            if arguments.count > 1 { node.viewId = arguments[1].asInt }
            return .void
        case "getId":
            return .int(node.viewId)
        case "setBackgroundColor":
            if arguments.count > 1 {
                node.backgroundColorARGB = UInt32(bitPattern: arguments[1].asInt)
                onStateChanged?()
            }
            return .void
        case "setPadding":
            if arguments.count >= 5 {
                node.paddingLeft = Double(arguments[1].asInt)
                node.paddingTop = Double(arguments[2].asInt)
                node.paddingRight = Double(arguments[3].asInt)
                node.paddingBottom = Double(arguments[4].asInt)
                onStateChanged?()
            }
            return .void
        case "setVisibility":
            if arguments.count > 1 {
                node.isVisible = (arguments[1].asInt == 0)
                onStateChanged?()
            }
            return .void
        case "setOnClickListener":
            if arguments.count > 1, case .object(let listener) = arguments[1] {
                node.onClickListener = listener
            } else {
                node.onClickListener = nil
            }
            return .void
        case "getHolder":
            return .object(DalvikObject(className: "Landroid/view/SurfaceHolder;"))
        case "getResources":
            return .object(defaultResources)
        case "setFocusable", "setFocusableInTouchMode", "setContentDescription", "setOnApplyWindowInsetsListener":
            return .void
        case "requestFocus":
            return .int(1)
        default:
            return nil
        }
    }

    private func handleLinearLayout(methodName: String, arguments: [DalvikValue]) -> DalvikValue? {
        guard let first = arguments.first, let node = ensureViewNode(for: first, defaultKind: .linearLayout) else {
            return nil
        }
        switch methodName {
        case "setOrientation":
            if arguments.count > 1 {
                node.isHorizontal = (arguments[1].asInt == 0)
                onStateChanged?()
            }
            return .void
        case "addView":
            if arguments.count > 1, case .object(let childObj) = arguments[1],
               let childNode = childObj.nativeAttachment as? AndroidViewNode {
                node.children.append(childNode)
                onStateChanged?()
            }
            return .void
        case "removeAllViews":
            node.children.removeAll()
            onStateChanged?()
            return .void
        case "setGravity":
            return .void
        default:
            return handleView(kind: .linearLayout, methodName: methodName, arguments: arguments)
        }
    }

    private func handleScrollView(methodName: String, arguments: [DalvikValue]) -> DalvikValue? {
        guard let first = arguments.first, let node = ensureViewNode(for: first, defaultKind: .scrollView) else {
            return nil
        }
        switch methodName {
        case "addView":
            if arguments.count > 1, case .object(let childObj) = arguments[1],
               let childNode = childObj.nativeAttachment as? AndroidViewNode {
                node.children.append(childNode)
                onStateChanged?()
            }
            return .void
        default:
            return handleView(kind: .scrollView, methodName: methodName, arguments: arguments)
        }
    }

    private func handleTextView(kind: AndroidViewKind, methodName: String, arguments: [DalvikValue]) -> DalvikValue? {
        guard let first = arguments.first, let node = ensureViewNode(for: first, defaultKind: kind) else {
            return nil
        }
        switch methodName {
        case "setText":
            if arguments.count > 1 {
                node.text = arguments[1].asString
                onStateChanged?()
            }
            return .void
        case "getText":
            return .string(node.text)
        case "setHint":
            if arguments.count > 1 {
                node.hint = arguments[1].asString
                onStateChanged?()
            }
            return .void
        case "setTextSize":
            if arguments.count == 2 {
                node.textSize = Double(arguments[1].asFloat)
                onStateChanged?()
            } else if arguments.count >= 3 {
                node.textSize = Double(arguments[2].asFloat)
                onStateChanged?()
            }
            return .void
        case "setTextColor":
            if arguments.count > 1 {
                node.textColorARGB = UInt32(bitPattern: arguments[1].asInt)
                onStateChanged?()
            }
            return .void
        default:
            return handleView(kind: kind, methodName: methodName, arguments: arguments)
        }
    }

    private func handleToast(methodName: String, arguments: [DalvikValue]) -> DalvikValue? {
        switch methodName {
        case "makeText":
            let text = arguments.count > 1 ? arguments[1].asString : ""
            let duration = arguments.count > 2 ? arguments[2].asInt : 0
            let obj = DalvikObject(className: "Landroid/widget/Toast;", nativeAttachment: ToastBox(text: text, duration: duration))
            return .object(obj)
        case "show":
            if case .object(let obj) = arguments.first, let box = obj.nativeAttachment as? ToastBox {
                self.latestToast = box.text
                log(level: .info, tag: "Toast", message: box.text)
                onStateChanged?()
            }
            return .void
        default:
            return nil
        }
    }

    private func parseHexColor(_ raw: String) -> UInt32 {
        var hex = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        if hex.hasPrefix("#") { hex.removeFirst() }
        if hex.count == 6, let rgb = UInt32(hex, radix: 16) {
            return 0xFF00_0000 | rgb
        }
        if hex.count == 8, let argb = UInt32(hex, radix: 16) {
            return argb
        }
        return 0xFF00_0000
    }
}
